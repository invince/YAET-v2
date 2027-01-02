#!/usr/bin/env python3
"""Mock WS-Management (WinRM) endpoint for the YAET integration tests.

WinRM has no Linux server implementation, so the docker fixture for it is this
small HTTPS mock that speaks just enough of the protocol for
``yaet-connectors``' ``WinrmSession``:

1. NTLM negotiate: Type 1 -> 401 with a Type 2 challenge -> Type 3 (empty body,
   verified against the mock's known credentials). The exported session key is
   derived from the client's NTLMv2 proof, and every later SOAP request is
   unsealed (MS-WSMV 2.2.9.1 multipart/encrypted, NTLM RC4 sealing) and the
   response sealed, exactly like Windows over HTTP.
2. WS-Man shell lifecycle: Create -> Command -> Receive -> Delete, answered with
   the response shapes Windows 2012 R2 sends (see the winrm-rs fixtures).

Two deliberate protocol checks rather than canned answers:

* ``Create`` must carry ``<wsman:OptionSet>`` (WINRS_NOPROFILE / WINRS_CODEPAGE)
  *inside* ``<s:Header>``. winrm-rs 1.1.2 put it directly under ``<s:Envelope>``
  and Windows answered HTTP 500; a misplacement here fails the same way.
* the PowerShell script is decoded from the base64 UTF-16LE
  ``-EncodedCommand`` argument and echoed back as ``MOCK:<script>\\r\\n``, so the
  test proves the command round-trips.

This is a protocol fixture, not PowerShell: it does not run anything, and the
real Windows path is validated live against a Win11 VM (docs/milestones.md).
"""
import base64
import hashlib
import hmac
import os
import re
import socket
import ssl
import struct
import sys
import threading

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 5986
CERT = sys.argv[2] if len(sys.argv) > 2 else "/opt/winrm-mock.crt"
KEY = sys.argv[3] if len(sys.argv) > 3 else "/opt/winrm-mock.key"
USERNAME = os.environ.get("WINRM_MOCK_USER", "tester")
PASSWORD = os.environ.get("WINRM_MOCK_PASSWORD", "tester")

NS_S = "http://www.w3.org/2003/05/soap-envelope"
NS_A = "http://schemas.xmlsoap.org/ws/2004/08/addressing"
NS_X = "http://schemas.xmlsoap.org/ws/2004/09/transfer"
NS_W = "http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
NS_RSP = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell"
SPNEGO_PROTOCOL = "application/HTTP-SPNEGO-session-encrypted"
BOUNDARY = "--Encrypted Boundary"

SHELL_ID = "11111111-1111-1111-1111-111111111111"
CMD_ID = "22222222-2222-2222-2222-222222222222"
CHALLENGE = b"MOCKCHAL"


# --------------------------------------------------------------------------
# NTLM (server side: NTLMv2 verification + MS-NLMP sealing)
# --------------------------------------------------------------------------
def _rotl32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def md4(data: bytes) -> bytes:
    """MD4 (RFC 1320) - NT hash = MD4(UTF-16LE(password))."""
    m = data + b"\x80"
    m += b"\x00" * ((56 - len(m) % 64) % 64)
    m += struct.pack("<Q", (len(data) * 8) & 0xFFFFFFFFFFFFFFFF)
    a0, b0, c0, d0 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476

    def F(x, y, z):
        return (x & y) | (~x & z)

    def G(x, y, z):
        return (x & y) | (x & z) | (y & z)

    def H(x, y, z):
        return x ^ y ^ z

    for off in range(0, len(m), 64):
        X = struct.unpack("<16I", m[off : off + 64])
        A, B, C, D = a0, b0, c0, d0
        for k in range(16):
            s = (3, 7, 11, 19)[k % 4]
            A = _rotl32((A + F(B, C, D) + X[k]) & 0xFFFFFFFF, s)
            A, B, C, D = D, A, B, C
        for k in range(16):
            s = (3, 5, 9, 13)[k % 4]
            idx = (k % 4) * 4 + k // 4
            A = _rotl32((A + G(B, C, D) + X[idx] + 0x5A827999) & 0xFFFFFFFF, s)
            A, B, C, D = D, A, B, C
        order = (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)
        for k in range(16):
            s = (3, 9, 11, 15)[k % 4]
            A = _rotl32((A + H(B, C, D) + X[order[k]] + 0x6ED9EBA1) & 0xFFFFFFFF, s)
            A, B, C, D = D, A, B, C
        a0 = (a0 + A) & 0xFFFFFFFF
        b0 = (b0 + B) & 0xFFFFFFFF
        c0 = (c0 + C) & 0xFFFFFFFF
        d0 = (d0 + D) & 0xFFFFFFFF
    return struct.pack("<4I", a0, b0, c0, d0)


def hmac_md5(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.md5).digest()


def md5_key(session_key: bytes, magic: bytes) -> bytes:
    h = hashlib.md5()
    h.update(session_key)
    h.update(magic)
    return h.digest()


class Rc4:
    def __init__(self, key: bytes):
        S = list(range(256))
        j = 0
        for i in range(256):
            j = (j + S[i] + key[i % len(key)]) & 255
            S[i], S[j] = S[j], S[i]
        self.S = S
        self.i = 0
        self.j = 0

    def process(self, data: bytes) -> bytes:
        S, i, j = self.S, self.i, self.j
        out = bytearray(len(data))
        for n, b in enumerate(data):
            i = (i + 1) & 255
            j = (j + S[i]) & 255
            S[i], S[j] = S[j], S[i]
            out[n] = b ^ S[(S[i] + S[j]) & 255]
        self.i, self.j = i, j
        return bytes(out)


class NtlmSeal:
    """The server half of an NTLM sealing session (MS-NLMP 3.4.4)."""

    def __init__(self, session_key: bytes):
        self.client_seal = Rc4(
            md5_key(session_key, b"session key to client-to-server sealing key magic constant\x00")
        )
        self.client_sign = md5_key(
            session_key, b"session key to client-to-server signing key magic constant\x00"
        )
        self.server_seal = Rc4(
            md5_key(session_key, b"session key to server-to-client sealing key magic constant\x00")
        )
        self.server_sign = md5_key(
            session_key, b"session key to server-to-client signing key magic constant\x00"
        )
        self.client_seq = 0
        self.server_seq = 0

    def unseal(self, sealed: bytes) -> bytes:
        sig, ciphertext = sealed[:16], sealed[16:]
        version, checksum_enc, seq = struct.unpack("<I8sI", sig)
        if version != 1:
            raise ValueError(f"bad signature version {version}")
        if seq != self.client_seq:
            raise ValueError(f"client seq {seq} != {self.client_seq}")
        plaintext = self.client_seal.process(ciphertext)
        checksum = self.client_seal.process(checksum_enc)
        expect = hmac_md5(self.client_sign, struct.pack("<I", seq) + plaintext)[:8]
        if checksum != expect:
            raise ValueError("client NTLM checksum mismatch")
        self.client_seq += 1
        return plaintext

    def seal(self, plaintext: bytes) -> bytes:
        seq = self.server_seq
        checksum = hmac_md5(self.server_sign, struct.pack("<I", seq) + plaintext)[:8]
        ciphertext = self.server_seal.process(plaintext)
        checksum_enc = self.server_seal.process(checksum)
        self.server_seq += 1
        return struct.pack("<I", 1) + checksum_enc + struct.pack("<I", seq) + ciphertext


def _av(id_, value):
    return struct.pack("<HH", id_, len(value)) + value


def type2_message() -> bytes:
    """Type 2 (challenge) the winrm-rs client accepts."""
    # UNICODE | REQUEST_TARGET | SIGN | SEAL | NTLM | EXTENDED_SESSIONSECURITY
    # | TARGET_TYPE_SERVER | TARGET_INFO | 128 | KEY_EXCH
    flags = (
        0x00000001 | 0x00000004 | 0x00000010 | 0x00000020 | 0x00000200
        | 0x00008000 | 0x00020000 | 0x00080000 | 0x20000000 | 0x40000000
    )
    target_name = b"MOCKWINRM"
    target_info = (
        _av(0x0002, "WORKGROUP".encode("utf-16-le"))
        + _av(0x0001, "WINRMMOCK".encode("utf-16-le"))
        + _av(0x0004, "workgroup".encode("utf-16-le"))
        + _av(0x0003, "winrmmock.workgroup".encode("utf-16-le"))
        + struct.pack("<HH", 0, 0)  # MsvAvEOL
    )
    tn_off = 48  # sig(8)+type(4)+tn fields(8)+flags(4)+challenge(8)+reserved(8)+ti fields(8)
    ti_off = tn_off + len(target_name)
    return (
        b"NTLMSSP\x00"
        + struct.pack("<I", 2)
        + struct.pack("<HHI", len(target_name), len(target_name), tn_off)
        + struct.pack("<I", flags)
        + CHALLENGE
        + b"\x00" * 8
        + struct.pack("<HHI", len(target_info), len(target_info), ti_off)
        + target_name
        + target_info
    )


def session_key_from_type3(token: bytes) -> bytes:
    """Verify the NTLMv2 proof against the mock's credentials; return the exported session key."""

    def buf(off: int) -> bytes:
        length = struct.unpack_from("<H", token, off)[0]
        pos = struct.unpack_from("<I", token, off + 4)[0]
        return token[pos : pos + length]

    nt_response = buf(20)
    domain = buf(28).decode("utf-16-le")
    user = buf(36).decode("utf-16-le")
    encrypted_random = buf(52)
    flags = struct.unpack_from("<I", token, 60)[0]
    if user.lower() != USERNAME.lower():
        raise ValueError(f"unknown user {user!r}")
    response_key = hmac_md5(
        md4(PASSWORD.encode("utf-16-le")), (user.upper() + domain).encode("utf-16-le")
    )
    proof, blob = nt_response[:16], nt_response[16:]
    if hmac_md5(response_key, CHALLENGE + blob) != proof:
        raise ValueError("NTLMv2 proof does not match the mock's password")
    session_base_key = hmac_md5(response_key, proof)
    if flags & 0x40000000:  # NEGOTIATE_KEY_EXCH
        return Rc4(session_base_key).process(encrypted_random)
    return session_base_key


# --------------------------------------------------------------------------
# WS-Management SOAP
# --------------------------------------------------------------------------
def envelope(relates: str, action: str, body: str) -> str:
    return (
        f'<s:Envelope xml:lang="en-US" xmlns:s="{NS_S}" xmlns:a="{NS_A}" xmlns:x="{NS_X}" '
        f'xmlns:w="{NS_W}" xmlns:rsp="{NS_RSP}">'
        f"<s:Header><a:Action>{action}</a:Action>"
        f"<a:MessageID>uuid:00000000-0000-0000-0000-0000000000aa</a:MessageID>"
        f"<a:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:To>"
        f"<a:RelatesTo>{relates}</a:RelatesTo></s:Header>"
        f"<s:Body>{body}</s:Body></s:Envelope>"
    )


def fault(relates: str, reason: str):
    body = (
        "<s:Fault><s:Code><s:Value>s:Sender</s:Value></s:Code>"
        f'<s:Reason><s:Text xml:lang="en-US">{reason}</s:Text></s:Reason></s:Fault>'
    )
    return 500, envelope(relates, "http://schemas.dmtf.org/wbem/wsman/1/wsman/fault", body)


def decode_powershell(body: str) -> str:
    args = re.findall(r"<(?:[A-Za-z0-9]+:)?Arguments[^>]*>([^<]*)</(?:[A-Za-z0-9]+:)?Arguments>", body)
    for i, arg in enumerate(args):
        if arg == "-EncodedCommand" and i + 1 < len(args):
            try:
                return base64.b64decode(args[i + 1]).decode("utf-16-le", "replace")
            except Exception:
                return "(undecodable)"
    return ""


def handle_soap(body: str, log: list):
    action = (re.search(r"<(?:[A-Za-z0-9]+:)?Action[^>]*>([^<]+)</(?:[A-Za-z0-9]+:)?Action>", body) or [None, ""])[1]
    relates = (re.search(r"<(?:[A-Za-z0-9]+:)?MessageID[^>]*>([^<]+)</(?:[A-Za-z0-9]+:)?MessageID>", body) or [None, "uuid:0"])[1]
    log.append(action)
    if action.endswith("/transfer/Create"):
        # Regression guard (winrm-rs 1.1.2): OptionSet must be inside <s:Header>.
        header = body.split("<s:Header", 1)[-1].split("</s:Header>", 1)[0]
        if "OptionSet" not in header or "WINRS_CODEPAGE" not in header:
            return fault(
                relates,
                "The WS-Management service cannot process the request (Create OptionSet missing from header).",
            )
        inner = (
            "<x:ResourceCreated>"
            "<a:Address>https://mock-winrm/wsman</a:Address>"
            "<a:ReferenceParameters>"
            "<w:ResourceURI>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd</w:ResourceURI>"
            f'<w:SelectorSet><w:Selector Name="ShellId">{SHELL_ID}</w:Selector></w:SelectorSet>'
            "</a:ReferenceParameters></x:ResourceCreated>"
            f"<rsp:Shell><rsp:ShellId>{SHELL_ID}</rsp:ShellId>"
            "<rsp:ResourceUri>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd</rsp:ResourceUri>"
            "<rsp:Owner>tester</rsp:Owner><rsp:IdleTimeOut>PT7200.000S</rsp:IdleTimeOut>"
            "<rsp:InputStreams>stdin</rsp:InputStreams>"
            "<rsp:OutputStreams>stdout stderr</rsp:OutputStreams>"
            "<rsp:ShellRunTime>P0DT0H0M0S</rsp:ShellRunTime>"
            "<rsp:ShellInactivity>P0DT0H0M0S</rsp:ShellInactivity></rsp:Shell>"
        )
        return 200, envelope(relates, f"{NS_X}/CreateResponse", inner)
    if action.endswith("/shell/Command"):
        log.append("SCRIPT:" + decode_powershell(body))
        inner = f"<rsp:CommandResponse><rsp:CommandId>{CMD_ID}</rsp:CommandId></rsp:CommandResponse>"
        return 200, envelope(relates, f"{NS_RSP}/CommandResponse", inner)
    if action.endswith("/shell/Receive"):
        script = next((x[7:] for x in reversed(log) if x.startswith("SCRIPT:")), "")
        out = base64.b64encode(f"MOCK:{script}\r\n".encode()).decode()
        inner = (
            "<rsp:ReceiveResponse>"
            f'<rsp:Stream Name="stdout" CommandId="{CMD_ID}" End="true">{out}</rsp:Stream>'
            f'<rsp:Stream Name="stderr" CommandId="{CMD_ID}" End="true"></rsp:Stream>'
            f'<rsp:CommandState CommandId="{CMD_ID}"'
            ' State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done">'
            "<rsp:ExitCode>0</rsp:ExitCode></rsp:CommandState>"
            "</rsp:ReceiveResponse>"
        )
        return 200, envelope(relates, f"{NS_RSP}/ReceiveResponse", inner)
    if action.endswith("/transfer/Delete"):
        return 200, envelope(relates, f"{NS_X}/DeleteResponse", "")
    print(f"[mock] unsupported: action={action!r} head={body[:300]!r}", flush=True)
    return fault(relates, f"unsupported action {action}")


def frame_sealed(seal: NtlmSeal, plaintext: bytes):
    """multipart/encrypted framing per MS-WSMV 2.2.9.1 (same bytes as winrm-rs frame())."""
    sealed = seal.seal(plaintext)  # 16-byte signature || ciphertext
    header = (
        f"{BOUNDARY}\r\n"
        f"\tContent-Type: {SPNEGO_PROTOCOL}\r\n"
        f"\tOriginalContent: type=application/soap+xml;charset=UTF-8;Length={len(plaintext)}\r\n"
        f"{BOUNDARY}\r\n"
        "\tContent-Type: application/octet-stream\r\n"
    ).encode()
    body = header + struct.pack("<I", 16) + sealed + f"{BOUNDARY}--\r\n".encode()
    ctype = f'multipart/encrypted;protocol="{SPNEGO_PROTOCOL}";boundary="Encrypted Boundary"'
    return ctype, body


def parse_sealed(data: bytes) -> bytes:
    """Extract the sealed bytes (signature || ciphertext) from a client request."""
    marker = b"\tContent-Type: application/octet-stream\r\n"
    at = data.find(marker)
    if at < 0:
        raise ValueError("no octet-stream part")
    payload = data[at + len(marker) :]
    header_len = struct.unpack("<I", payload[:4])[0]
    if header_len != 16:
        raise ValueError(f"unexpected signature length {header_len}")
    end = payload.rfind(f"{BOUNDARY}--".encode())
    return payload[4:end] if end > 4 else payload[4:]


# --------------------------------------------------------------------------
# HTTP
# --------------------------------------------------------------------------
class Connection:
    def __init__(self, sock):
        self.sock = sock
        self.buf = b""
        self.log = []
        self.seal = None

    def read_until(self, marker: bytes) -> bytes:
        while marker not in self.buf:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("eof")
            self.buf += chunk
        head, self.buf = self.buf.split(marker, 1)
        return head + marker

    def read_exact(self, n: int) -> bytes:
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("eof")
            self.buf += chunk
        data, self.buf = self.buf[:n], self.buf[n:]
        return data

    def send(self, status: int, headers: dict, body: bytes):
        reason = {200: "OK", 400: "Bad Request", 401: "Unauthorized", 500: "Internal Server Error"}.get(status, "OK")
        lines = [f"HTTP/1.1 {status} {reason}"]
        headers = dict(headers)
        headers.setdefault("Content-Length", str(len(body)))
        headers.setdefault("Connection", "keep-alive")
        for k, v in headers.items():
            lines.append(f"{k}: {v}")
        self.sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode() + body)

    def serve(self):
        while True:
            head = self.read_until(b"\r\n\r\n").decode("latin1")
            lines = head.split("\r\n")
            length = 0
            auth = ""
            ctype = ""
            for line in lines[1:]:
                if ":" not in line:
                    continue
                k, v = line.split(":", 1)
                k = k.strip().lower()
                if k == "content-length":
                    length = int(v.strip())
                elif k == "authorization":
                    auth = v.strip()
                elif k == "content-type":
                    ctype = v.strip().lower()
            raw = self.read_exact(length) if length else b""

            if ctype.startswith("multipart/encrypted"):
                if self.seal is None:
                    self.send(401, {}, b"")
                    continue
                try:
                    plain = self.seal.unseal(parse_sealed(raw))
                except Exception as exc:  # noqa: BLE001 - protocol fixture
                    print(f"[mock] unseal failed: {exc}", flush=True)
                    self.send(400, {}, b"")
                    continue
                status, xml = handle_soap(plain.decode("utf-8", "replace"), self.log)
                out_ctype, body = frame_sealed(self.seal, xml.encode())
                self.send(status, {"Content-Type": out_ctype}, body)
                continue

            token_b64 = ""
            for scheme in ("Negotiate ", "NTLM "):
                if auth.startswith(scheme):
                    token_b64 = auth[len(scheme):].strip()
            token = b""
            if token_b64:
                try:
                    token = base64.b64decode(token_b64)
                except Exception:
                    token = b""
            mtype = struct.unpack("<I", token[8:12])[0] if len(token) >= 12 and token[:8] == b"NTLMSSP\x00" else 0

            if mtype == 1 and not raw:
                # Type 2 challenge. Never `Connection: close` (Type 3 must follow on it).
                self.send(401, {"WWW-Authenticate": "Negotiate " + base64.b64encode(type2_message()).decode()}, b"")
                continue
            if mtype == 3 and not raw:
                try:
                    key = session_key_from_type3(token)
                except Exception as exc:  # noqa: BLE001 - bad credentials
                    print(f"[mock] NTLM rejected: {exc}", flush=True)
                    self.send(401, {"WWW-Authenticate": "Negotiate"}, b"")
                    continue
                self.seal = NtlmSeal(key)
                self.send(200, {"Content-Type": "text/plain"}, b"")
                continue
            self.send(400, {}, b"")


def main():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT, KEY)
    ctx.set_alpn_protocols(["http/1.1"])
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    print(f"winrm mock listening on https://0.0.0.0:{PORT}/wsman (user={USERNAME})", flush=True)

    def handle(conn_sock):
        try:
            tls = ctx.wrap_socket(conn_sock, server_side=True)
        except Exception:
            conn_sock.close()
            return
        try:
            Connection(tls).serve()
        except Exception:
            pass
        finally:
            try:
                tls.close()
            except Exception:
                pass

    while True:
        client, _ = srv.accept()
        threading.Thread(target=handle, args=(client,), daemon=True).start()


if __name__ == "__main__":
    main()
