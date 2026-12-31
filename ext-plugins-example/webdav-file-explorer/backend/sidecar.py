#!/usr/bin/env python3
"""YAET v2 external plugin sidecar: WebDAV file explorer example.

Protocol: line-delimited JSON on stdin/stdout (see https://github.com/invince/YAET-v2/wiki/Plugin-SDK).

  host -> sidecar: init, call
  sidecar -> host: ready, call.result, log, cap, event

The sidecar is an ordinary executable: stdout is the protocol, logs go over
the `log` message (stderr is captured for diagnostics only). It never holds
the master key; secrets arrive through the `secrets.list` capability, filtered
by manifest.secretTypes.
"""
import base64
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

SESSIONS = {}
SECRETS = []


def send(msg):
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()


def log(level, text):
    send({"t": "log", "level": level, "parts": [text]})


def cap_result(req_id, ok, value=None, error=None):
    msg = {"t": "cap.result", "id": req_id, "ok": ok}
    if ok:
        msg["value"] = value
    else:
        msg["error"] = error or {"code": "PLUGIN_CAPABILITY_FAILED", "message": "failed"}
    send(msg)


def request_cap(cap, *args):
    """Ask the host for a capability synchronously: the host answers on stdin."""
    raise RuntimeError("capabilities are fetched at init in this example")


def resolve_auth(data):
    if data.get("authType") == "secret" and data.get("secretId"):
        for secret in SECRETS:
            if secret.get("id") == data.get("secretId"):
                return secret.get("login", ""), secret.get("password", "")
    return data.get("login", ""), data.get("password", "")


class WebDavSession:
    def __init__(self, config):
        url = (config.get("url") or "").strip()
        if not url:
            raise ValueError("WebDAV URL is required")
        parsed = urllib.parse.urlsplit(url)
        if not parsed.scheme or not parsed.hostname:
            raise ValueError("Invalid WebDAV URL: %r" % url)
        self.base = "%s://%s" % (parsed.scheme, parsed.netloc)
        self.root = parsed.path.rstrip("/") or "/"
        login, password = resolve_auth(config)
        self.auth = None
        if login or password:
            token = base64.b64encode(("%s:%s" % (login, password)).encode()).decode()
            self.auth = "Basic " + token

    def _url(self, path):
        if not path or path == "/":
            return self.base + self.root
        return self.base + self.root.rstrip("/") + "/" + path.lstrip("/")

    def _request(self, method, path, body=None, headers=None):
        req = urllib.request.Request(self._url(path), data=body, method=method)
        for key, value in (headers or {}).items():
            req.add_header(key, value)
        if self.auth:
            req.add_header("Authorization", self.auth)
        try:
            with urllib.request.urlopen(req) as res:
                return res.status, res.read()
        except urllib.error.HTTPError as err:
            return err.code, err.read()

    def list(self, path):
        status, body = self._request(
            "PROPFIND", path,
            headers={"Depth": "1", "Content-Type": 'application/xml; charset="utf-8"'},
        )
        if status >= 300:
            raise RuntimeError("WebDAV PROPFIND %s failed: %s" % (path, status))
        ns = {"d": "DAV:"}
        root = ET.fromstring(body)
        files = []
        for entry in root.findall("d:response", ns):
            href = entry.findtext("d:href", default="", namespaces=ns)
            if not href:
                continue
            name = urllib.parse.unquote(href.rstrip("/").split("/")[-1])
            is_dir = entry.find(".//d:resourcetype/d:collection", ns) is not None
            size_text = entry.findtext(".//d:getcontentlength", default="0", namespaces=ns)
            try:
                size = int(size_text or 0)
            except ValueError:
                size = 0
            files.append({
                "name": name,
                "type": "folder" if is_dir else "file",
                "isFile": not is_dir,
                "size": size,
            })
        return files

    def read(self, path):
        status, body = self._request("GET", path)
        if status >= 300:
            raise RuntimeError("WebDAV GET %s failed: %s" % (path, status))
        return body

    def write(self, path, data):
        status, _ = self._request("PUT", path, body=data,
                                  headers={"Content-Type": "application/octet-stream"})
        if status >= 300:
            raise RuntimeError("WebDAV PUT %s failed: %s" % (path, status))

    def delete(self, path):
        status, _ = self._request("DELETE", path)
        if status >= 300:
            raise RuntimeError("WebDAV DELETE %s failed: %s" % (path, status))

    def rename(self, old, new):
        status, _ = self._request("MOVE", old, headers={"Destination": self._url(new)})
        if status >= 300:
            raise RuntimeError("WebDAV MOVE %s failed: %s" % (old, status))


def handle_call(channel, data):
    if channel == "session.fe.webdav.register":
        session_id = data.get("id")
        if not session_id:
            raise ValueError("session id is required")
        SESSIONS[session_id] = WebDavSession(data.get("config") or {})
        return {"ok": True}
    if channel == "fe.list.webdav":
        session = SESSIONS.get(data.get("sessionId"))
        if not session:
            raise ValueError("WebDAV session not found")
        return session.list(data.get("path") or "/")
    if channel == "fe.read.webdav":
        session = SESSIONS.get(data.get("sessionId"))
        if not session:
            raise ValueError("WebDAV session not found")
        return base64.b64encode(session.read(data.get("path") or "/")).decode()
    if channel == "fe.write.webdav":
        session = SESSIONS.get(data.get("sessionId"))
        if not session:
            raise ValueError("WebDAV session not found")
        raw = base64.b64decode(data.get("content") or "")
        session.write(data.get("path") or "/", raw)
        return {"ok": True}
    if channel == "fe.delete.webdav":
        session = SESSIONS.get(data.get("sessionId"))
        if not session:
            raise ValueError("WebDAV session not found")
        session.delete(data.get("path") or "/")
        return {"ok": True}
    if channel == "fe.rename.webdav":
        session = SESSIONS.get(data.get("sessionId"))
        if not session:
            raise ValueError("WebDAV session not found")
        session.rename(data.get("oldPath") or "/", data.get("newPath") or "/")
        return {"ok": True}
    raise LookupError("Unknown channel: %s" % channel)


def main():
    global SECRETS
    # Fetch the manifest-filtered secrets up front (one capability round trip
    # before `ready`): the host answers on stdin, so read until cap.result.
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        msg = json.loads(line)
        kind = msg.get("t")
        if kind == "init":
            send({"t": "cap", "id": "init-secrets", "cap": "secrets.list", "args": []})
            # Continue reading; cap.result arrives on the same stream.
            continue
        if kind == "cap.result" and msg.get("id") == "init-secrets":
            value = msg.get("value") or {}
            SECRETS = value.get("secrets") or []
            send({"t": "ready"})
            continue
        if kind == "call":
            try:
                value = handle_call(msg.get("channel"), msg.get("data") or {})
                send({"t": "call.result", "id": msg.get("id"), "ok": True, "value": value})
            except Exception as err:  # noqa: BLE001 - plugin boundary
                code = "PLUGIN_CALL_FAILED"
                if isinstance(err, LookupError):
                    code = "PLUGIN_HANDLER_MISSING"
                send({
                    "t": "call.result",
                    "id": msg.get("id"),
                    "ok": False,
                    "error": {"code": code, "message": str(err)},
                })


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
