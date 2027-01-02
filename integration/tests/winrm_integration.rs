//! WinRM connector integration against the docker fixture `winrm` service.
//!
//! The fixture is a mock WS-Man endpoint over HTTPS (`integration/docker/winrm_mock.py`):
//! NTLM negotiate (Type 1 → 401 + Type 2 → Type 3, unverified) followed by the
//! Create / Command / Receive / Delete shell lifecycle in plaintext SOAP inside
//! TLS. The mock decodes the `-EncodedCommand` PowerShell script and echoes it
//! as `MOCK:<script>`, and answers HTTP 500 when the Create request's
//! `<wsman:OptionSet>` is not inside `<s:Header>` (the winrm-rs 1.1.2 bug that
//! broke real Windows hosts).
//!
//! The mock does not seal messages (winrm-rs only seals over plain HTTP); that
//! path is validated live against a real Windows host, see the WinRM section of
//! `docs/milestones.md`.
//!
//! Skipped (passes) when `YAET_IT_WINRM_HOST` is unset.

use yaet_connectors::winrm::{WinrmExecConfig, WinrmSession};

fn env() -> Option<(String, u16, String, String)> {
    let host = std::env::var("YAET_IT_WINRM_HOST").ok()?;
    let port: u16 = std::env::var("YAET_IT_WINRM_PORT")
        .ok()?
        .parse()
        .ok()?;
    let user = std::env::var("YAET_IT_WINRM_USER").unwrap_or_else(|_| "tester".into());
    let password = std::env::var("YAET_IT_WINRM_PASSWORD").unwrap_or_else(|_| "tester".into());
    Some((host, port, user, password))
}

#[tokio::test]
async fn winrm_execute_powershell_against_mock_wsman() {
    let Some((host, port, username, password)) = env() else {
        return;
    };
    let session = WinrmSession::connect(&WinrmExecConfig {
        host,
        port,
        username,
        password,
        use_https: true,
    })
    .expect("WinrmSession::connect");
    let out = session
        .run_powershell("Write-Output mock-winrm")
        .await
        .expect("run_powershell");
    assert_eq!(out.exit_code, 0, "stderr={:?}", out.stderr);
    assert!(
        out.stdout.contains("MOCK:Write-Output mock-winrm"),
        "script must round-trip through the encoded command, stdout={:?}",
        out.stdout
    );
    assert!(out.stderr.is_empty(), "stderr={:?}", out.stderr);
}

#[tokio::test]
async fn winrm_execute_second_command_uses_a_fresh_shell() {
    let Some((host, port, username, password)) = env() else {
        return;
    };
    let session = WinrmSession::connect(&WinrmExecConfig {
        host,
        port,
        username,
        password,
        use_https: true,
    })
    .expect("WinrmSession::connect");
    for script in ["hostname", "Get-Date -Format yyyy-MM-dd"] {
        let out = session.run_powershell(script).await.expect("run_powershell");
        assert_eq!(out.exit_code, 0, "stderr={:?}", out.stderr);
        assert!(
            out.stdout.contains(&format!("MOCK:{script}")),
            "script {script:?} did not round-trip: stdout={:?}",
            out.stdout
        );
    }
}

#[tokio::test]
async fn winrm_wrong_password_is_rejected() {
    let Some((host, port, username, _password)) = env() else {
        return;
    };
    let session = WinrmSession::connect(&WinrmExecConfig {
        host,
        port,
        username,
        password: "definitely-wrong-password".into(),
        use_https: true,
    })
    .expect("WinrmSession::connect");
    let err = session
        .run_powershell("hostname")
        .await
        .expect_err("a wrong password must be rejected by the NTLM handshake");
    let text = format!("{err:?}").to_lowercase();
    assert!(
        text.contains("rejected") || text.contains("auth"),
        "expected an auth rejection, got: {err:?}"
    );
}
