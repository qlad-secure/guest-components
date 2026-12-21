// SPDX-License-Identifier: Apache-2.0

use super::EXECUTION_MAA_SETTINGS_PATH;
use anyhow::{Context, Result, ensure};
use nix::{
    fcntl::{FcntlArg, OFlag, fcntl},
    sys::signal::{Signal, killpg},
    unistd::Pid,
};
use serde::Deserialize;
use std::{
    fs::File,
    io::{ErrorKind, Read},
    net::SocketAddrV4,
    os::unix::process::{CommandExt, ExitStatusExt},
    process::{Child, Command, Output, Stdio},
    time::{Duration, Instant},
};

const JWT_LIMIT: usize = 64 << 10;
const DIAGNOSTIC_LIMIT: usize = 8 << 10;
// Both measured helpers set a 32-second alarm. Also bound the parent's wait.
const HELPER_TIMEOUT: Duration = Duration::from_secs(33);
const HELPER: &str = "/onb17/bin/azure-maa-attest";
const LOADER: &str = "/lib64/ld-linux-x86-64.so.2";
const CXX_RUNTIME: &str = "/onb17/lib/libstdcpp.so.6";
const CA_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";

#[derive(Debug, thiserror::Error)]
#[error("Azure MAA client exited with status {code}")]
pub struct ExecutionMaaClientExit {
    pub code: u8,
    pub checkpoint: &'static str,
    pub http_status: Option<u16>,
    pub service_error: Option<&'static str>,
}

const CHECKPOINTS: [&str; 8] = [
    "SDK_STARTED",
    "URL_READY",
    "OS_INFO",
    "ISOLATION_INFO",
    "VCEK_RECEIVED",
    "TPM_INFO",
    "HTTP_REQUEST",
    "RESPONSE_RECEIVED",
];

fn last_checkpoint(stderr: &[u8]) -> &'static str {
    stderr
        .rsplit(|byte| *byte == b'\n')
        .find_map(|line| {
            CHECKPOINTS
                .iter()
                .copied()
                .find(|checkpoint| checkpoint.as_bytes() == line)
        })
        .unwrap_or("PROCESS_START")
}

fn last_http_status(stderr: &[u8]) -> Option<u16> {
    stderr.rsplit(|byte| *byte == b'\n').find_map(|line| {
        let digits = line.strip_prefix(b"HTTP_")?;
        if digits.len() != 3 || !digits.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(digits)
            .ok()?
            .parse::<u16>()
            .ok()
            .filter(|status| (400..=599).contains(status))
    })
}

fn last_service_error(stderr: &[u8]) -> Option<&'static str> {
    const CODES: &[&str] = &[
        "PolicyEvaluationError",
        "InvalidOperation",
        "InvalidParameter",
        "MissingKey",
        "InvalidAttestationEvidence",
        "BadRequest",
        "Unauthorized",
        "Forbidden",
        "ServiceUnavailable",
    ];
    stderr.rsplit(|&byte| byte == b'\n').find_map(|line| {
        let code = line.strip_prefix(b"MAA_ERROR_")?;
        CODES.iter().copied().find(|known| code == known.as_bytes())
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    issuer: String,
    https_proxy: Option<SocketAddrV4>,
    #[serde(default)]
    native_helper: bool,
}

pub(super) fn guest_token(report_data: &[u8; 48]) -> Result<String> {
    let mut bytes = Vec::new();
    File::open(EXECUTION_MAA_SETTINGS_PATH)
        .context("open measured Azure MAA settings")?
        .take(2049)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 2048, "Azure MAA settings size");
    let settings: Settings =
        serde_json::from_slice(&bytes).context("measured Azure MAA settings")?;
    let issuer = settings
        .issuer
        .strip_prefix("https://")
        .and_then(|host| host.strip_suffix(".attest.azure.net"));
    ensure!(
        issuer.is_some_and(|host| !host.is_empty()
            && host.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-')
            })),
        "Azure MAA issuer"
    );
    let mut command = if settings.native_helper {
        Command::new(HELPER)
    } else {
        // Preload the measured libstdc++ leaf under its allowed file name
        // while retaining the library's original ELF SONAME.
        let mut loader = Command::new(LOADER);
        loader.args(["--preload", CXX_RUNTIME, HELPER]);
        loader
    };
    command
        .env_clear()
        .arg(&settings.issuer)
        .arg(hex::encode(report_data))
        .env("CURL_CA_BUNDLE", CA_BUNDLE)
        .env("SSL_CERT_FILE", CA_BUNDLE)
        .env("no_proxy", "169.254.169.254")
        .stdin(Stdio::null());
    if let Some(proxy) = settings.https_proxy {
        ensure!(
            proxy.ip().is_private() && proxy.port() != 0,
            "Azure MAA proxy"
        );
        command.env("https_proxy", format!("http://{proxy}"));
    }
    run_helper(&mut command, HELPER_TIMEOUT)
}

fn run_helper(command: &mut Command, timeout: Duration) -> Result<String> {
    let deadline = Instant::now() + timeout;
    let mut child = command
        .process_group(0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("run measured Azure MAA client")?;
    let output = supervise(&mut child, deadline)?;
    if !output.status.success() {
        let code = output
            .status
            .code()
            .unwrap_or_else(|| 128 + output.status.signal().unwrap_or(0));
        return Err(ExecutionMaaClientExit {
            code: u8::try_from(code).unwrap_or(255),
            checkpoint: last_checkpoint(&output.stderr),
            http_status: last_http_status(&output.stderr),
            service_error: last_service_error(&output.stderr),
        }
        .into());
    }
    validate_token(output.stdout)
}

fn supervise(child: &mut Child, deadline: Instant) -> Result<Output> {
    let result = collect_output(child, deadline);
    if result.is_err() {
        // Keep the group leader unreaped until both pipes close. A descendant
        // can otherwise hold a writer open after the helper has exited.
        if killpg(Pid::from_raw(child.id() as i32), Signal::SIGKILL).is_err() {
            child.kill().context("terminate Azure MAA client")?;
        }
        child.wait().context("reap Azure MAA client")?;
    }
    result
}

fn collect_output(child: &mut Child, deadline: Instant) -> Result<Output> {
    let out = child.stdout.as_ref().context("Azure MAA stdout")?;
    let err = child.stderr.as_ref().context("Azure MAA stderr")?;
    fcntl(out, FcntlArg::F_SETFL(OFlag::O_NONBLOCK))?;
    fcntl(err, FcntlArg::F_SETFL(OFlag::O_NONBLOCK))?;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        ensure!(!remaining.is_zero(), "Azure MAA client deadline exceeded");

        // One bounded read per stream per turn, even if one stays readable.
        let read_out = read_chunk(&mut child.stdout, &mut stdout, JWT_LIMIT, "stdout")?;
        let read_err = read_chunk(&mut child.stderr, &mut stderr, DIAGNOSTIC_LIMIT, "stderr")?;
        if child.stdout.is_none()
            && child.stderr.is_none()
            && let Some(status) = child.try_wait()?
        {
            return Ok(Output {
                status,
                stdout,
                stderr,
            });
        }
        if !read_out && !read_err {
            std::thread::sleep(remaining.min(Duration::from_millis(5)));
        }
    }
}

fn read_chunk(
    pipe: &mut Option<impl Read>,
    bytes: &mut Vec<u8>,
    limit: usize,
    stream: &str,
) -> Result<bool> {
    let Some(reader) = pipe else { return Ok(false) };
    let mut buf = [0; 4096];
    let len = buf.len().min(limit - bytes.len() + 1);
    match reader.read(&mut buf[..len]) {
        Ok(0) => *pipe = None,
        Ok(n) => {
            ensure!(
                bytes.len() + n <= limit,
                "Azure MAA {stream} limit exceeded"
            );
            bytes.extend_from_slice(&buf[..n]);
        }
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
            return Ok(false);
        }
        Err(e) => return Err(e).with_context(|| format!("read Azure MAA {stream}")),
    }
    Ok(true)
}

fn validate_token(bytes: Vec<u8>) -> Result<String> {
    ensure!((1..=JWT_LIMIT).contains(&bytes.len()), "Azure MAA JWT size");
    let token = String::from_utf8(bytes)
        .ok()
        .context("Azure MAA JWT encoding")?;
    let mut segments = token.split('.');
    ensure!(
        (0..3).all(|_| segments.next().is_some_and(|segment| {
            !segment.is_empty()
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })) && segments.next().is_none(),
        "Azure MAA JWT envelope"
    );
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::{
        errno::Errno,
        sys::wait::{WaitPidFlag, waitpid},
    };

    #[test]
    fn kills_and_reaps_the_helper_on_failure() {
        for (script, timeout, reason) in [
            ("exec sleep 5", Duration::from_millis(100), "deadline"),
            (
                "printf '%065537d' 0; exec sleep 5",
                Duration::from_secs(3),
                "stdout",
            ),
            (
                "printf '%08193d' 0 >&2; exec sleep 5",
                Duration::from_secs(3),
                "stderr",
            ),
        ] {
            let mut child = Command::new("/bin/sh")
                .args(["-c", script])
                .process_group(0)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let pid = Pid::from_raw(child.id() as i32);
            let error = supervise(&mut child, Instant::now() + timeout).unwrap_err();
            assert!(error.to_string().contains(reason), "{error}");
            assert_eq!(waitpid(pid, Some(WaitPidFlag::WNOHANG)), Err(Errno::ECHILD));
            assert_eq!(child.wait().unwrap().signal(), Some(Signal::SIGKILL as i32));
        }
    }

    #[test]
    fn reaps_on_pipe_setup_error() {
        let mut child = Command::new("/bin/sleep")
            .arg("5")
            .process_group(0)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pid = Pid::from_raw(child.id() as i32);
        let error = supervise(&mut child, Instant::now() + Duration::from_secs(3)).unwrap_err();
        assert!(error.to_string().contains("stderr"));
        assert_eq!(waitpid(pid, Some(WaitPidFlag::WNOHANG)), Err(Errno::ECHILD));
    }

    fn helper(script: &str, timeout: Duration) -> Result<String> {
        run_helper(Command::new("/bin/sh").args(["-c", script]), timeout)
    }

    #[test]
    fn accepts_both_streams_at_their_limits() {
        let token = helper(
            "printf '%08192d' 0 >&2; printf '%065532d.b.c' 0",
            Duration::from_secs(3),
        )
        .unwrap();
        assert_eq!(token.len(), 65536);
    }

    #[test]
    fn bounds_stalled_process_and_inherited_pipes() {
        for script in [
            "for i in 1 2 3 4 5 6 7 8; do printf x; sleep 0.04; done",
            "exec 1>&- 2>&-; exec sleep 2",
            "sleep 2 & printf 'a.b.c'",
        ] {
            let start = Instant::now();
            let error = helper(script, Duration::from_millis(100)).unwrap_err();
            assert!(error.to_string().contains("deadline"), "{error}");
            assert!(start.elapsed() < Duration::from_secs(2));
        }
    }

    #[test]
    fn reports_only_structured_errors_and_checks_tokens() {
        let timeout = Duration::from_secs(3);
        let error = helper(
            "printf 'a.b.c'; printf 'HTTP_REQUEST\\nHTTP_403\\nMAA_ERROR_Forbidden\\nopaque\\n' >&2; exit 7",
            timeout,
        ).unwrap_err();
        let exit = error.downcast_ref::<ExecutionMaaClientExit>().unwrap();
        assert_eq!(exit.code, 7);
        assert_eq!(exit.checkpoint, "HTTP_REQUEST");
        assert_eq!(exit.http_status, Some(403));
        assert_eq!(exit.service_error, Some("Forbidden"));
        assert!(!format!("{error:?}").contains("opaque"));
        let signal = helper("kill -TERM $$", timeout).unwrap_err();
        assert_eq!(
            signal
                .downcast_ref::<ExecutionMaaClientExit>()
                .unwrap()
                .code,
            143
        );
        for script in ["true", "printf 'a.b.'", "printf '\\377'"] {
            assert!(helper(script, timeout).is_err());
        }
        assert!(run_helper(&mut Command::new("/nonexistent/azure-maa"), timeout).is_err());
    }

    #[test]
    fn accepts_only_one_bounded_signed_jws_envelope() {
        assert_eq!(validate_token(b"a.b.c".to_vec()).unwrap(), "a.b.c");
        for invalid in [b"a.b.".as_slice(), b"a.b.c\n", b"a.b.c.d", b"a.b.c="] {
            assert!(validate_token(invalid.to_vec()).is_err());
        }
        assert!(validate_token(vec![b'a'; (64 << 10) + 1]).is_err());
    }

    #[test]
    fn diagnostic_retains_only_the_last_fixed_checkpoint() {
        assert_eq!(
            last_checkpoint(b"SDK_STARTED\nTPM_INFO\nHTTP_REQUEST untrusted payload\n"),
            "TPM_INFO"
        );
        assert_eq!(last_checkpoint(b"unrecognized output\n"), "PROCESS_START");
        assert_eq!(
            last_http_status(b"HTTP_403\nHTTP_200\nHTTP_500 raw\n"),
            Some(403)
        );
        assert_eq!(last_http_status(b"unrecognized output\n"), None);
        assert_eq!(
            last_service_error(b"MAA_ERROR_InvalidOperation\nMAA_ERROR_opaque\n"),
            Some("InvalidOperation")
        );
        assert_eq!(
            last_service_error(b"MAA_ERROR_MissingKey\n"),
            Some("MissingKey")
        );
        assert_eq!(last_service_error(b"MAA_ERROR_Forbidden raw\n"), None);
    }
}
