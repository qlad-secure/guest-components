// SPDX-License-Identifier: Apache-2.0

use super::EXECUTION_MAA_SETTINGS_PATH;
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    fs::File,
    io::Read,
    net::SocketAddrV4,
    os::unix::process::ExitStatusExt,
    process::{Command, Stdio},
};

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
    let output = command.output().context("run measured Azure MAA client")?;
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

fn validate_token(bytes: Vec<u8>) -> Result<String> {
    ensure!((1..=64 << 10).contains(&bytes.len()), "Azure MAA JWT size");
    let token = String::from_utf8(bytes).context("Azure MAA JWT encoding")?;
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
    use super::{last_checkpoint, last_http_status, last_service_error, validate_token};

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
