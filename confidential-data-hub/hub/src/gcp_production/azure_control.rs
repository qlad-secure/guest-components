// SPDX-License-Identifier: Apache-2.0

use super::azure_diagnostic::control as mark;
use super::{checked, ControlIo, EmbeddedRole, Rejected, Result};
use execution_proof_contract::azure_snp::{
    control_report_data, CONTROL_TLS_EXPORTER, MAX_EVIDENCE_JSON_BYTES,
};
use ring::digest::{digest, SHA384};
use serde::Deserialize;
use std::{io::ErrorKind, net::SocketAddrV4, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{sleep, timeout},
};
use tokio_rustls::{
    rustls::{
        crypto::ring::default_provider, pki_types::ServerName, version::TLS13, ClientConfig,
        RootCertStore,
    },
    TlsConnector,
};

const POLICY: &str = "/onb17/policy/azure-control.json";
const CA: &str = "/onb17/roots/azure-control-ca.der";
const SERVER_NAME: &str = "onb17-control";
const PORT: u16 = 15151;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    endpoint: SocketAddrV4,
    server_certificate_sha384: String,
}

pub(super) async fn connect(role: &EmbeddedRole) -> Result<ControlIo> {
    super::azure_diagnostic::emit("CONTROL_POLICY_READ", None);
    let policy: Policy = checked(serde_json::from_slice(&checked(
        role.read_leaf(POLICY, 4096),
    )?))?;
    if policy.endpoint.port() != PORT
        || !policy.endpoint.ip().is_private()
        || policy.server_certificate_sha384.len() != 96
        || !policy
            .server_certificate_sha384
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(Rejected);
    }
    super::azure_diagnostic::emit("CONTROL_CA_LOAD", None);
    let mut roots = RootCertStore::empty();
    checked(roots.add(checked(role.read_leaf(CA, 16 << 10))?.into()))?;
    let mut config = checked(
        ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_protocol_versions(&[&TLS13]),
    )?
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.resumption = tokio_rustls::rustls::client::Resumption::disabled();

    // A newly provisioned VM may boot before ARM readback has admitted its
    // controller listener. Retry TCP reachability only, never a TLS failure.
    mark("TCP_CONNECTING", None);
    let socket = loop {
        match timeout(Duration::from_secs(3), TcpStream::connect(policy.endpoint)).await {
            Ok(Ok(socket)) => break socket,
            Ok(Err(error))
                if !matches!(
                    error.kind(),
                    ErrorKind::ConnectionRefused
                        | ErrorKind::NetworkUnreachable
                        | ErrorKind::HostUnreachable
                ) =>
            {
                mark("TCP_REJECTED", error.raw_os_error());
                return Err(Rejected);
            }
            _ => sleep(Duration::from_millis(250)).await,
        }
    };
    mark("TCP_CONNECTED", None);
    let server = checked(ServerName::try_from(SERVER_NAME))?;
    let mut stream = TlsConnector::from(Arc::new(config))
        .connect(server, socket)
        .await
        .map_err(|error| {
            mark("TLS_REJECTED", error.raw_os_error());
            Rejected
        })?;
    let (_, session) = stream.get_ref();
    let certificate = session
        .peer_certificates()
        .and_then(|chain| chain.first())
        .ok_or(Rejected)?;
    let actual = digest(&SHA384, certificate.as_ref());
    let leaf_sha384: String = actual
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    if policy.server_certificate_sha384 != leaf_sha384 {
        mark("TLS_PIN_MISMATCH", None);
        return Err(Rejected);
    }
    mark("CONTROLLER_AUTHENTICATED", None);
    let exporter = checked(session.export_keying_material([0; 32], CONTROL_TLS_EXPORTER, None))?;
    let mut nonce = [0; 32];
    checked(stream.read_exact(&mut nonce).await)?;
    mark("CHALLENGE_RECEIVED", None);
    let report = checked(control_report_data(&nonce, &exporter))?;
    let maa_settings = attester::az_snp_vtpm::EXECUTION_MAA_SETTINGS_PATH;
    let diagnostic = super::azure_diagnostic::enabled();
    let include_maa = !diagnostic
        || role
            .core()
            .leaves
            .iter()
            .any(|leaf| leaf.path == maa_settings);
    if include_maa {
        checked(role.read_leaf(maa_settings, 2048))?;
    }
    // The report operation never receives the secret. PID 1's role watchdog
    // bounds a stalled platform TPM operation after a connection is dropped.
    mark("TPM_EVIDENCE_STARTED", None);
    let evidence = checked(
        tokio::task::spawn_blocking(move || match (diagnostic, include_maa) {
            (true, true) => attester::az_snp_vtpm::execution_evidence_for_maa_diagnostic(&report),
            (false, true) => attester::az_snp_vtpm::execution_evidence_with_maa(&report)
                .map(|evidence| (evidence, None)),
            (_, false) => {
                attester::az_snp_vtpm::execution_evidence(&report).map(|evidence| (evidence, None))
            }
        })
        .await,
    )?;
    let (evidence, maa_error) = evidence.map_err(|_| {
        mark("TPM_EVIDENCE_UNAVAILABLE", None);
        Rejected
    })?;
    if let Some(error) = maa_error {
        if let Some(exit) = error.downcast_ref::<attester::az_snp_vtpm::ExecutionMaaClientExit>() {
            super::azure_diagnostic::maa_client_exit(
                exit.code,
                exit.checkpoint,
                exit.http_status,
                exit.service_error,
            );
        } else {
            mark("MAA_EVIDENCE_UNAVAILABLE", None);
        }
    }
    let evidence_json = checked(serde_json::to_vec(&evidence))?;
    if !(1..=MAX_EVIDENCE_JSON_BYTES).contains(&evidence_json.len()) {
        return Err(Rejected);
    }
    checked(stream.write_u32(evidence_json.len() as u32).await)?;
    checked(stream.write_all(&evidence_json).await)?;
    checked(stream.flush().await)?;
    mark("EVIDENCE_SENT", None);
    Ok(ControlIo::Azure(Box::new(stream)))
}
