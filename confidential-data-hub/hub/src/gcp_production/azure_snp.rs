// SPDX-License-Identifier: Apache-2.0
//! Preparation and publication for the measured Azure SNP Compute profile.
use super::snp::{encrypted, Rootfs};
use super::*;
use crate::{
    gcp_snp_publication::{launch_measured_kata, SnpPublication},
    launch_preparation::runtime::{
        enroll_snp_receiver, finalize_encrypted_custody, finalize_measured_custody,
        verify_encrypted_backing,
    },
};
use execution_proof_client::gcp::https::GcpLaunchRoute;
use execution_proof_contract::{
    azure_snp::{
        key_release::{verify_authorization, Evidence, PreparationCapture, Proof},
        BootstrapCapture, BootstrapReceipt, HardwarePack,
    },
    bootstrap::VerifiedTenantIntent,
    gcp_snp::key_release::KeyReleaseProfile,
    policy_receipt::verify_policy_aggregate,
    verify_launch_grant, Signed,
};
use execution_proof_handoff::{
    admission::GuestAdmissionGate,
    azure_snp_startup::{measured_azure_boot_id, Launch},
    gcp_snp_startup::RolePolicy,
    rootfs_custody::AdmissionBundle,
    startup::StartupError,
};
use image_rs::preparation::erofs_builder::VerifiedErofsBacking;
use kbs_protocol::gcp_snp_key_release::ReleaseRecipient;
use serde_json::json;

#[path = "azure_control.rs"]
mod control_transport;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Capsule {
    launch: Launch,
    // Private APF bytes include TLS enrollment. Never publish them in proof data.
    forwarder_config: Option<PrivateForwarder>,
    signed_grant: Vec<u8>,
    signed_aggregate: Vec<u8>,
    management_tls_private_key_pem: Option<ManagementKey>,
}

struct PrivateForwarder(Zeroizing<Vec<u8>>);

impl<'de> Deserialize<'de> for PrivateForwarder {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let bytes = Zeroizing::new(String::deserialize(d)?.into_bytes());
        if bytes.is_empty() || bytes.len() > 128 << 10 {
            return Err(serde::de::Error::custom(
                "invalid forwarder configuration length",
            ));
        }
        Ok(Self(bytes))
    }
}

pub(super) async fn run(role: EmbeddedRole, watchdog: Instant) -> Result<()> {
    let deadline = before_watchdog(watchdog, KATA_EXIT + ROLE_REAP_RESERVE);
    let mut control = tokio::time::timeout_at(deadline, control_transport::connect(&role))
        .await
        .map_err(|_| ProductionRejected::WorkflowDeadline)??;
    if azure_diagnostic::enabled() {
        azure_diagnostic::control("PUBLIC_BOOT_COMPLETE", None);
        return Ok(());
    }
    let mut sandbox = if role.sandbox_gateway_enabled() {
        if !checked(execution_proof_handoff::azure_snp_startup::pod_gateway(
            &role,
        ))? {
            return Err(Rejected);
        }
        Some(
            tokio::time::timeout_at(deadline, async {
                control.publish("azure-snp-sandbox", &json!({})).await?;
                let request: super::snp::ManagementRequest = control.request().await?;
                EarlySandbox::start(&role, request.management_tls_private_key_pem, &mut control)
                    .await
            })
            .await
            .map_err(|_| ProductionRejected::WorkflowDeadline)??,
        )
    } else {
        None
    };
    let mut phase = "capsule_frame";
    let opened = tokio::time::timeout_at(deadline, async {
        control.publish("azure-snp-capsule", &json!({})).await?;
        let mut input: Capsule = control.request().await?;
        phase = "capsule_transport";
        if input.launch.key_release.is_some()
            || (sandbox.is_none() && role.config().management_relay.is_some())
                != input.management_tls_private_key_pem.is_some()
        {
            return Err(Rejected);
        }
        phase = "capsule_authentication";
        let (intent, config, policy) = input
            .launch
            .authenticate_with_stage(&role, now()?)
            .map_err(|stage| {
                phase = stage;
                Rejected
            })?;
        phase = "grant_authentication";
        public_bytes(&input.signed_grant, CONTROL_BYTES)?;
        public_bytes(&input.signed_aggregate, CONTROL_BYTES)?;
        let grant = checked(verify_launch_grant(
            &input.signed_grant,
            &config.grant,
            now()?,
        ))?;
        if grant.grant_digest() != checked(config.expected_grant.digest_sha384())? {
            return Err(Rejected);
        }
        phase = "aggregate_authentication";
        checked(verify_policy_aggregate(
            &input.signed_aggregate,
            &grant,
            &config.aggregate,
        ))?;
        phase = "pod_network";
        match (&input.launch.pod_enrollment, input.forwarder_config.take()) {
            (None, None) => {}
            (Some(wire), Some(raw)) => {
                use execution_proof_handoff::azure_snp_startup::PodEnrollment;
                use sha2::{Digest, Sha384};
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let pod = PodEnrollment::verify(
                    wire,
                    intent.statement(),
                    &input.launch.hardware.vm,
                    &input.launch.container_id,
                )
                .ok_or(Rejected)?;
                if Sha384::digest(&*raw.0)[..] != raw48(&pod.forwarder_sha384)? {
                    return Err(Rejected);
                }
                let settings = encrypted::Config::load_for(&role, KeyReleaseProfile::Azure)?;
                let ack = settings.collector_public_key.ok_or(Rejected)?;
                let release = &policy.encrypted.as_ref().ok_or(Rejected)?.release;
                if ack == release.kbs_proof_public_key || ack == policy.tenant_public_key {
                    return Err(Rejected);
                }
                sandbox
                    .as_mut()
                    .ok_or(Rejected)?
                    .bind_pod(
                        &input.launch.container_id,
                        &intent.statement().effective_launch_sha384,
                        pod_image(
                            wire,
                            &settings.registry_repository,
                            &intent.statement().selected_manifest_sha256,
                        )?,
                        &input.launch.effective_spec,
                        pod.pod.alias.clone(),
                    )
                    .await
                    .map_err(|_| Rejected)?;
                #[derive(Deserialize)]
                #[serde(rename_all = "kebab-case")]
                struct Forwarder {
                    pod_name: String,
                    pod_namespace: String,
                    pod_network: serde_json::Value,
                }
                let config: Forwarder = checked(serde_json::from_slice(&raw.0))?;
                if config.pod_name != pod.pod.alias.name
                    || config.pod_namespace != pod.pod.alias.namespace
                {
                    return Err(Rejected);
                }
                let mut broker =
                    checked(tokio::net::UnixStream::connect("/run/onb17/pod-network.sock").await)?;
                let setup = checked(serde_json::to_vec(&json!({
                    "attempt": intent.statement().attempt_id, "network": config.pod_network
                })))?;
                checked(broker.write_all(&setup).await)?;
                checked(broker.shutdown().await)?;
                if checked(broker.read_u8().await)? != 1 {
                    return Err(Rejected);
                }
            }
            _ => return Err(Rejected),
        }
        let (backing, release, collector) = if policy.encrypted.is_some() {
            phase = "encrypted_preparation";
            let (backing, evidence, collector) = prepare(
                &role,
                &input.launch,
                &intent,
                &policy,
                &mut control,
                deadline,
                &mut phase,
            )
            .await?;
            input.launch.key_release = Some(evidence.proof.clone());
            (Rootfs::Encrypted(backing), Some(evidence), collector)
        } else {
            phase = "measured_rootfs";
            let rootfs = checked(policy.rootfs(&role, None))?;
            (Rootfs::Bundled(checked(rootfs.read(&role))?), None, None)
        };
        let (_, config, rootfs, _) = checked(input.launch.authenticate(&role, now()?))?;
        if let Rootfs::Encrypted(ref bytes) = backing {
            phase = "encrypted_backing";
            checked(verify_encrypted_backing(&rootfs, bytes))?;
        }
        let gate = checked(GuestAdmissionGate::new(config))?;
        phase = "kata_startup";
        let startup = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_secs(30));
        let (channel, child) = checked(launch_measured_kata(&role, startup, |exe| {
            input.launch.command(exe)
        }))?;
        Ok((
            input, rootfs, backing, release, collector, gate, channel, child,
        ))
    })
    .await
    .unwrap_or(Err(ProductionRejected::WorkflowDeadline));
    let (input, rootfs, backing, release, collector, gate, mut channel, mut child) = match opened {
        Ok(opened) => opened,
        Err(error) => {
            report_rejection(&mut control, phase).await;
            return Err(error);
        }
    };
    phase = "custody_enrollment";
    let result = tokio::time::timeout_at(deadline, async {
        checked(enroll_snp_receiver(&mut channel, &gate, deadline).await)?;
        control
            .publish(
                "admission_request",
                &json!({"guest_nonce": gate.challenge_nonce()}),
            )
            .await?;
        phase = "admission_frame";
        let admission: AdmissionRequest = control.request().await?;
        public_bytes(&admission.signed_authorization, CONTROL_BYTES)?;
        phase = "admission_authentication";
        checked(gate.verify_bundle(
            &input.signed_grant,
            &input.signed_aggregate,
            &admission.signed_authorization,
        ))?;
        phase = "custody_transfer";
        let context = checked(gate.take_accepted_attempt())?;
        let bundle = AdmissionBundle {
            grant: input.signed_grant,
            aggregate: input.signed_aggregate,
            receipt: admission.signed_authorization,
        };
        let channel = match backing {
            Rootfs::Bundled(bytes) => checked(
                finalize_measured_custody(channel, &rootfs, &bytes, &context, bundle, deadline)
                    .await,
            )?,
            Rootfs::Encrypted(bytes) => checked(
                finalize_encrypted_custody(channel, &rootfs, &bytes, &context, bundle, deadline)
                    .await,
            )?,
        };
        phase = "kata_ready";
        let mut publication =
            checked(SnpPublication::open_channel(channel, deadline.into_std()).await)?;
        phase = "management_transport";
        let _relay = input
            .management_tls_private_key_pem
            .map(|key| gcp_startup::launch_management_relay(&role, &key.0))
            .transpose()
            .map_err(|_| Rejected)?;
        if let Some(gateway) = sandbox.as_mut() {
            gateway.attach().await.map_err(|_| Rejected)?;
        }
        phase = "public_export";
        control.publish("ready", &json!({})).await?;
        let action = control.request().await?;
        if matches!(action, ReadyAction::Stop) && collector.is_some() {
            return Err(Rejected);
        }
        if matches!(action, ReadyAction::Collect) {
            let capture: Option<BootstrapCapture> = checked(publication.read_bootstrap().await)?;
            let Some(capture) = capture else {
                control.publish("unproven", &json!({})).await?;
                if !control.request::<StopRequest>().await?.stop {
                    return Err(Rejected);
                }
                return checked(publication.stop().await);
            };
            if let Some(ref evidence) = release {
                control
                    .publish(
                        "azure-snp-encrypted-bootstrap",
                        &json!({"capture": &capture, "proof": &evidence.proof}),
                    )
                    .await?;
            } else {
                control.publish("azure-snp-bootstrap", &capture).await?;
            }
            let receipt: ReceiptInput = control.request().await?;
            public_bytes(&receipt.signed_receipt, CONTROL_BYTES)?;
            let receipt: Signed<BootstrapReceipt> =
                checked(serde_json::from_slice(&receipt.signed_receipt))?;
            checked(publication.send_receipt(&receipt).await)?;
            match checked(publication.read_execution::<HardwarePack>().await)? {
                Some(mut pack) => {
                    if pack.key_release.is_some() {
                        return Err(Rejected);
                    }
                    pack.key_release = release;
                    if let Some(key) = &collector {
                        let bytes = checked(serde_json::to_vec(&pack))?;
                        let expected = archive_ack::Expected::for_snp(
                            &input.launch.signed_intent.statement.attempt_id,
                            key,
                            &pack.execution.record,
                            &bytes,
                        )?;
                        control
                            .publish(
                                "azure-snp-export",
                                &json!({"export_json_base64": STANDARD.encode(bytes)}),
                            )
                            .await?;
                        phase = "archive_ack";
                        await_archive_stop(&mut control, &expected).await?;
                        if let Some(gateway) = sandbox.take() {
                            gateway.finish_after_archive_ack().await?;
                        }
                        return checked(publication.stop().await);
                    }
                    control.publish("azure-snp-export", &pack).await?;
                }
                None => control.publish("unproven", &json!({})).await?,
            }
            if !control.request::<StopRequest>().await?.stop {
                return Err(Rejected);
            }
        }
        checked(publication.stop().await)
    })
    .await
    .unwrap_or(Err(ProductionRejected::WorkflowDeadline));
    if result.is_err() {
        report_rejection(&mut control, phase).await;
    }
    let result = if result.is_ok() {
        let wait = before_watchdog(watchdog, ROLE_REAP_RESERVE)
            .saturating_duration_since(Instant::now())
            .min(KATA_EXIT);
        let exited = if wait.is_zero() {
            Err(StartupError::Deadline)
        } else {
            child.wait(wait)
        };
        with_cleanup(result, exited.map_err(ProductionRejected::Startup))
    } else {
        result
    };
    let result = after_child_cleanup(result, child.terminate_and_wait());
    if result.is_ok() {
        if let ControlIo::Azure(stream) = &mut control {
            let _ = tokio::time::timeout(
                DIAGNOSTIC_TIMEOUT,
                tokio::io::AsyncWriteExt::shutdown(stream),
            )
            .await;
        }
    }
    result
}

fn now() -> Result<u64> {
    Ok(checked(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH))?.as_secs())
}

// Called only after PodEnrollment::verify authenticated the complete wire.
// The measured pull and Cosign policy still select the internal repository.
fn pod_image(wire: &str, repository: &str, digest: &str) -> Result<String> {
    #[derive(Deserialize)]
    struct Selection {
        image: String,
        internal_image: String,
    }
    #[derive(Deserialize)]
    struct Enrollment {
        pod: Selection,
    }
    let Enrollment { pod } = checked(serde_json::from_str(wire))?;
    let suffix = format!("@sha256:{digest}");
    if pod.internal_image != format!("{repository}{suffix}")
        || !pod.image.ends_with(&suffix)
        || pod.image.matches('@').count() != 1
    {
        return Err(Rejected);
    }
    Ok(pod.image)
}

// Never wait on an unauthenticated timestamp. Verify the entire permit
// at its first possible instant, then again against the actual guest clock.
fn permit_wait(
    current: u64,
    earliest: u64,
    verify: impl Fn(u64) -> std::result::Result<(), execution_proof_contract::Error>,
) -> Result<Option<Duration>> {
    use execution_proof_contract::Error;
    match verify(current) {
        Ok(()) => Ok(None),
        Err(Error::NotYetValid) if earliest > current => {
            checked(verify(earliest))?;
            Ok(Some(Duration::from_secs(earliest - current)))
        }
        _ => Err(Rejected),
    }
}

async fn prepare(
    role: &EmbeddedRole,
    launch: &Launch,
    intent: &VerifiedTenantIntent,
    policy: &RolePolicy,
    control: &mut ControlIo,
    deadline: Instant,
    phase: &mut &'static str,
) -> Result<(VerifiedErofsBacking, Evidence, Option<[u8; 32]>)> {
    let profile = KeyReleaseProfile::Azure;
    *phase = "encrypted_preparation_config";
    let config = encrypted::Config::load_for(role, profile)?;
    *phase = "encrypted_preparation_policy";
    let preparation = encrypted::Preparation::load(role, &config)?;
    let release = &policy.encrypted.as_ref().ok_or(Rejected)?.release;
    let challenge = &launch.challenge.statement;
    let quote_policy = release.clone();
    let quote_challenge = challenge.clone();
    *phase = "encrypted_preparation_quote";
    let (recipient, capture) = checked(
        tokio::task::spawn_blocking(move || -> Result<_> {
            let recipient = checked(ReleaseRecipient::generate())?;
            let mut capture = PreparationCapture {
                boot_id: checked(measured_azure_boot_id())?,
                keywrap_sha384: recipient.sha384().into(),
                evidence_json: String::new(),
            };
            let data = checked(capture.report_data(&quote_challenge, &quote_policy))?;
            let evidence = checked(attester::az_snp_vtpm::execution_evidence_with_maa(&data))?;
            capture.evidence_json = checked(serde_json::to_string(&evidence))?;
            Ok((recipient, capture))
        })
        .await,
    )??;
    *phase = "preparation_publish";
    control.publish("azure-snp-key-release", &capture).await?;
    *phase = "preparation_authorization_read";
    let encrypted::Authorization { authorization } = control.request().await?;
    *phase = "preparation_authorization_verify";
    let verify = |at| {
        verify_authorization(
            &authorization,
            &role.config().roots.authority_public_key,
            release,
            intent,
            challenge,
            at,
        )
    };
    let statement = &authorization.statement;
    let earliest = statement.validity.not_before.max(statement.appraised_at);
    if let Some(wait) = permit_wait(now()?, earliest, verify)? {
        *phase = "preparation_authorization_future";
        if wait >= deadline.saturating_duration_since(Instant::now()) {
            return Err(Rejected);
        }
        tokio::time::sleep(wait).await;
        checked(verify(now()?))?;
    }
    *phase = "preparation_authorization_binding";
    let permit = &authorization.statement;
    if permit.boot_id != capture.boot_id
        || permit.preparation_context_sha384
            != checked(capture.context(challenge, release, &permit.report_id))?
    {
        return Err(Rejected);
    }
    *phase = "preparation_recipient_match";
    let request = checked(recipient.request(authorization))?;
    *phase = "kbs_key_release";
    let response = preparation
        .request(
            GcpLaunchRoute::AzureSnpKeyRelease,
            &request,
            challenge,
            deadline,
        )
        .await?;
    let (options, authorization, delivery) =
        checked(recipient.open(profile, request, response, now()?))?;
    *phase = "encrypted_manifest_and_rootfs";
    let backing = preparation.pull(policy, &config, options, deadline).await?;
    let proof = Proof {
        authorization,
        delivery,
    };
    Ok((
        backing,
        Evidence {
            preparation: capture,
            proof,
        },
        config.collector_public_key,
    ))
}

async fn report_rejection(control: &mut ControlIo, phase: &'static str) {
    let _ = tokio::time::timeout(
        DIAGNOSTIC_TIMEOUT,
        control.publish("azure-snp-rejected", &json!({"stage": phase})),
    )
    .await;
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ReadyAction {
    Collect,
    Stop,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptInput {
    signed_receipt: Vec<u8>,
}

#[cfg(test)]
mod azure_permit_tests {
    use super::*;
    use execution_proof_contract::Error;

    #[test]
    fn waits_only_for_an_authenticated_future_permit() {
        let window = |at| match at {
            0..=999 => Err(Error::NotYetValid),
            1000..=1001 => Ok(()),
            _ => Err(Error::BindingMismatch),
        };
        assert_eq!(
            permit_wait(999, 1000, window).unwrap(),
            Some(Duration::from_secs(1))
        );
        assert_eq!(permit_wait(1000, 1000, window).unwrap(), None);
        assert!(permit_wait(1002, 1000, window).is_err());
        assert!(permit_wait(999, 1002, window).is_err());
        assert!(permit_wait(999, 1000, |_| Err(Error::NotYetValid)).is_err());
    }

    #[test]
    fn measured_source_and_cri_reference_have_one_digest() {
        let wire =
            r#"{"pod":{"image":"acr/app@sha256:ab","internal_image":"private/app@sha256:ab"}}"#;
        assert_eq!(
            pod_image(wire, "private/app", "ab").unwrap(),
            "acr/app@sha256:ab"
        );
        assert!(pod_image(wire, "foreign/app", "ab").is_err());
        assert!(pod_image(wire, "private/app", "cd").is_err());
        assert!(pod_image(
            &wire.replace("acr/app@sha256:ab", "acr/app@sha256:cd"),
            "private/app",
            "ab"
        )
        .is_err());
    }
}
