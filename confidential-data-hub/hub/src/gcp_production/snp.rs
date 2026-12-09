// SPDX-License-Identifier: Apache-2.0

//! Measured GCP SNP startup with an immutable workload rootfs.
mod encrypted;

use super::{
    after_child_cleanup, archive_ack, await_archive_stop_guarded, before_watchdog, checked,
    diagnostic_outcome, gcp_startup, public_bytes, with_cleanup, ControlIo, EarlySandbox,
    EmbeddedRole, Instant, ManagementKey, ProductionRejected, Rejected, Result, SandboxControl,
    StopRequest, CONTROL_BYTES, KATA_EXIT, ROLE_REAP_RESERVE,
};
use crate::{
    gcp_snp_publication::{launch_snp_kata, SnpPublication},
    launch_preparation::runtime::{
        enroll_snp_receiver, finalize_encrypted_custody, finalize_measured_custody,
    },
};
use base64::{engine::general_purpose::STANDARD, Engine};
use execution_proof_contract::{
    gcp_snp::{
        key_release::KeyReleaseDelivery,
        session::{BootstrapCapture, BootstrapReceipt},
    },
    policy_receipt::verify_policy_aggregate,
    verify_launch_grant, Signed,
};
use execution_proof_handoff::{
    admission::GuestAdmissionGate,
    gcp_snp_startup::{Admission, Launch, RolePolicy},
    rootfs_custody::AdmissionBundle,
    startup::{StartupBoundChannel, StartupError},
};
use image_rs::preparation::erofs_builder::VerifiedErofsBacking;
use serde::Deserialize;
use serde_json::json;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CapsuleRequest {
    launch: Launch,
    #[serde(default)]
    signed_grant: Vec<u8>,
    #[serde(default)]
    signed_aggregate: Vec<u8>,
    management_tls_private_key_pem: Option<ManagementKey>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptRequest {
    signed_receipt: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagementRequest {
    management_tls_private_key_pem: ManagementKey,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ReadyAction {
    Collect,
    Stop,
}

pub(super) async fn run(embedded: EmbeddedRole, watchdog: Instant) -> Result<()> {
    let policy = checked(RolePolicy::load(&embedded))?;
    let encrypted_config = policy
        .encrypted
        .as_ref()
        .map(|_| encrypted::Config::load(&embedded))
        .transpose()?;
    let collector = encrypted_config
        .as_ref()
        .and_then(|config| config.collector_public_key);
    let deadline = before_watchdog(watchdog, KATA_EXIT + ROLE_REAP_RESERVE);
    let mut control = ControlIo::stdio()?;
    let mut sandbox = if embedded.sandbox_gateway_enabled() {
        if collector.is_none() {
            return Err(Rejected);
        }
        Some(
            tokio::time::timeout_at(deadline, async {
                control.publish("snp-sandbox", &json!({})).await?;
                let input: ManagementRequest = control.request().await?;
                EarlySandbox::start(
                    &embedded,
                    input.management_tls_private_key_pem,
                    &mut control,
                )
                .await
            })
            .await
            .map_err(|_| ProductionRejected::WorkflowDeadline)??,
        )
    } else {
        None
    };
    let mut input: CapsuleRequest = tokio::time::timeout_at(deadline, async {
        control.publish("snp-capsule", &json!({})).await?;
        if let Some(sandbox) = sandbox.as_mut() {
            tokio::select! {
                input = control.request() => input,
                _ = sandbox.ended_or_unexpected_event() => Err(Rejected),
            }
        } else {
            control.request().await
        }
    })
    .await
    .map_err(|_| ProductionRejected::WorkflowDeadline)??;
    if (sandbox.is_none() && embedded.config().management_relay.is_some())
        != input.management_tls_private_key_pem.is_some()
    {
        return Err(Rejected);
    }
    let now = now()?;
    let intent = if policy.encrypted.is_some() {
        checked(
            input
                .launch
                .authenticate_before_key_release(&embedded, &policy, now),
        )?
    } else {
        checked(input.launch.authenticate_intent(&embedded, &policy, now))?
    };
    if input.launch.session.trust.pod_admission.is_none() {
        let cfg = checked(input.launch.legacy_admission(&embedded, &policy, &intent))?;
        public_bytes(&input.signed_grant, CONTROL_BYTES)?;
        public_bytes(&input.signed_aggregate, CONTROL_BYTES)?;
        let grant = checked(verify_launch_grant(&input.signed_grant, &cfg.grant, now))?;
        if grant.grant_digest() != checked(cfg.expected_grant.digest_sha384())? {
            return Err(Rejected);
        }
        checked(verify_policy_aggregate(
            &input.signed_aggregate,
            &grant,
            &cfg.aggregate,
        ))?;
    } else if !input.signed_grant.is_empty() || !input.signed_aggregate.is_empty() {
        return Err(Rejected);
    }
    let (rootfs, backing) = if let Some(encrypted_config) = &encrypted_config {
        if let Some(sandbox) = sandbox.as_mut() {
            let tenant = intent.statement();
            let image_ref = format!(
                "{}@sha256:{}",
                encrypted_config.registry_repository, tenant.selected_manifest_sha256
            );
            let bound = sandbox
                .bind(
                    &input.launch.container_id,
                    &tenant.effective_launch_sha384,
                    image_ref,
                    &input.launch.effective_spec,
                )
                .await;
            diagnostic_outcome(&mut control, bound).await?;
        }
        let backing = tokio::time::timeout_at(
            deadline,
            encrypted::prepare(
                &embedded,
                &policy,
                encrypted_config,
                &mut input.launch,
                &intent,
                &mut SandboxControl::new(&mut control, sandbox.as_mut()),
                deadline,
            ),
        )
        .await
        .map_err(|_| ProductionRejected::WorkflowDeadline)??;
        let delivery = input
            .launch
            .session
            .key_release
            .as_ref()
            .map(|key| &key.delivery);
        (
            checked(policy.rootfs(&embedded, delivery))?,
            Rootfs::Encrypted(backing),
        )
    } else {
        let rootfs = checked(policy.rootfs(&embedded, None))?;
        let bytes = checked(rootfs.read(&embedded))?;
        (rootfs, Rootfs::Bundled(bytes))
    };
    let (_, config) = checked(input.launch.authenticate(&embedded, &policy, self::now()?))?;
    let delivery = input
        .launch
        .session
        .key_release
        .as_ref()
        .map(|key| &key.delivery);
    let gate = match config {
        Admission::Legacy(config) => checked(GuestAdmissionGate::new(config))?,
        Admission::Pod(config) => {
            input.signed_grant = config.permit().to_vec();
            input.signed_aggregate = config.delivery().to_vec();
            checked(GuestAdmissionGate::new_snp(config))?
        }
    };
    SandboxControl::new(&mut control, sandbox.as_mut())
        .check_running()
        .await?;
    let startup_time = deadline
        .saturating_duration_since(Instant::now())
        .min(Duration::from_secs(30));
    let (mut channel, mut child) = checked(launch_snp_kata(
        &embedded,
        &policy,
        &input.launch,
        startup_time,
    ))?;
    let result = tokio::time::timeout_at(deadline, async {
        let mut guarded = SandboxControl::new(&mut control, sandbox.as_mut());
        checked(
            guarded
                .wait(enroll_snp_receiver(&mut channel, &gate, deadline))
                .await?,
        )?;
        let mut request = json!({"guest_nonce": gate.challenge_nonce()});
        if input.launch.session.trust.pod_admission.is_some() {
            request["delivery"] = checked(serde_json::to_value(delivery.ok_or(Rejected)?))?;
        }
        guarded.publish("admission_request", &request).await?;
        let admission: super::AdmissionRequest = guarded.request().await?;
        public_bytes(&admission.signed_authorization, CONTROL_BYTES)?;
        checked(gate.verify_bundle(
            &input.signed_grant,
            &input.signed_aggregate,
            &admission.signed_authorization,
        ))?;
        let context = checked(gate.take_accepted_attempt())?;
        let bundle = AdmissionBundle {
            grant: input.signed_grant,
            aggregate: input.signed_aggregate,
            receipt: admission.signed_authorization,
        };
        let channel = match backing {
            Rootfs::Bundled(bytes) => checked(
                guarded
                    .wait(finalize_measured_custody(
                        channel, &rootfs, &bytes, &context, bundle, deadline,
                    ))
                    .await?,
            )?,
            Rootfs::Encrypted(backing) => checked(
                guarded
                    .wait(finalize_encrypted_custody(
                        channel, &rootfs, &backing, &context, bundle, deadline,
                    ))
                    .await?,
            )?,
        };
        publish(
            &mut control,
            channel,
            PublicationInputs {
                relay: input
                    .management_tls_private_key_pem
                    .map(|key| (&embedded, key)),
                sandbox,
                delivery,
                archive: collector
                    .as_ref()
                    .map(|key| (intent.statement().attempt_id.as_str(), key)),
            },
            deadline,
        )
        .await
    })
    .await
    .unwrap_or(Err(ProductionRejected::WorkflowDeadline));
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
    after_child_cleanup(result, child.terminate_and_wait())
}

struct PublicationInputs<'a> {
    relay: Option<(&'a EmbeddedRole, ManagementKey)>,
    sandbox: Option<EarlySandbox>,
    delivery: Option<&'a Signed<KeyReleaseDelivery>>,
    archive: Option<(&'a str, &'a [u8; 32])>,
}

enum Rootfs {
    Bundled(Vec<u8>),
    Encrypted(VerifiedErofsBacking),
}

fn now() -> Result<u64> {
    Ok(checked(SystemTime::now().duration_since(UNIX_EPOCH))?.as_secs())
}

async fn publish(
    control: &mut ControlIo,
    channel: StartupBoundChannel,
    mut inputs: PublicationInputs<'_>,
    deadline: Instant,
) -> Result<()> {
    let mut publication = checked(
        SandboxControl::new(control, inputs.sandbox.as_mut())
            .wait(SnpPublication::open_channel(channel, deadline.into_std()))
            .await?,
    )?;
    let _relay = inputs
        .relay
        .map(|(embedded, key)| gcp_startup::launch_management_relay(embedded, &key.0))
        .transpose()
        .map_err(|_| Rejected)?;
    if let Some(sandbox) = inputs.sandbox.as_mut() {
        let attached = sandbox.attach().await;
        diagnostic_outcome(control, attached).await?;
    }
    let mut control = SandboxControl::new(control, inputs.sandbox.as_mut());
    control.publish("ready", &json!({})).await?;
    if matches!(control.request().await?, ReadyAction::Collect) {
        let bootstrap = checked(
            control
                .wait(publication.read_bootstrap::<BootstrapCapture>())
                .await?,
        )?;
        let pack = if let Some(bootstrap) = bootstrap {
            if let Some(delivery) = inputs.delivery {
                control
                    .publish(
                        "snp-bootstrap",
                        &json!({"capture": bootstrap, "delivery": delivery}),
                    )
                    .await?;
            } else {
                control.publish("snp-bootstrap", &bootstrap).await?;
            }
            let receipt: ReceiptRequest = control.request().await?;
            public_bytes(&receipt.signed_receipt, CONTROL_BYTES)?;
            let receipt: Signed<BootstrapReceipt> =
                checked(serde_json::from_slice(&receipt.signed_receipt))?;
            checked(control.wait(publication.deliver_receipt(&receipt)).await?)?;
            checked(control.wait(publication.execution()).await?)?
        } else {
            None
        };
        let expected = match (pack, inputs.archive) {
            (Some(pack), Some((attempt, key))) => {
                let bytes = checked(serde_json::to_vec(&pack))?;
                let expected =
                    archive_ack::Expected::for_snp(attempt, key, &pack.execution.record, &bytes)?;
                control
                    .publish(
                        "snp-export",
                        &json!({"export_json_base64": STANDARD.encode(bytes)}),
                    )
                    .await?;
                Some(expected)
            }
            (Some(pack), None) => {
                control.publish("snp-export", &pack).await?;
                None
            }
            (None, _) => {
                control.publish("unproven", &json!({})).await?;
                None
            }
        };
        if let Some(expected) = expected {
            await_archive_stop_guarded(&mut control, &expected).await?;
        } else if !control.request::<StopRequest>().await?.stop {
            return Err(Rejected);
        }
        if let Some(sandbox) = inputs.sandbox.take() {
            sandbox.finish_after_archive_ack().await?;
        }
    }
    checked(publication.stop().await)
}
