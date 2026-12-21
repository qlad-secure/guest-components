// SPDX-License-Identifier: Apache-2.0
//! Preparation and publication for the measured Azure SNP Compute profile.
use super::*;
use crate::{
    gcp_snp_publication::{launch_measured_kata, SnpPublication},
    launch_preparation::runtime::{enroll_snp_receiver, finalize_measured_custody},
};
use execution_proof_contract::{
    azure_snp::{BootstrapCapture, BootstrapReceipt, HardwarePack},
    policy_receipt::verify_policy_aggregate,
    verify_launch_grant, Signed,
};
use execution_proof_handoff::{
    admission::GuestAdmissionGate, azure_snp_startup::Launch, rootfs_custody::AdmissionBundle,
    startup::StartupError,
};
use serde_json::json;

#[path = "azure_control.rs"]
mod control_transport;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Capsule {
    launch: Launch,
    signed_grant: Vec<u8>,
    signed_aggregate: Vec<u8>,
    management_tls_private_key_pem: Option<ManagementKey>,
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
    let mut phase = "capsule_frame";
    let opened = tokio::time::timeout_at(deadline, async {
        control.publish("azure-snp-capsule", &json!({})).await?;
        let input: Capsule = control.request().await?;
        phase = "capsule_transport";
        if role.config().management_relay.is_some()
            != input.management_tls_private_key_pem.is_some()
        {
            return Err(Rejected);
        }
        phase = "capsule_authentication";
        let now =
            checked(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH))?.as_secs();
        let (_, config, policy) =
            input
                .launch
                .authenticate_with_stage(&role, now)
                .map_err(|stage| {
                    phase = stage;
                    Rejected
                })?;
        phase = "grant_authentication";
        public_bytes(&input.signed_grant, CONTROL_BYTES)?;
        public_bytes(&input.signed_aggregate, CONTROL_BYTES)?;
        let grant = checked(verify_launch_grant(&input.signed_grant, &config.grant, now))?;
        if grant.grant_digest() != checked(config.expected_grant.digest_sha384())? {
            return Err(Rejected);
        }
        phase = "aggregate_authentication";
        checked(verify_policy_aggregate(
            &input.signed_aggregate,
            &grant,
            &config.aggregate,
        ))?;
        phase = "measured_rootfs";
        let rootfs = checked(policy.rootfs(&role, None))?;
        let bytes = checked(rootfs.read(&role))?;
        let gate = checked(GuestAdmissionGate::new(config))?;
        phase = "kata_startup";
        let startup = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_secs(30));
        let (channel, child) = checked(launch_measured_kata(&role, startup, |exe| {
            input.launch.command(exe)
        }))?;
        Ok((input, rootfs, bytes, gate, channel, child))
    })
    .await
    .unwrap_or(Err(ProductionRejected::WorkflowDeadline));
    let (input, rootfs, bytes, gate, mut channel, mut child) = match opened {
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
        let channel = checked(
            finalize_measured_custody(channel, &rootfs, &bytes, &context, bundle, deadline).await,
        )?;
        phase = "kata_ready";
        let mut publication =
            checked(SnpPublication::open_channel(channel, deadline.into_std()).await)?;
        phase = "management_transport";
        let _relay = input
            .management_tls_private_key_pem
            .map(|key| gcp_startup::launch_management_relay(&role, &key.0))
            .transpose()
            .map_err(|_| Rejected)?;
        phase = "public_export";
        control.publish("ready", &json!({})).await?;
        if matches!(control.request().await?, ReadyAction::Collect) {
            let capture: Option<BootstrapCapture> = checked(publication.read_bootstrap().await)?;
            let Some(capture) = capture else {
                control.publish("unproven", &json!({})).await?;
                if !control.request::<StopRequest>().await?.stop {
                    return Err(Rejected);
                }
                return checked(publication.stop().await);
            };
            control.publish("azure-snp-bootstrap", &capture).await?;
            let receipt: ReceiptInput = control.request().await?;
            public_bytes(&receipt.signed_receipt, CONTROL_BYTES)?;
            let receipt: Signed<BootstrapReceipt> =
                checked(serde_json::from_slice(&receipt.signed_receipt))?;
            checked(publication.send_receipt(&receipt).await)?;
            match checked(publication.read_execution::<HardwarePack>().await)? {
                Some(pack) => control.publish("azure-snp-export", &pack).await?,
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
