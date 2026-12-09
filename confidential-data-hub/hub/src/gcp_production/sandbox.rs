// SPDX-License-Identifier: Apache-2.0

use super::{
    after_child_cleanup, checked, diagnostic_outcome, hash_syntax, public_bytes, raw48,
    receive_packet, send_packet, ControlIo, ManagementKey, ProductionRejected, ReadyDiagnostic,
    ReadyStage, Rejected, Result, FRAME_TIMEOUT,
};
use execution_proof_contract::gcp_startup::MAX_SPEC_BYTES;
use execution_proof_handoff::{
    fd_transport::FdExpectation,
    gcp_startup::{self, EmbeddedRole, ManagementRelayOwner},
    sandbox_gateway::{self, ChildEvent, ParentCommand},
    startup::{LaunchedRole, StartupBoundChannel, StartupError},
};
use serde::{de::DeserializeOwned, Serialize};
use sha2::{Digest, Sha384};
use std::{future::Future, os::fd::AsFd, time::Duration};
use tokio::time::{sleep, Instant};

const CONTROL_TIMEOUT: Duration = Duration::from_secs(10);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

/// Owns both management processes across the pending Create and protected app
/// phases. The relay is dropped first on errors to close external admission.
pub(super) struct EarlySandbox {
    relay: ManagementRelayOwner,
    channel: StartupBoundChannel,
    role: LaunchedRole,
    candidate_id: String,
}

impl EarlySandbox {
    pub(super) async fn start(
        embedded: &EmbeddedRole,
        management_key: ManagementKey,
        control: &mut ControlIo,
    ) -> Result<Self> {
        let (mut channel, role) =
            sandbox_gateway::launch(embedded).map_err(ProductionRejected::Startup)?;
        let ready = receive_event(&mut channel, Instant::now() + CONTROL_TIMEOUT).await?;
        if !matches!(ready, ChildEvent::Ready) {
            return Err(Rejected);
        }
        let mut relay = checked(gcp_startup::launch_management_relay(
            embedded,
            &management_key.0,
        ))?;
        drop(management_key);
        let ChildEvent::Candidate {
            container_id,
            wire_sha384,
        } = wait_candidate(
            control,
            || matches!(relay.is_running(), Ok(true)),
            receive_event(&mut channel, Instant::now() + FRAME_TIMEOUT),
        )
        .await?
        else {
            return Err(Rejected);
        };
        validate_candidate(&container_id, &wire_sha384)?;
        control
            .publish(
                "sandbox-candidate",
                &serde_json::json!({"container_id":container_id,"wire_sha384":wire_sha384}),
            )
            .await?;
        Ok(Self {
            relay,
            channel,
            role,
            candidate_id: container_id,
        })
    }

    pub(super) async fn bind(
        &mut self,
        container_id: &str,
        effective_spec_sha384: &str,
        image_ref: String,
        effective_spec: &[u8],
    ) -> std::result::Result<(), ReadyDiagnostic> {
        let rejected = |_| ReadyDiagnostic::rejected(ReadyStage::SandboxLifetime);
        require_candidate_plan(
            &self.candidate_id,
            container_id,
            effective_spec_sha384,
            effective_spec,
        )
        .map_err(rejected)?;
        let spec = checked(gcp_startup::sealed_public_file(
            effective_spec,
            MAX_SPEC_BYTES,
        ))
        .map_err(rejected)?;
        let command = checked(serde_json::to_vec(&ParentCommand::Bind {
            container_id: container_id.to_owned(),
            image_ref,
        }))
        .map_err(rejected)?;
        match self
            .command_event(&command, Some(spec.as_fd()), ReadyStage::SandboxLifetime)
            .await?
        {
            ChildEvent::Bound => Ok(()),
            _ => Err(rejected(Rejected)),
        }
    }

    pub(super) async fn attach(&mut self) -> std::result::Result<(), ReadyDiagnostic> {
        let rejected = |_| ReadyDiagnostic::rejected(ReadyStage::SandboxAttach);
        let command = checked(serde_json::to_vec(&ParentCommand::Attach)).map_err(rejected)?;
        match self
            .command_event(&command, None, ReadyStage::SandboxAttach)
            .await?
        {
            ChildEvent::Attached => Ok(()),
            _ => Err(rejected(Rejected)),
        }
    }

    async fn command_event(
        &mut self,
        command: &[u8],
        fd: Option<std::os::fd::BorrowedFd<'_>>,
        stage: ReadyStage,
    ) -> std::result::Result<ChildEvent, ReadyDiagnostic> {
        let deadline = Instant::now() + CONTROL_TIMEOUT;
        while_relay_running(|| matches!(self.relay.is_running(), Ok(true)), async {
            send_packet(&mut self.channel, deadline, command, fd).await?;
            receive_event(&mut self.channel, deadline).await
        })
        .await?
        .map_err(|_| ReadyDiagnostic::rejected(stage))
    }

    pub(super) async fn guard_relay<T>(
        &mut self,
        work: impl std::future::Future<Output = T>,
    ) -> std::result::Result<T, ReadyDiagnostic> {
        while_relay_running(|| matches!(self.relay.is_running(), Ok(true)), work).await
    }

    fn check_running(&mut self) -> std::result::Result<(), ReadyDiagnostic> {
        if !matches!(self.relay.is_running(), Ok(true)) {
            return Err(ReadyDiagnostic::rejected(ReadyStage::ManagementRelay));
        }
        if !matches!(self.channel.try_receive(FdExpectation::None), Ok(None)) {
            return Err(ReadyDiagnostic::rejected(ReadyStage::SandboxLifetime));
        }
        Ok(())
    }

    /// Between gateway commands, an unexpected packet or closed peer ends the wait.
    pub(super) async fn ended_or_unexpected_event(&mut self) -> ReadyDiagnostic {
        loop {
            if let Err(reason) = self.check_running() {
                return reason;
            }
            sleep(Duration::from_millis(1)).await;
        }
    }

    pub(super) async fn finish_after_archive_ack(mut self) -> Result<()> {
        let primary = self.release_exit_and_drain().await;
        let result = after_child_cleanup(primary, self.relay.stop_and_wait());
        after_child_cleanup(result, self.role.terminate_and_wait())
    }

    async fn release_exit_and_drain(&mut self) -> Result<()> {
        let command = checked(serde_json::to_vec(&ParentCommand::ReleaseExit {}))?;
        send_packet(
            &mut self.channel,
            Instant::now() + CONTROL_TIMEOUT,
            &command,
            None,
        )
        .await?;
        let deadline = Instant::now() + DRAIN_TIMEOUT;
        // Kata releases the app exit and drains worker teardown over this relay.
        loop {
            if Instant::now() >= deadline {
                break Err(Rejected);
            }
            // Poll the thread-bound role owner without moving it off this runtime.
            match self.role.wait(Duration::from_millis(1)) {
                Err(StartupError::Deadline) => sleep(Duration::from_millis(1)).await,
                result => break result.map_err(ProductionRejected::Startup),
            }
        }
    }
}

/// Watches an idle sandbox control channel while the SNP protocol uses other
/// transports. Bind and Attach use their own command-specific receive path.
pub(super) struct SandboxControl<'a> {
    control: &'a mut ControlIo,
    sandbox: Option<&'a mut EarlySandbox>,
}

impl<'a> SandboxControl<'a> {
    pub(super) fn new(control: &'a mut ControlIo, sandbox: Option<&'a mut EarlySandbox>) -> Self {
        Self { control, sandbox }
    }

    pub(super) async fn check_running(&mut self) -> Result<()> {
        if let Some(sandbox) = self.sandbox.as_deref_mut() {
            diagnostic_outcome(self.control, sandbox.check_running()).await?;
        }
        Ok(())
    }

    #[cfg(feature = "gcp-production-snp")]
    pub(super) async fn wait<T>(&mut self, work: impl Future<Output = T>) -> Result<T> {
        let outcome = watch_sandbox(self.sandbox.as_deref_mut(), work).await;
        diagnostic_outcome(self.control, outcome).await
    }

    pub(super) async fn request<T: DeserializeOwned>(&mut self) -> Result<T> {
        let outcome = watch_sandbox(self.sandbox.as_deref_mut(), self.control.request()).await;
        diagnostic_outcome(self.control, outcome).await?
    }

    pub(super) async fn publish<T: Serialize>(
        &mut self,
        phase: &str,
        publication: &T,
    ) -> Result<()> {
        self.check_running().await?;
        // Cancellation can leave a partial frame on the output stream.
        // End the attempt without appending a diagnostic in that case.
        watch_sandbox(
            self.sandbox.as_deref_mut(),
            self.control.publish(phase, publication),
        )
        .await
        .map_err(|_| Rejected)?
    }
}

async fn watch_sandbox<T>(
    sandbox: Option<&mut EarlySandbox>,
    work: impl Future<Output = T>,
) -> std::result::Result<T, ReadyDiagnostic> {
    let Some(sandbox) = sandbox else {
        return Ok(work.await);
    };
    tokio::select! {
        biased;
        reason = sandbox.ended_or_unexpected_event() => Err(reason),
        result = work => Ok(result),
    }
}

pub(super) async fn wait_candidate(
    control: &mut ControlIo,
    running: impl FnMut() -> bool,
    candidate: impl std::future::Future<Output = Result<ChildEvent>>,
) -> Result<ChildEvent> {
    control
        .publish("sandbox-ready", &serde_json::json!({}))
        .await?;
    let result = while_relay_running(running, candidate).await;
    diagnostic_outcome(control, result).await?
}

// The role owner is thread-bound. Poll its child in the same task; dropping
// this wait after a normal phase transition leaves no observer behind.
async fn while_relay_running<T>(
    mut running: impl FnMut() -> bool,
    work: impl std::future::Future<Output = T>,
) -> std::result::Result<T, ReadyDiagnostic> {
    tokio::select! {
        biased;
        () = async {
            while running() { sleep(Duration::from_millis(10)).await; }
        } => Err(ReadyDiagnostic::rejected(ReadyStage::ManagementRelay)),
        value = work => Ok(value),
    }
}

async fn receive_event(channel: &mut StartupBoundChannel, deadline: Instant) -> Result<ChildEvent> {
    let (wire, _) = receive_packet(channel, deadline, FdExpectation::None).await?;
    checked(serde_json::from_slice(&wire))
}

fn validate_candidate(container_id: &str, wire_sha384: &str) -> Result<()> {
    if container_id.is_empty()
        || container_id.len() > execution_proof_contract::MAX_ID_BYTES
        || !container_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
        || !hash_syntax(wire_sha384, 48)
    {
        return Err(Rejected);
    }
    Ok(())
}

fn require_candidate_plan(
    candidate_id: &str,
    signed_id: &str,
    signed_spec_sha384: &str,
    effective_spec: &[u8],
) -> Result<()> {
    public_bytes(effective_spec, MAX_SPEC_BYTES)?;
    let actual: [u8; 48] = Sha384::digest(effective_spec).into();
    if candidate_id != signed_id || actual != raw48(signed_spec_sha384)? {
        return Err(Rejected);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn early_candidate_only_publishes_bounded_identifiers_and_commitments() {
        let digest = "12".repeat(48);
        assert!(validate_candidate("app_id-1", &digest).is_ok());
        for invalid in ["", "app/new", "app\nwrong", &"x".repeat(129)] {
            assert!(validate_candidate(invalid, &digest).is_err());
        }
        for invalid in ["00".repeat(48), "AA".repeat(48), "ab".repeat(47)] {
            assert!(validate_candidate("app_id-1", &invalid).is_err());
        }
    }

    #[test]
    fn early_binding_requires_candidate_id_and_exact_signed_spec_bytes() {
        let spec = br#"{"args":["/app"]}"#;
        let signed_sha = concat!(
            "a37c72b06495ac70d1c6f6a0c11ee0c0918544980cf6eeeb3",
            "fc887d3172bff7b0d756d1ee5e5535b6591be1002b5c6d8"
        );
        assert!(require_candidate_plan("app-id", "app-id", signed_sha, spec).is_ok());
        assert!(require_candidate_plan("app-id", "other-id", signed_sha, spec).is_err());
        assert!(require_candidate_plan("app-id", "app-id", signed_sha, b"{}").is_err());
        assert!(require_candidate_plan("app-id", "app-id", signed_sha, b"").is_err());
    }
}
