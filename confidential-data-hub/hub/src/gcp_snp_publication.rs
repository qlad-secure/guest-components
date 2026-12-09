// SPDX-License-Identifier: Apache-2.0
//! Preparation-side owner of the finalized SNP custody channel.
use crate::launch_preparation::runtime::CustodyRuntimeAttempt;
use anyhow::{ensure, Context, Result};
use execution_proof_contract::{
    gcp_snp::session::{BootstrapCapture, BootstrapReceipt, HardwarePack},
    Signed,
};
use execution_proof_handoff::{
    fd_transport::{FdExpectation, SendOutcome},
    gcp_snp_startup::{Launch, RolePolicy},
    gcp_startup::{EmbeddedRole, Publication, PublicationKind},
    startup::{launch_kata_role, LaunchedRole, PinnedRoleExecutable, StartupBoundChannel},
};
use std::{
    fs::File,
    os::fd::AsFd,
    time::{Duration, Instant},
};

/// Launch the measured Kata role from its preparation peer. The returned child
/// and channel stay with the custody owner through task removal and Stop.
pub(crate) fn launch_snp_kata(
    role: &EmbeddedRole,
    policy: &RolePolicy,
    launch: &Launch,
    timeout: Duration,
) -> Result<(StartupBoundChannel, LaunchedRole)> {
    launch.authenticate(
        role,
        policy,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs(),
    )?;
    launch_measured_kata(role, timeout, |executable| launch.command(executable))
}

pub(crate) fn launch_measured_kata(
    role: &EmbeddedRole,
    timeout: Duration,
    command: impl FnOnce(
        PinnedRoleExecutable,
    ) -> std::result::Result<
        execution_proof_handoff::startup::RoleCommand,
        execution_proof_handoff::startup::StartupError,
    >,
) -> Result<(StartupBoundChannel, LaunchedRole)> {
    use execution_proof_contract::gcp_artifact::MAX_PRODUCER_LEAF_BYTES;
    let pins = role.expected_startup();
    let executable = PinnedRoleExecutable::new(
        File::open(&role.config().kata_agent_path)?,
        pins.peer_executable_sha384,
        MAX_PRODUCER_LEAF_BYTES,
    )?;
    Ok(launch_kata_role(
        command(executable)?,
        pins.own_executable_sha384,
        MAX_PRODUCER_LEAF_BYTES as usize,
        pins.boot_config_sha384,
        timeout,
    )?)
}

pub struct SnpPublication {
    channel: StartupBoundChannel,
    phase: Phase,
    deadline: Instant,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Bootstrap,
    Receipt,
    Execution,
    Done,
}

impl SnpPublication {
    pub async fn open(attempt: &mut CustodyRuntimeAttempt, deadline: Instant) -> Result<Self> {
        Self::open_channel(attempt.take_completed_channel()?, deadline).await
    }

    pub(crate) async fn open_channel(
        channel: StartupBoundChannel,
        deadline: Instant,
    ) -> Result<Self> {
        let mut owner = Self {
            channel,
            phase: Phase::Bootstrap,
            deadline,
        };
        let (header, file) = owner.receive().await?;
        ensure!(
            header.kind == PublicationKind::Ready && file.is_none(),
            "expected SNP role readiness"
        );
        Ok(owner)
    }
    async fn receive(&mut self) -> Result<(Publication, Option<File>)> {
        loop {
            ensure!(Instant::now() < self.deadline, "SNP publication deadline");
            if let Some(packet) = self.channel.try_receive_bound(FdExpectation::Optional)? {
                let (bytes, descriptor) = packet.into_parts();
                let header = Publication::decode(&bytes)?;
                ensure!(
                    (header.kind == PublicationKind::Export) == descriptor.is_some(),
                    "invalid SNP publication descriptor"
                );
                return Ok((header, descriptor.map(File::from)));
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
    async fn send(&mut self, header: Publication, file: Option<File>) -> Result<()> {
        let bytes = header.encode()?;
        loop {
            ensure!(Instant::now() < self.deadline, "SNP publication deadline");
            if self
                .channel
                .try_send(&bytes, file.as_ref().map(AsFd::as_fd))?
                == SendOutcome::Sent
            {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
    pub async fn bootstrap(&mut self) -> Result<BootstrapCapture> {
        self.read_bootstrap().await?.context("missing bootstrap")
    }

    pub(crate) async fn read_bootstrap<T: serde::de::DeserializeOwned>(
        &mut self,
    ) -> Result<Option<T>> {
        ensure!(self.phase == Phase::Bootstrap, "unexpected SNP bootstrap");
        let (header, file) = self.receive().await?;
        if header.kind == PublicationKind::Unproven {
            self.phase = Phase::Done;
            return Ok(None);
        }
        let capture =
            serde_json::from_slice(&header.read_export(&file.context("missing bootstrap")?)?)?;
        self.phase = Phase::Receipt;
        Ok(Some(capture))
    }
    pub async fn deliver_receipt(&mut self, receipt: &Signed<BootstrapReceipt>) -> Result<()> {
        self.send_receipt(receipt).await
    }

    pub(crate) async fn send_receipt<T: serde::Serialize>(&mut self, receipt: &T) -> Result<()> {
        ensure!(self.phase == Phase::Receipt, "unexpected SNP receipt");
        let (header, file) = Publication::export(&serde_json::to_vec(receipt)?)?;
        self.send(header, Some(file)).await?;
        self.phase = Phase::Execution;
        Ok(())
    }
    pub async fn execution(&mut self) -> Result<Option<HardwarePack>> {
        self.read_execution().await
    }

    pub(crate) async fn read_execution<T: serde::de::DeserializeOwned>(
        &mut self,
    ) -> Result<Option<T>> {
        ensure!(self.phase == Phase::Execution, "unexpected SNP execution");
        let (header, file) = self.receive().await?;
        let pack = if header.kind == PublicationKind::Unproven {
            None
        } else {
            Some(serde_json::from_slice(&header.read_export(
                &file.context("missing execution descriptor")?,
            )?)?)
        };
        self.phase = Phase::Done;
        Ok(pack)
    }
    pub async fn stop(mut self) -> Result<()> {
        self.send(Publication::control(PublicationKind::Stop)?, None)
            .await
    }
}
