// SPDX-License-Identifier: Apache-2.0

//! Closed GCP preparation owner. The only stdin inputs are bounded public
//! authenticated statements, a candidate spec bound by L, and a management TLS
//! private key whose identity is pinned separately. No supplied input selects
//! roots, policy, executable paths, registry addresses or KMS identity.
//! Inputs retain their four-byte length and strict JSON. Public responses use
//! the versioned ONB2 codec; generic Hub/AA/APF services are never initialized.

mod archive_ack;
#[cfg(test)]
mod archive_ack_tests;
#[cfg(feature = "azure-snp-production")]
#[path = "gcp_production/azure_diagnostic.rs"]
mod azure_diagnostic;
#[cfg(feature = "azure-snp-production")]
#[path = "gcp_production/azure_snp.rs"]
mod azure_snp;
#[path = "gcp_public_serial.rs"]
pub mod public_serial;
mod sandbox;
#[cfg(feature = "gcp-production-snp")]
mod snp;

use sandbox::{EarlySandbox, SandboxControl};

use crate::launch_preparation::{
    runtime::{
        CheckedRuntimeAttemptConfig, CustodyProducerError, CustodyProducerLimits,
        CustodyProducerStatus, CustodyRuntimeAttempt, ErofsRuntimeAttemptConfig,
        GcpCredentialError, RuntimeAttemptConfig, RuntimeDelivery, RuntimeError, RuntimeFactory,
    },
    ImageContentLimits, PreparationLimits, PreparationProfile,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use execution_proof_client::gcp::https::{GcpHttpsTransport, GcpLaunchRoute};
use execution_proof_client::{gcp::CaptureState, ClientError};
use execution_proof_contract::{
    admission::gcp::GcpAdmissionOperation,
    gcp_artifact::{ClosedBootConfigV1, ProducerLeafKind, MAX_KBS_TLS_ROOTS_BYTES},
    gcp_boot_binding::GcpBootBindingV1,
    gcp_bootstrap::GcpBootstrapChallenge,
    gcp_policy_receipt::{verify_policy_aggregate, GcpAggregateExpectations},
    gcp_startup::{verify_attempt_plan, GcpRoleCapsuleV1, CAPSULE_PURPOSE, MAX_SPEC_BYTES},
    policy_receipt::ResourcePolicyRequest,
    verify_launch_grant_historical, GrantExpectations, LaunchGrant, Signed, VerifiedLaunchGrant,
};
use execution_proof_handoff::{
    admission::gcp::GcpGuestAdmissionConfig,
    fd_transport::{FdExpectation, SendOutcome},
    gcp_startup::{self, EmbeddedRole, Publication, PublicationKind},
    startup::{
        launch_kata_role, ChildCleanupError, PinnedRoleExecutable, Role, RoleCommand,
        StartupBoundChannel, StartupError,
    },
};
use image_rs::preparation::{
    erofs_builder::{ErofsBuildLimits, TrustedErofsBuilder},
    launch_spec::{EffectiveSpecPolicy, GCP_PATH_BYTES, GCP_PATH_COMPONENTS, GCP_SPEC_LIMITS},
    layer_content::LayerContentLimits,
    manifest_signature::{RequiredCosignPolicy, SignatureLimits},
    registry_ingress::{RegistryIngressLimits, TrustedRegistry, TrustedRegistryConfig},
    rootfs_staging::{
        BuilderInputLimits, PrivateStagingParent, RootfsStagingLimits, StagedExecutableError,
    },
    static_elf::StaticElfLimits,
};
use kbs_protocol::gcp_launch_recorder::{
    GcpLaunchKeys, GcpLaunchRecorder, GcpRecorderConfig, RecorderError,
};
use nix::libc;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    fs::{DirBuilder, File, OpenOptions},
    io,
    net::SocketAddr,
    os::{
        fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    time::Duration,
};
use tokio::{
    io::unix::AsyncFd,
    time::{timeout, Instant},
};
use zeroize::Zeroizing;

const PREPARATION_CONFIG: &str = "/onb17/policy/preparation.json";
const STAGING_PARENT: &str = "/run/onb17/preparation";
const REQUEST_PURPOSE: &str = "qlad.execution-proof.gcp-preparation-control.v1";
const RESPONSE_PURPOSE: &str = "qlad.execution-proof.gcp-preparation-publication.v1";
const INPUT_BYTES: usize = 4 << 20;
const OUTPUT_BYTES: usize = 17 << 20;
const CONTROL_BYTES: usize = 32 << 10;
const IMAGE_BYTES: usize = 32 << 20;
const INODES: usize = 4096;
// The guest's monotonic watchdog also covers work already spent in bootstrap.
const WORKER_DRAIN: Duration = Duration::from_secs(10);
const KATA_EXIT: Duration = Duration::from_secs(30);
const ROLE_REAP_RESERVE: Duration = Duration::from_secs(5);
const PHASE_TIMEOUT: Duration = Duration::from_secs(300);
const FRAME_TIMEOUT: Duration = Duration::from_secs(60);
const KBS_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const DIAGNOSTIC_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Debug, Eq, PartialEq)]
pub enum ProductionRejected {
    Rejected,
    Startup(StartupError),
    Filesystem(crate::launch_preparation::PreparationError),
    WorkflowDeadline,
    Drain(CustodyProducerError),
    StagingCleanup,
    Multiple {
        primary: Box<Self>,
        cleanup: Box<Self>,
    },
    ChildCleanup {
        primary: Option<Box<ProductionRejected>>,
        cleanup: ChildCleanupError,
    },
}
use ProductionRejected::Rejected;
impl std::fmt::Display for ProductionRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GCP production preparation rejected")
    }
}
impl std::error::Error for ProductionRejected {}
type Result<T> = std::result::Result<T, ProductionRejected>;
fn checked<T, E>(v: std::result::Result<T, E>) -> Result<T> {
    v.map_err(|_| Rejected)
}

// Only fixed local operation names and error categories may cross this boundary.
// These diagnostics carry no error strings, HTTP bodies, keys or measurements.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum LaunchStage {
    BootstrapCollect,
    GrantVerify,
    RecorderInit,
    HttpsInit,
    Begin,
    Collect,
    Capture,
    Challenge,
    Decision,
    Aggregate,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum LaunchErrorClass {
    AttesterUnavailable,
    BindingMismatch,
    InvalidEvidence,
    TooLarge,
    Rejected,
    Transport,
    HttpStatus,
    #[serde(untagged)]
    ReportCleanup(&'static str),
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
struct LaunchDiagnostic {
    stage: LaunchStage,
    error_class: LaunchErrorClass,
}
type PostgrantResult<T> = std::result::Result<T, LaunchDiagnostic>;
fn postgrant_checked<T, E>(
    stage: LaunchStage,
    value: std::result::Result<T, E>,
) -> PostgrantResult<T> {
    value.map_err(|_| LaunchDiagnostic {
        stage,
        error_class: LaunchErrorClass::Rejected,
    })
}
fn collection_failure(stage: LaunchStage, error: RecorderError) -> LaunchDiagnostic {
    let error_class = match error {
        RecorderError::ReportCleanup(failure) => {
            LaunchErrorClass::ReportCleanup(failure.public_class())
        }
        RecorderError::AttesterUnavailable => LaunchErrorClass::AttesterUnavailable,
        RecorderError::BindingMismatch => LaunchErrorClass::BindingMismatch,
        RecorderError::InvalidEvidence => LaunchErrorClass::InvalidEvidence,
        RecorderError::TooLarge => LaunchErrorClass::TooLarge,
        _ => LaunchErrorClass::Rejected,
    };
    LaunchDiagnostic { stage, error_class }
}

fn postgrant_client<T>(
    stage: LaunchStage,
    value: std::result::Result<T, execution_proof_client::ClientError>,
) -> PostgrantResult<T> {
    value.map_err(|error| LaunchDiagnostic {
        stage,
        error_class: match error {
            execution_proof_client::ClientError::Transport => LaunchErrorClass::Transport,
            execution_proof_client::ClientError::HttpStatus => LaunchErrorClass::HttpStatus,
            _ => LaunchErrorClass::Rejected,
        },
    })
}
async fn await_kbs_result<T>(
    stage: LaunchStage,
    request: &[u8],
    deadline: Instant,
    mut attempt: impl AsyncFnMut(&[u8]) -> PostgrantResult<Option<T>>,
) -> PostgrantResult<T> {
    let timed_out = LaunchDiagnostic {
        stage,
        error_class: LaunchErrorClass::Transport,
    };
    tokio::time::timeout_at(deadline, async {
        while Instant::now() < deadline {
            let outcome = attempt(request).await;
            if Instant::now() >= deadline {
                return Err(timed_out);
            }
            match outcome {
                Ok(Some(result)) => return Ok(result),
                Ok(None) => {}
                Err(error) if error.error_class == LaunchErrorClass::Transport => {}
                Err(error) => return Err(error),
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        Err(timed_out)
    })
    .await
    .map_err(|_| timed_out)?
}

async fn await_begin(
    request: &[u8],
    deadline: Instant,
    mut post: impl AsyncFnMut(&[u8]) -> std::result::Result<(u16, Vec<u8>), ClientError>,
) -> std::result::Result<Vec<u8>, ClientError> {
    tokio::time::timeout_at(deadline, async {
        for _ in 0..2 {
            if Instant::now() >= deadline {
                break;
            }
            let response = post(request).await;
            if Instant::now() >= deadline {
                break;
            }
            match response {
                Ok((200, body)) => return Ok(body),
                Ok(_) => return Err(ClientError::HttpStatus),
                Err(ClientError::Transport) => continue,
                Err(error) => return Err(error),
            }
        }
        Err(ClientError::Transport)
    })
    .await
    .map_err(|_| ClientError::Transport)?
}

async fn await_capture(
    collected: std::result::Result<Vec<u8>, RecorderError>,
    deadline: Instant,
    mut attempt: impl AsyncFnMut(&[u8]) -> std::result::Result<(CaptureState, Vec<u8>), ClientError>,
) -> PostgrantResult<(Vec<u8>, Vec<u8>)> {
    let request = collected.map_err(|error| collection_failure(LaunchStage::Collect, error))?;
    let stage = LaunchStage::Capture;
    let response = await_kbs_result(stage, &request, deadline, async |request| {
        let (state, body) = postgrant_client(stage, attempt(request).await)?;
        Ok((state != CaptureState::Pending).then_some(body))
    })
    .await?;
    Ok((request, response))
}

async fn await_resource_decision(
    request: &[u8],
    binding: &GcpBootBindingV1,
    deadline: Instant,
    mut post: impl AsyncFnMut(&[u8]) -> std::result::Result<(u16, Vec<u8>), ClientError>,
) -> PostgrantResult<(Vec<u8>, Vec<u8>)> {
    let stage = LaunchStage::Decision;
    await_kbs_result(stage, request, deadline, async |request| {
        let (status, body) = postgrant_client(stage, post(request).await)?;
        let aggregate = postgrant_checked(
            LaunchStage::Aggregate,
            decode_aggregate_response(status, &body, binding),
        )?;
        Ok(aggregate.map(|aggregate| (body, aggregate)))
    })
    .await
}

async fn diagnostic_outcome<T>(
    control: &mut ControlIo,
    value: std::result::Result<T, impl Serialize>,
) -> Result<T> {
    match value {
        Ok(value) => Ok(value),
        Err(diagnostic) => {
            // Call only before attempting the next primary publication. The
            // existing caller owns cancellation. This bounded diagnostic does
            // not retry or change the original rejection outcome.
            let _ = timeout(DIAGNOSTIC_TIMEOUT, control.publish("unproven", &diagnostic)).await;
            Err(Rejected)
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ReadyStage {
    AdmissionInput,
    CredentialRequest,
    CredentialHttp,
    Prepare,
    CustodyProgress,
    KataReady,
    ManagementRelay,
    SandboxLifetime,
    SandboxAttach,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ReadyErrorClass {
    Rejected,
    Transport,
    HttpStatus,
    AdmissionRejected,
    CredentialRejected,
    RegistryRejected,
    PreparationRejected,
    ExecutableInvalidLimits,
    ExecutableTooLarge,
    ExecutableMissingNode,
    ExecutableIdentityMismatch,
    ExecutableWorkspaceMismatch,
    ExecutablePermissionDenied,
    ExecutableContentMismatch,
    ExecutableFileOperation,
    ExecutableElfRejected,
    Deadline,
    #[serde(untagged)]
    Filesystem(FilesystemCode),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FilesystemCode {
    cause: &'static str,
    cleanup: &'static str,
}

impl Serialize for FilesystemCode {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_str(&format_args!("{}{}", self.cause, self.cleanup))
    }
}

fn filesystem_class(error: crate::launch_preparation::PreparationError) -> ReadyErrorClass {
    use crate::launch_preparation::PreparationError;
    use image_rs::preparation::{
        erofs_builder::{BuilderProcessFailure, ErofsBuildError},
        rootfs_staging::RootfsStagingError,
    };
    let (cause, cleanup) = match error {
        PreparationError::StagingFailure(error) => {
            let cause = match error.cause {
                RootfsStagingError::WriteFailed => "staging_write_failed",
                RootfsStagingError::TooLarge => "staging_too_large",
                RootfsStagingError::ArchiveRejected => "staging_archive_rejected",
                RootfsStagingError::TypeCollision => "staging_type_collision",
                _ => "staging_file_operation",
            };
            (
                cause,
                if error.cleanup_failed {
                    "_cleanup_failed"
                } else {
                    ""
                },
            )
        }
        PreparationError::BuilderFailure(ErofsBuildError::ChildFailed) => {
            ("builder_child_failed", "")
        }
        PreparationError::BuilderFailure(ErofsBuildError::Cleanup {
            primary,
            reap_failed,
            scratch_failed,
        }) => {
            let cause = match primary {
                Some(BuilderProcessFailure::Cancelled) => "builder_cancelled",
                Some(BuilderProcessFailure::Operation) => "builder_operation",
                Some(BuilderProcessFailure::ChildFailed) => "builder_child_failed",
                None => "builder",
            };
            let cleanup = match (reap_failed, scratch_failed) {
                (true, true) => "_reap_and_scratch_failed",
                (true, false) => "_reap_failed",
                (false, true) => "_scratch_failed",
                (false, false) => return ReadyErrorClass::Rejected,
            };
            (cause, cleanup)
        }
        _ => return ReadyErrorClass::Rejected,
    };
    ReadyErrorClass::Filesystem(FilesystemCode { cause, cleanup })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
struct ReadyDiagnostic {
    stage: ReadyStage,
    error_class: ReadyErrorClass,
}

impl ReadyDiagnostic {
    fn rejected(stage: ReadyStage) -> Self {
        Self {
            stage,
            error_class: ReadyErrorClass::Rejected,
        }
    }

    fn deadline(stage: ReadyStage) -> Self {
        Self {
            stage,
            error_class: ReadyErrorClass::Deadline,
        }
    }

    fn credential_http(error: execution_proof_client::ClientError) -> Self {
        let error_class = match error {
            execution_proof_client::ClientError::Transport => ReadyErrorClass::Transport,
            execution_proof_client::ClientError::HttpStatus => ReadyErrorClass::HttpStatus,
            _ => ReadyErrorClass::Rejected,
        };
        Self {
            stage: ReadyStage::CredentialHttp,
            error_class,
        }
    }

    fn prepare(error: CustodyProducerError) -> Self {
        let error_class = match error {
            CustodyProducerError::Preparation(RuntimeError::AdmissionRejected) => {
                ReadyErrorClass::AdmissionRejected
            }
            CustodyProducerError::Preparation(RuntimeError::CredentialRejected) => {
                ReadyErrorClass::CredentialRejected
            }
            CustodyProducerError::Preparation(RuntimeError::RegistryRejected) => {
                ReadyErrorClass::RegistryRejected
            }
            CustodyProducerError::Preparation(RuntimeError::PreparationRejected) => {
                ReadyErrorClass::PreparationRejected
            }
            CustodyProducerError::Preparation(RuntimeError::Filesystem(reason)) => {
                filesystem_class(reason)
            }
            CustodyProducerError::Preparation(RuntimeError::ExecutableRejected(reason)) => {
                match reason {
                    StagedExecutableError::InvalidLimits => {
                        ReadyErrorClass::ExecutableInvalidLimits
                    }
                    StagedExecutableError::TooLarge => ReadyErrorClass::ExecutableTooLarge,
                    StagedExecutableError::MissingNode => ReadyErrorClass::ExecutableMissingNode,
                    StagedExecutableError::IdentityMismatch => {
                        ReadyErrorClass::ExecutableIdentityMismatch
                    }
                    StagedExecutableError::WorkspaceMismatch => {
                        ReadyErrorClass::ExecutableWorkspaceMismatch
                    }
                    StagedExecutableError::PermissionDenied => {
                        ReadyErrorClass::ExecutablePermissionDenied
                    }
                    StagedExecutableError::ContentMismatch => {
                        ReadyErrorClass::ExecutableContentMismatch
                    }
                    StagedExecutableError::FileOperation => {
                        ReadyErrorClass::ExecutableFileOperation
                    }
                    StagedExecutableError::ElfRejected => ReadyErrorClass::ExecutableElfRejected,
                }
            }
            CustodyProducerError::Deadline
            | CustodyProducerError::Preparation(RuntimeError::Deadline) => {
                ReadyErrorClass::Deadline
            }
            _ => ReadyErrorClass::Rejected,
        };
        Self {
            stage: ReadyStage::Prepare,
            error_class,
        }
    }

    fn custody_progress(error: CustodyProducerError) -> Self {
        match error {
            CustodyProducerError::Deadline => Self::deadline(ReadyStage::CustodyProgress),
            _ => Self::rejected(ReadyStage::CustodyProgress),
        }
    }
}

/// Public D-leaf configuration. Every referenced file must itself be in D.
/// There are no ambient credentials, DNS addresses or configurable guard flags.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PreparationConfig {
    version: u16,
    purpose: String,
    collector_public_key: Option<[u8; 32]>,
    aggregate_issuer: String,
    as_policy_id: String,
    as_data_sha384: Option<String>,
    kbs_policy_id: String,
    kbs_policy_sha384: String,
    delivery_audience: String,
    delivery_issuer: String,
    project_id: String,
    client_email: String,
    kms_key_version: String,
    kbs_addresses: Vec<SocketAddr>,
    registry_origin: String,
    registry_repository: String,
    registry_addresses: Vec<SocketAddr>,
    registry_tls_roots_path: String,
    signature_artifact_sha256: String,
    erofs_builder_path: String,
}
impl PreparationConfig {
    fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > CONTROL_BYTES {
            return Err(Rejected);
        }
        let c: Self = checked(serde_json::from_slice(bytes))?;
        if c.version != 1
            || c.purpose != "qlad.execution-proof.gcp-preparation-config.v1"
            || c.collector_public_key == Some([0; 32])
            || !(1..=8).contains(&c.kbs_addresses.len())
            || !(1..=8).contains(&c.registry_addresses.len())
            || !hash_syntax(&c.kbs_policy_sha384, 48)
            || !hash_syntax(&c.signature_artifact_sha256, 32)
            || c.as_data_sha384
                .as_ref()
                .is_some_and(|h| !hash_syntax(h, 48))
        {
            return Err(Rejected);
        }
        for s in [
            &c.aggregate_issuer,
            &c.as_policy_id,
            &c.kbs_policy_id,
            &c.delivery_audience,
            &c.delivery_issuer,
            &c.project_id,
            &c.client_email,
            &c.kms_key_version,
            &c.registry_origin,
            &c.registry_repository,
            &c.registry_tls_roots_path,
            &c.erofs_builder_path,
        ] {
            if s.is_empty()
                || s.len() > 1024
                || !s.is_ascii()
                || s.bytes().any(|b| b.is_ascii_control())
            {
                return Err(Rejected);
            }
        }
        Ok(c)
    }
}

/// No Debug/Serialize implementation; deserialization moves the allocated secret
/// string directly into its zeroizing owner. The raw frame is zeroized too.
struct ManagementKey(Zeroizing<Vec<u8>>);
impl<'de> Deserialize<'de> for ManagementKey {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        let secret = Zeroizing::new(s.into_bytes());
        if secret.is_empty() || secret.len() > 16 << 10 {
            return Err(serde::de::Error::custom("management key rejected"));
        }
        Ok(Self(secret))
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request<T> {
    version: u16,
    purpose: String,
    request: T,
}
impl<T: DeserializeOwned> Request<T> {
    fn decode(bytes: &[u8]) -> Result<T> {
        if bytes.is_empty() || bytes.len() > INPUT_BYTES {
            return Err(Rejected);
        }
        let r: Self = checked(serde_json::from_slice(bytes))?;
        if r.version != 1 || r.purpose != REQUEST_PURPOSE {
            return Err(Rejected);
        }
        Ok(r.request)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BootRequest {
    signed_manifest: Vec<u8>,
    signed_references: Vec<u8>,
    signed_bootstrap_challenge: Vec<u8>,
    management_tls_private_key_pem: ManagementKey,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantRequest {
    signed_grant: Vec<u8>,
}
struct PostgrantReady {
    grant_input: GrantRequest,
    grant: VerifiedLaunchGrant,
    signed: Signed<LaunchGrant>,
    recorder: GcpLaunchRecorder,
    kbs: GcpHttpsTransport,
    aggregate: Vec<u8>,
    aggregate_expect: GcpAggregateExpectations,
    publication: serde_json::Value,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanRequest {
    signed_plan: Vec<u8>,
    effective_spec: Vec<u8>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdmissionRequest {
    signed_authorization: Vec<u8>,
}
#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum AdmissionControl {
    Receipt(AdmissionRequest),
    Recovery { request_status: bool },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StopRequest {
    stop: bool,
}

enum ManagementTransport {
    Deferred(ManagementKey),
    Sandbox(EarlySandbox),
}

/// Run the preparation role and return its fixed process exit status.
pub fn run_preparation_process() -> std::process::ExitCode {
    use std::process::ExitCode;

    match std::panic::catch_unwind(run) {
        Ok(Ok(())) => ExitCode::SUCCESS,
        #[cfg(feature = "azure-snp-production")]
        Ok(Err(ProductionRejected::WorkflowDeadline)) => {
            azure_diagnostic::emit("PREPARATION_WORKFLOW_DEADLINE", None);
            ExitCode::FAILURE
        }
        Ok(Err(_)) => {
            #[cfg(feature = "azure-snp-production")]
            azure_diagnostic::emit("PREPARATION_REJECTED", None);
            ExitCode::FAILURE
        }
        Err(_) => {
            #[cfg(feature = "azure-snp-production")]
            azure_diagnostic::emit("PREPARATION_PANICKED", None);
            ExitCode::FAILURE
        }
    }
}

/// This process owns the async runtime and all children through shutdown. The
/// launching thread also owns PDEATHSIG-sensitive role handles.
pub fn run() -> Result<()> {
    #[cfg(feature = "azure-snp-production")]
    azure_diagnostic::emit("PREPARATION_ENTERED", None);
    // SAFETY: these prctl options take integer flags and no pointer arguments.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        #[cfg(feature = "azure-snp-production")]
        azure_diagnostic::emit(
            "DUMPABLE_REJECTED",
            std::io::Error::last_os_error().raw_os_error(),
        );
        return Err(Rejected);
    }
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: limit is a live, initialized rlimit for this process only.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } != 0 {
        #[cfg(feature = "azure-snp-production")]
        azure_diagnostic::emit(
            "CORE_LIMIT_REJECTED",
            std::io::Error::last_os_error().raw_os_error(),
        );
        return Err(Rejected);
    }
    // Authenticate actual immutable self and full inventory before keys or I/O.
    #[cfg(not(feature = "azure-snp-production"))]
    let embedded = checked(gcp_startup::load_embedded(Role::Preparation))?;
    #[cfg(feature = "azure-snp-production")]
    let embedded = checked(gcp_startup::load_embedded_traced(
        Role::Preparation,
        azure_diagnostic::emit,
    ))?;
    #[cfg(feature = "azure-snp-production")]
    azure_diagnostic::emit("EMBEDDED_ROLE_AUTHENTICATED", None);
    let runtime = checked(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build(),
    )?;
    #[cfg(feature = "azure-snp-production")]
    azure_diagnostic::emit("WATCHDOG_CHECK", None);
    let watchdog = watchdog_deadline()?;
    let result = runtime.block_on(async {
        #[cfg(feature = "azure-snp-production")]
        if execution_proof_handoff::azure_snp_startup::configured(&embedded) {
            azure_diagnostic::emit("AZURE_CONTROL_SELECTED", None);
            return azure_snp::run(embedded, watchdog).await;
        }
        #[cfg(feature = "gcp-production-snp")]
        if embedded.config().snp_role_policy_sha384.is_some() {
            return snp::run(embedded, watchdog).await;
        }
        #[cfg(not(feature = "gcp-production-snp"))]
        if embedded
            .core()
            .leaves
            .iter()
            .any(|leaf| leaf.path == "/onb17/policy/gcp-snp-role.json")
        {
            return Err(Rejected);
        }
        run_owned(embedded, watchdog).await
    });
    // Running blocking workers retain their own permit. On process exit a
    // stalled worker must not restart an unbounded wait in Runtime::drop.
    runtime.shutdown_background();
    result
}

fn watchdog_deadline() -> Result<Instant> {
    let anchor = Instant::now();
    let mut clock = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock is writable for the duration of the call.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) } != 0 {
        return Err(Rejected);
    }
    let now = Duration::new(
        checked(clock.tv_sec.try_into())?,
        checked(clock.tv_nsec.try_into())?,
    );
    // Older PID 1 builds start their 900s watchdog after boot. Counting from
    // guest boot is a conservative fallback when they supply no timestamp.
    let deadline = match std::env::var("ONB17_WATCHDOG_DEADLINE") {
        Ok(raw) => Duration::from_secs(checked(raw.parse())?),
        Err(std::env::VarError::NotPresent) => Duration::from_secs(900),
        Err(_) => return Err(Rejected),
    };
    anchor
        .checked_add(deadline.saturating_sub(now))
        .ok_or(Rejected)
}

fn before_watchdog(watchdog: Instant, reserve: Duration) -> Instant {
    let now = Instant::now();
    now + watchdog
        .saturating_duration_since(now)
        .saturating_sub(reserve)
}

async fn run_owned(embedded: EmbeddedRole, watchdog: Instant) -> Result<()> {
    let config = PreparationConfig::decode(&checked(
        embedded.read_leaf(PREPARATION_CONFIG, CONTROL_BYTES),
    )?)?;
    let c = embedded.config();
    let mut control = ControlIo::stdio()?;
    let (factory, signature_policy) = publish_control_ready(
        &mut control,
        &config,
        checked(embedded.read_leaf(&config.registry_tls_roots_path, 64 << 10))?,
        &checked(embedded.read_leaf(&c.image_policy_path, CONTROL_BYTES))?,
        &c.image_policy_sha384,
    )
    .await?;
    let boot: BootRequest = control.request().await?;
    public_bytes(&boot.signed_bootstrap_challenge, CONTROL_BYTES)?;
    let (binding, _artifacts) =
        checked(embedded.authenticate_artifacts(&boot.signed_manifest, &boot.signed_references))?;
    let challenge: Signed<GcpBootstrapChallenge> =
        checked(serde_json::from_slice(&boot.signed_bootstrap_challenge))?;
    if challenge.statement.boot_binding != binding
        || challenge.statement.authority != c.authority
        || challenge.statement.tenant != c.tenant
        || challenge.statement.audience != c.grant_audience
    {
        return Err(Rejected);
    }
    let mut keys = checked(GcpLaunchKeys::generate(binding.clone()))?;
    let (bootstrap_binding, evidence) = {
        let capture = keys
            .collect_bootstrap(
                &boot.signed_bootstrap_challenge,
                &challenge.statement,
                &c.roots.authority_public_key,
            )
            .map_err(|error| collection_failure(LaunchStage::BootstrapCollect, error));
        let capture = diagnostic_outcome(&mut control, capture).await?;
        (capture.binding.clone(), capture.evidence.clone())
    };
    control
        .publish(
            "bootstrap",
            &serde_json::json!({
                "challenge_id":challenge.statement.challenge_id,
                "submission":{
                    "binding":bootstrap_binding,"evidence":evidence,
                    "recorder_public_key":keys.recorder_public_key(),
                    "possession_signature_hex":checked(keys.bootstrap_possession_signature())?,
                    "keywrap_public_key":checked(keys.keywrap_public_key())?
                }
            }),
        )
        .await?;
    let prepared: PostgrantResult<_> = async {
        use LaunchStage::*;
        let grant_input: GrantRequest = postgrant_checked(GrantVerify, control.request().await)?;
        postgrant_checked(
            GrantVerify,
            public_bytes(&grant_input.signed_grant, CONTROL_BYTES),
        )?;
        let grant_expect = postgrant_checked(GrantVerify, grant_expectations(c, &binding))?;
        let grant = postgrant_checked(
            GrantVerify,
            verify_launch_grant_historical(&grant_input.signed_grant, &grant_expect),
        )?;
        let signed: Signed<LaunchGrant> = postgrant_checked(
            GrantVerify,
            serde_json::from_slice(&grant_input.signed_grant),
        )?;
        let recorder_config =
            postgrant_checked(RecorderInit, recorder_config(c, &config, &binding))?;
        let mut recorder = postgrant_checked(
            RecorderInit,
            keys.into_recorder(grant_input.signed_grant.clone(), recorder_config),
        )?;
        let roots = postgrant_checked(
            HttpsInit,
            embedded.read_leaf(&c.kbs_tls_roots_path, MAX_KBS_TLS_ROOTS_BYTES),
        )?;
        let kbs = postgrant_client(
            HttpsInit,
            GcpHttpsTransport::with_trusted_roots(
                &c.kbs_https_origin,
                &roots,
                &config.kbs_addresses,
            ),
        )?;
        let begin_request = postgrant_checked(Begin, recorder.begin_request())?;
        let begin_response = postgrant_client(
            Begin,
            await_begin(
                &begin_request,
                Instant::now() + KBS_REQUEST_TIMEOUT,
                async |request| kbs.post_with_status(GcpLaunchRoute::Begin, request).await,
            )
            .await,
        )?;
        postgrant_checked(Begin, recorder.accept_begin_response(&begin_response))?;
        let (capture_request, capture_response) = await_capture(
            recorder.collect_capture_request(),
            Instant::now() + KBS_REQUEST_TIMEOUT,
            async |request| {
                let (status, body) = kbs
                    .post_with_status(GcpLaunchRoute::Capture, request)
                    .await?;
                Ok((recorder.capture_outcome(status, &body)?, body))
            },
        )
        .await?;
        let challenge_request =
            postgrant_checked(Challenge, recorder.resource_challenge_request())?;
        let challenge_response = postgrant_client(
            Challenge,
            kbs.post(GcpLaunchRoute::ResourceChallenge, &challenge_request)
                .await,
        )?;
        postgrant_checked(
            Challenge,
            recorder.accept_resource_challenge_response(&challenge_response),
        )?;
        let request = ResourcePolicyRequest {
            method: "GET".into(),
            plugin: "resource".into(),
            resource_path: c.resource_path.clone(),
            workflow_id: c.workflow_id.clone(),
            request_nonce: postgrant_checked(Decision, recorder.request_nonce().ok_or(Rejected))?
                .into(),
        };
        let decision_request =
            postgrant_checked(Decision, recorder.resource_decision_request(&request))?;
        let (decision_response, aggregate) = await_resource_decision(
            &decision_request,
            &binding,
            Instant::now() + KBS_REQUEST_TIMEOUT,
            async |request| {
                kbs.post_with_status(GcpLaunchRoute::ResourceDecision, request)
                    .await
            },
        )
        .await?;
        let aggregate_expect =
            postgrant_checked(Aggregate, recorder.pin_signed_aggregate(&aggregate))?;
        let publication = serde_json::json!({"signed_aggregate":aggregate,
            "begin_response_base64":STANDARD.encode(begin_response),
            "capture_request_base64":STANDARD.encode(capture_request),
            "capture_response_base64":STANDARD.encode(capture_response),
            "resource_challenge_response_base64":STANDARD.encode(challenge_response),
            "resource_decision_response_base64":STANDARD.encode(decision_response)});
        Ok(PostgrantReady {
            grant_input,
            grant,
            signed,
            recorder,
            kbs,
            aggregate,
            aggregate_expect,
            publication,
        })
    }
    .await;
    let PostgrantReady {
        grant_input,
        grant,
        signed,
        recorder,
        kbs,
        aggregate,
        aggregate_expect,
        publication,
    } = diagnostic_outcome(&mut control, prepared).await?;
    // A failed/cancelled policy publication is terminal. Never append a
    // diagnostic frame to a possibly partial primary publication.
    control.publish("policy", &publication).await?;
    drop(publication);
    let verify_aggregate = || {
        checked(verify_policy_aggregate(
            &aggregate,
            &grant,
            &aggregate_expect,
        ))
    };
    let (mut management, early_aggregate) = if embedded.sandbox_gateway_enabled() {
        let verified = verify_aggregate()?;
        let sandbox =
            EarlySandbox::start(&embedded, boot.management_tls_private_key_pem, &mut control)
                .await?;
        (ManagementTransport::Sandbox(sandbox), Some(verified))
    } else {
        (
            ManagementTransport::Deferred(boot.management_tls_private_key_pem),
            None,
        )
    };
    let plan_input: PlanRequest = match &mut management {
        ManagementTransport::Deferred(_) => control.request().await?,
        ManagementTransport::Sandbox(sandbox) => tokio::select! {
            request = control.request() => request?,
            reason = sandbox.ended_or_unexpected_event() => return diagnostic_outcome(&mut control, Err(reason)).await,
        },
    };
    public_bytes(&plan_input.signed_plan, CONTROL_BYTES)?;
    public_bytes(&plan_input.effective_spec, MAX_SPEC_BYTES)?;
    let verified_aggregate = match early_aggregate {
        Some(verified) => verified,
        None => verify_aggregate()?,
    };
    let plan = checked(verify_attempt_plan(
        &plan_input.signed_plan,
        &c.roots.authority_public_key,
        &grant,
        &verified_aggregate,
        &binding,
    ))?;
    if let ManagementTransport::Sandbox(sandbox) = &mut management {
        let image_ref = format!(
            "{}@sha256:{}",
            config.registry_repository,
            grant.binding().selected_manifest_sha256
        );
        let bound = sandbox
            .bind(
                &plan.container_id,
                &plan.effective_spec_sha384,
                image_ref,
                &plan_input.effective_spec,
            )
            .await;
        diagnostic_outcome(&mut control, bound).await?;
    }
    let capsule = GcpRoleCapsuleV1 {
        version: 1,
        purpose: CAPSULE_PURPOSE.into(),
        signed_manifest: boot.signed_manifest,
        signed_references: boot.signed_references,
        signed_grant: grant_input.signed_grant.clone(),
        signed_aggregate: aggregate.clone(),
        signed_plan: plan_input.signed_plan,
        effective_spec: plan_input.effective_spec.clone(),
    };
    let kata_leaf = embedded
        .core()
        .leaves
        .iter()
        .find(|l| l.path == c.kata_agent_path && l.kind == ProducerLeafKind::KataAgentBinary)
        .ok_or(Rejected)?;
    let executable = checked(PinnedRoleExecutable::new(
        checked(File::open(&c.kata_agent_path))?,
        raw48(&kata_leaf.sha384)?,
        kata_leaf.size_bytes,
    ))?;
    let command = checked(
        checked(RoleCommand::new(executable, Vec::new()))?
            .with_gcp_capsule(&checked(capsule.encode())?),
    )?;
    let startup = embedded.expected_startup();
    let mut staging = StagingDirectory::create()?;
    let result = async {
        let (channel, mut role) = launch_kata_role(
            command,
            startup.own_executable_sha384,
            256 << 20,
            startup.boot_config_sha384,
            Duration::from_secs(30),
        )
        .map_err(ProductionRejected::Startup)?;
        let attempt_result = async {
            let runtime_config = runtime_config(
                &embedded,
                &config,
                &binding,
                &signed.statement,
                RuntimeInputs {
                    signature_policy,
                    aggregate: aggregate_expect,
                    admission_policy_sha384: plan.admission_policy_sha384,
                    effective_spec: plan_input.effective_spec,
                    parent: staging.open()?,
                },
            )?;
            let mut owner = checked(factory.begin_gcp_custody_attempt(
                runtime_config,
                recorder,
                channel,
                CustodyProducerLimits {
                    backing_bytes: IMAGE_BYTES as u64,
                    provenance_bytes: 1 << 20,
                    admission_bytes: 1 << 20,
                },
            ))?;
            let result = tokio::time::timeout_at(
                before_watchdog(watchdog, WORKER_DRAIN + KATA_EXIT + ROLE_REAP_RESERVE),
                finish_attempt(
                    &mut owner,
                    &mut control,
                    &kbs,
                    &aggregate,
                    &grant_input.signed_grant,
                    &embedded,
                    management,
                    config
                        .collector_public_key
                        .as_ref()
                        .map(|key| (&grant, key)),
                ),
            )
            .await
            .unwrap_or(Err(ProductionRejected::WorkflowDeadline));
            // Retain the preparation actor/backing until publication ends, then drain it
            // before reaping Kata and releasing the staging parent. Errors take this path.
            let drain_deadline = (Instant::now() + WORKER_DRAIN)
                .min(before_watchdog(watchdog, KATA_EXIT + ROLE_REAP_RESERVE));
            let drained = owner
                .cancel_and_wait_until(drain_deadline)
                .await
                .map_err(ProductionRejected::Drain);
            with_cleanup(result, drained)
        }
        .await;
        let wait = before_watchdog(watchdog, ROLE_REAP_RESERVE)
            .saturating_duration_since(Instant::now())
            .min(KATA_EXIT);
        let child_exit = if wait.is_zero() {
            Err(StartupError::Deadline)
        } else {
            role.wait(wait)
        }
        .map_err(ProductionRejected::Startup);
        let result = with_cleanup(attempt_result, child_exit);
        after_child_cleanup(result, role.terminate_and_wait())
    }
    .await;
    with_cleanup(result, staging.remove())
}

fn with_cleanup(primary: Result<()>, cleanup: Result<()>) -> Result<()> {
    match (primary, cleanup) {
        (Err(primary), Err(cleanup)) => Err(ProductionRejected::Multiple {
            primary: Box::new(primary),
            cleanup: Box::new(cleanup),
        }),
        (result, Ok(())) | (Ok(()), result) => result,
    }
}

fn after_child_cleanup<T>(
    primary: Result<T>,
    reaped: std::result::Result<(), ChildCleanupError>,
) -> Result<T> {
    match reaped {
        Ok(()) => primary,
        Err(cleanup) => Err(ProductionRejected::ChildCleanup {
            primary: primary.err().map(Box::new),
            cleanup,
        }),
    }
}

async fn finish_attempt(
    owner: &mut CustodyRuntimeAttempt,
    control: &mut ControlIo,
    kbs: &GcpHttpsTransport,
    aggregate: &[u8],
    grant: &[u8],
    embedded: &EmbeddedRole,
    mut management: ManagementTransport,
    archive_policy: Option<(&VerifiedLaunchGrant, &[u8; 32])>,
) -> Result<()> {
    checked(owner.enroll_receiver().await)?;
    let request = checked(owner.gcp_admission_request(aggregate, GcpAdmissionOperation::Redeem))?;
    control.publish("admission_request",&serde_json::json!({"guest_nonce":owner.challenge_nonce(),"recorder_request_json":request})).await?;
    // The admission-request frame was sent completely. A failure before the
    // next frame can now report a fixed diagnostic while preserving cleanup.
    let mut filesystem_failure = None;
    let prepared: std::result::Result<_, ReadyDiagnostic> = async {
        let prepare = async {
            let input: AdmissionControl = control
                .request()
                .await
                .map_err(|_| ReadyDiagnostic::rejected(ReadyStage::AdmissionInput))?;
            let input_error = || ReadyDiagnostic::rejected(ReadyStage::AdmissionInput);
            let admission = match input {
                AdmissionControl::Receipt(receipt) => receipt,
                AdmissionControl::Recovery {
                    request_status: true,
                } => {
                    let status = owner
                        .gcp_admission_request(aggregate, GcpAdmissionOperation::Status)
                        .map_err(|_| input_error())?;
                    control.publish("admission_request", &serde_json::json!({
                        "guest_nonce": owner.challenge_nonce(), "recorder_request_json": status
                    })).await.map_err(|_| input_error())?;
                    control
                        .request::<AdmissionRequest>()
                        .await
                        .map_err(|_| input_error())?
                }
                AdmissionControl::Recovery {
                    request_status: false,
                } => return Err(input_error()),
            };
            public_bytes(&admission.signed_authorization, CONTROL_BYTES)
                .map_err(|_| ReadyDiagnostic::rejected(ReadyStage::AdmissionInput))?;
            let credential_response = owner
                .gcp_credential_response(
                    grant,
                    aggregate,
                    &admission.signed_authorization,
                    Instant::now() + KBS_REQUEST_TIMEOUT,
                    async |request| kbs.post_credential_delivery(request).await,
                )
                .await
                .map_err(|error| match error {
                    GcpCredentialError::Admission => ReadyDiagnostic {
                        stage: ReadyStage::AdmissionInput,
                        error_class: ReadyErrorClass::AdmissionRejected,
                    },
                    GcpCredentialError::Request => {
                        ReadyDiagnostic::rejected(ReadyStage::CredentialRequest)
                    }
                    GcpCredentialError::Http(error) => ReadyDiagnostic::credential_http(error),
                    GcpCredentialError::Deadline => {
                        ReadyDiagnostic::deadline(ReadyStage::CredentialHttp)
                    }
                })?;
            owner
                .prepare(RuntimeDelivery {
                    grant,
                    aggregate,
                    admission_receipt: &admission.signed_authorization,
                    credential_response: &credential_response,
                })
                .await
                .map_err(|error| {
                    if let CustodyProducerError::Preparation(RuntimeError::Filesystem(reason)) =
                        error
                    {
                        filesystem_failure = Some(reason);
                    }
                    ReadyDiagnostic::prepare(error)
                })?;
            let deadline = Instant::now() + PHASE_TIMEOUT;
            while owner.status() != CustodyProducerStatus::Finalized {
                if Instant::now() >= deadline {
                    return Err(ReadyDiagnostic::deadline(ReadyStage::CustodyProgress));
                }
                owner.advance().map_err(ReadyDiagnostic::custody_progress)?;
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            let mut channel = owner
                .take_completed_channel()
                .map_err(ReadyDiagnostic::custody_progress)?;
            let (ready, fd) = receive_publication(&mut channel, deadline)
                .await
                .map_err(|_| ReadyDiagnostic::rejected(ReadyStage::KataReady))?;
            if ready.kind != PublicationKind::Ready || fd.is_some() {
                return Err(ReadyDiagnostic::rejected(ReadyStage::KataReady));
            }
            Ok(channel)
        };
        let channel = match &mut management {
            ManagementTransport::Deferred(_) => prepare.await?,
            ManagementTransport::Sandbox(sandbox) => tokio::select! {
                ready = prepare => ready?,
                reason = sandbox.ended_or_unexpected_event() => return Err(reason),
            },
        };
        match management {
            ManagementTransport::Deferred(key) => {
                let relay = gcp_startup::launch_management_relay(embedded, &key.0)
                    .map_err(|_| ReadyDiagnostic::rejected(ReadyStage::ManagementRelay))?;
                Ok((channel, Some(relay), None))
            }
            ManagementTransport::Sandbox(mut sandbox) => {
                sandbox.attach().await?;
                Ok((channel, None, Some(sandbox)))
            }
        }
    }
    .await;
    let (mut channel, _relay, mut sandbox) =
        diagnostic_outcome(control, prepared)
            .await
            .map_err(|error| {
                filesystem_failure
                    .map(ProductionRejected::Filesystem)
                    .unwrap_or(error)
            })?;
    // A failed ready write may already have emitted bytes. Propagate it
    // directly and never append a diagnostic to that stream.
    control.publish("ready", &serde_json::json!({})).await?;
    let deadline = Instant::now() + PHASE_TIMEOUT;
    let execution = receive_publication(&mut channel, deadline);
    let (publication, fd) = match &mut sandbox {
        Some(sandbox) => {
            diagnostic_outcome(control, sandbox.guard_relay(execution).await).await??
        }
        None => execution.await?,
    };
    let mut expected_ack = None;
    match publication.kind {
        PublicationKind::Export => {
            let file: File = fd.ok_or(Rejected)?.into();
            let bytes = checked(publication.read_export(&file))?;
            if let Some((verified_grant, key)) = archive_policy {
                expected_ack = Some(archive_ack::Expected::for_grant(
                    verified_grant,
                    key,
                    &bytes,
                )?);
            }
            control
                .publish(
                    "export",
                    &serde_json::json!({"export_json_base64":STANDARD.encode(bytes)}),
                )
                .await?;
        }
        PublicationKind::ReportCleanup(code) if fd.is_none() => {
            control
                .publish(
                    "unproven",
                    &serde_json::json!({"report_cleanup": code.class()}),
                )
                .await?
        }
        PublicationKind::Unproven if fd.is_none() => {
            control.publish("unproven", &serde_json::json!({})).await?
        }
        _ => return Err(Rejected),
    }
    if let Some(expected) = expected_ack {
        await_archive_stop(control, &expected).await?;
    } else if !control.request::<StopRequest>().await?.stop {
        return Err(Rejected);
    }
    let (sandbox_stopped, stop_deadline) = match sandbox {
        Some(sandbox) => (
            sandbox.finish_after_archive_ack().await,
            Instant::now() + FRAME_TIMEOUT,
        ),
        None => (Ok(()), Instant::now() + FRAME_TIMEOUT),
    };
    let wire = checked(checked(Publication::control(PublicationKind::Stop))?.encode())?;
    send_packet(&mut channel, stop_deadline, &wire, None)
        .await
        .and(sandbox_stopped)
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum ArchiveControl {
    Status {
        request_archive_status: bool,
    },
    Qualification {
        qualification_export_receipt: archive_ack::QualificationReceipt,
    },
    Deliver {
        archive_receipt: archive_ack::Receipt,
    },
    Stop {
        stop: bool,
    },
}

async fn await_archive_stop(
    control: &mut ControlIo,
    expected: &archive_ack::Expected<'_>,
) -> Result<()> {
    await_archive_stop_guarded(&mut SandboxControl::new(control, None), expected).await
}

async fn await_archive_stop_guarded(
    control: &mut SandboxControl<'_>,
    expected: &archive_ack::Expected<'_>,
) -> Result<()> {
    let mut archived_pack: Option<String> = None;
    let mut qualification_archived = false;
    loop {
        match control.request::<ArchiveControl>().await? {
            ArchiveControl::Status {
                request_archive_status: true,
            } if !qualification_archived => {}
            ArchiveControl::Qualification {
                qualification_export_receipt,
            } => {
                let export = expected.verify_qualification(&qualification_export_receipt)?;
                control
                    .publish(
                        "qualification-export-archived",
                        &serde_json::json!({
                            "attempt_id": expected.attempt, "export_sha384": export
                        }),
                    )
                    .await?;
                // A lost confirmation permits replay of the same signed receipt.
                qualification_archived = true;
                continue;
            }
            ArchiveControl::Deliver { archive_receipt } => {
                let pack = expected.verify(&archive_receipt)?;
                if archived_pack.as_deref().is_some_and(|first| first != pack) {
                    return Err(Rejected);
                }
                archived_pack = Some(pack.to_owned());
            }
            ArchiveControl::Stop { stop: true }
                if archived_pack.is_some() || qualification_archived =>
            {
                return Ok(())
            }
            _ => return Err(Rejected),
        }
        if let Some(pack) = &archived_pack {
            control
                .publish(
                    "archive-acknowledged",
                    &serde_json::json!({
                        "attempt_id": expected.attempt, "pack_sha384": pack
                    }),
                )
                .await?;
        } else {
            control
                .publish(
                    "archive-pending",
                    &serde_json::json!({"attempt_id": expected.attempt}),
                )
                .await?;
        }
    }
}

async fn send_packet(
    channel: &mut StartupBoundChannel,
    deadline: Instant,
    wire: &[u8],
    fd: Option<BorrowedFd<'_>>,
) -> Result<()> {
    loop {
        if Instant::now() >= deadline {
            return Err(Rejected);
        }
        if checked(channel.try_send(wire, fd))? == SendOutcome::Sent {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

async fn receive_publication(
    channel: &mut StartupBoundChannel,
    deadline: Instant,
) -> Result<(Publication, Option<OwnedFd>)> {
    let (wire, fd) = receive_packet(channel, deadline, FdExpectation::Optional).await?;
    Ok((checked(Publication::decode(&wire))?, fd))
}

async fn receive_packet(
    channel: &mut StartupBoundChannel,
    deadline: Instant,
    expectation: FdExpectation,
) -> Result<(Vec<u8>, Option<OwnedFd>)> {
    loop {
        if Instant::now() >= deadline {
            return Err(Rejected);
        }
        if let Some(packet) = checked(channel.try_receive(expectation))? {
            return Ok(packet.into_parts());
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

fn grant_expectations(c: &ClosedBootConfigV1, b: &GcpBootBindingV1) -> Result<GrantExpectations> {
    Ok(GrantExpectations {
        authority_public_key: c.roots.authority_public_key,
        audience: c.grant_audience.clone(),
        authority: c.authority.clone(),
        tenant: c.tenant.clone(),
        profile_sha384: checked(b.digest_sha384())?,
        launch_policy_sha384: c.launch_policy_sha384.clone(),
        image_policy_sha384: c.image_policy_sha384.clone(),
    })
}
fn recorder_config(
    c: &ClosedBootConfigV1,
    p: &PreparationConfig,
    b: &GcpBootBindingV1,
) -> Result<GcpRecorderConfig> {
    Ok(GcpRecorderConfig {
        grant: grant_expectations(c, b)?,
        expected_boot_binding: b.clone(),
        kbs_proof_public_key: c.roots.kbs_proof_public_key,
        aggregate_audience: c.aggregate_audience.clone(),
        aggregate_issuer: p.aggregate_issuer.clone(),
        as_policy_id: p.as_policy_id.clone(),
        as_policy_sha384: c.launch_policy_sha384.clone(),
        as_data_sha384: p.as_data_sha384.clone(),
        kbs_policy_id: p.kbs_policy_id.clone(),
        kbs_policy_sha384: p.kbs_policy_sha384.clone(),
        resource_path: c.resource_path.clone(),
        workflow_id: c.workflow_id.clone(),
        delivery_audience: p.delivery_audience.clone(),
        delivery_issuer: p.delivery_issuer.clone(),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DecisionResponse {
    version: u16,
    purpose: String,
    boot_binding_sha384: String,
    outcome: String,
    signed_aggregate_b64: Option<String>,
    historical: bool,
}
fn decode_aggregate_response(
    status: u16,
    bytes: &[u8],
    binding: &GcpBootBindingV1,
) -> Result<Option<Vec<u8>>> {
    let r: DecisionResponse = checked(serde_json::from_slice(bytes))?;
    checked(execution_proof_client::gcp::check_wire_domain(
        r.version,
        &r.purpose,
        &r.boot_binding_sha384,
        execution_proof_client::gcp::RESOURCE_DECISION_PURPOSE,
        &checked(binding.digest_sha384())?,
    ))?;
    let text = match (
        status,
        r.outcome.as_str(),
        r.historical,
        r.signed_aggregate_b64,
    ) {
        (202, "pending", false, None) => return Ok(None),
        (200, "current", false, Some(text)) | (200, "historical", true, Some(text)) => text,
        _ => return Err(Rejected),
    };
    if text.len() > CONTROL_BYTES * 2 {
        return Err(Rejected);
    }
    let bytes = checked(STANDARD.decode(&text))?;
    public_bytes(&bytes, CONTROL_BYTES)?;
    if STANDARD.encode(&bytes) != text {
        return Err(Rejected);
    }
    Ok(Some(bytes))
}

// The control channel has echo disabled. Publish readiness only after both
// network-free constructors accept the immutable image configuration.
async fn publish_control_ready(
    control: &mut ControlIo,
    p: &PreparationConfig,
    tls_ca_pem: Vec<u8>,
    policy_bytes: &[u8],
    policy_sha384: &str,
) -> Result<(RuntimeFactory, RequiredCosignPolicy)> {
    let registry = trusted_registry(TrustedRegistryConfig {
        origin: p.registry_origin.clone(),
        repository: p.registry_repository.clone(),
        addresses: p.registry_addresses.clone(),
        tls_ca_pem,
        bearer_token: None,
    })?;
    let signature_policy =
        required_cosign_policy(policy_bytes, policy_sha384, &p.registry_repository)?;
    let factory = checked(RuntimeFactory::new(registry, 1, PHASE_TIMEOUT))?;
    control
        .publish("control-ready", &serde_json::json!({}))
        .await?;
    Ok((factory, signature_policy))
}

fn trusted_registry(config: TrustedRegistryConfig) -> Result<TrustedRegistry> {
    checked(TrustedRegistry::new(
        config,
        RegistryIngressLimits {
            manifest_bytes: 1 << 20,
            blob_bytes: IMAGE_BYTES,
            signature_payload_bytes: 64 << 10,
            signature_bytes: 4096,
            connect_timeout: Duration::from_secs(5),
            read_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(30),
        },
    ))
}

fn required_cosign_policy(
    policy_bytes: &[u8],
    policy_sha384: &str,
    repository: &str,
) -> Result<RequiredCosignPolicy> {
    checked(RequiredCosignPolicy::new(
        policy_bytes,
        policy_sha384,
        repository,
        SignatureLimits {
            policy_bytes: CONTROL_BYTES,
            key_bytes: 4096,
            manifest_bytes: 1 << 20,
            payload_bytes: 64 << 10,
            signature_bytes: 4096,
            json_depth: 16,
        },
    ))
}

struct RuntimeInputs {
    signature_policy: RequiredCosignPolicy,
    aggregate: GcpAggregateExpectations,
    admission_policy_sha384: String,
    effective_spec: Vec<u8>,
    parent: File,
}
fn runtime_config(
    embedded: &EmbeddedRole,
    p: &PreparationConfig,
    b: &GcpBootBindingV1,
    grant: &LaunchGrant,
    inputs: RuntimeInputs,
) -> Result<ErofsRuntimeAttemptConfig<GcpGuestAdmissionConfig>> {
    let c = embedded.config();
    let RuntimeInputs {
        signature_policy,
        aggregate,
        admission_policy_sha384,
        effective_spec,
        parent,
    } = inputs;
    let builder = trusted_erofs_builder(embedded, &p.erofs_builder_path)?;
    let base = RuntimeAttemptConfig {
        admission: GcpGuestAdmissionConfig {
            grant: grant_expectations(c, b)?,
            expected_grant: grant.clone(),
            aggregate,
            audience: c.admission_receipt_audience.clone(),
            issuer: c.authority.clone(),
            admission_policy_sha384,
        },
        preparation: PreparationProfile {
            authority_public_key: c.roots.authority_public_key,
            kbs_proof_public_key: c.roots.kbs_proof_public_key,
            binding: grant.binding.clone(),
            grant_sha384: checked(grant.digest_sha384())?,
            validity: grant.validity,
            workflow_id: c.workflow_id.clone(),
            resource_path: c.resource_path.clone(),
            project_id: p.project_id.clone(),
            client_email: p.client_email.clone(),
            kms_key_version: p.kms_key_version.clone(),
        },
        metadata_limits: PreparationLimits {
            manifest_bytes: 1 << 20,
            config_bytes: 256 << 10,
            layer_count: 8,
            packets_per_layer: 1,
            packet_bytes: 64 << 10,
            public_options_bytes: 64 << 10,
            kms_ciphertext_bytes: 64 << 10,
            operations: 8,
        },
        content_limits: ImageContentLimits {
            layer: LayerContentLimits {
                ciphertext_bytes: IMAGE_BYTES,
                private_options_bytes: 64 << 10,
                public_options_bytes: 64 << 10,
                plaintext_bytes: IMAGE_BYTES,
                tar_bytes: IMAGE_BYTES,
                tar_entries: INODES,
                path_bytes: 4096,
                file_bytes: IMAGE_BYTES,
            },
            total_ciphertext_bytes: IMAGE_BYTES,
            total_tar_bytes: IMAGE_BYTES,
        },
        staging_parent: checked(PrivateStagingParent::new(parent))?,
        staging_limits: RootfsStagingLimits {
            layers: 8,
            total_tar_bytes: IMAGE_BYTES,
            applied_entries: INODES,
            inodes: INODES,
            write_bytes: IMAGE_BYTES,
            live_file_bytes: IMAGE_BYTES,
            path_bytes: GCP_PATH_BYTES,
            path_components: GCP_PATH_COMPONENTS,
        },
        signature_policy,
        signature_artifact_sha256: p.signature_artifact_sha256.clone(),
    };
    Ok(ErofsRuntimeAttemptConfig {
        checked: CheckedRuntimeAttemptConfig {
            base,
            effective_spec,
            spec_policy: EffectiveSpecPolicy {
                uid: gcp_startup::WORKLOAD_UID,
                gid: gcp_startup::WORKLOAD_GID,
                seccomp_syscalls: gcp_startup::WORKLOAD_SYSCALLS
                    .iter()
                    .map(|v| (*v).into())
                    .collect(),
            },
            spec_limits: GCP_SPEC_LIMITS,
            executable_limits: StaticElfLimits {
                file_bytes: IMAGE_BYTES,
                program_headers: 128,
                mapped_bytes: IMAGE_BYTES as u64,
                virtual_span_bytes: IMAGE_BYTES as u64,
            },
        },
        builder,
    })
}

fn trusted_erofs_builder(embedded: &EmbeddedRole, path: &str) -> Result<TrustedErofsBuilder> {
    let tool = embedded
        .core()
        .leaves
        .iter()
        .find(|l| l.path == path && l.kind == ProducerLeafKind::HelperBinary)
        .ok_or(Rejected)?;
    checked(TrustedErofsBuilder::new(
        checked(File::open(&tool.path))?,
        raw48(&tool.sha384)?,
        ErofsBuildLimits {
            input: BuilderInputLimits {
                tar_bytes: IMAGE_BYTES,
                inodes: INODES,
                live_file_bytes: IMAGE_BYTES,
            },
            output_bytes: IMAGE_BYTES,
            tool_bytes: 32 << 20,
            address_space_bytes: 512 << 20,
            cpu_seconds: 60,
            wall_time: Duration::from_secs(90),
        },
    ))
}

struct StagingDirectory {
    removed: bool,
}
impl StagingDirectory {
    fn create() -> Result<Self> {
        checked(DirBuilder::new().mode(0o700).create(STAGING_PARENT))?;
        Ok(Self { removed: false })
    }
    fn remove(&mut self) -> Result<()> {
        if !self.removed {
            std::fs::remove_dir(STAGING_PARENT).map_err(|_| ProductionRejected::StagingCleanup)?;
            self.removed = true;
        }
        Ok(())
    }
    fn open(&self) -> Result<File> {
        let f = checked(
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(STAGING_PARENT),
        )?;
        let m = checked(f.metadata())?;
        // SAFETY: statfs is a C output structure initialized by fstatfs below.
        let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: geteuid has no arguments; fstatfs writes to live fs for owned f.
        if !m.is_dir()
            || m.uid() != unsafe { libc::geteuid() }
            || m.mode() & 0o777 != 0o700
            || unsafe { libc::fstatfs(f.as_raw_fd(), &mut fs) } != 0
            || fs.f_type as u64 != 0x01021994
        {
            return Err(Rejected);
        }
        Ok(f)
    }
}
impl Drop for StagingDirectory {
    fn drop(&mut self) {
        let _ = self.remove();
    }
}

fn public_bytes(bytes: &[u8], max: usize) -> Result<()> {
    if bytes.is_empty() || bytes.len() > max {
        Err(Rejected)
    } else {
        Ok(())
    }
}
fn hash_syntax(s: &str, n: usize) -> bool {
    s.len() == n * 2
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && s.bytes().any(|b| b != b'0')
}
fn raw48(s: &str) -> Result<[u8; 48]> {
    if !hash_syntax(s, 48) {
        return Err(Rejected);
    }
    let mut b = [0; 48];
    for (i, v) in b.iter_mut().enumerate() {
        *v = checked(u8::from_str_radix(&s[i * 2..i * 2 + 2], 16))?;
    }
    Ok(b)
}

/// AsyncFd uses owned duplicated nonblocking stdio descriptors. There is no
/// Tokio stdin blocking thread to outlive cancellation or hold secret buffers.
enum ControlIo {
    Serial {
        input: AsyncFd<OwnedFd>,
        output: AsyncFd<OwnedFd>,
        _tty: TtyMode,
    },
    #[cfg(feature = "azure-snp-production")]
    Azure(Box<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>),
}
impl ControlIo {
    fn stdio() -> Result<Self> {
        // Disable echo before reading a TLS private key on the physical console.
        let tty = TtyMode::raw(0)?;
        Ok(Self::Serial {
            input: async_descriptor(0)?,
            output: async_descriptor(1)?,
            _tty: tty,
        })
    }
    async fn read_exact(&mut self, out: &mut [u8]) -> Result<()> {
        match self {
            Self::Serial { input, .. } => read_exact(input, out).await,
            #[cfg(feature = "azure-snp-production")]
            Self::Azure(stream) => {
                checked(tokio::io::AsyncReadExt::read_exact(stream, out).await)?;
                Ok(())
            }
        }
    }
    async fn write_all(&mut self, bytes: &[u8]) -> Result<()> {
        match self {
            Self::Serial { output, .. } => write_all(output, bytes).await,
            #[cfg(feature = "azure-snp-production")]
            Self::Azure(stream) => {
                checked(tokio::io::AsyncWriteExt::write_all(stream, bytes).await)?;
                checked(tokio::io::AsyncWriteExt::flush(stream).await)
            }
        }
    }
    async fn request<T: DeserializeOwned>(&mut self) -> Result<T> {
        let mut length = [0; 4];
        checked(timeout(FRAME_TIMEOUT, self.read_exact(&mut length)).await)??;
        let size = u32::from_be_bytes(length) as usize;
        if size == 0 || size > INPUT_BYTES {
            return Err(Rejected);
        }
        let mut bytes = Zeroizing::new(vec![0; size]);
        checked(timeout(FRAME_TIMEOUT, self.read_exact(&mut bytes)).await)??;
        Request::decode(&bytes)
    }
    async fn publish<T: Serialize>(&mut self, phase: &str, publication: &T) -> Result<()> {
        let bytes = checked(serde_json::to_vec(
            &serde_json::json!({"version":1,"purpose":RESPONSE_PURPOSE,"phase":phase,"publication":publication}),
        ))?;
        if bytes.is_empty() || bytes.len() > OUTPUT_BYTES {
            return Err(Rejected);
        }
        let frame = checked(public_serial::encode_public_json(&bytes))?;
        let budget = checked(public_serial::wire_budget(frame.wire.len()))?;
        checked(
            timeout(budget, async {
                self.write_all(&frame.header).await?;
                self.write_all(&frame.wire).await
            })
            .await,
        )??;
        Ok(())
    }
}
struct TtyMode {
    fd: i32,
    original: Option<libc::termios>,
}
impl TtyMode {
    fn raw(fd: i32) -> Result<Self> {
        // SAFETY: termios is a C output structure; tcgetattr initializes it.
        let mut original: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: fd is an inherited stdio descriptor and original is writable.
        if unsafe { libc::tcgetattr(fd, &mut original) } != 0 {
            return if io::Error::last_os_error().raw_os_error() == Some(libc::ENOTTY) {
                Ok(Self { fd, original: None })
            } else {
                Err(Rejected)
            };
        }
        let mut raw = original;
        // SAFETY: raw is an initialized termios owned by this function.
        unsafe { libc::cfmakeraw(&mut raw) };
        // SAFETY: raw remains live for the synchronous tty configuration call.
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw) } != 0 {
            return Err(Rejected);
        }
        Ok(Self {
            fd,
            original: Some(original),
        })
    }
}
impl Drop for TtyMode {
    fn drop(&mut self) {
        if let Some(original) = &self.original {
            // SAFETY: original remains initialized and live; errors are ignored
            // during teardown, with no subsequent input accepted by this owner.
            let _ = unsafe { libc::tcsetattr(self.fd, libc::TCSANOW, original) };
        }
    }
}
fn async_descriptor(fd: i32) -> Result<AsyncFd<OwnedFd>> {
    // SAFETY: fcntl duplicates the inherited descriptor without taking ownership.
    let raw = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 128) };
    if raw < 0 {
        return Err(Rejected);
    }
    // SAFETY: a successful F_DUPFD_CLOEXEC returns a new exclusively owned FD.
    let owned = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: these fcntl operations use integer flags on the owned descriptor.
    let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(Rejected);
    }
    checked(AsyncFd::new(owned))
}
async fn read_exact(fd: &AsyncFd<OwnedFd>, mut out: &mut [u8]) -> Result<()> {
    while !out.is_empty() {
        let mut ready = checked(fd.readable().await)?;
        match ready.try_io(|f| {
            // SAFETY: out is a writable live slice of exactly the supplied size;
            // read borrows the owned descriptor and cannot retain the pointer.
            let n = unsafe { libc::read(f.as_raw_fd(), out.as_mut_ptr().cast(), out.len()) };
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        }) {
            Ok(Ok(0)) => return Err(Rejected),
            Ok(Ok(n)) => out = &mut out[n..],
            Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {}
            Ok(Err(_)) => return Err(Rejected),
            Err(_) => {}
        }
    }
    Ok(())
}
async fn write_all(fd: &AsyncFd<OwnedFd>, mut bytes: &[u8]) -> Result<()> {
    while !bytes.is_empty() {
        let mut ready = checked(fd.writable().await)?;
        match ready.try_io(|f| {
            // SAFETY: bytes is a live immutable slice throughout this syscall;
            // write borrows the owned descriptor and cannot retain the pointer.
            let n = unsafe { libc::write(f.as_raw_fd(), bytes.as_ptr().cast(), bytes.len()) };
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        }) {
            Ok(Ok(0)) => return Err(Rejected),
            Ok(Ok(n)) => bytes = &bytes[n..],
            Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {}
            Ok(Err(_)) => return Err(Rejected),
            Err(_) => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn late_drain_keeps_kata_reserve_and_both_failure_reasons() {
        let now = Instant::now();
        let watchdog = now + KATA_EXIT + ROLE_REAP_RESERVE + Duration::from_millis(200);
        let drain = before_watchdog(watchdog, KATA_EXIT + ROLE_REAP_RESERVE);
        assert_eq!(
            watchdog.duration_since(drain),
            KATA_EXIT + ROLE_REAP_RESERVE
        );
        assert!(before_watchdog(now, KATA_EXIT) <= Instant::now());
        let reason = CustodyProducerError::Preparation(RuntimeError::Deadline);
        assert_eq!(
            with_cleanup(
                Err(ProductionRejected::WorkflowDeadline),
                Err(ProductionRejected::Drain(reason))
            ),
            Err(ProductionRejected::Multiple {
                primary: Box::new(ProductionRejected::WorkflowDeadline),
                cleanup: Box::new(ProductionRejected::Drain(reason))
            })
        );
    }

    #[tokio::test]
    async fn filesystem_failures_publish_only_primary_and_cleanup_classes() {
        use crate::launch_preparation::PreparationError;
        use image_rs::preparation::{
            erofs_builder::{BuilderProcessFailure, ErofsBuildError},
            rootfs_staging::{RootfsStagingError, StagingFailure},
        };
        for (reason, class) in [
            (
                PreparationError::StagingFailure(StagingFailure {
                    cause: RootfsStagingError::WriteFailed,
                    cleanup_failed: true,
                }),
                "staging_write_failed_cleanup_failed",
            ),
            (
                PreparationError::BuilderFailure(ErofsBuildError::Cleanup {
                    primary: Some(BuilderProcessFailure::ChildFailed),
                    reap_failed: false,
                    scratch_failed: true,
                }),
                "builder_child_failed_scratch_failed",
            ),
            (
                PreparationError::BuilderFailure(ErofsBuildError::Cleanup {
                    primary: Some(BuilderProcessFailure::Cancelled),
                    reap_failed: true,
                    scratch_failed: true,
                }),
                "builder_cancelled_reap_and_scratch_failed",
            ),
        ] {
            let diagnostic = ReadyDiagnostic::prepare(CustodyProducerError::Preparation(
                RuntimeError::Filesystem(reason),
            ));
            assert_eq!(
                serde_json::to_value(diagnostic).unwrap(),
                serde_json::json!({"stage":"prepare", "error_class":class})
            );
            assert_one_unproven_frame(diagnostic).await;
        }
    }

    use serde_json::json;

    #[tokio::test]
    async fn begin_replays_the_signed_request_only_after_transport_loss() {
        let deadline = || Instant::now() + KBS_REQUEST_TIMEOUT;
        let wire = b"signed begin";
        let mut requests = Vec::new();
        let challenge = await_begin(wire, deadline(), async |request| {
            requests.push(request.to_vec());
            if requests.len() == 1 {
                Err(ClientError::Transport)
            } else {
                Ok((200, b"original challenge".to_vec()))
            }
        })
        .await
        .unwrap();
        assert_eq!(challenge, b"original challenge");
        assert_eq!(requests, [wire, wire]);

        for (status, expected_calls) in [(None, 2), (Some(403), 1), (Some(202), 1)] {
            let mut calls = 0;
            let result = await_begin(wire, deadline(), async |_| {
                calls += 1;
                status
                    .map(|status| (status, Vec::new()))
                    .ok_or(ClientError::Transport)
            })
            .await;
            assert_eq!(
                result,
                Err(if status.is_some() {
                    ClientError::HttpStatus
                } else {
                    ClientError::Transport
                })
            );
            assert_eq!(calls, expected_calls);
        }
        assert_eq!(
            await_begin(wire, Instant::now(), async |_| panic!(
                "expired Begin was posted"
            ))
            .await,
            Err(ClientError::Transport)
        );
    }

    #[tokio::test]
    async fn capture_retries_the_same_request_until_completion() {
        for terminal in [CaptureState::Captured, CaptureState::Historical] {
            let mut attempts = 0;
            let (wire, body) = await_capture(
                Ok(b"signed capture".to_vec()),
                Instant::now() + KBS_REQUEST_TIMEOUT,
                async |request| {
                    assert_eq!(request, b"signed capture");
                    attempts += 1;
                    match attempts {
                        1 => Ok((CaptureState::Pending, b"pending".to_vec())),
                        2 => Err(ClientError::Transport),
                        3 => Ok((terminal, b"complete".to_vec())),
                        _ => panic!("unexpected retry"),
                    }
                },
            )
            .await
            .unwrap();
            assert_eq!(wire, b"signed capture");
            assert_eq!(body, b"complete");
            assert_eq!(attempts, 3);
        }
    }

    #[tokio::test]
    async fn capture_stops_on_denial_or_deadline() {
        for error in [ClientError::HttpStatus, ClientError::BindingMismatch] {
            let mut calls = 0;
            let result = await_capture(
                Ok(b"capture".to_vec()),
                Instant::now() + KBS_REQUEST_TIMEOUT,
                async |_| {
                    calls += 1;
                    Err(error)
                },
            )
            .await;
            assert_eq!(result, postgrant_client(LaunchStage::Capture, Err(error)));
            assert_eq!(calls, 1);
        }
        let mut calls = 0;
        let result = await_capture(
            Ok(b"capture".to_vec()),
            Instant::now() + Duration::from_millis(20),
            async |_| {
                calls += 1;
                std::future::pending().await
            },
        )
        .await;
        assert_eq!(
            result,
            postgrant_client(LaunchStage::Capture, Err(ClientError::Transport))
        );
        assert_eq!(calls, 1);
    }

    fn config() -> serde_json::Value {
        json!({"version":1,"purpose":"qlad.execution-proof.gcp-preparation-config.v1",
            "aggregate_issuer":"kbs","as_policy_id":"launch_cpu","as_data_sha384":null,
            "kbs_policy_id":"resource","kbs_policy_sha384":"01".repeat(48),
            "delivery_audience":"delivery","delivery_issuer":"kbs-delivery",
            "project_id":"project","client_email":"issuer@project.iam.gserviceaccount.com",
            "kms_key_version":"projects/project/locations/global/keyRings/ring/cryptoKeys/key/cryptoKeyVersions/1",
            "kbs_addresses":["192.0.2.1:443"],"registry_origin":"https://registry.example",
            "registry_repository":"registry.example/team/app","registry_addresses":["192.0.2.2:443"],
            "registry_tls_roots_path":"/onb17/roots/registry.pem",
            "signature_artifact_sha256":"02".repeat(32),"erofs_builder_path":"/onb17/bin/mkfs.erofs"})
    }
    const TEST_CA: &[u8] = include_bytes!("../../../ocicrypt-rs/data/certificate.pem");
    const TEST_KEY: &[u8] =
        include_bytes!("../../../image-rs/test_data/signature/cosign/cosign1.pub");

    fn image_policy(repository: &str) -> serde_json::Value {
        json!({
            "default": [{"type":"reject"}],
            "transports": {"docker": {(repository): [{
                "type": "sigstoreSigned", "keyData": STANDARD.encode(TEST_KEY),
                "signedIdentity": {"type":"exactRepository", "dockerRepository": repository}
            }]}}
        })
    }

    fn policy_digest(policy: &[u8]) -> String {
        use sha2::{Digest, Sha384};
        Sha384::digest(policy)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    async fn image_startup(
        config: &PreparationConfig,
        roots: &[u8],
        policy: &[u8],
        digest: &str,
    ) -> (Result<(RuntimeFactory, RequiredCosignPolicy)>, Vec<u8>) {
        use std::io::Read;
        let (input, _writer) = pipe();
        let (reader, output) = pipe();
        let mut control = ControlIo::Serial {
            input: AsyncFd::new(input).unwrap(),
            output: AsyncFd::new(output).unwrap(),
            _tty: TtyMode {
                fd: -1,
                original: None,
            },
        };
        let result =
            publish_control_ready(&mut control, config, roots.to_vec(), policy, digest).await;
        drop(control);
        let mut bytes = Vec::new();
        File::from(reader).read_to_end(&mut bytes).unwrap();
        (result, bytes)
    }

    #[tokio::test]
    async fn invalid_image_configuration_stops_before_control_ready() {
        for case in [
            "port",
            "ca",
            "ca_der",
            "policy",
            "digest",
            "repository",
            "key",
        ] {
            let mut config =
                PreparationConfig::decode(&serde_json::to_vec(&config()).unwrap()).unwrap();
            let mut policy = image_policy(&config.registry_repository);
            let mut roots = TEST_CA;
            match case {
                "port" => config.registry_addresses[0].set_port(8443),
                "ca" => roots = b"not a PEM certificate",
                "ca_der" => {
                    roots = b"-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n"
                }
                "policy" => policy["default"][0]["type"] = json!("insecureAcceptAnything"),
                "repository" => policy = image_policy("registry.example/other/image"),
                "key" => {
                    policy["transports"]["docker"][&config.registry_repository][0]["keyData"] =
                        json!(STANDARD.encode(b"invalid public key"))
                }
                "digest" => (),
                _ => unreachable!(),
            }
            let policy = serde_json::to_vec(&policy).unwrap();
            let digest = if case == "digest" {
                "01".repeat(48)
            } else {
                policy_digest(&policy)
            };
            let (result, bytes) = image_startup(&config, roots, &policy, &digest).await;
            assert!(result.is_err(), "{case}");
            assert!(bytes.is_empty(), "{case} published on the control channel");
        }
    }

    #[tokio::test]
    async fn valid_image_configuration_publishes_ready_without_contacting_registry() {
        let registry = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        registry.set_nonblocking(true).unwrap();
        let address = registry.local_addr().unwrap();
        let mut config =
            PreparationConfig::decode(&serde_json::to_vec(&config()).unwrap()).unwrap();
        let host = format!("registry.example:{}", address.port());
        config.registry_origin = format!("https://{host}");
        config.registry_repository = format!("{host}/team/app");
        config.registry_addresses = vec![address];
        let policy = serde_json::to_vec(&image_policy(&config.registry_repository)).unwrap();
        let digest = policy_digest(&policy);
        let (result, bytes) = image_startup(&config, TEST_CA, &policy, &digest).await;
        let (_factory, verifier) = result.unwrap();
        assert_eq!(verifier.policy_bytes(), policy);
        assert_eq!(verifier.repository(), config.registry_repository);
        let (header, body) = bytes.split_at(public_serial::HEADER_LEN);
        let raw = public_serial::decode_public_json(header.try_into().unwrap(), body).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&raw).unwrap(),
            json!({"version":1,"purpose":RESPONSE_PURPOSE,"phase":"control-ready","publication":{}})
        );
        assert_eq!(
            registry.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn embedded_preparation_config_has_no_root_or_guard_override() {
        let valid = config();
        assert!(PreparationConfig::decode(&serde_json::to_vec(&valid).unwrap()).is_ok());
        for (field, value) in [
            ("version", json!(2)),
            ("kbs_addresses", json!([])),
            ("signature_artifact_sha256", json!("00".repeat(32))),
            ("kbs_policy_sha384", json!("AA".repeat(48))),
            ("allow_sample", json!(true)),
            ("authority_public_key", json!([1, 2, 3])),
        ] {
            let mut invalid = valid.clone();
            invalid[field] = value;
            assert!(PreparationConfig::decode(&serde_json::to_vec(&invalid).unwrap()).is_err());
        }
        assert!(PreparationConfig::decode(&vec![b' '; CONTROL_BYTES + 1]).is_err());
    }
    #[test]
    fn control_phase_schema_is_strict_and_secrets_have_no_publication_type() {
        let frame = |request| {
            serde_json::to_vec(&json!({"version":1,"purpose":REQUEST_PURPOSE,"request":request}))
                .unwrap()
        };
        assert!(
            Request::<StopRequest>::decode(&frame(json!({"stop":true})))
                .unwrap()
                .stop
        );
        assert!(Request::<StopRequest>::decode(&frame(json!({"stop":true,"roots":[]}))).is_err());
        assert!(Request::<StopRequest>::decode(&frame(json!({"signed_grant":[]}))).is_err());
        let boot = json!({"signed_manifest":[1],"signed_references":[2],"signed_bootstrap_challenge":[3],
            "management_tls_private_key_pem":"test-management-secret"});
        assert_eq!(
            Request::<BootRequest>::decode(&frame(boot.clone()))
                .unwrap()
                .management_tls_private_key_pem
                .0
                .as_slice(),
            b"test-management-secret"
        );
        let mut oversized = boot;
        oversized["management_tls_private_key_pem"] = json!("x".repeat((16 << 10) + 1));
        assert!(Request::<BootRequest>::decode(&frame(oversized)).is_err());
        assert!(Request::<BootRequest>::decode(&vec![b' '; INPUT_BYTES + 1]).is_err());
    }
    #[test]
    fn resource_decision_requires_matching_status_domain_and_canonical_bytes() {
        let binding = GcpBootBindingV1::new([1; 48], [2; 48], [3; 48], [4; 48]).unwrap();
        let valid = json!({"version":2,"purpose":execution_proof_client::gcp::RESOURCE_DECISION_PURPOSE,
            "boot_binding_sha384":binding.digest_sha384().unwrap(),"outcome":"current","signed_aggregate_b64":STANDARD.encode(b"signed"),"historical":false});
        assert_eq!(
            decode_aggregate_response(200, &serde_json::to_vec(&valid).unwrap(), &binding).unwrap(),
            Some(b"signed".to_vec())
        );
        for (field, value) in [
            ("boot_binding_sha384", json!("aa".repeat(48))),
            ("version", json!(1)),
            ("outcome", json!("pending")),
            ("outcome", json!("historical")),
            ("historical", json!(true)),
            ("signed_aggregate_b64", json!("c2lnbmVk\n")),
            ("signed_aggregate_b64", json!("")),
        ] {
            let mut invalid = valid.clone();
            invalid[field] = value;
            assert!(decode_aggregate_response(
                200,
                &serde_json::to_vec(&invalid).unwrap(),
                &binding
            )
            .is_err());
        }
        let mut pending = valid.clone();
        pending["outcome"] = json!("pending");
        pending["signed_aggregate_b64"] = serde_json::Value::Null;
        let decode = |status, body: &serde_json::Value| {
            decode_aggregate_response(status, &serde_json::to_vec(body).unwrap(), &binding)
        };
        assert_eq!(decode(202, &pending).unwrap(), None);
        assert!(decode(200, &pending).is_err());
        assert!(decode(202, &valid).is_err());
        pending["historical"] = json!(true);
        assert!(decode(202, &pending).is_err());
        pending["historical"] = json!(false);
        pending["signed_aggregate_b64"] = valid["signed_aggregate_b64"].clone();
        assert!(decode(202, &pending).is_err());
    }

    #[tokio::test]
    async fn resource_decision_reuses_request_after_response_loss_and_pending() {
        let binding = GcpBootBindingV1::new([1; 48], [2; 48], [3; 48], [4; 48]).unwrap();
        let mut response = json!({"version":2,"purpose":execution_proof_client::gcp::RESOURCE_DECISION_PURPOSE,
            "boot_binding_sha384":binding.digest_sha384().unwrap(),"outcome":"pending","historical":false,"signed_aggregate_b64":null});
        let pending = serde_json::to_vec(&response).unwrap();
        response["outcome"] = json!("historical");
        response["historical"] = json!(true);
        response["signed_aggregate_b64"] = json!(STANDARD.encode(b"signed"));
        let historical = serde_json::to_vec(&response).unwrap();
        let mut replies = [
            Err(ClientError::Transport),
            Ok((202, pending)),
            Ok((200, historical.clone())),
        ]
        .into_iter();
        let (wire, aggregate) = await_resource_decision(
            b"signed request",
            &binding,
            Instant::now() + KBS_REQUEST_TIMEOUT,
            async |request| {
                assert_eq!(request, b"signed request");
                replies.next().expect("unexpected retry")
            },
        )
        .await
        .unwrap();
        assert_eq!(wire, historical);
        assert_eq!(aggregate, b"signed");
        assert!(replies.next().is_none());
    }

    #[tokio::test]
    async fn resource_decision_stops_on_denial_invalid_reply_or_pending_deadline() {
        use LaunchErrorClass::{HttpStatus, Rejected, Transport};
        use LaunchStage::{Aggregate, Decision};
        let binding = GcpBootBindingV1::new([1; 48], [2; 48], [3; 48], [4; 48]).unwrap();
        let pending = json!({"version":2, "purpose":execution_proof_client::gcp::RESOURCE_DECISION_PURPOSE,
            "boot_binding_sha384":binding.digest_sha384().unwrap(),"outcome":"pending","signed_aggregate_b64":null,"historical":false});
        for (reply, stage, error_class) in [
            (Err(ClientError::HttpStatus), Decision, HttpStatus),
            (Ok((200, b"{}".to_vec())), Aggregate, Rejected),
            (
                Ok((202, serde_json::to_vec(&pending).unwrap())),
                Decision,
                Transport,
            ),
        ] {
            let mut calls = 0;
            let result = await_resource_decision(
                b"request",
                &binding,
                Instant::now() + Duration::from_millis(50),
                async |_| {
                    calls += 1;
                    reply.clone()
                },
            )
            .await;
            assert_eq!(result.unwrap_err(), LaunchDiagnostic { stage, error_class });
            assert_eq!(calls, 1);
        }
    }

    pub(super) fn pipe() -> (OwnedFd, OwnedFd) {
        let mut fds = [-1; 2];
        // SAFETY: pipe2 writes exactly two new owned descriptors to this array.
        assert_eq!(
            unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) },
            0
        );
        // SAFETY: both descriptors were freshly created and are each owned once.
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }
    fn diagnostic_stages() -> [LaunchStage; 9] {
        use LaunchStage::*;
        [
            GrantVerify,
            RecorderInit,
            HttpsInit,
            Begin,
            Collect,
            Capture,
            Challenge,
            Decision,
            Aggregate,
        ]
    }
    #[test]
    fn postgrant_diagnostics_have_only_fixed_stage_and_error_class() {
        for stage in diagnostic_stages() {
            let diagnostic =
                postgrant_checked::<(), _>(stage, Err("untrusted-private-error-body")).unwrap_err();
            let encoded = serde_json::to_string(&diagnostic).unwrap();
            let value: serde_json::Value = serde_json::from_str(&encoded).unwrap();
            assert_eq!(value.as_object().unwrap().len(), 2);
            assert_eq!(value["error_class"], "rejected");
            assert!(!encoded.contains("untrusted"));
            assert!(!encoded.contains("private"));
            assert_eq!(
                postgrant_client::<()>(stage, Err(execution_proof_client::ClientError::Transport))
                    .unwrap_err()
                    .error_class,
                LaunchErrorClass::Transport
            );
            assert_eq!(
                postgrant_client::<()>(stage, Err(execution_proof_client::ClientError::HttpStatus))
                    .unwrap_err()
                    .error_class,
                LaunchErrorClass::HttpStatus
            );
            assert_eq!(
                postgrant_client::<()>(stage, Err(execution_proof_client::ClientError::Malformed))
                    .unwrap_err()
                    .error_class,
                LaunchErrorClass::Rejected
            );
        }
    }

    async fn read_short_frame(reader: &AsyncFd<OwnedFd>) -> serde_json::Value {
        let mut header = [0; public_serial::HEADER_LEN];
        read_exact(reader, &mut header).await.unwrap();
        let (size, _) = public_serial::lengths(&header).unwrap();
        assert!(size < 256);
        let mut body = vec![0; size];
        read_exact(reader, &mut body).await.unwrap();
        let raw = public_serial::decode_public_json(&header, &body).unwrap();
        serde_json::from_slice(&raw).unwrap()
    }

    #[tokio::test]
    async fn relay_exit_while_candidate_pending_publishes_cause_before_phase_timeout() {
        use std::process::{Command, Stdio};
        let mut relay = Command::new("cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let relay_input = relay.stdin.take().unwrap();
        let (input, _writer) = pipe();
        let (reader, output) = pipe();
        let mut control = ControlIo::Serial {
            input: AsyncFd::new(input).unwrap(),
            output: AsyncFd::new(output).unwrap(),
            _tty: TtyMode {
                fd: -1,
                original: None,
            },
        };
        let reader = AsyncFd::new(reader).unwrap();
        let guest = sandbox::wait_candidate(
            &mut control,
            || relay.try_wait().unwrap().is_none(),
            std::future::pending(),
        );
        let host = async {
            assert_eq!(read_short_frame(&reader).await["phase"], "sandbox-ready");
            drop(relay_input);
            assert_eq!(
                read_short_frame(&reader).await,
                json!({
                    "version": 1, "purpose": RESPONSE_PURPOSE, "phase":"unproven",
                    "publication": {"stage":"management_relay", "error_class":"rejected"}
                })
            );
        };
        let (result, ()) = timeout(Duration::from_secs(2), async { tokio::join!(guest, host) })
            .await
            .unwrap();
        assert!(result.is_err());
        assert!(relay.wait().unwrap().success());
    }

    async fn assert_one_unproven_frame(diagnostic: impl Serialize + Copy) {
        let (input, writer) = pipe();
        let (reader, output) = pipe();
        let mut io = ControlIo::Serial {
            input: AsyncFd::new(input).unwrap(),
            output: AsyncFd::new(output).unwrap(),
            _tty: TtyMode {
                fd: -1,
                original: None,
            },
        };
        let reader = AsyncFd::new(reader).unwrap();
        assert!(diagnostic_outcome::<()>(&mut io, Err(diagnostic))
            .await
            .is_err());
        drop(io);
        drop(writer);
        let value = read_short_frame(&reader).await;
        assert_eq!(
            value,
            json!({"version":1,"purpose":RESPONSE_PURPOSE,
            "phase":"unproven","publication":diagnostic})
        );
        let mut extra = [0];
        // EOF proves that no writer task/duplicate survived or appended a frame.
        assert!(read_exact(&reader, &mut extra).await.is_err());
    }

    #[tokio::test]
    async fn collection_errors_publish_only_the_stage_and_fixed_cause() {
        for (stage, name) in [
            (LaunchStage::BootstrapCollect, "bootstrap_collect"),
            (LaunchStage::Collect, "collect"),
        ] {
            for (error, class) in [
                (RecorderError::AttesterUnavailable, "attester_unavailable"),
                (RecorderError::BindingMismatch, "binding_mismatch"),
                (RecorderError::InvalidEvidence, "invalid_evidence"),
                (RecorderError::TooLarge, "too_large"),
                (RecorderError::ReportCleanup(kbs_protocol::gcp_launch_recorder::ReportCleanupError {
                    collection: None, errno: libc::EBUSY,
                }), "report_cleanup_failed"),
                (RecorderError::ReportCleanup(kbs_protocol::gcp_launch_recorder::ReportCleanupError {
                    collection: Some(kbs_protocol::gcp_launch_recorder::GcpExecutionQuoteError::InvalidBinding),
                    errno: libc::EBUSY,
                }), "binding_mismatch_report_cleanup_failed"),
                (RecorderError::NotReady, "rejected"),
            ] {
                let diagnostic = if stage == LaunchStage::Collect {
                    await_capture(
                        Err(error),
                        Instant::now() + KBS_REQUEST_TIMEOUT,
                        async |_| panic!("failed evidence collection sent a Capture request"),
                    )
                    .await
                    .unwrap_err()
                } else {
                    collection_failure(stage, error)
                };
                assert_eq!(
                    serde_json::to_value(diagnostic).unwrap(),
                    json!({"stage":name,"error_class":class})
                );
                assert_one_unproven_frame(diagnostic).await;
            }
        }
    }

    #[tokio::test]
    async fn each_postgrant_failure_emits_one_bounded_unproven_frame_then_rejects() {
        for stage in diagnostic_stages() {
            assert_one_unproven_frame(LaunchDiagnostic {
                stage,
                error_class: LaunchErrorClass::Rejected,
            })
            .await;
        }
    }

    #[tokio::test]
    async fn each_ready_diagnostic_uses_only_fixed_stage_and_class() {
        use execution_proof_client::ClientError;
        let cases = [
            (
                ReadyDiagnostic::rejected(ReadyStage::AdmissionInput),
                "admission_input",
                "rejected",
            ),
            (
                ReadyDiagnostic::rejected(ReadyStage::CredentialRequest),
                "credential_request",
                "rejected",
            ),
            (
                ReadyDiagnostic::credential_http(ClientError::Transport),
                "credential_http",
                "transport",
            ),
            (
                ReadyDiagnostic::credential_http(ClientError::HttpStatus),
                "credential_http",
                "http_status",
            ),
            (
                ReadyDiagnostic::credential_http(ClientError::Malformed),
                "credential_http",
                "rejected",
            ),
            (
                ReadyDiagnostic::prepare(CustodyProducerError::Preparation(
                    RuntimeError::AdmissionRejected,
                )),
                "prepare",
                "admission_rejected",
            ),
            (
                ReadyDiagnostic::prepare(CustodyProducerError::Preparation(
                    RuntimeError::CredentialRejected,
                )),
                "prepare",
                "credential_rejected",
            ),
            (
                ReadyDiagnostic::prepare(CustodyProducerError::Preparation(
                    RuntimeError::RegistryRejected,
                )),
                "prepare",
                "registry_rejected",
            ),
            (
                ReadyDiagnostic::prepare(CustodyProducerError::Preparation(
                    RuntimeError::PreparationRejected,
                )),
                "prepare",
                "preparation_rejected",
            ),
            (
                ReadyDiagnostic::prepare(CustodyProducerError::Preparation(RuntimeError::Deadline)),
                "prepare",
                "deadline",
            ),
            (
                ReadyDiagnostic::prepare(CustodyProducerError::Deadline),
                "prepare",
                "deadline",
            ),
            (
                ReadyDiagnostic::prepare(CustodyProducerError::Worker),
                "prepare",
                "rejected",
            ),
            (
                ReadyDiagnostic::custody_progress(CustodyProducerError::Deadline),
                "custody_progress",
                "deadline",
            ),
            (
                ReadyDiagnostic::custody_progress(CustodyProducerError::Conflict),
                "custody_progress",
                "rejected",
            ),
            (
                ReadyDiagnostic::rejected(ReadyStage::KataReady),
                "kata_ready",
                "rejected",
            ),
            (
                ReadyDiagnostic::rejected(ReadyStage::ManagementRelay),
                "management_relay",
                "rejected",
            ),
            (
                ReadyDiagnostic::rejected(ReadyStage::SandboxAttach),
                "sandbox_attach",
                "rejected",
            ),
            (
                ReadyDiagnostic::rejected(ReadyStage::SandboxLifetime),
                "sandbox_lifetime",
                "rejected",
            ),
        ];
        for (reason, class) in [
            (
                StagedExecutableError::InvalidLimits,
                "executable_invalid_limits",
            ),
            (StagedExecutableError::TooLarge, "executable_too_large"),
            (
                StagedExecutableError::MissingNode,
                "executable_missing_node",
            ),
            (
                StagedExecutableError::IdentityMismatch,
                "executable_identity_mismatch",
            ),
            (
                StagedExecutableError::WorkspaceMismatch,
                "executable_workspace_mismatch",
            ),
            (
                StagedExecutableError::PermissionDenied,
                "executable_permission_denied",
            ),
            (
                StagedExecutableError::ContentMismatch,
                "executable_content_mismatch",
            ),
            (
                StagedExecutableError::FileOperation,
                "executable_file_operation",
            ),
            (
                StagedExecutableError::ElfRejected,
                "executable_elf_rejected",
            ),
        ] {
            let diagnostic = ReadyDiagnostic::prepare(CustodyProducerError::Preparation(
                RuntimeError::ExecutableRejected(reason),
            ));
            assert_eq!(
                serde_json::to_value(diagnostic).unwrap(),
                json!({"stage":"prepare","error_class":class})
            );
            assert_one_unproven_frame(diagnostic).await;
        }
        for (diagnostic, stage, class) in cases {
            assert_eq!(
                serde_json::to_value(diagnostic).unwrap(),
                json!({"stage":stage,"error_class":class})
            );
            assert_one_unproven_frame(diagnostic).await;
        }
    }
    #[tokio::test]
    async fn cancelling_blocked_diagnostic_drops_the_only_writer_without_retry() {
        let (input, writer) = pipe();
        let (reader, output) = pipe();
        let output_fd = output.as_raw_fd();
        let mut io = ControlIo::Serial {
            input: AsyncFd::new(input).unwrap(),
            output: AsyncFd::new(output).unwrap(),
            _tty: TtyMode {
                fd: -1,
                original: None,
            },
        };
        let padding = [0x5au8; 4096];
        let mut padding_bytes = 0;
        loop {
            // SAFETY: the output FD and public padding are live; a full pipe
            // returns EAGAIN because this descriptor is nonblocking.
            let n = unsafe { libc::write(output_fd, padding.as_ptr().cast(), padding.len()) };
            if n < 0 {
                assert_eq!(io::Error::last_os_error().kind(), io::ErrorKind::WouldBlock);
                break;
            }
            padding_bytes += n as usize;
        }
        let failure = LaunchDiagnostic {
            stage: LaunchStage::Begin,
            error_class: LaunchErrorClass::Transport,
        };
        assert!(timeout(
            Duration::from_millis(10),
            diagnostic_outcome::<()>(&mut io, Err(failure))
        )
        .await
        .is_err());
        drop(io);
        drop(writer);
        let mut bytes = [0; 65536];
        let mut received = Vec::new();
        loop {
            // SAFETY: the read FD is owned and this output buffer is live.
            let n =
                unsafe { libc::read(reader.as_raw_fd(), bytes.as_mut_ptr().cast(), bytes.len()) };
            assert!(n >= 0);
            if n == 0 {
                break;
            }
            received.extend_from_slice(&bytes[..n as usize]);
        }
        assert!(received[..padding_bytes].iter().all(|byte| *byte == 0x5a));
        let frame = public_serial::encode_public_json(
            &serde_json::to_vec(&json!({"version":1,"purpose":RESPONSE_PURPOSE,
                "phase":"unproven","publication":failure}))
            .unwrap(),
        )
        .unwrap();
        let expected: Vec<_> = frame.header.into_iter().chain(frame.wire).collect();
        let partial = &received[padding_bytes..];
        assert!(partial.len() < expected.len());
        assert_eq!(partial, &expected[..partial.len()]);
    }
    #[test]
    fn console_control_disables_echo_and_canonical_processing_before_secret_input() {
        let (mut master, mut slave) = (-1, -1);
        // SAFETY: openpty initializes two fresh descriptors; optional name and
        // termios/winsize inputs are null, selecting kernel defaults.
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                )
            },
            0
        );
        // SAFETY: both successful openpty descriptors are exclusively owned.
        let (_master, slave) =
            unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
        // SAFETY: tcgetattr initializes this live C output structure.
        let mut before: libc::termios = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::tcgetattr(slave.as_raw_fd(), &mut before) },
            0
        );
        {
            let _raw = TtyMode::raw(slave.as_raw_fd()).unwrap();
            let mut actual = before;
            // SAFETY: actual is a live termios output for the owned pty slave.
            assert_eq!(
                unsafe { libc::tcgetattr(slave.as_raw_fd(), &mut actual) },
                0
            );
            assert_eq!(actual.c_lflag & (libc::ECHO | libc::ICANON | libc::ISIG), 0);
        }
        let mut restored = before;
        // SAFETY: restored is live and slave remains owned across this call.
        assert_eq!(
            unsafe { libc::tcgetattr(slave.as_raw_fd(), &mut restored) },
            0
        );
        assert_eq!(restored.c_lflag, before.c_lflag);
        assert_eq!(restored.c_iflag, before.c_iflag);
        assert_eq!(restored.c_oflag, before.c_oflag);
    }
    #[tokio::test]
    async fn actual_async_pipe_frames_bound_length_handle_eof_and_emit_only_public_json() {
        let (input, writer) = pipe();
        let (reader, output) = pipe();
        let mut io = ControlIo::Serial {
            input: AsyncFd::new(input).unwrap(),
            output: AsyncFd::new(output).unwrap(),
            _tty: TtyMode {
                fd: -1,
                original: None,
            },
        };
        let writer = AsyncFd::new(writer).unwrap();
        let reader = AsyncFd::new(reader).unwrap();
        let bytes = serde_json::to_vec(
            &json!({"version":1,"purpose":REQUEST_PURPOSE,"request":{"stop":true}}),
        )
        .unwrap();
        write_all(&writer, &(bytes.len() as u32).to_be_bytes())
            .await
            .unwrap();
        write_all(&writer, &bytes).await.unwrap();
        assert!(io.request::<StopRequest>().await.unwrap().stop);
        io.publish("ready", &json!({})).await.unwrap();
        let mut header = [0; public_serial::HEADER_LEN];
        read_exact(&reader, &mut header).await.unwrap();
        let (wire_len, _) = public_serial::lengths(&header).unwrap();
        let mut wire = vec![0; wire_len];
        read_exact(&reader, &mut wire).await.unwrap();
        let public = public_serial::decode_public_json(&header, &wire).unwrap();
        let result: serde_json::Value = serde_json::from_slice(&public).unwrap();
        assert_eq!(
            result,
            json!({"version":1,"purpose":RESPONSE_PURPOSE,"phase":"ready","publication":{}})
        );
        write_all(&writer, &((INPUT_BYTES + 1) as u32).to_be_bytes())
            .await
            .unwrap();
        assert!(io.request::<StopRequest>().await.is_err());
        drop(writer);
        assert!(io.request::<StopRequest>().await.is_err());
    }
    #[tokio::test]
    async fn cancelled_publication_drops_the_only_writer_without_retry() {
        let (input, writer) = pipe();
        let (reader, output) = pipe();
        let mut io = ControlIo::Serial {
            input: AsyncFd::new(input).unwrap(),
            output: AsyncFd::new(output).unwrap(),
            _tty: TtyMode {
                fd: -1,
                original: None,
            },
        };
        let mut state = 0x12345678u32;
        let data: Vec<u8> = (0..100000)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect();
        let value = json!({"public_test_bytes":data});
        assert!(
            timeout(Duration::from_millis(10), io.publish("export", &value))
                .await
                .is_err()
        );
        // Cancellation is fatal to this protocol owner; never reuse a partial
        // frame. Dropping it closes the sole output FD, with no spawned writer.
        drop(io);
        drop(writer);
        let mut count = 0;
        let mut bytes = [0; 65536];
        loop {
            // SAFETY: reader is owned and bytes is a live bounded output slice.
            let n =
                unsafe { libc::read(reader.as_raw_fd(), bytes.as_mut_ptr().cast(), bytes.len()) };
            assert!(n >= 0);
            if n == 0 {
                break;
            }
            count += n as usize;
        }
        assert!(count > 0 && count < 100000);
    }
}
