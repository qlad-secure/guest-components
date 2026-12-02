// SPDX-License-Identifier: Apache-2.0

use super::{now, ControlIo, EmbeddedRole, Instant, Launch, Result, RolePolicy};
use crate::{
    gcp_production::{
        checked, hash_syntax, required_cosign_policy, trusted_erofs_builder, trusted_registry,
        ProductionRejected, Rejected, StagingDirectory, CONTROL_BYTES, IMAGE_BYTES, INODES,
    },
    launch_preparation::snp_oci,
};
use execution_proof_client::{
    gcp::https::{GcpHttpsTransport, GcpLaunchRoute},
    ClientError,
};
use execution_proof_contract::{
    bootstrap::VerifiedTenantIntent,
    gcp_artifact::{
        MAX_KBS_TLS_ROOTS_BYTES, MAX_SNP_PREPARATION_CONFIG_BYTES, SNP_PREPARATION_CONFIG_PATH,
    },
    gcp_snp::key_release::{KeyReleaseAuthorization, KeyReleaseProfile, KeyReleaseResponse},
    Signed,
};
use execution_proof_handoff::gcp_snp_startup::measured_boot_id;
use image_rs::preparation::{
    erofs_builder::{TrustedErofsBuilder, VerifiedErofsBacking},
    launch_spec::{GCP_PATH_BYTES, GCP_PATH_COMPONENTS},
    layer_content::{CheckedLayerContent, LayerContentLimits},
    registry_ingress::TrustedRegistryConfig,
    rootfs_staging::{PrivateStagingParent, RootfsStaging, RootfsStagingLimits},
};
use kbs_protocol::gcp_snp_key_release::{AuthenticatedKeyRequest, PreparationKey};
use serde::Deserialize;
use std::{net::SocketAddr, time::Duration};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::gcp_production) struct Config {
    purpose: String,
    kbs_addresses: Vec<SocketAddr>,
    registry_origin: String,
    pub(in crate::gcp_production) registry_repository: String,
    registry_addresses: Vec<SocketAddr>,
    registry_tls_roots_path: String,
    signature_artifact_sha256: String,
    erofs_builder_path: String,
    #[serde(default)]
    pub(in crate::gcp_production) collector_public_key: Option<[u8; 32]>,
}

impl Config {
    pub(super) fn load(role: &EmbeddedRole) -> Result<Self> {
        Self::load_for(role, KeyReleaseProfile::Gcp)
    }

    pub(in crate::gcp_production) fn load_for(
        role: &EmbeddedRole,
        profile: KeyReleaseProfile,
    ) -> Result<Self> {
        let config: Self = checked(serde_json::from_slice(&checked(role.read_leaf(
            SNP_PREPARATION_CONFIG_PATH,
            MAX_SNP_PREPARATION_CONFIG_BYTES as usize,
        ))?))?;
        let roots = &role.config().roots;
        let purpose = match profile {
            KeyReleaseProfile::Gcp => "qlad.execution-proof.gcp-snp-preparation-config.v1",
            KeyReleaseProfile::Azure => "qlad.execution-proof.azure-snp-preparation-config.v1",
        };
        if config.purpose != purpose
            || !(1..=8).contains(&config.kbs_addresses.len())
            || !(1..=8).contains(&config.registry_addresses.len())
            || !hash_syntax(&config.signature_artifact_sha256, 32)
            || config.collector_public_key.is_some_and(|key| {
                key == [0; 32]
                    || key == roots.authority_public_key
                    || key == roots.kbs_proof_public_key
            })
        {
            return Err(Rejected);
        }
        Ok(config)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::gcp_production) struct Authorization {
    pub(in crate::gcp_production) authorization: Signed<KeyReleaseAuthorization>,
}

pub(super) async fn prepare(
    role: &EmbeddedRole,
    policy: &RolePolicy,
    config: &Config,
    launch: &mut Launch,
    intent: &VerifiedTenantIntent,
    control: &mut ControlIo,
    deadline: Instant,
) -> Result<VerifiedErofsBacking> {
    let preparation = Preparation::load(role, config)?;
    let session = &mut launch.session;
    let (trust, signed_intent, challenge, ak) = (
        session.trust.clone(),
        session.signed_intent.clone(),
        session.challenge.clone(),
        session.ak_intermediate_der.clone(),
    );
    let boot_id = checked(measured_boot_id())?;
    let issued_at = now()?;
    let recipient = checked(
        tokio::task::spawn_blocking(move || -> Result<_> {
            let guest_intent =
                checked(trust.intent(&checked(serde_json::to_vec(&signed_intent))?))?;
            checked(PreparationKey::attest(
                &trust,
                &guest_intent,
                &challenge,
                boot_id,
                ak,
                issued_at,
            ))
        })
        .await,
    )??;
    control
        .publish("snp-key-release", recipient.capture())
        .await?;
    let Authorization { authorization } = control.request().await?;
    let request = checked(recipient.request(
        authorization,
        &session.trust,
        intent,
        &session.challenge.statement,
        now()?,
    ))?;
    let response = preparation
        .request(
            GcpLaunchRoute::SnpKeyRelease,
            &request,
            &session.challenge.statement,
            deadline,
        )
        .await?;
    let (private_options, evidence) = checked(recipient.open(request, response, now()?))?;
    let backing = preparation
        .pull(policy, config, private_options, deadline)
        .await?;
    session
        .keywrap_sha384
        .clone_from(&evidence.authorization.statement.keywrap_sha384);
    session.key_release = Some(evidence);
    Ok(backing)
}

pub(in crate::gcp_production) struct Preparation {
    kbs: GcpHttpsTransport,
    image_policy: super::super::RequiredCosignPolicy,
    registry: image_rs::preparation::registry_ingress::TrustedRegistry,
    builder: TrustedErofsBuilder,
}

impl Preparation {
    pub(in crate::gcp_production) fn load(role: &EmbeddedRole, config: &Config) -> Result<Self> {
        let boot = role.config();
        let kbs = checked(GcpHttpsTransport::with_trusted_roots(
            &boot.kbs_https_origin,
            &checked(role.read_leaf(&boot.kbs_tls_roots_path, MAX_KBS_TLS_ROOTS_BYTES))?,
            &config.kbs_addresses,
        ))?;
        let image_policy = required_cosign_policy(
            &checked(role.read_leaf(&boot.image_policy_path, CONTROL_BYTES))?,
            &boot.image_policy_sha384,
            &config.registry_repository,
        )?;
        let registry = trusted_registry(TrustedRegistryConfig {
            origin: config.registry_origin.clone(),
            repository: config.registry_repository.clone(),
            addresses: config.registry_addresses.clone(),
            tls_ca_pem: checked(
                role.read_leaf(&config.registry_tls_roots_path, MAX_KBS_TLS_ROOTS_BYTES),
            )?,
            bearer_token: None,
        })?;
        let builder = trusted_erofs_builder(role, &config.erofs_builder_path)?;
        Ok(Self {
            kbs,
            image_policy,
            registry,
            builder,
        })
    }

    pub(in crate::gcp_production) async fn request(
        &self,
        route: GcpLaunchRoute,
        request: &AuthenticatedKeyRequest,
        challenge: &execution_proof_contract::bootstrap::BootstrapChallenge,
        deadline: Instant,
    ) -> Result<KeyReleaseResponse> {
        let wire = checked(request.encode())?;
        loop {
            match self.kbs.post(route, &wire).await {
                Ok(response) => return checked(serde_json::from_slice(&response)),
                Err(ClientError::Transport) if Instant::now() < deadline => {
                    challenge.validity.check_at(now()?).map_err(|_| Rejected)?;
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                Err(_) => return Err(Rejected),
            }
        }
    }

    pub(in crate::gcp_production) async fn pull(
        self,
        policy: &RolePolicy,
        config: &Config,
        private_options: zeroize::Zeroizing<Vec<u8>>,
        deadline: Instant,
    ) -> Result<VerifiedErofsBacking> {
        let Self {
            registry,
            image_policy,
            builder,
            ..
        } = self;
        let layer = checked(
            snp_oci::fetch_layer(
                registry,
                image_policy,
                &policy.manifest_sha256,
                &config.signature_artifact_sha256,
                private_options,
                LayerContentLimits {
                    ciphertext_bytes: IMAGE_BYTES,
                    private_options_bytes: 64 << 10,
                    public_options_bytes: 64 << 10,
                    plaintext_bytes: IMAGE_BYTES,
                    tar_bytes: IMAGE_BYTES,
                    tar_entries: INODES,
                    path_bytes: GCP_PATH_BYTES,
                    file_bytes: IMAGE_BYTES,
                },
            )
            .await,
        )?;
        let backing = checked(
            tokio::task::spawn_blocking(move || {
                let mut parent = StagingDirectory::create()?;
                let outcome = build_rootfs(
                    checked(PrivateStagingParent::new(parent.open()?))?,
                    layer,
                    &builder,
                    deadline,
                );
                parent
                    .remove()
                    .map_err(|_| ProductionRejected::StagingCleanup)?;
                outcome
            })
            .await,
        )??;
        Ok(backing)
    }
}

fn build_rootfs(
    parent: PrivateStagingParent,
    layer: CheckedLayerContent,
    builder: &TrustedErofsBuilder,
    deadline: Instant,
) -> Result<VerifiedErofsBacking> {
    let staging = checked(RootfsStaging::from_checked_layers(
        parent,
        vec![layer],
        RootfsStagingLimits {
            layers: 1,
            total_tar_bytes: IMAGE_BYTES,
            applied_entries: INODES,
            inodes: INODES,
            write_bytes: IMAGE_BYTES,
            live_file_bytes: IMAGE_BYTES,
            path_bytes: GCP_PATH_BYTES,
            path_components: GCP_PATH_COMPONENTS,
        },
    ))?;
    let outcome = checked(builder.build(&staging, &|| Instant::now() >= deadline));
    checked(staging.discard())?;
    outcome
}
