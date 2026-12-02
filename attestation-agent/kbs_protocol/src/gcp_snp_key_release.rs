// SPDX-License-Identifier: Apache-2.0

//! Preparation owns the unwrap key before Kata can create the final task.
use crate::keypair::{TeeKeyAlgorithm, TeeKeyPair};
use anyhow::{anyhow, ensure, Result};
use attester::gcp_snp::{read_snp_report, shielded_quote};
use execution_proof_contract::{
    bootstrap::{verify_bootstrap_challenge, BootstrapChallenge, VerifiedTenantIntent},
    gcp_bootstrap::{GcpBootstrapBinding, GCP_BOOTSTRAP_BINDING_PURPOSE, GCP_BOOTSTRAP_VERSION},
    gcp_snp::{
        key_release::{
            KeyReleaseAuthorization, KeyReleaseDelivery, KeyReleaseProfile, KeyReleaseRequest,
            KeyReleaseResponse,
        },
        session::{BootstrapCapture, KeyReleaseEvidence, Trust},
        shielded_quote_nonce,
        wire::{fixed_hex, Evidence},
        ReportContext,
    },
    Signed,
};
use kbs_types::TeePubKey;
use ring::{
    digest::{digest, SHA384},
    rand::{SecureRandom, SystemRandom},
    signature::{Ed25519KeyPair, KeyPair},
};
use zeroize::Zeroizing;

/// Retained across retries. Neither the private unwrap key nor the clear
/// resource is part of the public preparation capture or custody evidence.
pub struct PreparationKey {
    recipient: ReleaseRecipient,
    capture: BootstrapCapture,
}

/// Attempt-local RSA key used by measured SNP preparation roles.
pub struct ReleaseRecipient {
    key: TeeKeyPair,
    public: TeePubKey,
    sha384: String,
}

impl ReleaseRecipient {
    pub fn generate() -> Result<Self> {
        let key = TeeKeyPair::new_with_algorithm(TeeKeyAlgorithm::RsaOaep256)?;
        let public = key.export_pubkey()?;
        let sha384 = hash(&serde_json_canonicalizer::to_vec(&public)?);
        Ok(Self {
            key,
            public,
            sha384,
        })
    }

    pub fn sha384(&self) -> &str {
        &self.sha384
    }

    /// The caller first authenticates the authorization against its live attempt.
    pub fn request(
        &self,
        authorization: Signed<KeyReleaseAuthorization>,
    ) -> Result<AuthenticatedKeyRequest> {
        ensure!(
            self.sha384 == authorization.statement.keywrap_sha384,
            "SNP preparation recipient mismatch"
        );
        Ok(AuthenticatedKeyRequest(KeyReleaseRequest {
            authorization,
            recipient: self.public.clone(),
        }))
    }

    pub fn open(
        self,
        profile: KeyReleaseProfile,
        request: AuthenticatedKeyRequest,
        response: KeyReleaseResponse,
        now: u64,
    ) -> Result<(
        Zeroizing<Vec<u8>>,
        Signed<KeyReleaseAuthorization>,
        Signed<KeyReleaseDelivery>,
    )> {
        let auth = &request.0.authorization.statement;
        auth.validity.check_at(now)?;
        ensure!(
            self.sha384 == auth.keywrap_sha384,
            "SNP preparation recipient mismatch"
        );
        response.verify_for(profile, auth, &auth.policy.kbs_proof_public_key)?;
        let jwe = serde_json::from_slice(&response.jwe)?;
        let plaintext = Zeroizing::new(self.key.decrypt_gcp_credential_response(jwe)?);
        ensure!(
            !plaintext.is_empty()
                && plaintext.len() <= execution_proof_contract::credential::MAX_CREDENTIAL_BYTES,
            "SNP released key has an invalid size"
        );
        Ok((plaintext, request.0.authorization, response.receipt))
    }
}

pub struct AuthenticatedKeyRequest(KeyReleaseRequest<TeePubKey>);

impl AuthenticatedKeyRequest {
    pub fn encode(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&self.0)?)
    }
}

impl PreparationKey {
    pub fn attest(
        trust: &Trust,
        intent: &VerifiedTenantIntent,
        signed_challenge: &Signed<BootstrapChallenge>,
        boot_id: String,
        ak_intermediate_der: Vec<u8>,
        now: u64,
    ) -> Result<Self> {
        let policy = trust
            .key_release
            .as_ref()
            .ok_or_else(|| anyhow!("SNP key release requires measured policy"))?;
        policy.check_intent(intent)?;
        let challenge = &signed_challenge.statement;
        verify_bootstrap_challenge(
            &serde_json::to_vec(signed_challenge)?,
            &trust.authority_public_key,
            challenge,
            now,
        )?;
        ensure!(
            challenge.intent_sha384 == intent.digest_sha384()
                && challenge.producer_profile_sha384 == trust.digest()?
                && (1..=16384).contains(&ak_intermediate_der.len()),
            "SNP preparation challenge mismatch"
        );
        let recipient = ReleaseRecipient::generate()?;
        let keywrap_key_sha384 = recipient.sha384().to_owned();
        let rng = SystemRandom::new();
        let pair = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| anyhow!("SNP preparation signing key generation failed"))?;
        let signer = Ed25519KeyPair::from_pkcs8(pair.as_ref())
            .map_err(|_| anyhow!("SNP preparation signing key rejected"))?;
        let recorder_public_key: [u8; 32] = signer.public_key().as_ref().try_into()?;
        let mut boot_nonce = [0; 32];
        rng.fill(&mut boot_nonce)
            .map_err(|_| anyhow!("SNP preparation nonce generation failed"))?;
        let context = ReportContext {
            intent_sha384: fixed_hex(intent.digest_sha384())?,
            project_number: trust.platform.project_number,
            zone: &trust.platform.zone,
            instance_id: trust.platform.instance_id,
            nonce: policy.preparation_nonce(challenge, &keywrap_key_sha384)?,
        };
        let binding = GcpBootstrapBinding {
            version: GCP_BOOTSTRAP_VERSION,
            purpose: GCP_BOOTSTRAP_BINDING_PURPOSE.into(),
            challenge_sha384: challenge.digest_sha384()?,
            boot_binding_sha384: challenge.producer_profile_sha384.clone(),
            boot_id,
            boot_nonce_hex: hex(&boot_nonce),
            recorder_key_sha384: hash(&recorder_public_key),
            keywrap_key_sha384,
        };
        let report_data = context.bootstrap_report_data(&binding)?;
        let raw = read_snp_report(report_data)?;
        let quoted = shielded_quote(shielded_quote_nonce(
            &report_data,
            &raw.report,
            &raw.event_log,
        ))?;
        let mut capture = BootstrapCapture {
            binding,
            recorder_public_key,
            possession_signature: String::new(),
            evidence: Evidence {
                report: raw.report.to_vec(),
                vcek_der: raw.vcek_der,
                ak_der: quoted.ak_der,
                ak_intermediate_der,
                quote: quoted.quote,
                signature: quoted.signature,
                event_log: raw.event_log,
            },
        };
        capture.possession_signature = hex(signer.sign(&capture.possession_bytes()?).as_ref());
        Ok(Self { recipient, capture })
    }

    pub fn capture(&self) -> &BootstrapCapture {
        &self.capture
    }

    pub fn request(
        &self,
        authorization: Signed<KeyReleaseAuthorization>,
        trust: &Trust,
        intent: &VerifiedTenantIntent,
        challenge: &BootstrapChallenge,
        now: u64,
    ) -> Result<AuthenticatedKeyRequest> {
        let policy = trust
            .key_release
            .as_ref()
            .ok_or_else(|| anyhow!("SNP key release requires measured policy"))?;
        KeyReleaseAuthorization::verify(
            &authorization,
            &trust.authority_public_key,
            &trust.authority,
            &trust.tenant,
            policy,
            now,
        )?;
        let report_id = self
            .capture
            .evidence
            .report
            .get(0x140..0x160)
            .ok_or_else(|| anyhow!("SNP report identity missing"))?
            .try_into()?;
        let auth = &authorization.statement;
        auth.check_task_binding(intent, challenge, &self.capture, report_id)?;
        ensure!(
            self.capture.context(report_id)? == auth.preparation_context_sha384,
            "SNP preparation context mismatch"
        );
        self.recipient.request(authorization)
    }

    pub fn open(
        self,
        request: AuthenticatedKeyRequest,
        response: KeyReleaseResponse,
        now: u64,
    ) -> Result<(Zeroizing<Vec<u8>>, KeyReleaseEvidence)> {
        let (plaintext, authorization, delivery) =
            self.recipient
                .open(KeyReleaseProfile::Gcp, request, response, now)?;
        Ok((
            plaintext,
            KeyReleaseEvidence {
                preparation: self.capture,
                authorization,
                delivery,
            },
        ))
    }
}

fn hash(bytes: &[u8]) -> String {
    hex(digest(&SHA384, bytes).as_ref())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
