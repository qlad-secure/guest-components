// SPDX-License-Identifier: Apache-2.0

use super::{checked, hash_syntax, raw48, Rejected, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use execution_proof_contract::execution::ExecutionRecord;
use execution_proof_contract::VerifiedLaunchGrant;
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};

const DOMAIN: &[u8] = b"execution-proof.collector.receipt.v1\0";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Receipt {
    statement: Statement,
    signature: String,
}

// Declaration order is the sorted ASCII key order of collector receipt v1.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Statement {
    attempt_id: String,
    challenge_sha384: String,
    event_id: String,
    pack_sha384: String,
    purpose: String,
    record_sha384: String,
    trust_sha384: String,
    verdict_sha384: String,
    version: u16,
}

#[derive(Deserialize)]
struct Export<'a> {
    record_b64: &'a str,
}

pub(super) struct Expected<'a> {
    pub(super) attempt: &'a str,
    event: String,
    record: [u8; 48],
    public_key: &'a [u8; 32],
    qualification_export: Option<(&'a str, [u8; 48])>,
    snp_pack: Option<[u8; 48]>,
}

impl<'a> Expected<'a> {
    pub(super) fn from_export(
        attempt: &'a str,
        public_key: &'a [u8; 32],
        export: &[u8],
    ) -> Result<Self> {
        let export: Export = checked(serde_json::from_slice(export))?;
        let record = checked(ExecutionRecord::decode(&checked(
            STANDARD.decode(export.record_b64),
        )?))?;
        let digest = checked(record.sha384())?;
        Ok(Self {
            attempt,
            event: record.event_id,
            record: digest,
            public_key,
            qualification_export: None,
            snp_pack: None,
        })
    }

    #[cfg(feature = "gcp-production-snp")]
    pub(super) fn for_snp(
        attempt: &'a str,
        key: &'a [u8; 32],
        record: &ExecutionRecord,
        pack: &[u8],
    ) -> Result<Self> {
        Ok(Self {
            attempt,
            event: record.event_id.clone(),
            record: checked(record.sha384())?,
            public_key: key,
            qualification_export: None,
            snp_pack: Some(Sha384::digest(pack).into()),
        })
    }

    pub(super) fn for_grant(
        grant: &'a VerifiedLaunchGrant,
        key: &'a [u8; 32],
        export: &[u8],
    ) -> Result<Self> {
        let binding = grant.binding();
        let mut expected = Self::from_export(&binding.attempt_id, key, export)?;
        // The normal Authority mints grant- IDs. Only the experimental issuer
        // mints qexp- IDs in these three authenticated fields.
        if grant
            .grant_id()
            .strip_prefix("qexp-")
            .is_some_and(|id| hash_syntax(id, 32))
            && binding.workload_id.starts_with("qexp-")
            && binding.attempt_id.starts_with("qexp-")
        {
            expected.qualification_export = Some((grant.grant_id(), Sha384::digest(export).into()));
        }
        Ok(expected)
    }

    pub(super) fn verify_qualification<'r>(
        &self,
        receipt: &'r QualificationReceipt,
    ) -> Result<&'r str> {
        let (grant_id, export) = self.qualification_export.ok_or(Rejected)?;
        let s = &receipt.statement;
        if s.version != 1
            || s.purpose != "execution-proof.qualification.export-archived"
            || s.grant_id != grant_id
            || s.attempt_id != self.attempt
            || raw48(&s.export_sha384)? != export
        {
            return Err(Rejected);
        }
        let mut message = b"execution-proof.qualification.export-archived.v1\0".to_vec();
        checked(serde_json::to_writer(&mut message, s))?;
        checked(
            UnparsedPublicKey::new(&ED25519, self.public_key)
                .verify(&message, &checked(STANDARD.decode(&receipt.signature))?),
        )?;
        Ok(&s.export_sha384)
    }
    pub(super) fn verify<'r>(&self, receipt: &'r Receipt) -> Result<&'r str> {
        let s = &receipt.statement;
        if self.qualification_export.is_some()
            || s.version != 1
            || s.purpose != "execution-proof.collector.receipt"
            || s.attempt_id != self.attempt
            || s.event_id != self.event
            || raw48(&s.record_sha384)? != self.record
            || self
                .snp_pack
                .is_some_and(|expected| raw48(&s.pack_sha384).ok() != Some(expected))
            || [
                &s.pack_sha384,
                &s.trust_sha384,
                &s.challenge_sha384,
                &s.verdict_sha384,
            ]
            .iter()
            .any(|h| !hash_syntax(h, 48))
        {
            return Err(Rejected);
        }
        let mut msg = DOMAIN.to_vec();
        checked(serde_json::to_writer(&mut msg, s))?;
        checked(
            UnparsedPublicKey::new(&ED25519, self.public_key)
                .verify(&msg, &checked(STANDARD.decode(&receipt.signature))?),
        )?;
        Ok(&s.pack_sha384)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct QualificationReceipt {
    statement: QualificationStatement,
    signature: String,
}

// Signing order is lexicographic ASCII, as in the collector.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct QualificationStatement {
    attempt_id: String,
    export_sha384: String,
    grant_id: String,
    purpose: String,
    version: u16,
}
