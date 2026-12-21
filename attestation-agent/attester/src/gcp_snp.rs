// SPDX-License-Identifier: Apache-2.0
//! Collect the signed wire material for the GCP Milan / Shielded profile.
use crate::tsm_report::{TsmReportData, TsmReportPath, TsmReportProvider};
use anyhow::{Context as _, Result, ensure};
use std::{fs::File, io::Read};
use tss_esapi::{
    Context, TctiNameConf,
    abstraction::nv,
    handles::NvIndexTpmHandle,
    interface_types::{
        algorithm::HashingAlgorithm,
        resource_handles::{Hierarchy, NvAuth},
        session_handles::AuthSession,
    },
    structures::{Data, PcrSelectionListBuilder, PcrSlot, Public, SignatureScheme},
    traits::{Marshall, UnMarshall},
};

const VCEK: [u8; 16] = [
    0x63, 0xda, 0x75, 0x8d, 0xe6, 0x64, 0x45, 0x64, 0xad, 0xc5, 0xf4, 0xb9, 0x3b, 0xe8, 0xac, 0xcd,
];
const LOG_LIMIT: usize = 1024 * 1024;
const CERT_LIMIT: usize = 16 * 1024;

pub struct SnpReport {
    pub report: [u8; 1184],
    pub vcek_der: Vec<u8>,
    pub event_log: Vec<u8>,
}
pub struct ShieldedQuote {
    pub ak_der: Vec<u8>,
    pub quote: Vec<u8>,
    pub signature: Vec<u8>,
}

fn vcek(table: &[u8]) -> Result<Vec<u8>> {
    // Entries are GUID, little-endian offset and length, followed by a zero entry.
    let mut cert = None;
    for (i, row) in table.chunks_exact(24).enumerate() {
        if row == [0; 24] {
            let (start, len) = cert.context("missing VCEK")?;
            ensure!(
                start >= (i + 1) * 24 && (1..=CERT_LIMIT).contains(&len),
                "invalid VCEK bounds"
            );
            return Ok(table
                .get(start..)
                .and_then(|rest| rest.get(..len))
                .context("truncated VCEK")?
                .to_vec());
        }
        if row[..16] == VCEK {
            ensure!(cert.is_none(), "duplicate VCEK");
            cert = Some((
                u32::from_le_bytes(row[16..20].try_into()?) as usize,
                u32::from_le_bytes(row[20..24].try_into()?) as usize,
            ));
        }
    }
    anyhow::bail!("unterminated SNP certificate table")
}

pub fn read_snp_report(data: [u8; 64]) -> Result<SnpReport> {
    let tsm = TsmReportPath::new(TsmReportProvider::Sev)?;
    let raw = tsm.attestation_report(TsmReportData::Sev(data.to_vec()))?;
    let report: [u8; 1184] = raw
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid SNP report size"))?;
    ensure!(report[0x50..0x90] == data, "unexpected SNP REPORT_DATA");
    let vcek_der = vcek(&tsm.supplemental_data()?)?;
    let mut event_log = Vec::new();
    File::open("/sys/kernel/security/tpm0/binary_bios_measurements")?
        .take((LOG_LIMIT + 1) as u64)
        .read_to_end(&mut event_log)?;
    ensure!(
        (1..=LOG_LIMIT).contains(&event_log.len()),
        "invalid measured boot log size"
    );
    Ok(SnpReport {
        report,
        vcek_der,
        event_log,
    })
}

pub fn shielded_quote(nonce: [u8; 32]) -> Result<ShieldedQuote> {
    // The RSA signing key template and its GCE certificate are provisioned in NV.
    let mut tpm = Context::new(TctiNameConf::Device(Default::default()))?;
    tpm.set_sessions((Some(AuthSession::Password), None, None));
    let template = nv::read_full(&mut tpm, NvAuth::Owner, NvIndexTpmHandle::new(0x01c10001)?)?;
    let ak_der = nv::read_full(&mut tpm, NvAuth::Owner, NvIndexTpmHandle::new(0x01c10000)?)?;
    ensure!(
        (1..=CERT_LIMIT).contains(&ak_der.len()),
        "invalid Shielded AK certificate size"
    );
    let ak = tpm.create_primary(
        Hierarchy::Endorsement,
        Public::unmarshall(&template)?,
        None,
        None,
        None,
        None,
    )?;
    let selection = PcrSelectionListBuilder::new()
        .with_selection(
            HashingAlgorithm::Sha256,
            &[
                PcrSlot::Slot0,
                PcrSlot::Slot4,
                PcrSlot::Slot7,
                PcrSlot::Slot9,
                PcrSlot::Slot12,
                PcrSlot::Slot13,
            ],
        )
        .build()?;
    let (quote, signature) = tpm.quote(
        ak.key_handle,
        Data::try_from(nonce.as_slice())?,
        SignatureScheme::Null,
        selection,
    )?;
    Ok(ShieldedQuote {
        ak_der,
        quote: quote.marshall()?,
        signature: signature.marshall()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_vcek_only_from_delimited_certificate_data() {
        let mut table = vec![0; 48];
        table[..16].copy_from_slice(&VCEK);
        table[16..20].copy_from_slice(&48u32.to_le_bytes());
        table[20..24].copy_from_slice(&3u32.to_le_bytes());
        table.extend_from_slice(b"abc");
        assert_eq!(vcek(&table).unwrap(), b"abc");
        assert!(vcek(&table[..50]).is_err());
        let entry = table[..24].to_vec();
        table[24..48].copy_from_slice(&entry);
        assert!(vcek(&table).is_err());
        table[24..48].fill(0);
        table[16..20].copy_from_slice(&24u32.to_le_bytes());
        assert!(vcek(&table).is_err());
    }
}
