// SPDX-License-Identifier: Apache-2.0

use super::*;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{json, Value};
use std::collections::BTreeMap;

async fn send(io: &AsyncFd<OwnedFd>, request: Value) {
    let body =
        serde_json::to_vec(&json!({"version":1,"purpose":REQUEST_PURPOSE,"request":request}))
            .unwrap();
    write_all(io, &(body.len() as u32).to_be_bytes())
        .await
        .unwrap();
    write_all(io, &body).await.unwrap();
}

async fn phase(io: &AsyncFd<OwnedFd>) -> Value {
    let mut header = [0; public_serial::HEADER_LEN];
    read_exact(io, &mut header).await.unwrap();
    let (len, _) = public_serial::lengths(&header).unwrap();
    let mut wire = vec![0; len];
    read_exact(io, &mut wire).await.unwrap();
    serde_json::from_slice(&public_serial::decode_public_json(&header, &wire).unwrap()).unwrap()
}

async fn exercise(key: &[u8; 32], export: &[u8], receipt: &Value) {
    let statement = &receipt["statement"];
    let id = statement["attempt_id"].as_str().unwrap();
    let expected = archive_ack::Expected::from_export(id, key, export).unwrap();
    for field in [
        "signature",
        "attempt_id",
        "event_id",
        "record_sha384",
        "pack_sha384",
    ] {
        let mut changed = receipt.clone();
        if field == "signature" {
            changed[field] = json!(STANDARD.encode([0; 64]));
        } else {
            changed["statement"][field] = json!("1".repeat(96));
        }
        assert!(expected
            .verify(&serde_json::from_value(changed).unwrap())
            .is_err());
    }
    let wrong = archive_ack::Expected::from_export(id, &[0; 32], export).unwrap();
    assert!(wrong
        .verify(&serde_json::from_value(receipt.clone()).unwrap())
        .is_err());
    for early_stop in [true, false] {
        let (input, writer) = super::tests::pipe();
        let (reader, output) = super::tests::pipe();
        let mut control = ControlIo::Serial {
            input: AsyncFd::new(input).unwrap(),
            output: AsyncFd::new(output).unwrap(),
            _tty: TtyMode {
                fd: -1,
                original: None,
            },
        };
        let writer = AsyncFd::new(writer).unwrap();
        let reader = AsyncFd::new(reader).unwrap();
        let host = async {
            if !early_stop {
                for _ in 0..2 {
                    send(&writer, json!({"request_archive_status":true})).await;
                    let p = phase(&reader).await;
                    assert_eq!(p["phase"], "archive-pending");
                    assert_eq!(p["publication"], json!({"attempt_id":id}));
                }
                for _ in 0..2 {
                    send(&writer, json!({"archive_receipt":receipt})).await;
                    let p = phase(&reader).await;
                    assert_eq!(p["phase"], "archive-acknowledged");
                    assert_eq!(
                        p["publication"],
                        json!({"attempt_id":id,"pack_sha384":statement["pack_sha384"]})
                    );
                }
            }
            send(&writer, json!({"stop":true})).await;
        };
        let (result, ()) = timeout(Duration::from_secs(3), async {
            tokio::join!(await_archive_stop(&mut control, &expected), host)
        })
        .await
        .unwrap();
        assert_eq!(result.is_ok(), !early_stop);
    }
}

#[tokio::test]
async fn archive_receipt_gates_stop_on_the_guest_control_stream() {
    let hash = "ab".repeat(48);
    let mut record = json!({"version":1,"purpose":"qlad.execution-proof.exec-record.v1",
        "profile":"onb17.static-elf-exec-committed.v1","claim":"exec_committed","event_id":"aa".repeat(32),
        "mount_id":1,"task":{"container_id":"test","generation":1,"pid":42,"process_start_time_ticks":10}});
    for field in [
        "grant",
        "admission_context",
        "preparation_record",
        "startup_binding",
        "candidate_spec",
        "final_spec",
        "image",
        "executable",
    ] {
        record[format!("{field}_sha384")] = json!(hash);
    }
    let raw = serde_json::to_vec(&record).unwrap();
    let typed = execution_proof_contract::execution::ExecutionRecord::decode(&raw).unwrap();
    let digest = typed
        .sha384()
        .unwrap()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let statement = json!({"version":1,"purpose":"execution-proof.collector.receipt","attempt_id":"test",
        "event_id":record["event_id"],"record_sha384":digest,"pack_sha384":hash,"trust_sha384":hash,
        "challenge_sha384":hash,"verdict_sha384":hash});
    let sorted: BTreeMap<String, Value> = serde_json::from_value(statement.clone()).unwrap();
    let mut message = b"execution-proof.collector.receipt.v1\0".to_vec();
    serde_json::to_writer(&mut message, &sorted).unwrap();
    let signer = Ed25519KeyPair::from_seed_unchecked(&[1; 32]).unwrap();
    let receipt = json!({"statement":statement,"signature":STANDARD.encode(signer.sign(&message))});
    let export = serde_json::to_vec(&json!({"record_b64":STANDARD.encode(raw)})).unwrap();
    exercise(
        signer.public_key().as_ref().try_into().unwrap(),
        &export,
        &receipt,
    )
    .await;

    #[cfg(feature = "gcp-production-snp")]
    {
        use sha2::{Digest, Sha384};

        let key = signer.public_key().as_ref().try_into().unwrap();
        let pack = b"protected SNP pack bytes";
        let expected = archive_ack::Expected::for_snp("test", key, &typed, pack).unwrap();
        let mut s = receipt["statement"].clone();
        for (bytes, accepted) in [(pack.as_slice(), true), (b"foreign pack".as_slice(), false)] {
            let hash: String = Sha384::digest(bytes)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            s["pack_sha384"] = json!(hash);
            let sorted: BTreeMap<String, Value> = serde_json::from_value(s.clone()).unwrap();
            let mut message = b"execution-proof.collector.receipt.v1\0".to_vec();
            serde_json::to_writer(&mut message, &sorted).unwrap();
            let candidate =
                json!({"statement":s,"signature":STANDARD.encode(signer.sign(&message))});
            assert_eq!(
                expected
                    .verify(&serde_json::from_value(candidate).unwrap())
                    .is_ok(),
                accepted
            );
        }
    }
}

#[tokio::test]
#[ignore = "requires saved exports and independently pinned collector key"]
async fn archive_receipt_replays_collector_fixtures() {
    let path = std::env::var_os("GCP_ARCHIVE_RECEIPT_FIXTURES").expect("fixture path");
    let rows: Vec<Value> = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert!(!rows.is_empty());
    for row in &rows {
        let key: [u8; 32] = serde_json::from_value(row["public_key"].clone()).unwrap();
        let export = serde_json::to_vec(&json!({"record_b64":row["record_b64"]})).unwrap();
        let attempt = row["receipt"]["statement"]["attempt_id"].as_str().unwrap();
        let expected = archive_ack::Expected::from_export(attempt, &key, &export).unwrap();
        for other in &rows {
            let receipt = serde_json::from_value(other["receipt"].clone()).unwrap();
            assert_eq!(expected.verify(&receipt).is_ok(), other == row);
        }
        exercise(
            &key,
            &serde_json::to_vec(&json!({"record_b64":row["record_b64"]})).unwrap(),
            &row["receipt"],
        )
        .await;
    }
}

#[tokio::test]
#[ignore = "requires historical signed grants and an original protected export"]
async fn qualification_archive_is_bound_to_the_experimental_grant_and_original_bytes() {
    let directory =
        std::path::PathBuf::from(std::env::var_os("GCP_QUALIFICATION_ARCHIVE_FIXTURE").unwrap());
    let read = |name: &str| std::fs::read(directory.join(name)).unwrap();
    let authority: [u8; 32] = read("authority.pub").try_into().unwrap();
    let collector: [u8; 32] = read("collector.pub").try_into().unwrap();
    let export = read("export.json");
    let receipt = read("receipt.json");
    for (name, experimental) in [("experimental.json", true), ("normal.json", false)] {
        let bytes = read(name);
        let signed: Signed<LaunchGrant> = serde_json::from_slice(&bytes).unwrap();
        let b = signed.statement.binding;
        let grant = verify_launch_grant_historical(
            &bytes,
            &GrantExpectations {
                authority_public_key: authority,
                audience: signed.statement.audience,
                authority: b.authority,
                tenant: b.tenant,
                profile_sha384: b.profile_sha384,
                image_policy_sha384: b.image_policy_sha384,
                launch_policy_sha384: b.launch_policy_sha384,
            },
        )
        .unwrap();
        let ack = serde_json::from_slice(&receipt).unwrap();
        let expected = archive_ack::Expected::for_grant(&grant, &collector, &export).unwrap();
        assert_eq!(expected.verify_qualification(&ack).is_ok(), experimental);
        if experimental {
            let mut changed = export.clone();
            changed.push(b' ');
            let other = archive_ack::Expected::for_grant(&grant, &collector, &changed).unwrap();
            assert!(other.verify_qualification(&ack).is_err());
            let wrong = archive_ack::Expected::for_grant(&grant, &[0; 32], &export).unwrap();
            assert!(wrong.verify_qualification(&ack).is_err());
            let (input, writer) = super::tests::pipe();
            let (reader, output) = super::tests::pipe();
            let mut control = ControlIo::Serial {
                input: AsyncFd::new(input).unwrap(),
                output: AsyncFd::new(output).unwrap(),
                _tty: TtyMode {
                    fd: -1,
                    original: None,
                },
            };
            let writer = AsyncFd::new(writer).unwrap();
            let reader = AsyncFd::new(reader).unwrap();
            let host = async {
                for _ in 0..2 {
                    send(&writer,json!({"qualification_export_receipt":serde_json::from_slice::<Value>(&receipt).unwrap()})).await;
                    let reply = phase(&reader).await;
                    assert_eq!(reply["phase"], "qualification-export-archived");
                    assert_eq!(
                        reply["publication"]["attempt_id"],
                        grant.binding().attempt_id
                    );
                }
                send(&writer, json!({"stop":true})).await;
            };
            let (result, ()) = timeout(Duration::from_secs(3), async {
                tokio::join!(await_archive_stop(&mut control, &expected), host)
            })
            .await
            .unwrap();
            result.unwrap();
        }
    }
}
