//! GCP-v2 software authority/JWE through the actual bounded runtime actor.
//! TLS registry and image signatures are actual; KMS resolver and TDX evidence
//! are private fixtures. These tests cannot qualify a deployed producer.
use super::*;
use crate::gcp_launch_recorder::{
    GcpLaunchRecorder,
    test_support::{Fixture as GcpFixture, fixture_jwe as gcp_fixture_jwe},
};
use execution_proof_contract::{
    admission::gcp::policy_admission_context_gcp,
    gcp_policy_receipt::{
        VerifiedGcpPolicyAggregate, verify_policy_aggregate as verify_gcp_aggregate,
    },
};

struct GcpReceiptSigner {
    authority: Ed25519KeyPair,
    grant: VerifiedLaunchGrant,
    aggregate: VerifiedGcpPolicyAggregate,
    delivery: Delivery,
    audience: String,
    issuer: String,
    policy: String,
}
impl GcpReceiptSigner {
    fn delivery(mut self, nonce: &str) -> Delivery {
        let statement = AdmissionAuthorizationV1 {
            version: ADMISSION_VERSION,
            purpose: ADMISSION_PURPOSE.into(),
            profile: ADMISSION_PROFILE.into(),
            audience: self.audience,
            issuer: self.issuer,
            grant_id: self.grant.grant_id().into(),
            grant_sha384: self.grant.grant_digest().into(),
            aggregate_sha384: self.aggregate.digest_sha384().into(),
            aggregate_key_sha384: self.aggregate.kbs_proof_key_sha384().into(),
            context_sha384: policy_admission_context_gcp(
                &self.grant,
                &self.aggregate,
                nonce,
                &self.policy,
            )
            .unwrap(),
            guest_nonce: nonce.into(),
            admission_policy_sha384: self.policy,
            validity: *self.grant.validity(),
            binding: self.grant.binding().clone(),
        };
        self.delivery.receipt = serde_json::to_vec(&Signed {
            signature: self
                .authority
                .sign(&statement.signing_bytes().unwrap())
                .as_ref()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
            statement,
        })
        .unwrap();
        self.delivery
    }
}

async fn inputs(
    image: &ContentFixture,
    parent: &StagingFixtureParent,
    signature_artifact_sha256: String,
) -> (GcpRuntimeAttemptConfig, GcpLaunchRecorder, GcpReceiptSigner) {
    let fixture =
        GcpFixture::ready_with_image_policy(hash256(&image.manifest), hash384(&image.policy)).await;
    inputs_from_fixture(image, parent, signature_artifact_sha256, fixture)
}

fn inputs_from_fixture(
    image: &ContentFixture,
    parent: &StagingFixtureParent,
    signature_artifact_sha256: String,
    mut fixture: GcpFixture,
) -> (GcpRuntimeAttemptConfig, GcpLaunchRecorder, GcpReceiptSigner) {
    let aggregate_wire = fixture.pin_and_sign();
    let admission = fixture.admission_config(fixture.expectations());
    let raw = fixture.raw_grant();
    let trusted = crate::gcp_cdh_tests::trusted_attempt(
        fixture.authority.public_key().as_ref().try_into().unwrap(),
        fixture.proof.public_key().as_ref().try_into().unwrap(),
        raw.binding.clone(),
        raw.digest_sha384().unwrap(),
    );
    let grant = execution_proof_contract::verify_launch_grant_historical(
        &fixture.signed_grant,
        &admission.grant,
    )
    .unwrap();
    let aggregate = verify_gcp_aggregate(&aggregate_wire, &grant, &admission.aggregate).unwrap();
    let credential = fixture.response(
        &aggregate_wire,
        &gcp_fixture_jwe(&fixture.public, SERVICE_ACCOUNT),
    );
    let signer = GcpReceiptSigner {
        authority: fixture.authority,
        grant,
        aggregate,
        delivery: Delivery {
            grant: fixture.signed_grant,
            aggregate: aggregate_wire,
            receipt: Vec::new(),
            credential,
        },
        audience: admission.audience.clone(),
        issuer: admission.issuer.clone(),
        policy: admission.admission_policy_sha384.clone(),
    };
    let config = GcpRuntimeAttemptConfig {
        admission,
        preparation: PreparationProfile {
            authority_public_key: trusted.authority_public_key,
            kbs_proof_public_key: trusted.kbs_proof_public_key,
            binding: trusted.binding,
            grant_sha384: trusted.grant_sha384,
            validity: trusted.validity,
            workflow_id: trusted.workflow_id,
            resource_path: trusted.resource_path,
            project_id: trusted.project_id,
            client_email: trusted.client_email,
            kms_key_version: trusted.kms_key_version,
        },
        metadata_limits: metadata_limits(),
        content_limits: content_limits(),
        staging_parent: parent.capability(),
        staging_limits: staging_limits(),
        signature_policy: image.verifier(),
        signature_artifact_sha256,
    };
    (config, fixture.recorder, signer)
}

#[cfg(feature = "launch-preparation-executable")]
#[tokio::test]
async fn reformatted_spec_releases_the_single_permit_without_registry_io() {
    use image_rs::preparation::launch_spec::GCP_SPEC_LIMITS;

    let server = Server::new();
    let image = ContentFixture::new_for_repository(1, false, &server.repository());
    let signature = server.image(&image);
    let parent = StagingFixtureParent::new();
    let factory = RuntimeFactory::new(server.client(), 1, Duration::from_secs(10)).unwrap();
    let spec = checked::spec_value("/");
    let signed_bytes = serde_json::to_vec(&spec).unwrap();
    for (raw, valid) in [
        (serde_json::to_vec_pretty(&spec).unwrap(), false),
        (signed_bytes.clone(), true),
    ] {
        let fixture = GcpFixture::ready_with_effective_spec(
            hash256(&image.manifest),
            hash384(&image.policy),
            hash384(&signed_bytes),
        )
        .await;
        let (base, recorder, _) =
            inputs_from_fixture(&image, &parent, signature.clone(), fixture);
        let result = factory.begin_gcp_checked_attempt(
            GcpCheckedRuntimeAttemptConfig {
                base,
                effective_spec: raw,
                spec_policy: checked::spec_policy(),
                spec_limits: GCP_SPEC_LIMITS,
                executable_limits: checked::elf_limits(),
            },
            recorder,
        );
        if valid {
            assert!(result.is_ok());
        } else {
            assert!(matches!(result, Err(RuntimeError::InvalidConfiguration)));
        }
        assert!(server.requests().is_empty());
    }
}

#[cfg(feature = "launch-preparation-executable")]
#[tokio::test]
async fn signed_gcp_candidate_boundaries_match_the_checked_attempt() {
    use execution_proof_contract::gcp_startup::{
        GcpAttemptPlanV1, PLAN_PURPOSE, verify_attempt_plan,
    };
    use image_rs::preparation::launch_spec::{BoundEffectiveSpec, GCP_SPEC_LIMITS};

    let server = Server::new();
    let image = ContentFixture::new_for_repository(1, false, &server.repository());
    let signature = server.image(&image);
    let parent = StagingFixtureParent::new();
    let factory = RuntimeFactory::new(server.client(), 1, Duration::from_secs(10)).unwrap();
    let mut cases = Vec::new();
    for field in [
        "argv",
        "env",
        "string",
        "total",
        "path_bytes",
        "path_components",
    ] {
        for extra in [0, 1] {
            let mut candidate = checked::spec_value("/");
            let process = &mut candidate["process"];
            match field {
                "argv" => process["args"] = json!([vec!["/app"], vec!["x"; 31 + extra]].concat()),
                "env" => {
                    let mut env = vec![String::from("HOME=/")];
                    env.extend((1..64 + extra).map(|i| format!("VAR{i}=v")));
                    process["env"] = json!(env);
                }
                "string" => process["args"] = json!(["/app", "x".repeat(4096 + extra)]),
                "total" => {
                    // /app, HOME=/ and / consume 14 bytes with their terminators.
                    let mut args = vec![String::from("/app")];
                    args.extend(vec!["x".repeat(4095); 7]);
                    args.push("x".repeat(4081 + extra));
                    process["args"] = json!(args);
                }
                "path_bytes" => process["cwd"] = json!(format!("/a/{}", "b".repeat(253 + extra))),
                "path_components" => process["cwd"] = json!("/d".repeat(32 + extra)),
                _ => unreachable!(),
            }
            let raw = serde_json::to_vec(&candidate).unwrap();
            let fixture = GcpFixture::ready_with_effective_spec(
                hash256(&image.manifest),
                hash384(&image.policy),
                hash384(&raw),
            )
            .await;
            let (base, recorder, signer) =
                inputs_from_fixture(&image, &parent, signature.clone(), fixture);
            let boot = &base.admission.aggregate.boot_binding;
            let plan = GcpAttemptPlanV1 {
                version: 1,
                purpose: PLAN_PURPOSE.into(),
                authority: signer.grant.binding().authority.clone(),
                boot_binding: boot.clone(),
                grant_sha384: signer.grant.grant_digest().into(),
                aggregate_sha384: signer.aggregate.digest_sha384().into(),
                admission_policy_sha384: signer.policy.clone(),
                container_id: "app".into(),
                execution_audience: "test-rp".into(),
                execution_nonce_hex: "11".repeat(32),
                effective_spec_sha384: hash384(&raw),
                trust_snapshot_sha384: "22".repeat(48),
            };
            let signed_plan = Signed {
                signature: signer
                    .authority
                    .sign(&plan.signing_bytes().unwrap())
                    .as_ref()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect(),
                statement: plan,
            };
            let plan = verify_attempt_plan(
                &serde_json::to_vec(&signed_plan).unwrap(),
                &base.admission.grant.authority_public_key,
                &signer.grant,
                &signer.aggregate,
                boot,
            )
            .unwrap();
            let from_plan = BoundEffectiveSpec::parse(
                &raw,
                &plan.effective_spec_sha384,
                &checked::spec_policy(),
                GCP_SPEC_LIMITS,
            );
            let from_grant = factory.begin_gcp_checked_attempt(
                GcpCheckedRuntimeAttemptConfig {
                    base,
                    effective_spec: raw.clone(),
                    spec_policy: checked::spec_policy(),
                    spec_limits: GCP_SPEC_LIMITS,
                    executable_limits: checked::elf_limits(),
                },
                recorder,
            );
            assert_eq!(from_plan.is_ok(), extra == 0, "plan {field} +{extra}");
            assert_eq!(from_grant.is_ok(), extra == 0, "grant {field} +{extra}");
            cases.push((
                String::from_utf8(raw.clone()).unwrap(),
                plan.effective_spec_sha384,
                extra == 0,
            ));
            if let Ok(spec) = from_plan {
                assert_eq!(spec.raw_bytes(), raw);
            }
        }
    }
    // Optionally replay the exact verified plan digests and candidate bytes
    // against the independently compiled Kata guest entrypoint.
    if let Some(test_binary) = std::env::var_os("KATA_GCP_SPEC_TEST") {
        use std::process::{Command, Stdio};
        let mut guest = Command::new(test_binary)
            .args([
                "--exact",
                "gcp_startup::tests::replay_signed_candidate_boundaries",
                "--ignored",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        serde_json::to_writer(guest.stdin.take().unwrap(), &cases).unwrap();
        let output = guest.wait_with_output().unwrap();
        let report = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && report.contains("1 passed"),
            "{report}"
        );
    }
}

#[tokio::test]
async fn gcp_actor_binds_nonce_jwe_content_and_retains_one_use_state() {
    let server = Server::new();
    let image = ContentFixture::new_for_repository(2, true, &server.repository());
    let signature = server.image(&image);
    let parent = StagingFixtureParent::new();
    let factory = RuntimeFactory::new(server.client(), 1, Duration::from_secs(10)).unwrap();
    let (config, recorder, signer) = inputs(&image, &parent, signature).await;
    let mut attempt = factory.begin_gcp_attempt(config, recorder).unwrap();
    let delivery = signer.delivery(attempt.challenge_nonce());
    use execution_proof_contract::admission::gcp::{GcpAdmissionOperation, GcpAdmissionRequestV2};
    let request: Signed<GcpAdmissionRequestV2> = serde_json::from_slice(
        &attempt
            .gcp_admission_request(&delivery.aggregate, GcpAdmissionOperation::Redeem)
            .unwrap(),
    )
    .unwrap();
    let receipt: Signed<AdmissionAuthorizationV1> =
        serde_json::from_slice(&delivery.receipt).unwrap();
    assert_eq!(
        request.statement.context_sha384,
        receipt.statement.context_sha384
    );
    assert_eq!(request.statement.audience, "recorder-fixture");
    assert_ne!(request.statement.audience, receipt.statement.audience);
    let deadline = || tokio::time::Instant::now() + Duration::from_secs(10);
    let mut wrong_aggregate = delivery.aggregate.clone();
    wrong_aggregate.push(b'X');
    assert_eq!(
        attempt.gcp_admission_request(&wrong_aggregate, GcpAdmissionOperation::Redeem),
        Err(RuntimeError::AdmissionRejected)
    );
    assert_eq!(
        attempt
            .gcp_credential_response(
                &delivery.grant,
                &wrong_aggregate,
                &delivery.receipt,
                deadline(),
                async |_| panic!("unexpected credential request")
            )
            .await,
        Err(GcpCredentialError::Admission)
    );
    let ready: serde_json::Value = serde_json::from_slice(&delivery.credential).unwrap();
    let pending = serde_json::to_vec(&json!({
        "version": ready["version"], "purpose": ready["purpose"],
        "boot_binding_sha384": ready["boot_binding_sha384"], "outcome": "pending"
    }))
    .unwrap();
    for (status, body) in [(200, &pending), (202, &delivery.credential)] {
        assert_eq!(
            attempt
                .gcp_credential_response(
                    &delivery.grant,
                    &delivery.aggregate,
                    &delivery.receipt,
                    deadline(),
                    async |_| Ok((status, body.clone()))
                )
                .await,
            Err(GcpCredentialError::Http(
                execution_proof_client::ClientError::Malformed
            ))
        );
    }
    use execution_proof_client::ClientError;
    for transient in [Err(ClientError::Transport), Ok((503, Vec::new()))] {
        let mut replies = [
            transient,
            Ok((202, pending.clone())),
            Ok((200, delivery.credential.clone())),
        ]
        .into_iter();
        let mut requests = Vec::new();
        let response = attempt
            .gcp_credential_response(
                &delivery.grant,
                &delivery.aggregate,
                &delivery.receipt,
                deadline(),
                async |request| {
                    requests.push(request.to_vec());
                    replies.next().expect("unexpected credential retry")
                },
            )
            .await
            .unwrap();
        assert_eq!(requests.len(), 3);
        assert!(requests.windows(2).all(|pair| pair[0] == pair[1]));
        assert_eq!(response, delivery.credential);
    }
    let mut replies = [
        Err(ClientError::Transport),
        Ok((202, pending)),
        Ok((503, Vec::new())),
    ]
    .into_iter();
    assert_eq!(
        attempt
            .gcp_credential_response(
                &delivery.grant,
                &delivery.aggregate,
                &delivery.receipt,
                deadline(),
                async |_| replies.next().expect("retried a second transient failure")
            )
            .await,
        Err(GcpCredentialError::Http(ClientError::HttpStatus))
    );
    assert_eq!(
        attempt
            .gcp_credential_response(
                &delivery.grant,
                &delivery.aggregate,
                &delivery.receipt,
                tokio::time::Instant::now(),
                async |_| panic!("expired delivery was posted")
            )
            .await,
        Err(GcpCredentialError::Deadline)
    );
    let trace = Arc::new(Mutex::new(Trace::default()));
    assert_eq!(
        attempt
            .prepare_fixture(delivery.borrowed(), image.replies(), trace.clone())
            .await,
        Ok(ContentBinding::FirstChecked)
    );
    let summary = attempt.summary().unwrap().clone();
    assert_eq!(summary.manifest_sha256, hash256(&image.manifest));
    assert_eq!(summary.layers, 2);
    assert_eq!(parent.children(), 1);
    assert_eq!(
        attempt.gcp_admission_request(&delivery.aggregate, GcpAdmissionOperation::Status),
        Err(RuntimeError::Unavailable)
    );
    assert_eq!(
        attempt
            .gcp_credential_response(
                &delivery.grant,
                &delivery.aggregate,
                &delivery.receipt,
                deadline(),
                async |_| panic!("consumed attempt sent a credential request")
            )
            .await,
        Err(GcpCredentialError::Request)
    );
    let requests = server.requests();
    assert_eq!(
        attempt.prepare(delivery.borrowed()).await,
        Ok(ContentBinding::Historical)
    );
    assert_eq!(attempt.summary().unwrap(), &summary);
    assert_eq!(requests, server.requests());
    assert_eq!(trace.lock().unwrap().calls.len(), 2);
    attempt.cancel_and_wait().await.unwrap();
    assert_eq!(parent.children(), 0);
    assert!(attempt.prepare(delivery.borrowed()).await.is_err());
}

#[tokio::test]
async fn gcp_runtime_rejects_wrong_boot_binding_and_mixed_roots_before_ingress() {
    let server = Server::new();
    let image = ContentFixture::new_for_repository(1, false, &server.repository());
    let signature = server.image(&image);
    let parent = StagingFixtureParent::new();
    let factory = RuntimeFactory::new(server.client(), 1, Duration::from_secs(10)).unwrap();
    for changed in ["B", "root", "scope", "workflow", "locator"] {
        let (mut config, recorder, _) = inputs(&image, &parent, signature.clone()).await;
        match changed {
            "B" => {
                config
                    .admission
                    .aggregate
                    .boot_binding
                    .artifact_manifest_sha384 = "71".repeat(48)
            }
            "root" => config.preparation.kbs_proof_public_key = [71; 32],
            "scope" => config.preparation.binding.boot_id = "foreign".into(),
            "workflow" => config.preparation.workflow_id = "foreign".into(),
            "locator" => config.signature_artifact_sha256 = "not-a-digest".into(),
            _ => unreachable!(),
        }
        assert!(
            matches!(
                factory.begin_gcp_attempt(config, recorder),
                Err(RuntimeError::InvalidConfiguration)
            ),
            "{changed}"
        );
    }
    assert!(server.requests().is_empty());
    assert_eq!(parent.children(), 0);
}

#[tokio::test]
async fn gcp_bad_nonce_or_credential_fail_closed_and_release_actor_capacity() {
    let server = Server::new();
    let image = ContentFixture::new_for_repository(1, false, &server.repository());
    let signature = server.image(&image);
    let parent = StagingFixtureParent::new();
    let factory = RuntimeFactory::new(server.client(), 1, Duration::from_secs(10)).unwrap();
    for changed in ["nonce", "signature", "audience", "credential"] {
        let (config, recorder, mut signer) = inputs(&image, &parent, signature.clone()).await;
        let mut attempt = factory.begin_gcp_attempt(config, recorder).unwrap();
        if changed == "audience" {
            signer.audience = "another-receiver".into();
        }
        let wrong_nonce = "01".repeat(32);
        let mut delivery = signer.delivery(if changed == "nonce" {
            &wrong_nonce
        } else {
            attempt.challenge_nonce()
        });
        if changed == "credential" {
            delivery.credential.push(b'X');
        }
        if changed == "signature" {
            let mut receipt: Signed<AdmissionAuthorizationV1> =
                serde_json::from_slice(&delivery.receipt).unwrap();
            receipt.signature = "00".repeat(64);
            delivery.receipt = serde_json::to_vec(&receipt).unwrap();
        }
        let expected = if changed == "credential" {
            RuntimeError::CredentialRejected
        } else {
            assert_eq!(
                attempt
                    .gcp_credential_response(
                        &delivery.grant,
                        &delivery.aggregate,
                        &delivery.receipt,
                        tokio::time::Instant::now() + Duration::from_secs(10),
                        async |_| panic!("invalid admission sent a credential request")
                    )
                    .await,
                Err(GcpCredentialError::Admission)
            );
            RuntimeError::AdmissionRejected
        };
        assert_eq!(
            attempt
                .prepare_fixture(
                    delivery.borrowed(),
                    image.replies(),
                    Arc::new(Mutex::new(Trace::default()))
                )
                .await,
            Err(expected)
        );
        assert!(attempt.summary().is_err());
        attempt.cancel_and_wait().await.unwrap();
        assert!(attempt.prepare(delivery.borrowed()).await.is_err());
    }
    assert!(server.requests().is_empty());
    assert_eq!(parent.children(), 0);
}
