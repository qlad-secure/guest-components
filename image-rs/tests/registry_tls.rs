use image_rs::{layer_store::LayerStore, pull::PullClient};
use oci_client::{
    RegistryOperation,
    client::{Certificate, CertificateEncoding, ClientConfig},
    secrets::RegistryAuth,
};
use rstest::rstest;
use rustls::NamedGroup;

#[rstest]
#[case(true, true, Some(NamedGroup::X25519MLKEM768))]
#[case(false, true, Some(NamedGroup::X25519))]
#[case(true, false, None)]
#[tokio::test]
async fn registry_tls(
    #[case] hybrid: bool,
    #[case] trust_certificate: bool,
    #[case] expected: Option<NamedGroup>,
) {
    let (address, cert, server) = test_utils::tls::serve(hybrid).await;
    let mut config = ClientConfig::default();
    if trust_certificate {
        config.extra_root_certificates.push(Certificate {
            encoding: CertificateEncoding::Pem,
            data: cert.into_bytes(),
        });
    }
    let directory = tempfile::tempdir().unwrap();
    let client = PullClient::new(
        format!("{address}/image:latest").parse().unwrap(),
        LayerStore::new(directory.path().to_owned()).unwrap(),
        &RegistryAuth::Anonymous,
        1,
        config,
    )
    .unwrap();
    let result = client
        .client
        .auth(&client.reference, client.auth, RegistryOperation::Pull)
        .await;
    assert_eq!(result.is_ok(), expected.is_some(), "{result:?}");
    assert_eq!(server.await.unwrap(), expected);
}
