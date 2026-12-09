// SPDX-License-Identifier: Apache-2.0

use super::{
    digest_value, ImageConfig, Manifest, CONFIG_MEDIA_TYPE, ENCRYPTED_GZIP, ENCRYPTED_TAR,
    MANIFEST_MEDIA_TYPE, PUBLIC_OPTIONS_ANNOTATION,
};
use anyhow::{ensure, Context, Result};
use image_rs::preparation::{
    layer_content::{
        check_layer_content, CheckedLayerContent, LayerContentExpectation, LayerContentLimits,
    },
    manifest_signature::RequiredCosignPolicy,
    registry_ingress::TrustedRegistry,
};
use zeroize::Zeroizing;

/// This profile provisions the OCICrypt private options for one layer through
/// KBS. The publisher-signed manifest still supplies all public options and the
/// exact config and layer descriptors.
pub(crate) async fn fetch_layer(
    registry: TrustedRegistry,
    policy: RequiredCosignPolicy,
    manifest_digest: &str,
    signature_digest: &str,
    private_options: Zeroizing<Vec<u8>>,
    limits: LayerContentLimits,
) -> Result<CheckedLayerContent> {
    let raw_manifest = registry.fetch_manifest(manifest_digest, 1 << 20).await?;
    let signed = registry.fetch_signature(signature_digest).await?;
    policy.verify(
        &raw_manifest,
        manifest_digest,
        &signed.payload,
        &signed.signature,
    )?;
    let manifest: Manifest = serde_json::from_slice(&raw_manifest)?;
    ensure!(
        manifest.schema_version == 2
            && manifest.media_type == MANIFEST_MEDIA_TYPE
            && manifest.layers.len() == 1
            && manifest.config.media_type == CONFIG_MEDIA_TYPE
            && manifest.config.annotations.is_empty()
            && manifest.config.size != 0,
        "SNP OCI manifest profile rejected"
    );
    let config_digest =
        digest_value(&manifest.config.digest).context("invalid OCI config digest")?;
    let raw_config = registry
        .fetch_blob(config_digest, manifest.config.size, 256 << 10)
        .await?;
    let config: ImageConfig = serde_json::from_slice(&raw_config)?;
    ensure!(
        config.os == "linux"
            && config.architecture == "amd64"
            && config.rootfs.kind == "layers"
            && config.rootfs.diff_ids.len() == 1,
        "SNP OCI config profile rejected"
    );
    let layer = &manifest.layers[0];
    ensure!(
        matches!(layer.media_type.as_str(), ENCRYPTED_TAR | ENCRYPTED_GZIP) && layer.size != 0,
        "SNP OCI layer profile rejected"
    );
    let blob_sha256 = digest_value(&layer.digest).context("invalid OCI layer digest")?;
    let public_options = layer
        .annotations
        .get(PUBLIC_OPTIONS_ANNOTATION)
        .context("missing OCICrypt public options")?;
    let ciphertext = registry
        .fetch_blob(blob_sha256, layer.size, limits.ciphertext_bytes)
        .await?;
    Ok(check_layer_content(
        LayerContentExpectation {
            original_index: 0,
            media_type: &layer.media_type,
            blob_sha256,
            descriptor_size: layer.size,
            diff_id: &config.rootfs.diff_ids[0],
            public_options_b64: public_options,
        },
        &ciphertext,
        private_options,
        limits,
    )
    .await?)
}
