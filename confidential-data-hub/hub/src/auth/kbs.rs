// Copyright (c) 2023 Alibaba Cloud
//
// SPDX-License-Identifier: Apache-2.0
//

//! This module helps to get confidential resources that will be used
//! by Confidential Data Hub from KBS, i.e. credentials used by KMSes.

use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use const_format::concatcp;
use kms::{plugins::kbs::KbcClient, Annotations, Getter};
use tokio::fs;
use tracing::debug;

use crate::{hub::Hub, hub::CDH_BASE_DIR, Error, Result};

/// Directory for KBS resources (credentials, etc.) fetched at init, see the `[[credentials]]`
/// sections in CDH's `config.toml` file, for an example, see `example.config.toml`.
const KBS_RESOURCE_STORAGE_DIR: &str = concatcp!(CDH_BASE_DIR, "/kbs");

impl Hub {
    pub(crate) async fn init_kbs_resources(&self) -> Result<()> {
        // check the validity of the credential paths.
        for k in self.credentials.keys() {
            if !is_path_valid(k) {
                return Err(Error::InitializationFailed(format!(
                    "illegal path to put credential : {k}"
                )));
            }
        }

        let kbs_client = KbcClient::new().await.map_err(|e| {
            Error::InitializationFailed(format!("kbs client creation failed: {e:?}"))
        })?;

        fs::create_dir_all(KBS_RESOURCE_STORAGE_DIR)
            .await
            .map_err(|e| {
                Error::InitializationFailed(format!(
                    "Create {KBS_RESOURCE_STORAGE_DIR} dir failed {e:?}."
                ))
            })?;

        for (k, v) in &self.credentials {
            let content = kbs_client
                .get_secret(v, &Annotations::default())
                .await
                .map_err(|e| {
                    Error::InitializationFailed(format!("kbs client get resource failed: {e:?}"))
                })?;

            let target_path = PathBuf::from(k);

            debug!(
                "Get config item {v} from KBS and put to {}",
                target_path.as_os_str().to_string_lossy()
            );

            // A sealed blob (vault or envelope layout) is unsealed inside the
            // TEE before being written out, so credentials can be stored in
            // the KBS repository as sealed secrets.
            let content = if content.starts_with(b"sealed.") {
                crate::secret::unseal_secret(&content).await.map_err(|e| {
                    Error::InitializationFailed(format!("unseal secret failed: {e:?}"))
                })?
            } else {
                content
            };

            if let Some(parent) = target_path.parent() {
                fs::create_dir_all(parent).await.map_err(|e| {
                    Error::InitializationFailed(format!("create dir {parent:?} failed: {e:?}"))
                })?;
            }

            tokio::task::spawn_blocking(move || write_credential(&target_path, &content))
                .await
                .map_err(|e| {
                    Error::InitializationFailed(format!("credential write task failed: {e:?}"))
                })?
                .map_err(|e| {
                    Error::InitializationFailed(format!(
                        "write kbs initialization file failed: {e:?}"
                    ))
                })?;
        }

        Ok(())
    }
}

fn write_credential(path: &Path, content: &[u8]) -> io::Result<()> {
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.as_file()
        .set_permissions(std::fs::Permissions::from_mode(0o600))?;
    file.write_all(content)?;
    file.persist(path)?;
    Ok(())
}

/// This function helps to check if a path is valid, including:
/// - it does not have any `..`
/// - it does not have any `.`
/// - it starts with [`KBS_RESOURCE_STORAGE_DIR`]
///
/// The checks are done avoid unexpected path attacks, such as putting a file
/// to random path in the guest.
fn is_path_valid(path: &str) -> bool {
    path.starts_with(KBS_RESOURCE_STORAGE_DIR) && !path.split('/').any(|it| it == ".." || it == ".")
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::{is_path_valid, write_credential, KBS_RESOURCE_STORAGE_DIR};
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[rstest]
    #[case("missing")]
    #[case("file")]
    #[case("symlink")]
    fn credential_permissions(#[case] existing: &str) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("credential.json");
        let target = dir.path().join("target");
        match existing {
            "file" => {
                fs::write(&path, b"old").unwrap();
                fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            }
            "symlink" => {
                fs::write(&target, b"untouched").unwrap();
                symlink(&target, &path).unwrap();
            }
            "missing" => {}
            _ => unreachable!(),
        }

        write_credential(&path, b"private").unwrap();

        let metadata = fs::symlink_metadata(&path).unwrap();
        assert!(metadata.is_file());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::read(&path).unwrap(), b"private");
        if existing == "symlink" {
            assert_eq!(fs::read(&target).unwrap(), b"untouched");
        }
    }

    #[rstest]
    #[case("/etc/config.toml".into(), false)]
    #[case(format!("{KBS_RESOURCE_STORAGE_DIR}/../../config.toml",), false)]
    #[case(format!("{KBS_RESOURCE_STORAGE_DIR}/kms-credential/../../../config.toml"), false)]
    #[case(format!("{KBS_RESOURCE_STORAGE_DIR}/kms-credential/./config.toml"), false)]
    #[case(format!("{KBS_RESOURCE_STORAGE_DIR}/kms-credential/aliyun/config.toml"), true)]
    fn path_valid(#[case] path: String, #[case] res: bool) {
        assert_eq!(is_path_valid(&path), res);
    }
}
