use std::path::PathBuf;

use crate::client::ClientKind;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    pub hostname: String,
    pub os_version: String,
    pub arch: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostConfig {
    pub client: ClientKind,
    pub data_dir: PathBuf,
    pub app_version: String,
    pub device: DeviceInfo,
}

impl HostConfig {
    pub fn vault_path(&self) -> PathBuf {
        self.data_dir.join("shesh.vault")
    }
}
