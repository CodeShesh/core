use std::path::PathBuf;

use crate::client::ClientKind;

#[cfg(feature = "ffi")]
uniffi::custom_type!(PathBuf, String, {
    remote,
    lower: |path| path.to_string_lossy().into_owned(),
    try_lift: |text| Ok(PathBuf::from(text)),
});

#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    pub hostname: String,
    pub os_version: String,
    pub arch: String,
}

#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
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
