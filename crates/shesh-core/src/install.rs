use serde::{Deserialize, Serialize};

#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallState {
    #[serde(default)]
    pub install_id: String,
    #[serde(default)]
    pub exe_dir: String,
    #[serde(default)]
    pub forced_skip_version: String,
    #[serde(default)]
    pub forced_skips_used: u32,
}
