use serde::{Deserialize, Serialize};

use crate::vault::Credential;

#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StatusDto {
    pub exists: bool,
    pub unlocked: bool,
    pub data_dir: String,
}

#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CredentialDto {
    pub id: String,
    pub label: String,
    pub account: Option<String>,
    pub algorithm: String,
    pub digits: u32,
    pub period: u64,
    pub folder_ids: Vec<String>,
    pub logo: Option<String>,
    pub server_id: Option<String>,
    pub is_shared: bool,
    pub shared_by: Option<String>,
    pub collection_ids: Vec<String>,
    pub rejected: Vec<RejectedEditDto>,
    pub position: Option<u32>,
}

#[cfg_attr(feature = "ffi", derive(uniffi::Enum))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EditGroup {
    Identity,
    Folders,
    Totp,
}

#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RejectedEditDto {
    pub group: EditGroup,
    pub code: String,
}

impl CredentialDto {
    pub(crate) fn from_cred(c: &Credential) -> Self {
        CredentialDto {
            id: c.id.to_string(),
            label: c.label.clone(),
            account: c.account.clone(),
            algorithm: c.algorithm.clone(),
            digits: c.digits,
            period: c.period,
            folder_ids: c.folder_ids.iter().map(|id| id.to_string()).collect(),
            logo: c.logo.clone(),
            server_id: c.server_id.clone(),
            is_shared: c.is_shared,
            shared_by: c.shared_by.clone(),
            collection_ids: c.collection_ids.clone(),
            rejected: [
                (EditGroup::Identity, &c.rejected.identity),
                (EditGroup::Folders, &c.rejected.folders),
                (EditGroup::Totp, &c.rejected.totp),
            ]
            .into_iter()
            .filter_map(|(group, code)| code.clone().map(|code| RejectedEditDto { group, code }))
            .collect(),
            position: c.position,
        }
    }
}

#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FolderDto {
    pub id: String,
    pub name: String,
    pub position: i32,
}

#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CollectionDto {
    pub id: String,
    pub name: String,
}

#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DataDto {
    pub credentials: Vec<CredentialDto>,
    pub folders: Vec<FolderDto>,
    pub collections: Vec<CollectionDto>,
    pub organization_name: Option<String>,
}

#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CodeDto {
    pub id: String,
    pub code: String,
    pub next_code: String,
    pub seconds_remaining: u64,
    pub period: u64,
}

#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct CredentialInput {
    pub label: String,
    #[serde(default)]
    pub account: Option<String>,
    pub secret_base32: String,
    #[serde(default)]
    pub algorithm: Option<String>,
    #[serde(default)]
    pub digits: Option<u32>,
    #[serde(default)]
    pub period: Option<u64>,
    #[serde(default)]
    pub folder_ids: Option<Vec<String>>,
    #[serde(default)]
    pub logo: Option<String>,
}

#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct CredentialPatch {
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub account: Option<String>,
    #[serde(default)]
    pub secret_base32: Option<String>,
    #[serde(default)]
    pub algorithm: Option<String>,
    #[serde(default)]
    pub digits: Option<u32>,
    #[serde(default)]
    pub period: Option<u64>,
    #[serde(default)]
    pub folder_ids: Option<Vec<String>>,
    #[serde(default)]
    pub logo: Option<String>,
}

#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportItemDto {
    pub label: String,
    pub account: Option<String>,
    pub secret_base32: String,
    pub logo: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub algorithm: Option<String>,
    #[serde(default)]
    pub digits: Option<u32>,
    #[serde(default)]
    pub period: Option<u64>,
}

impl From<crate::portable::ImportItem> for ImportItemDto {
    fn from(i: crate::portable::ImportItem) -> Self {
        ImportItemDto {
            label: i.label,
            account: i.account,
            secret_base32: i.secret_base32,
            logo: i.logo,
            tags: i.tags,
            algorithm: i.algorithm,
            digits: i.digits,
            period: i.period,
        }
    }
}

#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ImportParseDto {
    pub items: Vec<ImportItemDto>,
    pub skipped: u32,
}

impl From<crate::portable::ParsedImport> for ImportParseDto {
    fn from(parsed: crate::portable::ParsedImport) -> Self {
        ImportParseDto {
            items: parsed.items.into_iter().map(Into::into).collect(),
            skipped: parsed.skipped,
        }
    }
}

#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ImportResultDto {
    pub imported: u32,
    pub skipped: u32,
    pub folders_created: u32,
    pub limit_skipped: u32,
    pub limit_max: Option<i64>,
}

#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExportDto {
    pub content: Vec<u8>,
    pub count: u32,
}

#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct PolicyStatusDto {
    pub locked: bool,
    pub managed: bool,
    pub org_name: String,
    pub policy_version: i64,
    pub fail_closed: bool,
    pub require_passcode: bool,
    pub forbid_export: bool,
    pub max_autolock_minutes: Option<i64>,
    pub min_app_version: Option<String>,
    pub require_server_check: bool,
    pub offline_grace_hours: Option<u32>,
    pub last_server_check: Option<i64>,
    pub codes_locked: bool,
    pub server_denied: bool,
    pub update_required: bool,
    pub current_version: String,
}

#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AutolockDto {
    pub minutes: i64,
    pub ceiling: Option<i64>,
}

#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OtpauthFieldsDto {
    pub label: String,
    pub account: String,
    pub secret_base32: String,
    pub algorithm: String,
    pub digits: u32,
    pub period: u64,
}

#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigDto {
    #[serde(default)]
    pub umami_url: String,
    #[serde(default)]
    pub umami_website_id: String,
    #[serde(default)]
    pub from_server: String,
}

#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LinkStartDto {
    pub token: String,
    pub connect_url: String,
}

#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LinkPollDto {
    pub connected: bool,
    pub email: Option<String>,
    pub language: Option<String>,
}

#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PendingLinkDto {
    pub server_url: String,
    pub connect_url: String,
    pub started_at: i64,
}

#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LinkStatusDto {
    pub linked: bool,
    pub email: Option<String>,
    pub language: Option<String>,
    pub server_url: Option<String>,
    pub last_sync_at: Option<i64>,
    pub needs_reauth: bool,
    pub plan_max_credentials: Option<i64>,
    pub credentials_used: u32,
    pub credential_room: Option<u32>,
    pub offline: bool,
    pub next_retry_at: u64,
}

#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisconnectCodeDto {
    pub id: String,
    pub label: String,
    pub account: Option<String>,
    pub is_shared: bool,
}

#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisconnectPreviewDto {
    pub pending_changes: u32,
    pub deleted: Vec<DisconnectCodeDto>,
    pub kept: Vec<DisconnectCodeDto>,
    pub deleted_count: u32,
    pub kept_count: u32,
    pub server_url: Option<String>,
    pub transport_public_key: Option<String>,
    pub local_changes: u64,
}

impl DisconnectPreviewDto {
    pub(crate) fn still_describes(&self, accepted: &DisconnectPreviewDto) -> bool {
        let ids = |preview: &DisconnectPreviewDto| {
            let mut ids: Vec<String> = preview.deleted.iter().map(|c| c.id.clone()).collect();
            ids.sort();
            ids
        };
        self.server_url == accepted.server_url
            && self.transport_public_key == accepted.transport_public_key
            && self.local_changes == accepted.local_changes
            && ids(self) == ids(accepted)
    }
}

#[cfg_attr(feature = "ffi", derive(uniffi::Enum))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum DisconnectOutcome {
    Disconnected { server_unreachable: bool },
    DisconnectChanged { preview: DisconnectPreviewDto },
}

#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AccountUnlinkedDto {
    pub credentials_removed: u32,
    pub folders_removed: u32,
    pub credentials_kept: u32,
}

#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeviceDto {
    pub id: String,
    pub name: Option<String>,
    pub app_version: Option<String>,
    pub last_seen_at: Option<String>,
    pub is_this_device: bool,
}

#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SyncReport {
    pub pulled: u32,
    pub pushed: u32,
    pub deleted: u32,
    pub errors: Vec<String>,
    pub skipped: bool,
    pub offline: bool,
}

impl SyncReport {
    pub(crate) fn skipped() -> Self {
        SyncReport {
            skipped: true,
            ..Default::default()
        }
    }
}
