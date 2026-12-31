use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use data_encoding::BASE64;
use rand::{Rng, RngCore};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

const FORMAT_TAG: &str = "shesh-vault";
const FORMAT_VERSION: u32 = 2;

const DEFAULT_M_KIB: u32 = 65536;
const DEFAULT_T: u32 = 3;
const DEFAULT_P: u32 = 1;

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
const FOLDER_NAME_MAX_CHARS: usize = 100;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("file_exists")]
    FileExists,
    #[error("file_not_found")]
    FileNotFound,
    #[error("io_error")]
    Io(#[from] std::io::Error),
    #[error("io_error")]
    NotDurable(std::io::Error),
    #[error("corrupt_vault")]
    Corrupt,
    #[error("wrong_password_or_corrupt")]
    WrongPasswordOrCorrupt,
    #[error("kdf_error")]
    Kdf,
    #[error("crypto_error")]
    Crypto,
    #[error("serialization_error")]
    Serialization,
    #[error("not_found")]
    NotFound,
    #[error("credential_read_only")]
    ReadOnly,
    #[error("folder_name_too_long")]
    FolderNameTooLong,
    #[error("folder_name_taken")]
    FolderNameTaken,
}

impl VaultError {
    pub fn after_commit(&self) -> bool {
        matches!(self, VaultError::NotDurable(_))
    }
}

pub(crate) fn reached_disk(saved: &Result<(), VaultError>) -> bool {
    saved
        .as_ref()
        .map_or_else(VaultError::after_commit, |()| true)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Credential {
    pub id: Uuid,
    pub label: String,
    pub account: Option<String>,
    pub secret_base32: String,
    pub algorithm: String,
    pub digits: u32,
    pub period: u64,
    pub folder_ids: Vec<Uuid>,
    pub logo: Option<String>,
    #[serde(default, deserialize_with = "crate::legacy_ids::stored_id")]
    pub server_id: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub deleted: bool,
    #[serde(default)]
    pub is_shared: bool,
    #[serde(default)]
    pub shared_by: Option<String>,
    #[serde(default, deserialize_with = "crate::legacy_ids::stored_collection_ids")]
    pub collection_ids: Vec<String>,
    #[serde(default)]
    pub server_revision: Option<i64>,
    #[serde(default)]
    pub pending: PendingEdits,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub create_attempt: Option<CreateAttempt>,
    #[serde(default, skip_serializing_if = "RejectedEdits::is_empty")]
    pub rejected: RejectedEdits,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RejectedEdits {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folders: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp: Option<String>,
}

impl RejectedEdits {
    pub fn is_empty(&self) -> bool {
        self.identity.is_none() && self.folders.is_none() && self.totp.is_none()
    }

    pub fn groups(&self) -> PendingEdits {
        PendingEdits {
            identity: self.identity.is_some(),
            folders: self.folders.is_some(),
            totp: self.totp.is_some(),
        }
    }

    pub fn reject(&mut self, groups: &PendingEdits, code: &str) {
        for (group, slot) in [
            (groups.identity, &mut self.identity),
            (groups.folders, &mut self.folders),
            (groups.totp, &mut self.totp),
        ] {
            if group {
                *slot = Some(code.to_string());
            }
        }
    }

    pub fn keep_only(&mut self, pending: &PendingEdits) {
        for (still_pending, slot) in [
            (pending.identity, &mut self.identity),
            (pending.folders, &mut self.folders),
            (pending.totp, &mut self.totp),
        ] {
            if !still_pending {
                *slot = None;
            }
        }
    }

    fn forget(&mut self, edited: &PendingEdits) {
        self.keep_only(&PendingEdits {
            identity: !edited.identity,
            folders: !edited.folders,
            totp: !edited.totp,
        });
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateAttempt {
    pub client_reference: String,
    #[serde(default)]
    pub sent: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreateState<'a> {
    NotSent,
    SentUnknown { client_reference: &'a str },
    Confirmed,
}

impl Credential {
    pub fn create_state(&self) -> CreateState<'_> {
        match (&self.server_id, &self.create_attempt) {
            (Some(_), _) => CreateState::Confirmed,
            (None, Some(attempt)) if attempt.sent => CreateState::SentUnknown {
                client_reference: &attempt.client_reference,
            },
            (None, _) => CreateState::NotSent,
        }
    }

    pub fn mark_create_sent(&mut self) -> &str {
        let attempt = self.create_attempt.get_or_insert_with(|| CreateAttempt {
            client_reference: Uuid::new_v4().to_string(),
            sent: false,
        });
        attempt.sent = true;
        &attempt.client_reference
    }

    pub fn client_reference(&self) -> Option<&str> {
        self.create_attempt
            .as_ref()
            .map(|attempt| attempt.client_reference.as_str())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingEdits {
    #[serde(default)]
    pub identity: bool,
    #[serde(default)]
    pub folders: bool,
    #[serde(default)]
    pub totp: bool,
}

impl PendingEdits {
    pub fn any(&self) -> bool {
        self.identity || self.folders || self.totp
    }

    fn record_changes(&mut self, before: &Credential, after: &Credential) {
        if before.label != after.label
            || before.account != after.account
            || before.logo != after.logo
        {
            self.identity = true;
        }
        if before.folder_ids != after.folder_ids {
            self.folders = true;
        }
        if normalized_secret(&before.secret_base32) != normalized_secret(&after.secret_base32)
            || before.algorithm != after.algorithm
            || before.digits != after.digits
            || before.period != after.period
        {
            self.totp = true;
        }
    }
}

pub fn adopt_pre_revision_sync_state(data: &mut VaultData) {
    let last_sync_at = data.meta.last_sync_at.unwrap_or(0);
    for c in data.credentials.iter_mut() {
        if c.server_id.is_none() || c.server_revision.is_some() {
            continue;
        }
        if !c.deleted && c.updated_at > last_sync_at {
            c.pending.identity = true;
            c.pending.folders = true;
        }
        c.server_revision = Some(0);
    }
}

pub fn server_name_key(name: &str) -> &str {
    name.trim_matches(|c: char| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c))
}

pub fn normalized_secret(secret: &str) -> String {
    secret
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OrgCollection {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Folder {
    pub id: Uuid,
    pub name: String,
    #[serde(default, deserialize_with = "crate::legacy_ids::stored_id")]
    pub server_id: Option<String>,
    pub position: i32,
    #[serde(default)]
    pub updated_at: i64,
    #[serde(default)]
    pub deleted: bool,
    #[serde(default)]
    pub pending_rename: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Meta {
    pub created_at: i64,
    pub last_modified: i64,
    #[serde(default)]
    pub server_url: Option<String>,
    #[serde(default)]
    pub access_token: Option<String>,
    #[serde(default)]
    pub linked_email: Option<String>,
    #[serde(default)]
    pub linked_language: Option<String>,
    #[serde(default)]
    pub last_sync_at: Option<i64>,
    #[serde(default)]
    pub plan_max_credentials: Option<i64>,
    #[serde(default, deserialize_with = "crate::legacy_ids::stored_id")]
    pub linked_user_id: Option<String>,
    #[serde(default)]
    pub client_policy: Option<crate::policy::StoredClientPolicy>,
    #[serde(default)]
    pub linked_org_name: Option<String>,
    #[serde(default)]
    pub autolock_minutes: Option<i64>,
    #[serde(default)]
    pub last_server_check: Option<i64>,
    #[serde(default)]
    pub transport_private_key: Option<String>,
    #[serde(default)]
    pub transport_public_key: Option<String>,
    #[serde(default)]
    pub transport_server_public_key: Option<String>,
    #[serde(default)]
    pub server_denied: bool,
    #[serde(default)]
    pub pending_link: Option<PendingLink>,
    #[serde(default)]
    pub org_access: Option<String>,
    #[serde(default)]
    pub organization_id: Option<String>,
    #[serde(default)]
    pub policy_in_last_answer: bool,
    #[serde(default)]
    pub credential_room: Option<CredentialRoom>,
    #[serde(default)]
    pub local_changes: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct CredentialRoom {
    pub room: Option<i64>,
    pub own_count: u64,
}

impl CredentialRoom {
    pub fn left(&self, own_count: u64) -> Option<usize> {
        let grown = own_count.saturating_sub(self.own_count);
        self.room
            .map(|room| usize::try_from(room.saturating_sub_unsigned(grown)).unwrap_or(0))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingLink {
    pub server_url: String,
    pub token: String,
    pub started_at: i64,
    pub install_id: String,
    pub transport_private_key: String,
    pub transport_public_key: String,
    #[serde(default)]
    pub access_token: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub transport_server_public_key: Option<String>,
    #[serde(default)]
    pub expected_user_id: Option<String>,
    #[serde(default)]
    pub user_id: Option<String>,
}

pub fn grants_org_access(
    policy: Option<&crate::policy::StoredClientPolicy>,
    org_access: Option<&str>,
    organization_id: Option<&str>,
    policy_in_last_answer: bool,
) -> bool {
    let Some(payload) = crate::policy::valid_payload(policy) else {
        return false;
    };
    org_access == Some(crate::policy::ORG_ACCESS_ACTIVE)
        && match organization_id {
            Some(org_id) => payload.org_id == org_id,
            None => policy_in_last_answer,
        }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultData {
    pub credentials: Vec<Credential>,
    pub folders: Vec<Folder>,
    #[serde(
        default,
        deserialize_with = "crate::legacy_ids::stored_org_collections"
    )]
    pub org_collections: Vec<OrgCollection>,
    pub meta: Meta,
}

#[derive(Debug, Serialize, Deserialize)]
struct KdfEnvelope {
    algo: String,
    m_kib: u32,
    t: u32,
    p: u32,
    salt: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct Envelope {
    format: String,
    version: u32,
    kdf: KdfEnvelope,
    nonce: String,
    data: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    install: Option<crate::install::InstallState>,
}

fn header_aad(env: &Envelope) -> Vec<u8> {
    format!(
        "shesh-vault-aad/1\n\
         format={}\n\
         version={}\n\
         kdf.algo={}\n\
         kdf.m_kib={}\n\
         kdf.t={}\n\
         kdf.p={}\n\
         kdf.salt={}\n\
         nonce={}\n",
        env.format,
        env.version,
        env.kdf.algo,
        env.kdf.m_kib,
        env.kdf.t,
        env.kdf.p,
        env.kdf.salt,
        env.nonce,
    )
    .into_bytes()
}

#[derive(Debug, Clone)]
struct KdfConfig {
    m_kib: u32,
    t: u32,
    p: u32,
    salt: Vec<u8>,
}

impl Default for KdfConfig {
    fn default() -> Self {
        KdfConfig {
            m_kib: DEFAULT_M_KIB,
            t: DEFAULT_T,
            p: DEFAULT_P,
            salt: Vec::new(),
        }
    }
}

#[derive(Clone)]
pub struct Vault {
    path: PathBuf,
    data: VaultData,
    kdf: KdfConfig,
    key: Zeroizing<[u8; KEY_LEN]>,
    install: Option<crate::install::InstallState>,
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vault")
            .field("path", &self.path)
            .field("credentials", &self.data.credentials.len())
            .field("folders", &self.data.folders.len())
            .field("key", &"<redacted>")
            .finish()
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn random_bytes(len: usize) -> Vec<u8> {
    std::iter::repeat_with(|| rand::rngs::OsRng.gen::<u8>())
        .take(len)
        .collect()
}

fn random_array<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    buf
}

fn derive_key(
    password: &str,
    salt: &[u8],
    m_kib: u32,
    t: u32,
    p: u32,
) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultError> {
    let params = Params::new(m_kib, t, p, Some(KEY_LEN)).map_err(|_| VaultError::Kdf)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon
        .hash_password_into(password.as_bytes(), salt, key.as_mut())
        .map_err(|_| VaultError::Kdf)?;
    Ok(key)
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SavedFile {
    Backup,
    Vault,
    Analytics,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SaveStep {
    Write,
    SyncFile,
    Rename,
    SyncDir,
}

#[cfg(not(test))]
fn injected_fault(_: SavedFile, _: SaveStep) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
use save_faults::injected_fault;

#[cfg(test)]
pub(crate) mod save_faults {
    use super::{SaveStep, SavedFile};
    use std::cell::Cell;

    pub(crate) const EVERY_STEP: [(SavedFile, SaveStep); 8] = [
        (SavedFile::Backup, SaveStep::Write),
        (SavedFile::Backup, SaveStep::SyncFile),
        (SavedFile::Backup, SaveStep::Rename),
        (SavedFile::Backup, SaveStep::SyncDir),
        (SavedFile::Vault, SaveStep::Write),
        (SavedFile::Vault, SaveStep::SyncFile),
        (SavedFile::Vault, SaveStep::Rename),
        (SavedFile::Vault, SaveStep::SyncDir),
    ];

    thread_local! {
        static ARMED: Cell<Option<(SavedFile, SaveStep)>> = const { Cell::new(None) };
    }

    pub(crate) fn fail_once_at(file: SavedFile, step: SaveStep) {
        ARMED.with(|armed| armed.set(Some((file, step))));
    }

    pub(crate) fn passed_commit_point(file: SavedFile, step: SaveStep) -> bool {
        (file, step) == (SavedFile::Vault, SaveStep::SyncDir)
    }

    pub(super) fn injected_fault(file: SavedFile, step: SaveStep) -> std::io::Result<()> {
        if ARMED.with(|armed| armed.get()) != Some((file, step)) {
            return Ok(());
        }
        ARMED.with(|armed| armed.set(None));
        Err(std::io::Error::other("injected_fault"))
    }
}

fn save_step<T>(
    file: SavedFile,
    step: SaveStep,
    op: impl FnOnce() -> std::io::Result<T>,
) -> std::io::Result<T> {
    injected_fault(file, step)?;
    op()
}

#[cfg(unix)]
fn sync_dir(dir: &Path) -> std::io::Result<()> {
    File::open(dir)?.sync_all()
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> std::io::Result<()> {
    Ok(())
}

fn replace_file(file: SavedFile, tmp: &Path, target: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let out = save_step(file, SaveStep::Write, || {
        let mut out = File::create(tmp)?;
        out.write_all(bytes)?;
        Ok(out)
    })?;
    save_step(file, SaveStep::SyncFile, || out.sync_all())?;
    drop(out);
    save_step(file, SaveStep::Rename, || std::fs::rename(tmp, target))
}

pub(crate) fn write_copy(file: SavedFile, target: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    let tmp = with_suffix(target, ".tmp");
    if let Err(e) = replace_file(file, &tmp, target, bytes) {
        let _ = std::fs::remove_file(&tmp);
        return Err(VaultError::Io(e));
    }
    let dir = target
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    save_step(file, SaveStep::SyncDir, || sync_dir(dir)).map_err(|e| match file {
        SavedFile::Vault | SavedFile::Analytics => VaultError::NotDurable(e),
        SavedFile::Backup => VaultError::Io(e),
    })
}

fn write_durably(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    write_copy(SavedFile::Backup, &with_suffix(path, ".bak"), bytes)?;
    write_copy(SavedFile::Vault, path, bytes)
}

pub fn read_install_header(
    path: &Path,
) -> Result<Option<crate::install::InstallState>, VaultError> {
    let raw = match std::fs::read(path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(VaultError::Io(e)),
    };
    let Ok(env) = serde_json::from_slice::<Envelope>(&raw) else {
        return Ok(None);
    };
    Ok(if env.format == FORMAT_TAG {
        env.install
    } else {
        None
    })
}

pub fn write_install_header(
    path: &Path,
    install: &crate::install::InstallState,
) -> Result<(), VaultError> {
    let raw = std::fs::read(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            VaultError::FileNotFound
        } else {
            VaultError::Io(e)
        }
    })?;
    let mut env: Envelope = serde_json::from_slice(&raw).map_err(|_| VaultError::Corrupt)?;
    if env.format != FORMAT_TAG || env.version != FORMAT_VERSION {
        return Err(VaultError::Corrupt);
    }
    env.install = Some(install.clone());
    let bytes = serde_json::to_vec_pretty(&env).map_err(|_| VaultError::Serialization)?;
    write_durably(path, &bytes)
}

struct Sealed {
    env: Envelope,
    salt: Vec<u8>,
    nonce: [u8; NONCE_LEN],
    ciphertext: Vec<u8>,
}

fn read_sealed(path: &Path) -> Result<Sealed, VaultError> {
    if !path.exists() {
        return Err(VaultError::FileNotFound);
    }

    let raw = std::fs::read(path)?;
    let env: Envelope = serde_json::from_slice(&raw).map_err(|_| VaultError::Corrupt)?;

    if env.format != FORMAT_TAG || env.version != FORMAT_VERSION {
        return Err(VaultError::Corrupt);
    }
    if env.kdf.algo != "argon2id" {
        return Err(VaultError::Corrupt);
    }

    let salt = BASE64
        .decode(env.kdf.salt.as_bytes())
        .map_err(|_| VaultError::Corrupt)?;
    let nonce_bytes = BASE64
        .decode(env.nonce.as_bytes())
        .map_err(|_| VaultError::Corrupt)?;
    let ciphertext = BASE64
        .decode(env.data.as_bytes())
        .map_err(|_| VaultError::Corrupt)?;

    let nonce: [u8; NONCE_LEN] = nonce_bytes.try_into().map_err(|_| VaultError::Corrupt)?;

    Ok(Sealed {
        env,
        salt,
        nonce,
        ciphertext,
    })
}

impl Vault {
    pub fn create(path: impl AsRef<Path>, master_password: &str) -> Result<Vault, VaultError> {
        Vault::create_with_install(path, master_password, None)
    }

    pub fn create_with_install(
        path: impl AsRef<Path>,
        master_password: &str,
        install: Option<crate::install::InstallState>,
    ) -> Result<Vault, VaultError> {
        let vault = Vault::new_unsaved(path, master_password, install)?;
        vault.save()?;
        Ok(vault)
    }

    pub(crate) fn new_unsaved(
        path: impl AsRef<Path>,
        master_password: &str,
        install: Option<crate::install::InstallState>,
    ) -> Result<Vault, VaultError> {
        let path = path.as_ref().to_path_buf();
        if path.exists() {
            return Err(VaultError::FileExists);
        }

        let salt = random_bytes(SALT_LEN);
        let key = derive_key(master_password, &salt, DEFAULT_M_KIB, DEFAULT_T, DEFAULT_P)?;

        let now = now_unix();
        let data = VaultData {
            credentials: Vec::new(),
            folders: Vec::new(),
            org_collections: Vec::new(),
            meta: Meta {
                created_at: now,
                last_modified: now,
                server_url: None,
                access_token: None,
                linked_email: None,
                linked_language: None,
                linked_org_name: None,
                last_sync_at: None,
                plan_max_credentials: None,
                linked_user_id: None,
                client_policy: None,
                autolock_minutes: None,
                last_server_check: None,
                transport_private_key: None,
                transport_public_key: None,
                transport_server_public_key: None,
                server_denied: false,
                pending_link: None,
                org_access: None,
                organization_id: None,
                policy_in_last_answer: false,
                credential_room: None,
                local_changes: 0,
            },
        };

        let vault = Vault {
            path,
            data,
            kdf: KdfConfig {
                m_kib: DEFAULT_M_KIB,
                t: DEFAULT_T,
                p: DEFAULT_P,
                salt,
            },
            key,
            install,
        };
        Ok(vault)
    }

    pub fn unlock(path: impl AsRef<Path>, master_password: &str) -> Result<Vault, VaultError> {
        let path = path.as_ref().to_path_buf();
        let sealed = read_sealed(&path)?;
        let kdf = &sealed.env.kdf;
        let key = derive_key(master_password, &sealed.salt, kdf.m_kib, kdf.t, kdf.p)?;
        Vault::open_sealed(path, sealed, key)
    }

    pub fn unlock_with_key(path: impl AsRef<Path>, key: &[u8]) -> Result<Vault, VaultError> {
        let path = path.as_ref().to_path_buf();
        let sealed = read_sealed(&path)?;
        if key.len() != KEY_LEN {
            return Err(VaultError::WrongPasswordOrCorrupt);
        }
        let mut held = Zeroizing::new([0u8; KEY_LEN]);
        held.copy_from_slice(key);
        Vault::open_sealed(path, sealed, held)
    }

    fn open_sealed(
        path: PathBuf,
        sealed: Sealed,
        key: Zeroizing<[u8; KEY_LEN]>,
    ) -> Result<Vault, VaultError> {
        let Sealed {
            env,
            salt,
            nonce,
            ciphertext,
        } = sealed;

        let key_bytes: &Key<Aes256Gcm> = (&*key).into();
        let cipher = Aes256Gcm::new(key_bytes);
        let nonce = Nonce::from(nonce);
        let aad = header_aad(&env);
        let opened = cipher.decrypt(
            &nonce,
            Payload {
                msg: ciphertext.as_ref(),
                aad: &aad,
            },
        );
        let plaintext = Zeroizing::new(opened.map_err(|_| VaultError::WrongPasswordOrCorrupt)?);

        let mut data: VaultData =
            serde_json::from_slice(&plaintext).map_err(|_| VaultError::Corrupt)?;
        adopt_pre_revision_sync_state(&mut data);

        Ok(Vault {
            path,
            data,
            kdf: KdfConfig {
                m_kib: env.kdf.m_kib,
                t: env.kdf.t,
                p: env.kdf.p,
                salt,
            },
            key,
            install: env.install,
        })
    }

    pub fn vault_key(&self) -> Zeroizing<[u8; KEY_LEN]> {
        self.key.clone()
    }

    pub fn save(&self) -> Result<(), VaultError> {
        let plaintext =
            Zeroizing::new(serde_json::to_vec(&self.data).map_err(|_| VaultError::Serialization)?);

        let nonce_bytes = random_array::<NONCE_LEN>();
        let mut env = Envelope {
            format: FORMAT_TAG.to_string(),
            version: FORMAT_VERSION,
            kdf: KdfEnvelope {
                algo: "argon2id".to_string(),
                m_kib: self.kdf.m_kib,
                t: self.kdf.t,
                p: self.kdf.p,
                salt: BASE64.encode(&self.kdf.salt),
            },
            nonce: BASE64.encode(&nonce_bytes),
            data: String::new(),
            install: read_install_header(&self.path)?.or_else(|| self.install.clone()),
        };

        let key_bytes: &Key<Aes256Gcm> = (&*self.key).into();
        let cipher = Aes256Gcm::new(key_bytes);
        let nonce = Nonce::from(nonce_bytes);
        let aad = header_aad(&env);
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| VaultError::Crypto)?;
        env.data = BASE64.encode(&ciphertext);

        let bytes = serde_json::to_vec_pretty(&env).map_err(|_| VaultError::Serialization)?;

        write_durably(&self.path, &bytes)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn meta(&self) -> &Meta {
        &self.data.meta
    }

    pub fn list_credentials(&self) -> Vec<&Credential> {
        self.data
            .credentials
            .iter()
            .filter(|c| !c.deleted)
            .collect()
    }

    pub fn get_credential(&self, id: Uuid) -> Option<&Credential> {
        self.data
            .credentials
            .iter()
            .find(|c| c.id == id && !c.deleted)
    }

    pub fn list_folders(&self) -> Vec<&Folder> {
        self.data.folders.iter().filter(|f| !f.deleted).collect()
    }

    pub fn add_credential(&mut self, mut cred: Credential) -> Uuid {
        let now = now_unix();
        cred.id = Uuid::new_v4();
        cred.created_at = now;
        cred.updated_at = now;
        cred.deleted = false;
        let id = cred.id;
        self.data.credentials.push(cred);
        self.touch(now);
        id
    }

    pub fn update_credential(
        &mut self,
        id: Uuid,
        mutate: impl FnOnce(&mut Credential),
    ) -> Result<(), VaultError> {
        let now = now_unix();
        let cred = self
            .data
            .credentials
            .iter_mut()
            .find(|c| c.id == id && !c.deleted)
            .ok_or(VaultError::NotFound)?;
        let before = cred.clone();
        mutate(cred);
        cred.id = id;
        let mut edited = PendingEdits::default();
        edited.record_changes(&before, cred);
        cred.rejected.forget(&edited);
        cred.pending.identity |= edited.identity;
        cred.pending.folders |= edited.folders;
        cred.pending.totp |= edited.totp;
        cred.updated_at = now;
        self.touch(now);
        Ok(())
    }

    pub fn remove_credential(&mut self, id: Uuid) -> Result<(), VaultError> {
        let now = now_unix();
        let cred = self
            .data
            .credentials
            .iter_mut()
            .find(|c| c.id == id && !c.deleted)
            .ok_or(VaultError::NotFound)?;
        if cred.is_shared {
            return Err(VaultError::ReadOnly);
        }
        cred.deleted = true;
        cred.secret_base32.clear();
        cred.updated_at = now;
        self.touch(now);
        Ok(())
    }

    pub fn bulk_set_folder(&mut self, ids: &[Uuid], folder_id: Option<Uuid>) -> usize {
        let now = now_unix();
        let mut changed = 0;
        for cred in self.data.credentials.iter_mut() {
            if cred.deleted || !ids.contains(&cred.id) {
                continue;
            }
            match folder_id {
                Some(fid) => {
                    if cred.folder_ids.contains(&fid) {
                        continue;
                    }
                    cred.folder_ids.push(fid);
                }
                None => {
                    if cred.folder_ids.is_empty() {
                        continue;
                    }
                    cred.folder_ids.clear();
                }
            }
            cred.pending.folders = true;
            cred.rejected.folders = None;
            cred.updated_at = now;
            changed += 1;
        }
        if changed > 0 {
            self.touch(now);
        }
        changed
    }

    pub fn bulk_remove_credentials(&mut self, ids: &[Uuid]) -> usize {
        let now = now_unix();
        let mut changed = 0;
        for cred in self.data.credentials.iter_mut() {
            if cred.deleted || cred.is_shared || !ids.contains(&cred.id) {
                continue;
            }
            cred.deleted = true;
            cred.secret_base32.clear();
            cred.updated_at = now;
            changed += 1;
        }
        if changed > 0 {
            self.touch(now);
        }
        changed
    }

    pub fn check_folder_name(&self, name: &str, renaming: Option<Uuid>) -> Result<(), VaultError> {
        if name.chars().count() > FOLDER_NAME_MAX_CHARS {
            return Err(VaultError::FolderNameTooLong);
        }
        if self
            .list_folders()
            .iter()
            .any(|f| server_name_key(&f.name) == server_name_key(name) && Some(f.id) != renaming)
        {
            return Err(VaultError::FolderNameTaken);
        }
        Ok(())
    }

    pub fn add_folder(&mut self, name: impl Into<String>) -> Uuid {
        let id = Uuid::new_v4();
        let now = now_unix();
        let position = self.data.folders.len() as i32;
        self.data.folders.push(Folder {
            id,
            name: name.into(),
            server_id: None,
            position,
            updated_at: now,
            deleted: false,
            pending_rename: false,
        });
        self.touch(now);
        id
    }

    pub fn rename_folder(&mut self, id: Uuid, name: impl Into<String>) -> Result<(), VaultError> {
        let now = now_unix();
        let folder = self
            .data
            .folders
            .iter_mut()
            .find(|f| f.id == id && !f.deleted)
            .ok_or(VaultError::NotFound)?;
        folder.name = name.into();
        folder.updated_at = now;
        folder.pending_rename = true;
        self.touch(now);
        Ok(())
    }

    pub fn remove_folder(&mut self, id: Uuid) -> Result<(), VaultError> {
        let now = now_unix();
        let folder = self
            .data
            .folders
            .iter_mut()
            .find(|f| f.id == id && !f.deleted)
            .ok_or(VaultError::NotFound)?;
        folder.deleted = true;
        folder.updated_at = now;
        for cred in self.data.credentials.iter_mut() {
            if cred.folder_ids.contains(&id) {
                cred.folder_ids.retain(|fid| *fid != id);
                cred.rejected.folders = None;
                cred.updated_at = now;
            }
        }
        self.touch(now);
        Ok(())
    }

    pub fn change_master_password(&mut self, new_password: &str) -> Result<(), VaultError> {
        let salt = random_bytes(SALT_LEN);
        let key = derive_key(new_password, &salt, self.kdf.m_kib, self.kdf.t, self.kdf.p)?;
        let mut next = self.clone();
        next.kdf.salt = salt;
        next.key = key;
        let saved = next.save();
        if reached_disk(&saved) {
            *self = next;
        }
        saved
    }

    pub fn data(&self) -> &VaultData {
        &self.data
    }

    pub fn data_mut(&mut self) -> &mut VaultData {
        &mut self.data
    }

    pub fn is_linked(&self) -> bool {
        self.data.meta.access_token.is_some()
    }

    pub fn server_url(&self) -> Option<&str> {
        self.data.meta.server_url.as_deref()
    }

    pub fn access_token(&self) -> Option<&str> {
        self.data.meta.access_token.as_deref()
    }

    pub fn linked_email(&self) -> Option<&str> {
        self.data.meta.linked_email.as_deref()
    }

    pub fn linked_language(&self) -> Option<&str> {
        self.data.meta.linked_language.as_deref()
    }

    pub fn linked_org_name(&self) -> Option<&str> {
        self.data.meta.linked_org_name.as_deref()
    }

    pub fn org_collections(&self) -> &[OrgCollection] {
        &self.data.org_collections
    }

    pub fn plan_max_credentials(&self) -> Option<i64> {
        self.data.meta.plan_max_credentials
    }

    pub fn credential_room(&self) -> Option<CredentialRoom> {
        self.data.meta.credential_room
    }

    pub fn own_credential_count(&self) -> u64 {
        self.data
            .credentials
            .iter()
            .filter(|c| !c.deleted && !c.is_shared)
            .count() as u64
    }

    pub fn local_changes(&self) -> u64 {
        self.data.meta.local_changes
    }

    pub fn count_local_change(&mut self) {
        self.data.meta.local_changes = self.data.meta.local_changes.wrapping_add(1);
    }

    pub fn last_sync_at(&self) -> Option<i64> {
        self.data.meta.last_sync_at
    }

    pub fn linked_user_id(&self) -> Option<&str> {
        self.data.meta.linked_user_id.as_deref()
    }

    pub fn set_linked_user_id(&mut self, user_id: Option<String>) {
        if self.data.meta.linked_user_id == user_id {
            return;
        }
        self.data.meta.linked_user_id = user_id;
        self.touch(now_unix());
    }

    pub fn client_policy(&self) -> Option<&crate::policy::StoredClientPolicy> {
        self.data.meta.client_policy.as_ref()
    }

    pub fn set_client_policy(&mut self, policy: Option<crate::policy::StoredClientPolicy>) {
        self.data.meta.client_policy = policy;
        self.touch(now_unix());
    }

    pub fn effective_policies(&self) -> Option<crate::policy::Policies> {
        crate::policy::effective_policies(self.client_policy())
    }

    pub fn last_server_check(&self) -> Option<i64> {
        self.data.meta.last_server_check
    }

    pub fn set_last_server_check(&mut self, at: i64) {
        self.data.meta.last_server_check = Some(at);
        self.touch(now_unix());
    }

    pub fn server_denied(&self) -> bool {
        self.data.meta.server_denied
    }

    pub fn set_server_denied(&mut self, denied: bool) {
        self.data.meta.server_denied = denied;
        self.touch(now_unix());
    }

    pub fn codes_locked(&self, now: i64) -> bool {
        self.server_denied()
            || crate::policy::codes_locked_offline(
                self.client_policy(),
                self.last_server_check(),
                self.server_denied(),
                now,
            )
    }

    pub fn org_access_granted(&self) -> bool {
        let meta = &self.data.meta;
        grants_org_access(
            self.client_policy(),
            meta.org_access.as_deref(),
            meta.organization_id.as_deref(),
            meta.policy_in_last_answer,
        )
    }

    pub fn org_material_usable(&self, now: i64) -> bool {
        self.org_access_granted() && !self.codes_locked(now)
    }

    pub fn set_org_access(
        &mut self,
        org_access: Option<String>,
        organization_id: Option<String>,
        policy_in_last_answer: bool,
    ) {
        self.data.meta.org_access = org_access;
        self.data.meta.organization_id = organization_id;
        self.data.meta.policy_in_last_answer = policy_in_last_answer;
        self.touch(now_unix());
    }

    pub fn autolock_minutes(&self) -> i64 {
        crate::policy::effective_autolock(self.client_policy(), self.data.meta.autolock_minutes)
    }

    pub fn set_autolock_minutes(&mut self, minutes: i64) -> i64 {
        let clamped = crate::policy::clamp_autolock(
            minutes,
            crate::policy::autolock_ceiling(self.client_policy()),
        );
        if self.data.meta.autolock_minutes != Some(clamped) {
            self.data.meta.autolock_minutes = Some(clamped);
            self.touch(now_unix());
        }
        clamped
    }

    pub fn set_link(
        &mut self,
        server_url: String,
        access_token: String,
        email: Option<String>,
        language: Option<String>,
    ) {
        self.data.meta.server_url = Some(server_url);
        self.data.meta.access_token = Some(access_token);
        self.data.meta.linked_email = email;
        self.data.meta.linked_language = language;
        self.touch(now_unix());
    }

    pub fn set_linked_language(&mut self, language: String) {
        self.data.meta.linked_language = Some(language);
        self.touch(now_unix());
    }

    pub fn set_plan_max_credentials(&mut self, max: Option<i64>) {
        self.data.meta.plan_max_credentials = max;
        self.touch(now_unix());
    }

    pub fn set_credential_room(&mut self, room: Option<CredentialRoom>) {
        self.data.meta.credential_room = room;
        self.touch(now_unix());
    }

    pub fn set_access_token(&mut self, access_token: String) {
        self.data.meta.access_token = Some(access_token);
        self.touch(now_unix());
    }

    pub fn clear_link(&mut self) {
        self.data.meta.server_url = None;
        self.data.meta.access_token = None;
        self.data.meta.linked_email = None;
        self.data.meta.linked_language = None;
        self.data.meta.last_sync_at = None;
        self.data.meta.plan_max_credentials = None;
        self.data.meta.credential_room = None;
        self.data.meta.linked_user_id = None;
        self.data.meta.client_policy = None;
        self.data.meta.last_server_check = None;
        self.data.meta.server_denied = false;
        self.data.meta.transport_private_key = None;
        self.data.meta.transport_public_key = None;
        self.data.meta.transport_server_public_key = None;
        self.data.meta.org_access = None;
        self.data.meta.organization_id = None;
        self.data.meta.policy_in_last_answer = false;
        self.touch(now_unix());
    }

    pub fn set_last_sync_at(&mut self, ts: i64) {
        self.data.meta.last_sync_at = Some(ts);
        self.touch(now_unix());
    }

    pub fn transport_private_key(&self) -> Option<&str> {
        self.data.meta.transport_private_key.as_deref()
    }

    pub fn transport_public_key(&self) -> Option<&str> {
        self.data.meta.transport_public_key.as_deref()
    }

    pub fn transport_server_public_key(&self) -> Option<&str> {
        self.data.meta.transport_server_public_key.as_deref()
    }

    pub fn set_transport_device_keys(&mut self, private_key: String, public_key: String) {
        self.data.meta.transport_private_key = Some(private_key);
        self.data.meta.transport_public_key = Some(public_key);
        self.touch(now_unix());
    }

    pub fn set_transport_server_public_key(&mut self, key: String) {
        self.data.meta.transport_server_public_key = Some(key);
        self.touch(now_unix());
    }

    pub fn pending_link(&self) -> Option<&PendingLink> {
        self.data.meta.pending_link.as_ref()
    }

    pub fn set_pending_link(&mut self, pending: Option<PendingLink>) {
        self.data.meta.pending_link = pending;
        self.touch(now_unix());
    }

    fn touch(&mut self, now: i64) {
        self.data.meta.last_modified = now;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_credential(label: &str, secret: &str) -> Credential {
        Credential {
            id: Uuid::nil(),
            label: label.to_string(),
            account: Some("user@example.com".to_string()),
            secret_base32: secret.to_string(),
            algorithm: "SHA1".to_string(),
            digits: 6,
            period: 30,
            folder_ids: Vec::new(),
            logo: None,
            server_id: None,
            created_at: 0,
            updated_at: 0,
            deleted: false,
            is_shared: false,
            shared_by: None,
            collection_ids: Vec::new(),
            server_revision: None,
            pending: PendingEdits::default(),
            create_attempt: None,
            rejected: Default::default(),
            position: None,
        }
    }

    fn tmp_vault_path() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.vault");
        (dir, path)
    }

    #[test]
    fn create_unlock_roundtrip_with_data() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        let id;
        {
            let mut v = Vault::create(&path, &password).unwrap();
            id = v.add_credential(sample_credential("GitHub", "JBSWY3DPEHPK3PXP"));
            let fid = v.add_folder("Work");
            v.update_credential(id, |c| c.folder_ids.push(fid)).unwrap();
            v.save().unwrap();
        }

        let v = Vault::unlock(&path, &password).unwrap();
        let creds = v.list_credentials();
        assert_eq!(creds.len(), 1);
        assert_eq!(creds[0].label, "GitHub");
        assert_eq!(creds[0].secret_base32, "JBSWY3DPEHPK3PXP");
        assert_eq!(v.list_folders().len(), 1);
        assert_eq!(v.list_folders()[0].name, "Work");
        assert_eq!(v.get_credential(id).unwrap().folder_ids.len(), 1);
    }

    #[test]
    fn create_fails_if_file_exists() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        Vault::create(&path, &password).unwrap();
        let err = Vault::create(&path, &password).unwrap_err();
        assert!(matches!(err, VaultError::FileExists));
    }

    #[test]
    fn unlock_missing_file_is_file_not_found() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        let err = Vault::unlock(&path, &password).unwrap_err();
        assert!(matches!(err, VaultError::FileNotFound));
    }

    #[test]
    fn wrong_password_gives_distinct_error() {
        let password = Uuid::new_v4().to_string();
        let wrong_password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        Vault::create(&path, &password).unwrap();
        let err = Vault::unlock(&path, &wrong_password).unwrap_err();
        assert!(
            matches!(err, VaultError::WrongPasswordOrCorrupt),
            "got {err:?}"
        );
    }

    #[test]
    fn tampered_ciphertext_fails_authentication() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        Vault::create(&path, &password).unwrap();

        let raw = std::fs::read_to_string(&path).unwrap();
        let mut env: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let data = env["data"].as_str().unwrap().to_string();
        let mut bytes = BASE64.decode(data.as_bytes()).unwrap();
        bytes[0] ^= 0xFF;
        env["data"] = serde_json::Value::String(BASE64.encode(&bytes));
        std::fs::write(&path, serde_json::to_vec(&env).unwrap()).unwrap();

        let err = Vault::unlock(&path, &password).unwrap_err();
        assert!(
            matches!(err, VaultError::WrongPasswordOrCorrupt),
            "got {err:?}"
        );
    }

    #[test]
    fn malformed_file_is_corrupt() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        std::fs::write(&path, b"{ this is not json").unwrap();
        let err = Vault::unlock(&path, &password).unwrap_err();
        assert!(matches!(err, VaultError::Corrupt), "got {err:?}");
    }

    #[test]
    fn save_is_atomic_no_tmp_left_and_bak_created() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        let tmp = with_suffix(&path, ".tmp");
        let bak = with_suffix(&path, ".bak");

        let mut v = Vault::create(&path, &password).unwrap();
        assert!(path.exists());
        assert!(!tmp.exists(), "tmp must not linger after save");
        assert!(bak.exists(), "every save writes the backup first");
        assert!(!with_suffix(&bak, ".tmp").exists());

        v.add_credential(sample_credential("Acme", "JBSWY3DPEHPK3PXP"));
        v.save().unwrap();
        assert!(!tmp.exists(), "tmp must not linger after save");
        assert!(!with_suffix(&bak, ".tmp").exists());
        assert_eq!(std::fs::read(&bak).unwrap(), std::fs::read(&path).unwrap());
    }

    #[test]
    fn a_folder_rename_is_kept_pending_and_saved() {
        let (_dir, path) = tmp_vault_path();
        let password = Uuid::new_v4().to_string();
        let mut v = Vault::create(&path, &password).unwrap();
        let id = v.add_folder("Work");
        assert!(!v.data().folders[0].pending_rename);

        v.rename_folder(id, "Office").unwrap();
        v.save().unwrap();

        let reopened = Vault::unlock(&path, &password).unwrap();
        assert!(reopened.data().folders[0].pending_rename);
    }

    #[test]
    fn a_folder_name_is_checked_like_the_server_checks_it() {
        let (_dir, path) = tmp_vault_path();
        let mut v = Vault::create(&path, &Uuid::new_v4().to_string()).unwrap();
        let work = v.add_folder("Work");
        let home = v.add_folder("Home");

        assert!(v.check_folder_name(&"x".repeat(100), None).is_ok());
        assert!(v.check_folder_name(&"ש".repeat(100), None).is_ok());
        assert!(matches!(
            v.check_folder_name(&"x".repeat(101), None),
            Err(VaultError::FolderNameTooLong)
        ));
        assert!(matches!(
            v.check_folder_name("Work", None),
            Err(VaultError::FolderNameTaken)
        ));
        assert!(matches!(
            v.check_folder_name("Work", Some(home)),
            Err(VaultError::FolderNameTaken)
        ));
        assert!(v.check_folder_name("Work", Some(work)).is_ok());
        assert!(v.check_folder_name("work", None).is_ok());

        v.remove_folder(work).unwrap();
        assert!(v.check_folder_name("Work", None).is_ok());
    }

    #[test]
    fn folder_names_the_server_strips_to_the_same_name_are_taken() {
        let (_dir, path) = tmp_vault_path();
        let mut v = Vault::create(&path, &Uuid::new_v4().to_string()).unwrap();
        v.add_folder("Work");
        let pasted = v.add_folder("\u{1c}Home\u{1f}");

        assert!(matches!(
            v.check_folder_name("\u{1c}Work", None),
            Err(VaultError::FolderNameTaken)
        ));
        assert!(matches!(
            v.check_folder_name("Home", None),
            Err(VaultError::FolderNameTaken)
        ));
        assert!(v.check_folder_name("Home", Some(pasted)).is_ok());
        assert_eq!(server_name_key("\u{1c}\u{1f} "), "");
    }

    #[test]
    fn tombstone_removal_hides_but_retains_record() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        let mut v = Vault::create(&path, &password).unwrap();
        let id = v.add_credential(sample_credential("Secret", "JBSWY3DPEHPK3PXP"));
        assert_eq!(v.list_credentials().len(), 1);

        v.remove_credential(id).unwrap();
        assert_eq!(v.list_credentials().len(), 0);
        assert!(v.get_credential(id).is_none());

        let raw_record = v.data.credentials.iter().find(|c| c.id == id).unwrap();
        assert!(raw_record.deleted);
        assert_eq!(raw_record.secret_base32, "");

        assert!(matches!(v.remove_credential(id), Err(VaultError::NotFound)));
    }

    #[test]
    fn bulk_set_folder_adds_without_duplicating_or_touching_others() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        let mut v = Vault::create(&path, &password).unwrap();
        let work = v.add_folder("Work");
        let a = v.add_credential(sample_credential("A", "JBSWY3DPEHPK3PXP"));
        let b = v.add_credential(sample_credential("B", "JBSWY3DPEHPK3PXP"));
        let untouched = v.add_credential(sample_credential("C", "JBSWY3DPEHPK3PXP"));
        v.update_credential(a, |c| c.folder_ids.push(work)).unwrap();
        let a_stamp = v.get_credential(a).unwrap().updated_at;
        let c_stamp = v.get_credential(untouched).unwrap().updated_at;

        assert_eq!(v.bulk_set_folder(&[a, b], Some(work)), 1);
        assert_eq!(v.get_credential(a).unwrap().folder_ids, vec![work]);
        assert_eq!(v.get_credential(b).unwrap().folder_ids, vec![work]);
        assert!(v.get_credential(untouched).unwrap().folder_ids.is_empty());
        assert_eq!(v.get_credential(a).unwrap().updated_at, a_stamp);
        assert_eq!(v.get_credential(untouched).unwrap().updated_at, c_stamp);
    }

    #[test]
    fn bulk_set_folder_with_none_clears_assignments() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        let mut v = Vault::create(&path, &password).unwrap();
        let work = v.add_folder("Work");
        let home = v.add_folder("Home");
        let a = v.add_credential(sample_credential("A", "JBSWY3DPEHPK3PXP"));
        let b = v.add_credential(sample_credential("B", "JBSWY3DPEHPK3PXP"));
        v.update_credential(a, |c| c.folder_ids = vec![work, home])
            .unwrap();
        v.update_credential(b, |c| c.folder_ids = vec![home])
            .unwrap();

        assert_eq!(v.bulk_set_folder(&[a, b], None), 2);
        assert!(v.get_credential(a).unwrap().folder_ids.is_empty());
        assert!(v.get_credential(b).unwrap().folder_ids.is_empty());
        assert_eq!(v.bulk_set_folder(&[a, b], None), 0);
    }

    #[test]
    fn bulk_set_folder_skips_unknown_and_deleted_ids() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        let mut v = Vault::create(&path, &password).unwrap();
        let work = v.add_folder("Work");
        let live = v.add_credential(sample_credential("Live", "JBSWY3DPEHPK3PXP"));
        let gone = v.add_credential(sample_credential("Gone", "JBSWY3DPEHPK3PXP"));
        v.remove_credential(gone).unwrap();

        let changed = v.bulk_set_folder(&[live, gone, Uuid::new_v4()], Some(work));
        assert_eq!(changed, 1);
        assert_eq!(v.get_credential(live).unwrap().folder_ids, vec![work]);
    }

    #[test]
    fn bulk_remove_credentials_tombstones_each_once() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        let mut v = Vault::create(&path, &password).unwrap();
        let a = v.add_credential(sample_credential("A", "JBSWY3DPEHPK3PXP"));
        let b = v.add_credential(sample_credential("B", "JBSWY3DPEHPK3PXP"));
        let keep = v.add_credential(sample_credential("Keep", "JBSWY3DPEHPK3PXP"));

        assert_eq!(v.bulk_remove_credentials(&[a, b]), 2);
        assert_eq!(v.list_credentials().len(), 1);
        assert_eq!(v.list_credentials()[0].id, keep);
        for id in [a, b] {
            let raw = v.data.credentials.iter().find(|c| c.id == id).unwrap();
            assert!(raw.deleted);
            assert_eq!(raw.secret_base32, "");
        }
        assert_eq!(v.bulk_remove_credentials(&[a, b]), 0);
    }

    fn mark_shared(v: &mut Vault, id: Uuid, org: &str) {
        let c = v
            .data
            .credentials
            .iter_mut()
            .find(|c| c.id == id)
            .expect("credential");
        c.is_shared = true;
        c.shared_by = Some(org.to_string());
    }

    #[test]
    fn an_organization_code_cannot_be_deleted() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        let mut v = Vault::create(&path, &password).unwrap();
        let shared = v.add_credential(sample_credential("Acme Admin", "JBSWY3DPEHPK3PXP"));
        mark_shared(&mut v, shared, "Acme Ltd");

        assert!(matches!(
            v.remove_credential(shared),
            Err(VaultError::ReadOnly)
        ));
        assert_eq!(v.list_credentials().len(), 1);
        assert!(!v.data.credentials[0].deleted);
        assert_eq!(v.data.credentials[0].secret_base32, "JBSWY3DPEHPK3PXP");
    }

    #[test]
    fn bulk_delete_keeps_organization_codes_and_removes_the_rest() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        let mut v = Vault::create(&path, &password).unwrap();
        let mine = v.add_credential(sample_credential("Mine", "JBSWY3DPEHPK3PXP"));
        let shared = v.add_credential(sample_credential("Acme Admin", "JBSWY3DPEHPK3PXP"));
        mark_shared(&mut v, shared, "Acme Ltd");

        assert_eq!(v.bulk_remove_credentials(&[mine, shared]), 1);
        assert_eq!(v.list_credentials().len(), 1);
        assert_eq!(v.list_credentials()[0].id, shared);
    }

    #[test]
    fn an_organization_code_can_still_be_filed_in_a_folder() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        let mut v = Vault::create(&path, &password).unwrap();
        let work = v.add_folder("Work");
        let shared = v.add_credential(sample_credential("Acme Admin", "JBSWY3DPEHPK3PXP"));
        mark_shared(&mut v, shared, "Acme Ltd");

        assert_eq!(v.bulk_set_folder(&[shared], Some(work)), 1);
        assert_eq!(v.get_credential(shared).unwrap().folder_ids, vec![work]);
        assert_eq!(v.bulk_set_folder(&[shared], None), 1);
        assert!(v.get_credential(shared).unwrap().folder_ids.is_empty());
    }

    #[test]
    fn a_credential_without_the_added_fields_still_loads() {
        let raw = r#"{
            "id": "00000000-0000-0000-0000-000000000001",
            "label": "GitHub",
            "account": null,
            "secret_base32": "JBSWY3DPEHPK3PXP",
            "algorithm": "SHA1",
            "digits": 6,
            "period": 30,
            "folder_ids": [],
            "logo": null,
            "server_id": null,
            "created_at": 0,
            "updated_at": 0,
            "deleted": false
        }"#;
        let c: Credential = serde_json::from_str(raw).unwrap();
        assert!(!c.is_shared);
        assert!(c.shared_by.is_none());
        assert!(c.collection_ids.is_empty());
    }

    #[test]
    fn a_number_survives_a_save_and_a_code_without_one_is_stored_as_before() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        let mut v = Vault::create(&path, &password).unwrap();
        v.add_credential(Credential {
            position: Some(4),
            ..sample_credential("Numbered", &random_secret())
        });
        v.add_credential(sample_credential("Local", &random_secret()));
        v.save().unwrap();

        let reopened = Vault::unlock(&path, &password).unwrap();

        let [numbered, local] = reopened.list_credentials()[..] else {
            panic!("two codes were saved");
        };
        assert_eq!((numbered.position, local.position), (Some(4), None));
        let stored = serde_json::to_value(local).unwrap();
        assert!(stored.get("position").is_none());
    }

    #[test]
    fn the_organization_collections_survive_a_save_reload_roundtrip() {
        let password = Uuid::new_v4().to_string();
        const MARKETING: &str = "d3f1a7c2-5b84-4e19-9a6d-2c7e0b5f8a41";
        let (_dir, path) = tmp_vault_path();
        let shared;
        {
            let mut v = Vault::create(&path, &password).unwrap();
            shared = v.add_credential(sample_credential("AWS Production", "JBSWY3DPEHPK3PXP"));
            mark_shared(&mut v, shared, "Acme Ltd");
            v.data_mut().org_collections = vec![OrgCollection {
                id: MARKETING.to_string(),
                name: "Marketing".to_string(),
            }];
            v.data_mut().meta.linked_org_name = Some("Acme Ltd".to_string());
            if let Some(c) = v.data_mut().credentials.iter_mut().find(|c| c.id == shared) {
                c.collection_ids = vec![MARKETING.to_string()];
            }
            v.save().unwrap();
        }
        let v = Vault::unlock(&path, &password).unwrap();
        assert_eq!(v.org_collections().len(), 1);
        assert_eq!(v.org_collections()[0].id, MARKETING);
        assert_eq!(v.org_collections()[0].name, "Marketing");
        assert_eq!(v.linked_org_name(), Some("Acme Ltd"));
        let c = v.get_credential(shared).unwrap();
        assert!(c.is_shared);
        assert_eq!(c.shared_by.as_deref(), Some("Acme Ltd"));
        assert_eq!(c.collection_ids, vec![MARKETING.to_string()]);
    }

    #[test]
    fn bulk_operations_survive_a_save_reload_roundtrip() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        let (work, kept, deleted);
        {
            let mut v = Vault::create(&path, &password).unwrap();
            work = v.add_folder("Work");
            kept = v.add_credential(sample_credential("Kept", "JBSWY3DPEHPK3PXP"));
            deleted = v.add_credential(sample_credential("Deleted", "JBSWY3DPEHPK3PXP"));
            v.bulk_set_folder(&[kept, deleted], Some(work));
            v.bulk_remove_credentials(&[deleted]);
            v.save().unwrap();
        }
        let v = Vault::unlock(&path, &password).unwrap();
        assert_eq!(v.list_credentials().len(), 1);
        assert_eq!(v.get_credential(kept).unwrap().folder_ids, vec![work]);
        assert!(v
            .data
            .credentials
            .iter()
            .any(|c| c.id == deleted && c.deleted));
    }

    #[test]
    fn change_master_password_roundtrip() {
        let old_password = Uuid::new_v4().to_string();
        let new_password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        let id;
        {
            let mut v = Vault::create(&path, &old_password).unwrap();
            id = v.add_credential(sample_credential("Bank", "JBSWY3DPEHPK3PXP"));
            v.change_master_password(&new_password).unwrap();
        }

        assert!(matches!(
            Vault::unlock(&path, &old_password),
            Err(VaultError::WrongPasswordOrCorrupt)
        ));

        let v = Vault::unlock(&path, &new_password).unwrap();
        assert_eq!(v.list_credentials().len(), 1);
        assert_eq!(v.get_credential(id).unwrap().label, "Bank");
    }

    #[test]
    fn change_master_password_refreshes_the_backup() {
        let old_password = Uuid::new_v4().to_string();
        let new_password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        let bak = with_suffix(&path, ".bak");
        {
            let mut v = Vault::create(&path, &old_password).unwrap();
            v.add_credential(sample_credential("Bank", "JBSWY3DPEHPK3PXP"));
            v.save().unwrap();
            assert!(bak.exists());
            v.change_master_password(&new_password).unwrap();
        }

        assert!(bak.exists(), "the backup must survive a password change");
        assert!(
            matches!(
                Vault::unlock(&bak, &old_password),
                Err(VaultError::WrongPasswordOrCorrupt)
            ),
            "the old password must not open the backup"
        );
        let backup =
            Vault::unlock(&bak, &new_password).expect("the backup opens with the new password");
        assert_eq!(backup.list_credentials().len(), 1);
        assert_eq!(backup.list_credentials()[0].label, "Bank");
    }

    #[test]
    fn removing_a_folder_lets_a_refused_folder_change_be_sent_again() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        let mut v = Vault::create(&path, &password).unwrap();
        let home = v.add_folder("Home");
        let work = v.add_folder("Work");
        let cid = v.add_credential(sample_credential("Mail", &random_secret()));
        v.update_credential(cid, |c| c.folder_ids = vec![home, work])
            .unwrap();
        let cred = v.data.credentials.iter_mut().find(|c| c.id == cid).unwrap();
        cred.rejected.folders = Some("invalid_value".into());

        v.remove_folder(work).unwrap();

        let cred = v.get_credential(cid).unwrap();
        assert_eq!(cred.folder_ids, vec![home]);
        assert!(cred.pending.folders);
        assert!(cred.rejected.folders.is_none());
    }

    #[test]
    fn folder_rename_and_remove_cleans_references() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        let mut v = Vault::create(&path, &password).unwrap();
        let fid = v.add_folder("Personal");
        let cid = v.add_credential(sample_credential("Mail", "JBSWY3DPEHPK3PXP"));
        v.update_credential(cid, |c| c.folder_ids.push(fid))
            .unwrap();

        v.rename_folder(fid, "Home").unwrap();
        assert_eq!(v.list_folders()[0].name, "Home");

        v.remove_folder(fid).unwrap();
        assert_eq!(v.list_folders().len(), 0);
        assert!(v.get_credential(cid).unwrap().folder_ids.is_empty());

        assert!(matches!(v.remove_folder(fid), Err(VaultError::NotFound)));
    }

    use crate::policy::{Policies, PolicyPayload, StoredClientPolicy};

    fn stored_policy(max_autolock: Option<i64>, forbid_export: bool) -> StoredClientPolicy {
        StoredClientPolicy {
            payload: Some(PolicyPayload {
                client: "desktop".into(),
                org_id: "3f2b8c1e-6a4d-4e0b-9c7a-2d5e8f1a4b6c".into(),
                org_name: "Acme Ltd".into(),
                policy_version: 7,
                subject_user_id: "8c4d2b1a-7e6f-4a3b-9c2d-1e0f5a6b7c8d".into(),
                issued_at: 1_770_000_000,
                expires_at: 1_770_604_800,
                key_id: "0123456789abcdef".into(),
                policies: Policies {
                    require_passcode: true,
                    forbid_export,
                    max_autolock_minutes: max_autolock,
                    min_app_version: Some("0.1.30".into()),
                    ..Default::default()
                },
            }),
            fail_closed: false,
        }
    }

    #[test]
    fn the_client_policy_round_trips_inside_the_encrypted_payload() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        {
            let mut v = Vault::create(&path, &password).unwrap();
            v.set_client_policy(Some(stored_policy(Some(15), true)));
            v.set_linked_user_id(Some("8c4d2b1a-7e6f-4a3b-9c2d-1e0f5a6b7c8d".into()));
            v.save().unwrap();
        }
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("Acme Ltd"));

        let v = Vault::unlock(&path, &password).unwrap();
        let policy = v.effective_policies().unwrap();
        assert!(policy.forbid_export);
        assert!(policy.require_passcode);
        assert_eq!(policy.max_autolock_minutes, Some(15));
        assert_eq!(
            v.linked_user_id(),
            Some("8c4d2b1a-7e6f-4a3b-9c2d-1e0f5a6b7c8d")
        );
    }

    #[test]
    fn a_vault_without_a_policy_field_still_loads_and_is_unmanaged() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        {
            let mut v = Vault::create(&path, &password).unwrap();
            v.add_credential(sample_credential("Old", "JBSWY3DPEHPK3PXP"));
            v.set_client_policy(Some(stored_policy(Some(15), true)));
            v.save().unwrap();
        }
        let raw = std::fs::read_to_string(&path).unwrap();
        let env: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(
            env["version"], FORMAT_VERSION,
            "an additive payload field must not move the envelope version"
        );
        assert_eq!(env["format"], FORMAT_TAG);

        let mut v = Vault::unlock(&path, &password).unwrap();
        v.data_mut().meta.client_policy = None;
        v.data_mut().meta.autolock_minutes = None;
        v.data_mut().meta.linked_user_id = None;
        v.save().unwrap();

        let v = Vault::unlock(&path, &password).unwrap();
        assert!(v.client_policy().is_none());
        assert!(v.effective_policies().is_none());
        assert_eq!(v.list_credentials().len(), 1);
        assert_eq!(
            v.autolock_minutes(),
            crate::policy::DEFAULT_AUTOLOCK_MINUTES
        );
    }

    #[test]
    fn autolock_is_owned_by_rust_and_clamped_to_the_org_ceiling() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        let mut v = Vault::create(&path, &password).unwrap();

        assert_eq!(v.set_autolock_minutes(30), 30);
        assert_eq!(v.autolock_minutes(), 30);
        assert_eq!(v.set_autolock_minutes(0), 0);

        v.set_client_policy(Some(stored_policy(Some(15), false)));
        assert_eq!(v.autolock_minutes(), 15);
        v.set_autolock_minutes(30);
        assert_eq!(v.autolock_minutes(), 15);
        v.save().unwrap();
        let v = Vault::unlock(&path, &password).unwrap();
        assert_eq!(v.autolock_minutes(), 15);
        assert_eq!(v.data().meta.autolock_minutes, Some(15));

        let mut v = v;
        assert_eq!(v.set_autolock_minutes(1), 1);
        assert_eq!(v.autolock_minutes(), 1);
    }

    #[test]
    fn a_fail_closed_policy_pins_autolock_to_one_minute() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        let mut v = Vault::create(&path, &password).unwrap();
        v.set_autolock_minutes(30);
        let mut policy = stored_policy(None, false);
        policy.fail_closed = true;
        v.set_client_policy(Some(policy));
        assert_eq!(v.autolock_minutes(), 1);
        assert!(v.effective_policies().unwrap().forbid_export);
    }

    #[test]
    fn clearing_the_link_clears_the_policy_but_keeps_the_autolock_choice() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        let mut v = Vault::create(&path, &password).unwrap();
        v.set_link(
            "https://shesh.net".into(),
            "tok".into(),
            Some("a@b.c".into()),
            Some("he".into()),
        );
        v.set_linked_user_id(Some("8c4d2b1a-7e6f-4a3b-9c2d-1e0f5a6b7c8d".into()));
        v.set_client_policy(Some(stored_policy(Some(15), true)));
        v.set_autolock_minutes(30);

        v.clear_link();
        assert!(v.client_policy().is_none());
        assert!(v.effective_policies().is_none());
        assert_eq!(v.linked_user_id(), None);
        assert_eq!(v.autolock_minutes(), 15);
    }

    use crate::install::InstallState;

    fn install(id: &str, dir: &str) -> InstallState {
        InstallState {
            install_id: id.to_string(),
            exe_dir: dir.to_string(),
            ..InstallState::default()
        }
    }

    fn crypto_fields(path: &Path) -> (String, String, String) {
        let raw = std::fs::read_to_string(path).unwrap();
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        (
            v["data"].as_str().unwrap().to_string(),
            v["nonce"].as_str().unwrap().to_string(),
            v["kdf"]["salt"].as_str().unwrap().to_string(),
        )
    }

    #[test]
    fn a_header_only_write_keeps_the_ciphertext_byte_identical() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        {
            let mut v = Vault::create(&path, &password).unwrap();
            v.add_credential(sample_credential("GitHub", "JBSWY3DPEHPK3PXP"));
            v.save().unwrap();
        }
        let before = crypto_fields(&path);

        write_install_header(&path, &install("id-1", r"D:\Portable\Shesh")).unwrap();

        assert_eq!(crypto_fields(&path), before, "ciphertext must not change");
        assert_eq!(
            read_install_header(&path).unwrap().unwrap().install_id,
            "id-1"
        );

        let v = Vault::unlock(&path, &password).unwrap();
        assert_eq!(v.list_credentials().len(), 1);
        assert_eq!(v.list_credentials()[0].label, "GitHub");
    }

    #[test]
    fn a_second_header_write_replaces_the_first() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        Vault::create(&path, &password).unwrap();
        write_install_header(&path, &install("id-1", r"D:\A")).unwrap();
        let after_first = crypto_fields(&path);

        let mut next = install("id-2", r"D:\B");
        next.forced_skip_version = "2.0.0".to_string();
        next.forced_skips_used = 2;
        write_install_header(&path, &next).unwrap();

        assert_eq!(crypto_fields(&path), after_first);
        let back = read_install_header(&path).unwrap().unwrap();
        assert_eq!(back, next);
    }

    #[test]
    fn saving_the_vault_preserves_a_header_written_while_locked() {
        let password = Uuid::new_v4().to_string();
        let new_password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        let mut v = Vault::create(&path, &password).unwrap();

        write_install_header(&path, &install("id-locked", r"D:\Shesh")).unwrap();

        v.add_credential(sample_credential("Acme", "JBSWY3DPEHPK3PXP"));
        v.save().unwrap();
        assert_eq!(
            read_install_header(&path).unwrap().unwrap().install_id,
            "id-locked"
        );

        v.change_master_password(&new_password).unwrap();
        assert_eq!(
            read_install_header(&path).unwrap().unwrap().install_id,
            "id-locked"
        );
        assert!(Vault::unlock(&path, &new_password).is_ok());
    }

    #[test]
    fn create_can_seed_the_header_in_the_first_write() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        let seed = install("id-seed", r"D:\Shesh");
        let v = Vault::create_with_install(&path, &password, Some(seed.clone())).unwrap();
        assert_eq!(read_install_header(&path).unwrap().unwrap(), seed);
        drop(v);
        let mut v = Vault::unlock(&path, &password).unwrap();
        v.add_credential(sample_credential("Acme", "JBSWY3DPEHPK3PXP"));
        v.save().unwrap();
        assert_eq!(read_install_header(&path).unwrap().unwrap(), seed);
    }

    #[test]
    fn a_vault_without_a_header_still_loads_and_reports_none() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        {
            let mut v = Vault::create(&path, &password).unwrap();
            v.add_credential(sample_credential("Old", "JBSWY3DPEHPK3PXP"));
            v.save().unwrap();
        }
        let raw = std::fs::read_to_string(&path).unwrap();
        let mut env: serde_json::Value = serde_json::from_str(&raw).unwrap();
        env.as_object_mut().unwrap().remove("install");
        assert_eq!(env["version"], FORMAT_VERSION);
        std::fs::write(&path, serde_json::to_vec(&env).unwrap()).unwrap();

        assert!(read_install_header(&path).unwrap().is_none());
        let v = Vault::unlock(&path, &password).unwrap();
        assert_eq!(v.list_credentials().len(), 1);
    }

    #[test]
    fn header_access_on_a_missing_or_foreign_file_is_not_a_panic() {
        let (dir, path) = tmp_vault_path();
        assert!(read_install_header(&path).unwrap().is_none());
        assert!(matches!(
            write_install_header(&path, &install("x", "y")),
            Err(VaultError::FileNotFound)
        ));

        let foreign = dir.path().join("notes.txt");
        std::fs::write(&foreign, b"just some text").unwrap();
        assert!(read_install_header(&foreign).unwrap().is_none());
        assert!(matches!(
            write_install_header(&foreign, &install("x", "y")),
            Err(VaultError::Corrupt)
        ));
    }

    #[test]
    fn the_header_is_readable_without_the_password_and_holds_no_secrets() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        {
            let mut v = Vault::create(&path, &password).unwrap();
            v.add_credential(sample_credential("Bank", "JBSWY3DPEHPK3PXP"));
            v.set_link(
                "https://shesh.net".to_string(),
                "super-secret-token".to_string(),
                Some("a@b.c".to_string()),
                Some("he".to_string()),
            );
            v.save().unwrap();
        }
        write_install_header(&path, &install("id-1", r"D:\Shesh")).unwrap();

        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(raw.contains("id-1"), "the header is plaintext by design");
        assert!(!raw.contains("super-secret-token"));
        assert!(!raw.contains("JBSWY3DPEHPK3PXP"));
        assert!(!raw.contains("a@b.c"));
    }

    fn envelope_of(path: &Path) -> serde_json::Value {
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    fn write_envelope(path: &Path, env: &serde_json::Value) {
        std::fs::write(path, serde_json::to_vec_pretty(env).unwrap()).unwrap();
    }

    fn reseal_without_header_binding(path: &Path, password: &str) {
        let plaintext = {
            let v = Vault::unlock(path, password).unwrap();
            serde_json::to_vec(&v.data).unwrap()
        };
        let mut env: Envelope = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let salt = BASE64.decode(env.kdf.salt.as_bytes()).unwrap();
        let key = derive_key(password, &salt, env.kdf.m_kib, env.kdf.t, env.kdf.p).unwrap();
        let nonce_bytes = random_array::<NONCE_LEN>();
        let key_bytes: &Key<Aes256Gcm> = (&*key).into();
        let cipher = Aes256Gcm::new(key_bytes);
        let ciphertext = cipher
            .encrypt(&Nonce::from(nonce_bytes), plaintext.as_slice())
            .unwrap();
        env.version = 1;
        env.nonce = BASE64.encode(&nonce_bytes);
        env.data = BASE64.encode(&ciphertext);
        std::fs::write(path, serde_json::to_vec_pretty(&env).unwrap()).unwrap();
    }

    #[test]
    fn a_saved_vault_declares_the_sealed_format_and_reopens() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        {
            let mut v = Vault::create(&path, &password).unwrap();
            v.add_credential(sample_credential("GitHub", "JBSWY3DPEHPK3PXP"));
            v.save().unwrap();
        }
        assert_eq!(envelope_of(&path)["version"], FORMAT_VERSION);

        let v = Vault::unlock(&path, &password).unwrap();
        assert_eq!(v.list_credentials()[0].label, "GitHub");
    }

    #[test]
    fn claiming_the_legacy_version_on_a_sealed_file_is_rejected() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        Vault::create(&path, &password).unwrap();

        let mut env = envelope_of(&path);
        env["version"] = serde_json::json!(1);
        write_envelope(&path, &env);

        let err = Vault::unlock(&path, &password).unwrap_err();
        assert!(
            matches!(err, VaultError::Corrupt),
            "a downgraded header must not open, got {err:?}"
        );
    }

    #[test]
    fn editing_a_covered_header_field_is_rejected() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        Vault::create(&path, &password).unwrap();
        let original = envelope_of(&path);

        for edit in [
            ("format", serde_json::json!("shesh-vault-x")),
            ("nonce", serde_json::json!(BASE64.encode(&[7u8; NONCE_LEN]))),
        ] {
            let mut env = original.clone();
            env[edit.0] = edit.1;
            write_envelope(&path, &env);
            assert!(
                Vault::unlock(&path, &password).is_err(),
                "editing {} must not open",
                edit.0
            );
        }

        for edit in [
            ("algo", serde_json::json!("argon2i")),
            ("m_kib", serde_json::json!(1024)),
            ("t", serde_json::json!(9)),
            ("p", serde_json::json!(4)),
        ] {
            let mut env = original.clone();
            env["kdf"][edit.0] = edit.1;
            write_envelope(&path, &env);
            assert!(
                Vault::unlock(&path, &password).is_err(),
                "editing kdf.{} must not open",
                edit.0
            );
        }

        write_envelope(&path, &original);
        assert!(Vault::unlock(&path, &password).is_ok());
    }

    fn vault_without_the_sealed_header() -> (tempfile::TempDir, PathBuf, String) {
        let (dir, path) = tmp_vault_path();
        let password = Uuid::new_v4().to_string();
        {
            let mut v = Vault::create(&path, &password).unwrap();
            let secret = data_encoding::BASE32_NOPAD.encode(Uuid::new_v4().as_bytes());
            v.add_credential(sample_credential("Old", &secret));
            v.save().unwrap();
        }
        reseal_without_header_binding(&path, &password);
        (dir, path, password)
    }

    #[test]
    fn a_vault_saved_without_the_sealed_header_is_refused_as_corrupt() {
        let (_dir, path, password) = vault_without_the_sealed_header();
        let before = std::fs::read(&path).unwrap();

        assert!(matches!(
            Vault::unlock(&path, &password).unwrap_err(),
            VaultError::Corrupt
        ));
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn writing_the_install_header_leaves_a_vault_without_the_sealed_header_untouched() {
        let (_dir, path, _password) = vault_without_the_sealed_header();
        let before = std::fs::read(&path).unwrap();

        let header = install("id-1", r"D:\Portable\Shesh");
        assert!(matches!(
            write_install_header(&path, &header).unwrap_err(),
            VaultError::Corrupt
        ));
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn an_unknown_format_version_is_corrupt() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        Vault::create(&path, &password).unwrap();
        let mut env = envelope_of(&path);
        env["version"] = serde_json::json!(FORMAT_VERSION + 1);
        write_envelope(&path, &env);
        assert!(matches!(
            Vault::unlock(&path, &password).unwrap_err(),
            VaultError::Corrupt
        ));
    }

    #[test]
    fn writing_the_install_header_keeps_a_sealed_vault_openable() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        {
            let mut v = Vault::create(&path, &password).unwrap();
            v.add_credential(sample_credential("Acme", "JBSWY3DPEHPK3PXP"));
            v.save().unwrap();
        }
        assert_eq!(envelope_of(&path)["version"], FORMAT_VERSION);

        let mut header = install("id-1", r"D:\Portable\Shesh");
        header.forced_skip_version = "2.0.0".to_string();
        header.forced_skips_used = 2;
        write_install_header(&path, &header).unwrap();

        assert_eq!(read_install_header(&path).unwrap().unwrap(), header);
        let v = Vault::unlock(&path, &password).unwrap();
        assert_eq!(v.list_credentials().len(), 1);
    }

    #[test]
    fn the_backup_copy_of_a_sealed_vault_still_opens() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        let mut v = Vault::create(&path, &password).unwrap();
        v.add_credential(sample_credential("First", "JBSWY3DPEHPK3PXP"));
        v.save().unwrap();
        v.add_credential(sample_credential("Second", "JBSWY3DPEHPK3PXP"));
        v.save().unwrap();

        let bak = with_suffix(&path, ".bak");
        assert!(bak.exists());
        let backed_up = Vault::unlock(&bak, &password).unwrap();
        assert_eq!(backed_up.list_credentials().len(), 2);
    }

    #[test]
    fn the_aad_is_the_documented_byte_layout() {
        let env = Envelope {
            format: FORMAT_TAG.to_string(),
            version: FORMAT_VERSION,
            kdf: KdfEnvelope {
                algo: "argon2id".to_string(),
                m_kib: DEFAULT_M_KIB,
                t: DEFAULT_T,
                p: DEFAULT_P,
                salt: "c2FsdA==".to_string(),
            },
            nonce: "bm9uY2U=".to_string(),
            data: "ciphertext".to_string(),
            install: Some(install("id-1", r"D:\Shesh")),
        };
        assert_eq!(
            String::from_utf8(header_aad(&env)).unwrap(),
            "shesh-vault-aad/1\n\
             format=shesh-vault\n\
             version=2\n\
             kdf.algo=argon2id\n\
             kdf.m_kib=65536\n\
             kdf.t=3\n\
             kdf.p=1\n\
             kdf.salt=c2FsdA==\n\
             nonce=bm9uY2U=\n"
        );
    }
    #[test]
    fn an_edit_records_exactly_the_groups_it_changed() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        let mut v = Vault::create(&path, &password).unwrap();
        let work = v.add_folder("Work");
        let secret = data_encoding::BASE32_NOPAD.encode(Uuid::new_v4().as_bytes());
        let secret_only = v.add_credential(sample_credential("A", &secret));
        let name_only = v.add_credential(sample_credential("B", &secret));
        let folder_only = v.add_credential(sample_credential("C", &secret));
        let reformatted = v.add_credential(sample_credential("D", &secret));

        v.update_credential(secret_only, |c| {
            c.secret_base32 = data_encoding::BASE32_NOPAD.encode(Uuid::new_v4().as_bytes())
        })
        .unwrap();
        v.update_credential(name_only, |c| c.label = "B2".into())
            .unwrap();
        v.update_credential(folder_only, |c| c.folder_ids.push(work))
            .unwrap();
        v.update_credential(reformatted, |c| {
            c.secret_base32 = format!(" {} ", secret.to_ascii_lowercase())
        })
        .unwrap();

        let pending = |id| v.get_credential(id).unwrap().pending.clone();
        assert_eq!(
            pending(secret_only),
            PendingEdits {
                identity: false,
                folders: false,
                totp: true
            }
        );
        assert_eq!(
            pending(name_only),
            PendingEdits {
                identity: true,
                folders: false,
                totp: false
            }
        );
        assert_eq!(
            pending(folder_only),
            PendingEdits {
                identity: false,
                folders: true,
                totp: false
            }
        );
        assert!(!pending(reformatted).any());
    }

    #[test]
    fn a_bulk_folder_change_records_folders_and_a_folder_delete_records_nothing() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        let mut v = Vault::create(&path, &password).unwrap();
        let work = v.add_folder("Work");
        let secret = data_encoding::BASE32_NOPAD.encode(Uuid::new_v4().as_bytes());
        let a = v.add_credential(sample_credential("A", &secret));

        v.bulk_set_folder(&[a], Some(work));
        assert!(v.get_credential(a).unwrap().pending.folders);

        let b = v.add_credential(sample_credential("B", &secret));
        let home = v.add_folder("Home");
        v.bulk_set_folder(&[b], Some(home));
        let mut cleared = v.get_credential(b).unwrap().clone();
        cleared.pending = PendingEdits::default();
        v.update_credential(b, |c| *c = cleared).unwrap();
        v.remove_folder(home).unwrap();
        assert!(!v.get_credential(b).unwrap().pending.any());
    }

    fn random_secret() -> String {
        data_encoding::BASE32_NOPAD.encode(&random_bytes(20))
    }

    fn labels_in(path: &Path, password: &str) -> Vec<String> {
        Vault::unlock(path, password)
            .unwrap()
            .list_credentials()
            .iter()
            .map(|c| c.label.clone())
            .collect()
    }

    fn leftover_tmp_files(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".tmp"))
            .collect()
    }

    #[test]
    fn a_save_that_fails_at_any_step_leaves_both_files_openable() {
        for (file, step) in save_faults::EVERY_STEP {
            let password = Uuid::new_v4().to_string();
            let (dir, path) = tmp_vault_path();
            let bak = with_suffix(&path, ".bak");
            let mut v = Vault::create(&path, &password).unwrap();
            v.add_credential(sample_credential("Old", &random_secret()));
            v.save().unwrap();

            v.add_credential(sample_credential("New", &random_secret()));
            save_faults::fail_once_at(file, step);
            let err = v.save().unwrap_err();

            let after_commit = save_faults::passed_commit_point(file, step);
            assert_eq!(err.after_commit(), after_commit, "{file:?} {step:?}");
            assert!(
                leftover_tmp_files(dir.path()).is_empty(),
                "{file:?} {step:?} left a tmp file"
            );
            let expected_vault: &[&str] = if after_commit {
                &["Old", "New"]
            } else {
                &["Old"]
            };
            assert_eq!(
                labels_in(&path, &password),
                expected_vault,
                "{file:?} {step:?}"
            );
            let backup_is_new = file == SavedFile::Vault || step == SaveStep::SyncDir;
            let expected_backup: &[&str] = if backup_is_new {
                &["Old", "New"]
            } else {
                &["Old"]
            };
            assert_eq!(
                labels_in(&bak, &password),
                expected_backup,
                "{file:?} {step:?}"
            );

            v.save().unwrap();
            assert_eq!(labels_in(&path, &password), ["Old", "New"]);
            assert_eq!(labels_in(&bak, &password), ["Old", "New"]);
        }
    }

    #[test]
    fn a_backup_newer_than_the_vault_still_opens() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        let mut v = Vault::create(&path, &password).unwrap();
        v.add_credential(sample_credential("Newer", &random_secret()));
        save_faults::fail_once_at(SavedFile::Vault, SaveStep::Rename);
        v.save().unwrap_err();

        let bak = with_suffix(&path, ".bak");
        assert_eq!(labels_in(&bak, &password), ["Newer"]);
        assert!(labels_in(&path, &password).is_empty());
    }

    #[test]
    fn an_install_header_write_goes_through_the_same_save_path() {
        let password = Uuid::new_v4().to_string();
        let (dir, path) = tmp_vault_path();
        Vault::create(&path, &password).unwrap();

        save_faults::fail_once_at(SavedFile::Vault, SaveStep::SyncFile);
        write_install_header(&path, &install("id-1", "")).unwrap_err();
        assert!(leftover_tmp_files(dir.path()).is_empty());
        assert!(read_install_header(&path).unwrap().is_none());
        let bak = with_suffix(&path, ".bak");
        assert_eq!(
            read_install_header(&bak).unwrap().unwrap().install_id,
            "id-1"
        );

        write_install_header(&path, &install("id-2", "")).unwrap();
        assert_eq!(
            read_install_header(&path).unwrap().unwrap().install_id,
            "id-2"
        );
        assert_eq!(
            read_install_header(&bak).unwrap().unwrap().install_id,
            "id-2"
        );
    }

    #[test]
    fn the_vault_key_opens_the_vault_without_the_password() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        let mut v = Vault::create(&path, &password).unwrap();
        v.add_credential(sample_credential("Keyed", &random_secret()));
        v.save().unwrap();

        let key = v.vault_key();
        assert_eq!(key.len(), 32);
        let opened = Vault::unlock_with_key(&path, key.as_slice()).unwrap();
        assert_eq!(opened.list_credentials()[0].label, "Keyed");
        assert_eq!(opened.vault_key(), key);

        let mut again = opened;
        again.add_credential(sample_credential("Second", &random_secret()));
        again.save().unwrap();
        assert_eq!(labels_in(&path, &password), ["Keyed", "Second"]);
    }

    #[test]
    fn a_wrong_key_fails_like_a_wrong_password() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        Vault::create(&path, &password).unwrap();

        for key in [random_bytes(KEY_LEN), random_bytes(KEY_LEN - 1), Vec::new()] {
            assert!(matches!(
                Vault::unlock_with_key(&path, &key),
                Err(VaultError::WrongPasswordOrCorrupt)
            ));
        }
        assert!(matches!(
            Vault::unlock_with_key(path.with_extension("missing"), &random_bytes(KEY_LEN)),
            Err(VaultError::FileNotFound)
        ));
    }

    #[test]
    fn the_old_key_fails_after_a_password_change() {
        let password = Uuid::new_v4().to_string();
        let new_password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        let mut v = Vault::create(&path, &password).unwrap();
        let old_key = v.vault_key();

        v.change_master_password(&new_password).unwrap();

        assert_ne!(v.vault_key(), old_key);
        assert!(matches!(
            Vault::unlock_with_key(&path, old_key.as_slice()),
            Err(VaultError::WrongPasswordOrCorrupt)
        ));
        assert!(Vault::unlock_with_key(&path, v.vault_key().as_slice()).is_ok());
        assert!(Vault::unlock(&path, &new_password).is_ok());
    }

    #[test]
    fn a_failed_password_change_keeps_the_old_key_in_memory() {
        let password = Uuid::new_v4().to_string();
        let (_dir, path) = tmp_vault_path();
        let mut v = Vault::create(&path, &password).unwrap();
        let old_key = v.vault_key();

        save_faults::fail_once_at(SavedFile::Vault, SaveStep::Rename);
        v.change_master_password(&Uuid::new_v4().to_string())
            .unwrap_err();
        assert_eq!(v.vault_key(), old_key);
        assert!(Vault::unlock(&path, &password).is_ok());

        let new_password = Uuid::new_v4().to_string();
        save_faults::fail_once_at(SavedFile::Vault, SaveStep::SyncDir);
        assert!(v
            .change_master_password(&new_password)
            .unwrap_err()
            .after_commit());
        assert_ne!(v.vault_key(), old_key);
        assert!(Vault::unlock(&path, &new_password).is_ok());
    }

    fn seal_as_version_2(path: &Path, password: &str, plaintext: &[u8]) {
        let salt = random_bytes(SALT_LEN);
        let (m_kib, t, p) = (1024, 1, 1);
        let key = derive_key(password, &salt, m_kib, t, p).unwrap();
        let nonce = random_array::<NONCE_LEN>();
        let mut env = Envelope {
            format: FORMAT_TAG.to_string(),
            version: 2,
            kdf: KdfEnvelope {
                algo: "argon2id".to_string(),
                m_kib,
                t,
                p,
                salt: BASE64.encode(&salt),
            },
            nonce: BASE64.encode(&nonce),
            data: String::new(),
            install: None,
        };
        let cipher = Aes256Gcm::new((&*key).into());
        let aad = header_aad(&env);
        let ciphertext = cipher
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .unwrap();
        env.data = BASE64.encode(&ciphertext);
        std::fs::write(path, serde_json::to_vec_pretty(&env).unwrap()).unwrap();
    }

    #[test]
    fn a_vault_written_by_the_first_core_release_opens_saves_and_reopens() {
        let password = Uuid::new_v4().to_string();
        let secret = random_secret();
        let token = Uuid::new_v4().to_string();
        let credential_id = Uuid::new_v4();
        let unsent_id = Uuid::new_v4();
        let folder_id = Uuid::new_v4();
        let plaintext = serde_json::json!({
            "credentials": [{
                "id": unsent_id,
                "label": "Never sent",
                "account": null,
                "secret_base32": random_secret(),
                "algorithm": "SHA1",
                "digits": 6,
                "period": 30,
                "folder_ids": [],
                "logo": null,
                "server_id": null,
                "created_at": 1_700_000_000,
                "updated_at": 1_700_000_100,
                "deleted": false,
                "is_shared": false,
                "shared_by": null,
                "collection_ids": [],
                "server_revision": null,
                "pending": {"identity": false, "folders": false, "totp": false}
            }, {
                "id": credential_id,
                "label": "Example",
                "account": "user@example.com",
                "secret_base32": secret,
                "algorithm": "SHA1",
                "digits": 6,
                "period": 30,
                "folder_ids": [folder_id],
                "logo": null,
                "server_id": "c-1",
                "created_at": 1_700_000_000,
                "updated_at": 1_700_000_100,
                "deleted": false,
                "is_shared": false,
                "shared_by": null,
                "collection_ids": [],
                "server_revision": 3,
                "pending": {"identity": false, "folders": true, "totp": false}
            }],
            "folders": [{
                "id": folder_id,
                "name": "Work",
                "server_id": null,
                "position": 0,
                "updated_at": 1_700_000_000,
                "deleted": false,
                "pending_rename": false
            }],
            "org_collections": [],
            "meta": {
                "created_at": 1_700_000_000,
                "last_modified": 1_700_000_100,
                "server_url": "https://example.com",
                "access_token": token,
                "linked_email": "user@example.com",
                "linked_language": "en",
                "last_sync_at": 1_700_000_050,
                "plan_max_credentials": 10,
                "linked_user_id": "u-1",
                "client_policy": null,
                "linked_org_name": null,
                "autolock_minutes": 15,
                "last_server_check": 1_700_000_050,
                "transport_private_key": null,
                "transport_public_key": null,
                "transport_server_public_key": null,
                "server_denied": false
            }
        });
        let (_dir, path) = tmp_vault_path();
        seal_as_version_2(&path, &password, &serde_json::to_vec(&plaintext).unwrap());

        let mut v = Vault::unlock(&path, &password).unwrap();
        let c = v.get_credential(credential_id).unwrap();
        assert_eq!(c.secret_base32, secret);
        assert_eq!(c.folder_ids, vec![folder_id]);
        assert!(c.pending.folders);
        assert_eq!(c.position, None);
        assert_eq!(c.create_state(), CreateState::Confirmed);
        assert_eq!(
            v.get_credential(unsent_id).unwrap().create_state(),
            CreateState::NotSent
        );
        assert_eq!(v.access_token(), Some(token.as_str()));
        assert_eq!(v.autolock_minutes(), 15);

        v.add_credential(sample_credential("Added", &random_secret()));
        v.save().unwrap();

        let reopened = Vault::unlock(&path, &password).unwrap();
        assert_eq!(reopened.list_credentials().len(), 3);
        assert_eq!(
            reopened.get_credential(unsent_id).unwrap().create_state(),
            CreateState::NotSent
        );
        assert_eq!(
            reopened
                .get_credential(credential_id)
                .unwrap()
                .secret_base32,
            secret
        );
        assert_eq!(reopened.list_folders()[0].name, "Work");
        assert_eq!(reopened.access_token(), Some(token.as_str()));
        assert_eq!(envelope_of(&path)["kdf"]["m_kib"], 1024);
    }
}
