use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use uuid::Uuid;
use zeroize::Zeroizing;

use crate::analytics::{Analytics, Sender};
use crate::api::{join, normalize_server, ApiClient, DEFAULT_SERVER_URL};
use crate::dto::{
    AccountUnlinkedDto, AutolockDto, CodeDto, CollectionDto, ConfigDto, CredentialDto,
    CredentialInput, CredentialPatch, DataDto, ExportDto, FolderDto, ImportItemDto, ImportParseDto,
    ImportResultDto, OtpauthFieldsDto, PolicyStatusDto, StatusDto,
};

mod account;
use crate::error::{map_vault_err, CoreError};
use crate::host::HostConfig;
use crate::http::{Http, HttpError};
use crate::install::InstallState;
use crate::totp;
use crate::vault::{reached_disk, server_name_key, Credential, PendingEdits, Vault, VaultError};

const MIN_PASSWORD_LEN: usize = 8;
const DEFAULT_ALGORITHM: &str = crate::portable::DEFAULT_ALGORITHM;
const DEFAULT_DIGITS: u32 = crate::portable::DEFAULT_DIGITS;
const DEFAULT_PERIOD: u64 = crate::portable::DEFAULT_PERIOD;
const MAX_PERIOD: u64 = 120;

const CODES_LOCKED_ERR: &str = "codes_locked";

const UPDATE_REQUIRED_ERR: &str = "app_update_required";

const CONFIG_FETCH_ERR: &str = "config_fetch_failed";

const SHARED_CODE_UNAVAILABLE_ERR: &str = "shared_code_unavailable";

#[cfg_attr(feature = "ffi", derive(uniffi::Enum))]
#[derive(Clone, PartialEq, Eq)]
pub enum Reauth {
    Password(String),
    Key(Vec<u8>),
}

#[derive(Default)]
struct State {
    vault: Option<Vault>,
    unlock_generation: u64,
    server_update_required: bool,
    last_activity: Option<Instant>,
    install: Option<InstallState>,
    update_base: Option<String>,
    needs_reauth: bool,
    last_server_contact: u64,
    net: account::NetState,
    account_unlinked: Option<AccountUnlinkedDto>,
    link_epoch: u64,
    denials: u64,
    pending_restrictions: Vec<account::PendingRestriction>,
    own_device_row: Option<account::OwnDeviceRow>,
}

fn commit(state: &mut State, next: Vault) -> Result<(), CoreError> {
    commit_then(state, next, |_| {})
}

fn commit_then(
    state: &mut State,
    next: Vault,
    published: impl FnOnce(&mut State),
) -> Result<(), CoreError> {
    let saved = next.save();
    if reached_disk(&saved) {
        state.vault = Some(next);
        state.pending_restrictions.clear();
        published(state);
    }
    saved.map_err(map_vault_err)
}

pub struct Core {
    host: HostConfig,
    vault_path: PathBuf,
    state: Mutex<State>,
    analytics: Analytics,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn parse_id(id: &str) -> Result<Uuid, CoreError> {
    Uuid::parse_str(id).map_err(|_| CoreError::new("not_found"))
}

fn parse_ids(ids: Vec<String>) -> Result<Vec<Uuid>, CoreError> {
    ids.iter().map(|id| parse_id(id)).collect()
}

fn normalize_account(account: Option<String>) -> Option<String> {
    account.and_then(|a| {
        let t = a.trim().to_string();
        if t.is_empty() {
            None
        } else {
            Some(t)
        }
    })
}

fn normalize_logo(logo: Option<String>) -> Option<String> {
    logo.and_then(|l| {
        let t = l.trim().to_lowercase();
        if t.is_empty() || t == "generic" {
            None
        } else {
            Some(t)
        }
    })
}

fn validate_secret(
    secret: &str,
    algorithm: &str,
    digits: u32,
    period: u64,
) -> Result<(), CoreError> {
    if !matches!(
        algorithm.to_ascii_uppercase().as_str(),
        "SHA1" | "SHA256" | "SHA512"
    ) {
        return Err("invalid_totp_algorithm".into());
    }
    if !(6..=8).contains(&digits) {
        return Err("invalid_totp_digits".into());
    }
    if !(1..=MAX_PERIOD).contains(&period) {
        return Err("invalid_totp_period".into());
    }
    totp::generate(secret, algorithm, digits, period, now_unix())
        .map(|_| ())
        .map_err(|_| "invalid_secret".into())
}

pub(crate) fn credential_quota_left(vault: &Vault) -> Option<usize> {
    if !vault.is_linked() {
        return None;
    }
    let own = vault.own_credential_count();
    match vault.credential_room() {
        Some(room) => room.left(own),
        None => crate::sync::credential_quota_remaining(
            usize::try_from(own).unwrap_or(usize::MAX),
            vault.plan_max_credentials(),
        ),
    }
}

fn refuse_locked_codes(vault: &Vault, now: u64) -> Result<(), CoreError> {
    if vault.codes_locked(now as i64) {
        return Err(CODES_LOCKED_ERR.into());
    }
    Ok(())
}

fn usable_credentials(vault: &Vault, now: u64) -> Vec<&Credential> {
    let org_usable = vault.org_material_usable(now as i64);
    vault
        .list_credentials()
        .into_iter()
        .filter(|c| org_usable || !c.is_shared)
        .collect()
}

fn usable_credential<'a>(
    vault: &'a Vault,
    id: &str,
    now: u64,
) -> Result<&'a Credential, CoreError> {
    let c = vault.get_credential(parse_id(id)?).ok_or("not_found")?;
    if c.is_shared && !vault.org_material_usable(now as i64) {
        return Err(SHARED_CODE_UNAVAILABLE_ERR.into());
    }
    Ok(c)
}

fn autolock_dto(vault: &Vault) -> AutolockDto {
    AutolockDto {
        minutes: vault.autolock_minutes(),
        ceiling: crate::policy::autolock_ceiling(vault.client_policy()),
    }
}

fn import_parse_payloads(payloads: &[String]) -> ImportParseDto {
    crate::portable::parse_import(&payloads.join("\n")).into()
}

fn is_image_name(file_name: &str) -> bool {
    std::path::Path::new(file_name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| {
            matches!(
                e.to_ascii_lowercase().as_str(),
                "png" | "jpg" | "jpeg" | "webp" | "bmp" | "gif"
            )
        })
        .unwrap_or(false)
}

fn text_of(bytes: Vec<u8>) -> Result<String, CoreError> {
    String::from_utf8(bytes).map_err(|_| "io_error".into())
}

impl Core {
    pub fn new(host: HostConfig) -> Core {
        Core {
            vault_path: host.vault_path(),
            analytics: Analytics::new(&host.data_dir),
            host,
            state: Mutex::new(State::default()),
        }
    }

    fn lock_state(&self) -> Result<MutexGuard<'_, State>, CoreError> {
        self.state.lock().map_err(|_| "lock_error".into())
    }

    fn edit<T>(
        &self,
        change: impl FnOnce(&mut Vault) -> Result<(T, bool), CoreError>,
    ) -> Result<T, CoreError> {
        let mut state = self.lock_state()?;
        let mut next = state.vault.as_ref().ok_or("locked")?.clone();
        let (out, changed) = change(&mut next)?;
        if !changed {
            return Ok(out);
        }
        next.count_local_change();
        commit(&mut state, next)?;
        Ok(out)
    }

    fn check_reauth(&self, reauth: &Reauth) -> Result<(), CoreError> {
        match reauth {
            Reauth::Password(password) => Vault::unlock(&self.vault_path, password),
            Reauth::Key(key) => Vault::unlock_with_key(&self.vault_path, key),
        }
        .map(drop)
        .map_err(map_vault_err)
    }

    fn update_wall(&self, state: &State, vault: &Vault) -> bool {
        state.server_update_required
            || crate::policy::update_required(vault.client_policy(), &self.host.app_version)
    }

    fn refuse_behind_update_wall(&self, state: &State, vault: &Vault) -> Result<(), CoreError> {
        if self.update_wall(state, vault) {
            return Err(UPDATE_REQUIRED_ERR.into());
        }
        Ok(())
    }

    fn adopt(&self, state: &mut State, mut vault: Vault) {
        let usable_policy = crate::policy::usable_stored_policy(
            vault.client_policy().cloned(),
            vault.linked_user_id(),
        );
        vault.set_client_policy(usable_policy);
        if account::reapply_restrictions(&state.pending_restrictions, &mut vault)
            && reached_disk(&vault.save())
        {
            state.pending_restrictions.clear();
        }
        state.vault = Some(vault);
        state.unlock_generation += 1;
        state.last_activity = Some(Instant::now());
    }

    pub fn unlock_generation(&self) -> Result<u64, CoreError> {
        Ok(self.lock_state()?.unlock_generation)
    }

    pub fn vault_status(&self) -> Result<StatusDto, CoreError> {
        let state = self.lock_state()?;
        Ok(StatusDto {
            exists: self.vault_path.exists(),
            unlocked: state.vault.is_some(),
            data_dir: self.host.data_dir.to_string_lossy().to_string(),
        })
    }

    pub fn vault_create(&self, master_password: String) -> Result<(), CoreError> {
        if master_password.chars().count() < MIN_PASSWORD_LEN {
            return Err("password_too_short".into());
        }
        let mut state = self.lock_state()?;
        if self
            .vault_path
            .try_exists()
            .map_err(|e| map_vault_err(VaultError::Io(e)))?
        {
            return Err("vault_exists".into());
        }
        let install = self.resolve_install(&mut state)?;
        let vault = Vault::new_unsaved(&self.vault_path, &master_password, Some(install))
            .map_err(map_vault_err)?;
        let saved = vault.save();
        if reached_disk(&saved) {
            state.vault = Some(vault);
            state.unlock_generation += 1;
            state.last_activity = Some(Instant::now());
        }
        saved.map_err(map_vault_err)
    }

    pub fn vault_unlock(&self, master_password: String) -> Result<(), CoreError> {
        let mut state = self.lock_state()?;
        let vault = Vault::unlock(&self.vault_path, &master_password).map_err(map_vault_err)?;
        self.adopt(&mut state, vault);
        Ok(())
    }

    pub fn vault_unlock_with_key(&self, key: Vec<u8>) -> Result<(), CoreError> {
        let key = Zeroizing::new(key);
        let mut state = self.lock_state()?;
        let vault = Vault::unlock_with_key(&self.vault_path, &key).map_err(map_vault_err)?;
        self.adopt(&mut state, vault);
        Ok(())
    }

    pub fn vault_key(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let state = self.lock_state()?;
        let vault = state.vault.as_ref().ok_or("locked")?;
        Ok(Zeroizing::new(vault.vault_key().to_vec()))
    }

    pub fn vault_lock(&self) -> Result<(), CoreError> {
        let mut state = self.lock_state()?;
        state.vault = None;
        state.unlock_generation += 1;
        state.last_activity = None;
        Ok(())
    }

    pub fn list_data(&self) -> Result<DataDto, CoreError> {
        let state = self.lock_state()?;
        let vault = state.vault.as_ref().ok_or("locked")?;

        if vault.codes_locked(now_unix() as i64) {
            return Ok(DataDto {
                credentials: Vec::new(),
                folders: Vec::new(),
                collections: Vec::new(),
                organization_name: vault.linked_org_name().map(|s| s.to_string()),
            });
        }

        let now = now_unix();
        let credentials = usable_credentials(vault, now)
            .iter()
            .map(|c| CredentialDto::from_cred(c))
            .collect();

        let mut folders: Vec<FolderDto> = vault
            .list_folders()
            .iter()
            .map(|f| FolderDto {
                id: f.id.to_string(),
                name: f.name.clone(),
                position: f.position,
            })
            .collect();
        folders.sort_by_key(|f| f.position);

        let collections: Vec<CollectionDto> = vault
            .org_collections()
            .iter()
            .filter(|_| vault.org_material_usable(now as i64))
            .map(|c| CollectionDto {
                id: c.id.clone(),
                name: c.name.clone(),
            })
            .collect();

        Ok(DataDto {
            credentials,
            folders,
            collections,
            organization_name: vault.linked_org_name().map(|s| s.to_string()),
        })
    }

    pub fn codes_now(&self) -> Result<Vec<CodeDto>, CoreError> {
        let state = self.lock_state()?;
        let vault = state.vault.as_ref().ok_or("locked")?;
        let now = now_unix();
        if vault.codes_locked(now as i64) {
            return Ok(Vec::new());
        }
        self.refuse_behind_update_wall(&state, vault)?;

        let mut out = Vec::new();
        for c in usable_credentials(vault, now) {
            let code = totp::generate(&c.secret_base32, &c.algorithm, c.digits, c.period, now)
                .unwrap_or_else(|_| "-".repeat(c.digits as usize));
            let next_code = totp::generate(
                &c.secret_base32,
                &c.algorithm,
                c.digits,
                c.period,
                now + c.period,
            )
            .unwrap_or_else(|_| "-".repeat(c.digits as usize));
            out.push(CodeDto {
                id: c.id.to_string(),
                code,
                next_code,
                seconds_remaining: totp::seconds_remaining(c.period, now),
                period: c.period,
            });
        }
        Ok(out)
    }

    pub fn code_for(&self, id: String, unix_time: u64) -> Result<String, CoreError> {
        let state = self.lock_state()?;
        let vault = state.vault.as_ref().ok_or("locked")?;
        let now = now_unix();
        refuse_locked_codes(vault, now)?;
        self.refuse_behind_update_wall(&state, vault)?;
        let c = usable_credential(vault, &id, now)?;
        totp::generate(
            &c.secret_base32,
            &c.algorithm,
            c.digits,
            c.period,
            unix_time,
        )
        .map_err(|_| "invalid_secret".into())
    }

    pub fn credential_add(&self, input: CredentialInput) -> Result<String, CoreError> {
        self.edit(|vault| {
            if credential_quota_left(vault) == Some(0) {
                return Err("credential_limit_reached".into());
            }

            let label = input.label.trim().to_string();
            if label.is_empty() {
                return Err("label_required".into());
            }
            let secret = input.secret_base32.trim().to_string();
            if secret.is_empty() {
                return Err("secret_required".into());
            }
            let algorithm = input
                .algorithm
                .unwrap_or_else(|| DEFAULT_ALGORITHM.to_string());
            let digits = input.digits.unwrap_or(DEFAULT_DIGITS);
            let period = input.period.unwrap_or(DEFAULT_PERIOD);

            validate_secret(&secret, &algorithm, digits, period)?;

            let cred = Credential {
                id: Uuid::nil(),
                label,
                account: normalize_account(input.account),
                secret_base32: secret,
                algorithm,
                digits,
                period,
                folder_ids: parse_ids(input.folder_ids.unwrap_or_default())?,
                logo: normalize_logo(input.logo),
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
            };
            let id = vault.add_credential(cred);
            Ok((id.to_string(), true))
        })
    }

    pub fn credential_update(&self, id: String, patch: CredentialPatch) -> Result<(), CoreError> {
        self.edit(|vault| {
            let id = parse_id(&id)?;
            let current = vault.get_credential(id).ok_or("not_found")?;

            if current.is_shared {
                let changed_label = patch
                    .label
                    .as_deref()
                    .is_some_and(|l| l.trim() != current.label.trim());
                let changed_account = patch.account.as_deref().is_some_and(|a| {
                    normalize_account(Some(a.to_string())).as_deref() != current.account.as_deref()
                });
                let changed_secret = patch
                    .secret_base32
                    .as_deref()
                    .is_some_and(|s| s.trim() != current.secret_base32);
                let changed_logo = patch.logo.is_some()
                    && normalize_logo(patch.logo.clone()).as_deref() != current.logo.as_deref();
                let changed_params = patch
                    .algorithm
                    .as_deref()
                    .is_some_and(|a| a != current.algorithm)
                    || patch.digits.is_some_and(|d| d != current.digits)
                    || patch.period.is_some_and(|p| p != current.period);
                if changed_label
                    || changed_account
                    || changed_secret
                    || changed_logo
                    || changed_params
                {
                    return Err("credential_read_only".into());
                }
            }

            let eff_algorithm = patch
                .algorithm
                .clone()
                .unwrap_or_else(|| current.algorithm.clone());
            let eff_digits = patch.digits.unwrap_or(current.digits);
            let eff_period = patch.period.unwrap_or(current.period);
            if patch.period.is_some_and(|p| p != current.period)
                && !(1..=MAX_PERIOD).contains(&eff_period)
            {
                return Err("invalid_totp_period".into());
            }
            if let Some(secret) = patch.secret_base32.as_ref() {
                let secret = secret.trim();
                if secret.is_empty() {
                    return Err("secret_required".into());
                }
                validate_secret(secret, &eff_algorithm, eff_digits, eff_period)?;
            }
            let folder_ids = patch.folder_ids.map(parse_ids).transpose()?;

            vault
                .update_credential(id, |c| {
                    if let Some(label) = patch.label {
                        c.label = label.trim().to_string();
                    }
                    if let Some(account) = patch.account {
                        c.account = normalize_account(Some(account));
                    }
                    if let Some(secret) = patch.secret_base32 {
                        c.secret_base32 = secret.trim().to_string();
                    }
                    if let Some(algorithm) = patch.algorithm {
                        c.algorithm = algorithm;
                    }
                    if let Some(digits) = patch.digits {
                        c.digits = digits;
                    }
                    if let Some(period) = patch.period {
                        c.period = period;
                    }
                    if let Some(folder_ids) = folder_ids {
                        c.folder_ids = folder_ids;
                    }
                    if patch.logo.is_some() {
                        c.logo = normalize_logo(patch.logo);
                    }
                })
                .map_err(map_vault_err)?;
            Ok(((), true))
        })
    }

    pub fn credential_delete(&self, id: String) -> Result<(), CoreError> {
        self.edit(|vault| {
            vault
                .remove_credential(parse_id(&id)?)
                .map_err(map_vault_err)?;
            Ok(((), true))
        })
    }

    pub fn credentials_bulk_folder(
        &self,
        ids: Vec<String>,
        folder_id: Option<String>,
    ) -> Result<u32, CoreError> {
        self.edit(|vault| {
            let ids = parse_ids(ids)?;
            let folder_id = folder_id.as_deref().map(parse_id).transpose()?;
            let changed = vault.bulk_set_folder(&ids, folder_id);
            Ok((changed as u32, changed > 0))
        })
    }

    pub fn credentials_bulk_delete(&self, ids: Vec<String>) -> Result<u32, CoreError> {
        self.edit(|vault| {
            let ids = parse_ids(ids)?;
            let changed = vault.bulk_remove_credentials(&ids);
            Ok((changed as u32, changed > 0))
        })
    }

    pub fn credential_reveal(&self, id: String, reauth: Reauth) -> Result<String, CoreError> {
        let state = self.lock_state()?;
        let vault = state.vault.as_ref().ok_or("locked")?;

        self.check_reauth(&reauth)?;

        let now = now_unix();
        refuse_locked_codes(vault, now)?;
        self.refuse_behind_update_wall(&state, vault)?;

        Ok(usable_credential(vault, &id, now)?.secret_base32.clone())
    }

    pub fn folder_add(&self, name: String) -> Result<String, CoreError> {
        self.edit(|vault| {
            let name = server_name_key(&name).to_string();
            if name.is_empty() {
                return Err("folder_name_empty".into());
            }
            vault
                .check_folder_name(&name, None)
                .map_err(map_vault_err)?;
            let id = vault.add_folder(name);
            Ok((id.to_string(), true))
        })
    }

    pub fn folder_rename(&self, id: String, name: String) -> Result<(), CoreError> {
        self.edit(|vault| {
            let id = parse_id(&id)?;
            let name = server_name_key(&name).to_string();
            if name.is_empty() {
                return Err("folder_name_empty".into());
            }
            vault
                .check_folder_name(&name, Some(id))
                .map_err(map_vault_err)?;
            vault.rename_folder(id, name).map_err(map_vault_err)?;
            Ok(((), true))
        })
    }

    pub fn folder_delete(&self, id: String) -> Result<(), CoreError> {
        self.edit(|vault| {
            vault.remove_folder(parse_id(&id)?).map_err(map_vault_err)?;
            Ok(((), true))
        })
    }

    pub fn change_master_password(&self, current: Reauth, new: String) -> Result<(), CoreError> {
        let mut state = self.lock_state()?;
        let vault = state.vault.as_mut().ok_or("locked")?;

        self.check_reauth(&current)?;

        if new.chars().count() < MIN_PASSWORD_LEN {
            return Err("password_too_short".into());
        }
        vault.change_master_password(&new).map_err(map_vault_err)
    }

    pub fn vault_export(
        &self,
        reauth: Reauth,
        format: String,
        export_password: Option<String>,
    ) -> Result<ExportDto, CoreError> {
        let state = self.lock_state()?;
        let vault = state.vault.as_ref().ok_or("locked")?;

        if crate::policy::forbids_export(vault.client_policy()) {
            return Err("export_forbidden_by_org".into());
        }

        self.check_reauth(&reauth)?;

        let now = now_unix();
        refuse_locked_codes(vault, now)?;
        self.refuse_behind_update_wall(&state, vault)?;
        let creds = usable_credentials(vault, now);
        let content = match format.as_str() {
            "aegis-encrypted" => {
                let password = export_password.unwrap_or_default();
                crate::portable::export_aegis_encrypted(&creds, &password)
                    .map_err(|e| CoreError::new(e.code()))?
            }
            "json" => crate::portable::export_json(self.host.client, &creds),
            "uri" => crate::portable::export_uris(&creds),
            "csv" => crate::portable::export_csv(&creds),
            _ => return Err("invalid_export_format".into()),
        };

        Ok(ExportDto {
            content: content.into_bytes(),
            count: creds.len() as u32,
        })
    }

    pub fn policy_status(&self) -> Result<PolicyStatusDto, CoreError> {
        let current_version = self.host.app_version.clone();
        let state = self.lock_state()?;
        let server_says_update = state.server_update_required;
        let vault = match state.vault.as_ref() {
            Some(v) => v,
            None => {
                return Ok(PolicyStatusDto {
                    locked: true,
                    update_required: server_says_update,
                    current_version,
                    ..Default::default()
                })
            }
        };

        let stored = vault.client_policy();
        let policies = crate::policy::effective_policies(stored);
        let payload = stored.and_then(|s| s.payload.as_ref());
        Ok(PolicyStatusDto {
            locked: false,
            managed: policies.is_some(),
            org_name: payload.map(|p| p.org_name.clone()).unwrap_or_default(),
            policy_version: payload.map(|p| p.policy_version).unwrap_or(0),
            fail_closed: stored.map(|s| s.fail_closed).unwrap_or(false),
            require_passcode: policies
                .as_ref()
                .map(|p| p.require_passcode)
                .unwrap_or(false),
            forbid_export: policies.as_ref().map(|p| p.forbid_export).unwrap_or(false),
            max_autolock_minutes: policies.as_ref().and_then(|p| p.max_autolock_minutes),
            min_app_version: policies.as_ref().and_then(|p| p.min_app_version.clone()),
            require_server_check: policies
                .as_ref()
                .map(|p| p.require_server_check)
                .unwrap_or(false),
            offline_grace_hours: policies.as_ref().and_then(|p| p.offline_grace_hours),
            last_server_check: vault.last_server_check(),
            codes_locked: vault.codes_locked(now_unix() as i64),
            server_denied: vault.server_denied(),
            update_required: self.update_wall(&state, vault),
            current_version,
        })
    }

    pub fn autolock_get(&self) -> Result<AutolockDto, CoreError> {
        let state = self.lock_state()?;
        let vault = state.vault.as_ref().ok_or("locked")?;
        Ok(autolock_dto(vault))
    }

    pub fn autolock_set(&self, minutes: i64) -> Result<AutolockDto, CoreError> {
        self.edit(|vault| {
            vault.set_autolock_minutes(minutes);
            Ok((autolock_dto(vault), true))
        })
    }

    pub fn activity_ping(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.last_activity = Some(Instant::now());
        }
    }

    pub fn autolock_tick(&self) -> bool {
        self.autolock_tick_at(Instant::now())
    }

    fn autolock_tick_at(&self, now: Instant) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        let Some(vault) = state.vault.as_ref() else {
            return false;
        };
        let minutes = vault.autolock_minutes();

        let idle = match state.last_activity {
            Some(at) => now.saturating_duration_since(at),
            None => {
                state.last_activity = Some(now);
                return false;
            }
        };

        if !crate::autolock::should_lock(idle, minutes) {
            return false;
        }

        state.vault = None;
        state.unlock_generation += 1;
        state.last_activity = None;
        true
    }

    pub fn import_parse_text(&self, text: String) -> Result<ImportParseDto, CoreError> {
        Ok(crate::portable::parse_import(&text).into())
    }

    pub fn otpauth_link_fields(&self, text: String) -> Result<Option<OtpauthFieldsDto>, CoreError> {
        let link = match crate::portable::read_otpauth_uri(text.trim()) {
            Ok(link) => link,
            Err(crate::portable::LinkError::OtherType) => return Err("unsupported_otp_type".into()),
            Err(crate::portable::LinkError::Unreadable) => return Ok(None),
        };
        let algorithm = link.algorithm.map_or_else(
            || crate::portable::DEFAULT_ALGORITHM.to_string(),
            |a| a.trim().to_ascii_uppercase(),
        );
        let digits = match link.digits {
            Some(d) => d
                .trim()
                .parse()
                .map_err(|_| CoreError::new("invalid_totp_digits"))?,
            None => crate::portable::DEFAULT_DIGITS,
        };
        let period = match link.period {
            Some(p) => p
                .trim()
                .parse()
                .map_err(|_| CoreError::new("invalid_totp_period"))?,
            None => crate::portable::DEFAULT_PERIOD,
        };
        validate_secret(&link.secret, &algorithm, digits, period)?;
        Ok(Some(OtpauthFieldsDto {
            label: link.label,
            account: link.account,
            secret_base32: link.secret,
            algorithm,
            digits,
            period,
        }))
    }

    pub fn import_parse_bytes(
        &self,
        bytes: Vec<u8>,
        file_name: String,
    ) -> Result<ImportParseDto, CoreError> {
        if is_image_name(&file_name) {
            let payloads = crate::qr::decode_qr_from_bytes(&bytes)
                .map_err(|_| CoreError::new("qr_decode_failed"))?;
            return Ok(import_parse_payloads(&payloads));
        }

        let content = text_of(bytes)?;
        if crate::portable::is_aegis_encrypted(&content) {
            return Err("import_password_required".into());
        }
        Ok(crate::portable::parse_import(&content).into())
    }

    pub fn import_parse_encrypted(
        &self,
        bytes: Vec<u8>,
        password: String,
    ) -> Result<ImportParseDto, CoreError> {
        let content = text_of(bytes)?;
        Ok(crate::portable::parse_aegis_encrypted(&content, &password)
            .map_err(|e| CoreError::new(e.code()))?
            .into())
    }

    pub fn vault_import(
        &self,
        items: Vec<ImportItemDto>,
        skip_duplicates: bool,
    ) -> Result<ImportResultDto, CoreError> {
        self.edit(|vault| {
            let quota = credential_quota_left(vault);
            let max = if quota.is_some() {
                vault.plan_max_credentials()
            } else {
                None
            };
            Ok(import_into_vault(vault, items, skip_duplicates, quota, max))
        })
    }

    pub fn install_state(&self) -> Result<InstallState, CoreError> {
        let mut state = self.lock_state()?;
        self.resolve_install(&mut state)
    }

    pub fn update_install_state(&self, next: InstallState) -> Result<(), CoreError> {
        let mut state = self.lock_state()?;
        self.store_install(&mut state, next)
    }

    fn resolve_install(&self, state: &mut State) -> Result<InstallState, CoreError> {
        if let Some(cached) = state.install.as_ref() {
            return Ok(cached.clone());
        }
        let stored = crate::vault::read_install_header(&self.vault_path)
            .map_err(map_vault_err)?
            .filter(|s| !s.install_id.trim().is_empty());
        if let Some(stored) = stored {
            state.install = Some(stored.clone());
            return Ok(stored);
        }
        let created = InstallState {
            install_id: Uuid::new_v4().to_string(),
            ..InstallState::default()
        };
        self.store_install(state, created.clone())?;
        Ok(created)
    }

    fn store_install(&self, state: &mut State, next: InstallState) -> Result<(), CoreError> {
        let written = match crate::vault::write_install_header(&self.vault_path, &next) {
            Err(VaultError::FileNotFound) => Ok(()),
            written => written,
        };
        if reached_disk(&written) {
            state.install = Some(next);
        }
        written.map_err(map_vault_err)
    }

    pub fn update_base(&self) -> String {
        let Ok(mut state) = self.state.lock() else {
            return DEFAULT_SERVER_URL.to_string();
        };
        let from_vault = match state.vault.as_ref() {
            Some(v) if v.is_linked() => Some(normalize_server(v.server_url().map(String::from))),
            _ => None,
        };

        if let Some(base) = from_vault {
            state.update_base = Some(base.clone());
            return base;
        }

        state
            .update_base
            .clone()
            .unwrap_or_else(|| DEFAULT_SERVER_URL.to_string())
    }

    pub fn fetch_config(&self, http: &dyn Http) -> Result<ConfigDto, CoreError> {
        if !self.net_begin(account::NetDuty::Config, false) {
            return Err("config_skipped".into());
        }
        let out = self.fetch_config_inner(http);
        let reachable = match &out {
            Err(e) if e.code() == account::CANCELLED_ERR => None,
            Err(e) => Some(e.code() != CONFIG_FETCH_ERR),
            Ok(_) => Some(true),
        };
        self.net_finish(account::NetDuty::Config, reachable);
        out
    }

    fn fetch_config_inner(&self, http: &dyn Http) -> Result<ConfigDto, CoreError> {
        let base = self.update_base();
        let url = join(&base, self.host.client.config_route());
        let client = ApiClient {
            http,
            host: &self.host,
            legacy_id_map: false,
        };
        let resp = http.send(client.request("GET", url)).map_err(|e| match e {
            HttpError::Cancelled => CoreError::new("cancelled"),
            HttpError::Unreachable => CoreError::new(CONFIG_FETCH_ERR),
        })?;
        if !(200..300).contains(&resp.status) {
            return Err(CONFIG_FETCH_ERR.into());
        }
        let mut dto: ConfigDto =
            serde_json::from_slice(&resp.body).map_err(|_| CoreError::new(CONFIG_FETCH_ERR))?;
        dto.from_server = base;
        let _ = self
            .analytics
            .set_config(&dto.umami_url, &dto.umami_website_id);
        Ok(dto)
    }

    pub fn analytics_track(
        &self,
        name: String,
        data: HashMap<String, u64>,
        screen: String,
    ) -> Result<(), CoreError> {
        self.analytics.track(name, data, &screen)
    }

    pub fn analytics_flush(&self, http: &dyn Http) -> Result<(), CoreError> {
        let install_id = self.install_state()?.install_id;
        self.analytics.flush(
            http,
            &Sender {
                client: self.host.client,
                app_version: &self.host.app_version,
                os_version: &self.host.device.os_version,
                install_id,
            },
        )
    }

    pub fn analytics_set_enabled(&self, enabled: bool) -> Result<(), CoreError> {
        self.analytics.set_enabled(enabled)
    }

    pub fn analytics_enabled(&self) -> Result<bool, CoreError> {
        self.analytics.enabled()
    }
}

pub(crate) fn import_into_vault(
    vault: &mut Vault,
    items: Vec<ImportItemDto>,
    skip_duplicates: bool,
    quota: Option<usize>,
    limit_max: Option<i64>,
) -> (ImportResultDto, bool) {
    let mut seen: HashSet<(String, String)> = HashSet::new();
    for c in vault.list_credentials() {
        seen.insert((
            c.secret_base32.replace(' ', "").to_uppercase(),
            c.label.trim().to_lowercase(),
        ));
    }

    let mut tag_folders: HashMap<String, Uuid> = HashMap::new();
    let mut folders_created = 0u32;
    let wanted_tags: Vec<String> = {
        let mut seen_tags: HashSet<String> = HashSet::new();
        let mut out = Vec::new();
        for item in &items {
            for tag in &item.tags {
                let tag = server_name_key(tag);
                if !tag.is_empty() && seen_tags.insert(tag.to_string()) {
                    out.push(tag.to_string());
                }
            }
        }
        out
    };
    if !wanted_tags.is_empty() {
        let existing: Vec<(String, Uuid)> = vault
            .list_folders()
            .iter()
            .map(|f| (f.name.clone(), f.id))
            .collect();
        for tag in &wanted_tags {
            match existing
                .iter()
                .find(|(name, _)| server_name_key(name) == tag)
            {
                Some((_, id)) => {
                    tag_folders.insert(tag.clone(), *id);
                }
                None => {
                    let id = vault.add_folder(tag.clone());
                    tag_folders.insert(tag.clone(), id);
                    folders_created += 1;
                }
            }
        }
    }

    let mut imported = 0u32;
    let mut skipped = 0u32;
    let mut limit_skipped = 0u32;
    let mut quota_left = quota;
    let mut changed = folders_created > 0;

    for item in items {
        let label = item.label.trim().to_string();
        let secret = item.secret_base32.replace(' ', "").to_uppercase();
        if label.is_empty() || secret.is_empty() {
            skipped += 1;
            continue;
        }
        let algorithm = item
            .algorithm
            .as_deref()
            .and_then(crate::portable::normalize_algorithm)
            .unwrap_or_else(|| DEFAULT_ALGORITHM.to_string());
        let digits = item
            .digits
            .and_then(|d| crate::portable::normalize_digits(&d.to_string()))
            .unwrap_or(DEFAULT_DIGITS);
        let period = item
            .period
            .and_then(|p| crate::portable::normalize_period(&p.to_string()))
            .unwrap_or(DEFAULT_PERIOD);
        if validate_secret(&secret, &algorithm, digits, period).is_err() {
            skipped += 1;
            continue;
        }
        let key = (secret.clone(), label.to_lowercase());
        if skip_duplicates && seen.contains(&key) {
            skipped += 1;
            continue;
        }
        if let Some(left) = quota_left {
            if left == 0 {
                limit_skipped += 1;
                continue;
            }
            quota_left = Some(left - 1);
        }
        seen.insert(key);

        let mut folder_ids: Vec<Uuid> = Vec::new();
        for tag in &item.tags {
            if let Some(id) = tag_folders.get(server_name_key(tag)) {
                if !folder_ids.contains(id) {
                    folder_ids.push(*id);
                }
            }
        }

        let cred = Credential {
            id: Uuid::nil(),
            label,
            account: normalize_account(item.account),
            secret_base32: secret,
            algorithm,
            digits,
            period,
            folder_ids,
            logo: normalize_logo(item.logo),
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
        };
        vault.add_credential(cred);
        imported += 1;
        changed = true;
    }

    (
        ImportResultDto {
            imported,
            skipped,
            folders_created,
            limit_skipped,
            limit_max: if limit_skipped > 0 { limit_max } else { None },
        },
        changed,
    )
}

#[cfg(test)]
mod import_export_tests {
    use super::*;
    use crate::client::ClientKind;
    use crate::portable;

    fn secret() -> String {
        data_encoding::BASE32_NOPAD.encode(&rand::random::<[u8; 10]>())
    }

    fn tmp_vault() -> (tempfile::TempDir, Vault) {
        let dir = tempfile::tempdir().unwrap();
        let vault =
            Vault::create(dir.path().join("test.vault"), &Uuid::new_v4().to_string()).unwrap();
        (dir, vault)
    }

    fn cred(label: &str, account: Option<&str>, secret: &str, folders: Vec<Uuid>) -> Credential {
        Credential {
            id: Uuid::nil(),
            label: label.to_string(),
            account: account.map(String::from),
            secret_base32: secret.to_string(),
            algorithm: DEFAULT_ALGORITHM.to_string(),
            digits: DEFAULT_DIGITS,
            period: DEFAULT_PERIOD,
            folder_ids: folders,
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

    fn idents(vault: &Vault) -> Vec<(String, Option<String>, String)> {
        vault
            .list_credentials()
            .iter()
            .map(|c| (c.label.clone(), c.account.clone(), c.secret_base32.clone()))
            .collect()
    }

    fn to_dtos(items: Vec<portable::ImportItem>) -> Vec<ImportItemDto> {
        items.into_iter().map(Into::into).collect()
    }

    fn dto(label: &str, secret: &str) -> ImportItemDto {
        ImportItemDto {
            label: label.into(),
            account: None,
            secret_base32: secret.into(),
            logo: None,
            tags: vec![],
            algorithm: None,
            digits: None,
            period: None,
        }
    }

    fn import(
        vault: &mut Vault,
        items: Vec<ImportItemDto>,
        quota: Option<usize>,
        limit_max: Option<i64>,
    ) -> ImportResultDto {
        import_into_vault(vault, items, true, quota, limit_max).0
    }

    #[test]
    fn export_then_import_into_a_fresh_vault_is_identical() {
        for format in ["json", "csv", "uri"] {
            let (_src_dir, mut src) = tmp_vault();
            src.add_credential(cred("GitHub", Some("octocat"), &secret(), vec![]));
            src.add_credential(cred("Amazon", None, &secret(), vec![]));
            src.add_credential(cred(
                "Acme, Inc",
                Some("ops@example.com"),
                &secret(),
                vec![],
            ));
            src.save().unwrap();
            let before = idents(&src);

            let creds = src.list_credentials();
            let content = match format {
                "json" => portable::export_json(ClientKind::Desktop, &creds),
                "csv" => portable::export_csv(&creds),
                _ => portable::export_uris(&creds),
            };

            let (_dst_dir, mut dst) = tmp_vault();
            assert!(dst.list_credentials().is_empty());

            let res = import(
                &mut dst,
                to_dtos(portable::parse_import(&content).items),
                None,
                None,
            );
            assert_eq!(res.imported, 3, "format {format}");
            assert_eq!(res.skipped, 0, "format {format}");
            assert_eq!(idents(&dst), before, "format {format} lost or changed data");

            let again = import(
                &mut dst,
                to_dtos(portable::parse_import(&content).items),
                None,
                None,
            );
            assert_eq!(again.imported, 0, "format {format}");
            assert_eq!(again.skipped, 3, "format {format}");
            assert_eq!(idents(&dst).len(), 3, "format {format}");
        }
    }

    #[test]
    fn website_json_export_imports_cleanly() {
        let (_dir, mut vault) = tmp_vault();
        let site_json = format!(
            r#"[
            {{ "label": "GitHub (octocat)", "secret_base32": "{}", "logo": "github", "issuer": "Shesh" }},
            {{ "label": "Amazon", "secret_base32": "{}", "logo": null, "issuer": "Shesh" }}
        ]"#,
            secret(),
            secret()
        );
        let res = import(
            &mut vault,
            to_dtos(portable::parse_import(&site_json).items),
            None,
            None,
        );
        assert_eq!(res.imported, 2);
        assert_eq!(
            idents(&vault)
                .iter()
                .map(|(l, _, _)| l.clone())
                .collect::<Vec<_>>(),
            vec!["GitHub (octocat)".to_string(), "Amazon".to_string()]
        );
    }

    #[test]
    fn ente_tags_become_folders() {
        let (_dir, mut vault) = tmp_vault();
        let existing = vault.add_folder("Work");

        let ente = format!(
            "otpauth://totp/GitHub:octocat?secret={}&issuer=GitHub\
             &codeDisplay=%7B%22tags%22%3A%5B%22Work%22%2C%22Dev%22%5D%7D\n\
             otpauth://totp/Amazon:shopper@example.com?secret={}&issuer=Amazon\
             &codeDisplay=%7B%22tags%22%3A%5B%22Work%22%5D%7D",
            secret(),
            secret()
        );
        let res = import(
            &mut vault,
            to_dtos(portable::parse_import(&ente).items),
            None,
            None,
        );

        assert_eq!(res.imported, 2);
        assert_eq!(
            res.folders_created, 1,
            "only the missing 'Dev' folder is new"
        );
        assert_eq!(vault.list_folders().len(), 2);

        let dev = vault
            .list_folders()
            .iter()
            .find(|f| f.name == "Dev")
            .map(|f| f.id)
            .expect("Dev folder");

        let creds = vault.list_credentials();
        let github = creds.iter().find(|c| c.label == "GitHub").unwrap();
        assert!(github.folder_ids.contains(&existing));
        assert!(github.folder_ids.contains(&dev));
        let amazon = creds.iter().find(|c| c.label == "Amazon").unwrap();
        assert_eq!(amazon.folder_ids, vec![existing]);
    }

    #[test]
    fn ente_tags_are_named_the_way_the_server_names_folders() {
        let (_dir, mut vault) = tmp_vault();
        let existing = vault.add_folder("Work");
        let mut github = dto("GitHub", &secret());
        github.tags = vec!["\u{1c}Work\u{1f}".into(), "\u{1c}\u{1f}".into()];

        let res = import(&mut vault, vec![github], None, None);

        assert_eq!(res.imported, 1);
        assert_eq!(res.folders_created, 0);
        assert_eq!(vault.list_folders().len(), 1);
        assert_eq!(vault.list_credentials()[0].folder_ids, vec![existing]);
    }

    #[test]
    fn invalid_secrets_are_skipped() {
        let (_dir, mut vault) = tmp_vault();
        let items = vec![dto("Good", &secret()), dto("Bad", "not-base32!!")];
        let res = import(&mut vault, items, None, None);
        assert_eq!(res.imported, 1);
        assert_eq!(res.skipped, 1);
    }

    fn quota_items(secrets: &[String], n: usize) -> Vec<ImportItemDto> {
        (0..n)
            .map(|i| dto(&format!("Site {i}"), &secrets[i % secrets.len()]))
            .collect()
    }

    fn quota_secrets() -> Vec<String> {
        (0..6).map(|_| secret()).collect()
    }

    #[test]
    fn an_import_stops_at_the_plan_quota() {
        let (_dir, mut vault) = tmp_vault();
        let res = import(
            &mut vault,
            quota_items(&quota_secrets(), 5),
            Some(2),
            Some(5),
        );
        assert_eq!(res.imported, 2);
        assert_eq!(res.limit_skipped, 3);
        assert_eq!(res.limit_max, Some(5));
        assert_eq!(res.skipped, 0, "the quota drop is NOT a duplicate skip");
        assert_eq!(vault.list_credentials().len(), 2);
    }

    #[test]
    fn an_import_into_a_full_plan_imports_nothing() {
        let (_dir, mut vault) = tmp_vault();
        let (res, changed) = import_into_vault(
            &mut vault,
            quota_items(&quota_secrets(), 3),
            true,
            Some(0),
            Some(5),
        );
        assert_eq!(res.imported, 0);
        assert_eq!(res.limit_skipped, 3);
        assert_eq!(res.limit_max, Some(5));
        assert!(!changed);
        assert!(vault.list_credentials().is_empty());
    }

    #[test]
    fn duplicates_do_not_consume_the_quota() {
        let (_dir, mut vault) = tmp_vault();
        let secrets = quota_secrets();
        import(&mut vault, quota_items(&secrets, 2), None, None);

        let res = import(&mut vault, quota_items(&secrets, 3), Some(1), Some(3));
        assert_eq!(res.imported, 1);
        assert_eq!(res.skipped, 2);
        assert_eq!(res.limit_skipped, 0);
        assert_eq!(res.limit_max, None);
    }

    #[test]
    fn no_quota_means_no_cap() {
        let (_dir, mut vault) = tmp_vault();
        let res = import(&mut vault, quota_items(&quota_secrets(), 6), None, None);
        assert_eq!(res.imported, 6);
        assert_eq!(res.limit_skipped, 0);
    }

    #[test]
    fn a_local_only_vault_has_no_quota() {
        let (_dir, mut vault) = tmp_vault();
        import(&mut vault, quota_items(&quota_secrets(), 6), None, None);
        assert_eq!(credential_quota_left(&vault), None);
    }

    #[test]
    fn a_linked_vault_reports_its_remaining_quota() {
        let (_dir, mut vault) = tmp_vault();
        let secrets = quota_secrets();
        vault.set_link(
            "https://example.test".into(),
            Uuid::new_v4().to_string(),
            Some("user@example.com".into()),
            None,
        );
        assert_eq!(credential_quota_left(&vault), None);

        vault.set_plan_max_credentials(Some(5));
        import(&mut vault, quota_items(&secrets, 4), Some(5), Some(5));
        assert_eq!(credential_quota_left(&vault), Some(1));

        import(&mut vault, quota_items(&secrets, 6), Some(1), Some(5));
        assert_eq!(credential_quota_left(&vault), Some(0));
    }

    #[test]
    fn a_non_default_credential_keeps_its_parameters_through_export_and_import() {
        for format in ["json", "csv", "uri"] {
            let (_src_dir, mut src) = tmp_vault();
            let mut github = cred("GitHub", Some("octocat"), &secret(), vec![]);
            github.algorithm = "SHA256".to_string();
            github.digits = 8;
            github.period = 60;
            src.add_credential(github);
            let mut acme = cred("Acme", None, &secret(), vec![]);
            acme.algorithm = "SHA512".to_string();
            acme.digits = 7;
            acme.period = 15;
            src.add_credential(acme);
            src.add_credential(cred("Amazon", None, &secret(), vec![]));
            src.save().unwrap();

            let creds = src.list_credentials();
            let content = match format {
                "json" => portable::export_json(ClientKind::Desktop, &creds),
                "csv" => portable::export_csv(&creds),
                _ => portable::export_uris(&creds),
            };

            let (_dst_dir, mut dst) = tmp_vault();
            let res = import(
                &mut dst,
                to_dtos(portable::parse_import(&content).items),
                None,
                None,
            );
            assert_eq!(res.imported, 3, "format {format}");

            let got: Vec<(String, String, u32, u64)> = dst
                .list_credentials()
                .iter()
                .map(|c| (c.label.clone(), c.algorithm.clone(), c.digits, c.period))
                .collect();
            assert_eq!(
                got,
                vec![
                    ("GitHub".into(), "SHA256".to_string(), 8, 60),
                    ("Acme".into(), "SHA512".to_string(), 7, 15),
                    ("Amazon".into(), "SHA1".to_string(), 6, 30),
                ],
                "format {format} lost the TOTP parameters"
            );
        }
    }

    #[test]
    fn parameters_from_the_ui_layer_are_normalized_not_trusted() {
        let (_dir, mut vault) = tmp_vault();

        let mut good = dto("Good", &secret());
        good.algorithm = Some("sha256".into());
        good.digits = Some(8);
        good.period = Some(60);

        let mut junk = dto("Junk", &secret());
        junk.algorithm = Some("MD5".into());
        junk.digits = Some(99);
        junk.period = Some(0);

        let res = import(&mut vault, vec![good, junk], None, None);
        assert_eq!(res.imported, 2);
        assert_eq!(res.skipped, 0);

        let creds = vault.list_credentials();
        let good = creds.iter().find(|c| c.label == "Good").unwrap();
        assert_eq!(
            (good.algorithm.as_str(), good.digits, good.period),
            ("SHA256", 8, 60)
        );
        let junk = creds.iter().find(|c| c.label == "Junk").unwrap();
        assert_eq!(
            (junk.algorithm.as_str(), junk.digits, junk.period),
            (DEFAULT_ALGORITHM, DEFAULT_DIGITS, DEFAULT_PERIOD)
        );

        for c in vault.list_credentials() {
            assert!(
                totp::generate(&c.secret_base32, &c.algorithm, c.digits, c.period, 0).is_ok(),
                "{} does not generate",
                c.label
            );
        }
    }

    #[test]
    fn a_period_above_120_seconds_is_skipped_on_import_not_stored_as_30() {
        let (_dir, mut vault) = tmp_vault();

        let mut ceiling = dto("Ceiling", &secret());
        ceiling.period = Some(120);
        let mut slow = dto("Slow", &secret());
        slow.period = Some(150);

        let res = import(&mut vault, vec![ceiling, slow], None, None);
        assert_eq!(res.imported, 1);
        assert_eq!(res.skipped, 1);
        let creds = vault.list_credentials();
        assert_eq!(creds.len(), 1);
        assert_eq!((creds[0].label.as_str(), creds[0].period), ("Ceiling", 120));
        assert_eq!(
            validate_secret(&secret(), "SHA1", 6, 121),
            Err(CoreError::new("invalid_totp_period"))
        );
    }
}

#[cfg(test)]
mod otpauth_link_fields_tests {
    use super::tests::core_in;
    use super::*;

    fn secret() -> String {
        data_encoding::BASE32_NOPAD.encode(Uuid::new_v4().as_bytes())
    }

    fn otpauth_link_fields(text: String) -> Result<Option<OtpauthFieldsDto>, CoreError> {
        let dir = tempfile::tempdir().unwrap();
        core_in(dir.path()).otpauth_link_fields(text)
    }

    #[test]
    fn a_link_without_a_name_leaves_the_name_empty() {
        let secret = secret();
        let fields = otpauth_link_fields(format!("otpauth://totp/?secret={secret}"))
            .unwrap()
            .unwrap();
        assert_eq!(fields.label, "");
        assert_eq!(fields.secret_base32, secret);
        assert_eq!(
            (fields.algorithm.as_str(), fields.digits, fields.period),
            ("SHA1", 6, 30)
        );
    }

    #[test]
    fn an_email_name_without_an_issuer_is_split_as_on_import() {
        let fields =
            otpauth_link_fields(format!("otpauth://totp/me@example.com?secret={}", secret()))
                .unwrap()
                .unwrap();
        assert_eq!(
            (fields.label.as_str(), fields.account.as_str()),
            ("me", "me@example.com")
        );
    }

    #[test]
    fn supported_parameters_are_kept_in_any_case() {
        let fields = otpauth_link_fields(format!(
            "otpauth://totp/Acme:me?secret={}&ALGORITHM=sha512&Digits=8&pErIoD=45",
            secret()
        ))
        .unwrap()
        .unwrap();
        assert_eq!(
            (fields.algorithm.as_str(), fields.digits, fields.period),
            ("SHA512", 8, 45)
        );
    }

    #[test]
    fn an_unsupported_parameter_is_refused_rather_than_replaced() {
        for (query, code) in [
            ("algorithm=MD5", "invalid_totp_algorithm"),
            ("digits=9", "invalid_totp_digits"),
            ("digits=six", "invalid_totp_digits"),
            ("period=0", "invalid_totp_period"),
            ("period=121", "invalid_totp_period"),
            ("period=-30", "invalid_totp_period"),
        ] {
            let link = format!("otpauth://totp/Acme:me?secret={}&{query}", secret());
            assert_eq!(
                otpauth_link_fields(link).unwrap_err().code(),
                code,
                "{query}"
            );
        }
    }

    #[test]
    fn text_that_is_not_a_link_is_not_read() {
        assert_eq!(otpauth_link_fields(secret()).unwrap(), None);
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Duration;

    use super::*;
    use crate::client::ClientKind;
    use crate::host::DeviceInfo;
    use crate::http::fake::{plain, FakeHttp};
    use crate::vault::{save_faults, SaveStep, SavedFile};

    pub(super) fn host_in(dir: &Path, client: ClientKind) -> HostConfig {
        HostConfig {
            client,
            data_dir: dir.to_path_buf(),
            app_version: "3.4.5".to_string(),
            device: DeviceInfo {
                hostname: "host.example.test".to_string(),
                os_version: "Test OS 1".to_string(),
                arch: "x86_64".to_string(),
            },
        }
    }

    pub(super) fn core_in(dir: &Path) -> Core {
        Core::new(host_in(dir, ClientKind::Desktop))
    }

    fn password() -> String {
        Uuid::new_v4().to_string()
    }

    fn too_short() -> String {
        password()[..MIN_PASSWORD_LEN - 1].to_string()
    }

    fn secret() -> String {
        data_encoding::BASE32_NOPAD.encode(&rand::random::<[u8; 10]>())
    }

    fn input(label: &str, secret: &str) -> CredentialInput {
        CredentialInput {
            label: label.to_string(),
            secret_base32: secret.to_string(),
            ..CredentialInput::default()
        }
    }

    fn unlocked_core() -> (tempfile::TempDir, Core, String) {
        let dir = tempfile::tempdir().unwrap();
        let core = core_in(dir.path());
        let password = password();
        core.vault_create(password.clone()).unwrap();
        (dir, core, password)
    }

    fn labels(core: &Core) -> Vec<String> {
        core.list_data()
            .unwrap()
            .credentials
            .into_iter()
            .map(|c| c.label)
            .collect()
    }

    fn code<T: std::fmt::Debug>(result: Result<T, CoreError>) -> String {
        result.unwrap_err().code().to_string()
    }

    fn link_to(core: &Core, server: &str) {
        core.edit(|vault| {
            vault.set_link(
                server.to_string(),
                Uuid::new_v4().to_string(),
                Some("user@example.com".into()),
                None,
            );
            Ok(((), true))
        })
        .unwrap();
    }

    #[test]
    fn core_is_shared_between_threads() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Core>();
    }

    #[test]
    fn the_vault_lives_in_the_data_directory() {
        let dir = tempfile::tempdir().unwrap();
        let core = core_in(dir.path());
        let status = core.vault_status().unwrap();
        assert!(!status.exists);
        assert!(!status.unlocked);
        assert_eq!(status.data_dir, dir.path().to_string_lossy());

        core.vault_create(password()).unwrap();
        assert!(dir.path().join("shesh.vault").exists());
        let status = core.vault_status().unwrap();
        assert!(status.exists && status.unlocked);
    }

    #[test]
    fn create_unlock_and_lock_move_the_unlock_generation() {
        let dir = tempfile::tempdir().unwrap();
        let core = core_in(dir.path());
        assert_eq!(code(core.vault_create(too_short())), "password_too_short");
        assert_eq!(code(core.vault_unlock(password())), "vault_not_found");
        assert_eq!(core.unlock_generation().unwrap(), 0);

        let password = password();
        core.vault_create(password.clone()).unwrap();
        assert_eq!(core.unlock_generation().unwrap(), 1);
        assert_eq!(code(core.vault_create(password.clone())), "vault_exists");

        core.vault_lock().unwrap();
        assert_eq!(core.unlock_generation().unwrap(), 2);
        assert_eq!(code(core.list_data()), "locked");
        assert_eq!(
            code(core.vault_unlock(Uuid::new_v4().to_string())),
            "wrong_password"
        );

        core.vault_unlock(password).unwrap();
        assert_eq!(core.unlock_generation().unwrap(), 3);
        assert!(core.vault_status().unwrap().unlocked);
    }

    #[test]
    fn the_vault_key_unlocks_and_reauthenticates_without_the_password() {
        let (_dir, core, password) = unlocked_core();
        let secret = secret();
        let id = core.credential_add(input("Bank", &secret)).unwrap();
        let key = core.vault_key().unwrap();

        core.vault_lock().unwrap();
        assert_eq!(code(core.vault_key()), "locked");
        assert_eq!(
            code(core.vault_unlock_with_key(rand::random::<[u8; 32]>().to_vec())),
            "wrong_password"
        );
        core.vault_unlock_with_key(key.to_vec()).unwrap();

        assert_eq!(
            core.credential_reveal(id.clone(), Reauth::Key(key.to_vec()))
                .unwrap(),
            secret
        );
        assert_eq!(
            core.credential_reveal(id.clone(), Reauth::Password(password))
                .unwrap(),
            secret
        );
        assert_eq!(
            code(core.credential_reveal(id, Reauth::Key(rand::random::<[u8; 32]>().to_vec()))),
            "wrong_password"
        );
    }

    #[test]
    fn a_password_change_retires_the_old_key() {
        let (_dir, core, password) = unlocked_core();
        let old_key = core.vault_key().unwrap();
        let new_password = Uuid::new_v4().to_string();

        assert_eq!(
            code(core.change_master_password(Reauth::Password(password.clone()), too_short())),
            "password_too_short"
        );
        assert_eq!(
            code(core.change_master_password(
                Reauth::Password(Uuid::new_v4().to_string()),
                new_password.clone()
            )),
            "wrong_password"
        );
        core.change_master_password(Reauth::Key(old_key.to_vec()), new_password.clone())
            .unwrap();

        core.vault_lock().unwrap();
        assert_eq!(
            code(core.vault_unlock_with_key(old_key.to_vec())),
            "wrong_password"
        );
        assert_eq!(code(core.vault_unlock(password)), "wrong_password");
        core.vault_unlock(new_password).unwrap();
    }

    #[test]
    fn a_failed_save_keeps_the_held_vault_and_the_file() {
        let (_dir, core, password) = unlocked_core();
        core.credential_add(input("Kept", &secret())).unwrap();

        for (file, step) in save_faults::EVERY_STEP {
            if save_faults::passed_commit_point(file, step) {
                continue;
            }
            save_faults::fail_once_at(file, step);
            assert_eq!(
                code(core.credential_add(input("Lost", &secret()))),
                "io_error",
                "{file:?} {step:?}"
            );
            assert_eq!(labels(&core), ["Kept"], "{file:?} {step:?}");
        }

        core.vault_lock().unwrap();
        core.vault_unlock(password).unwrap();
        assert_eq!(labels(&core), ["Kept"]);
    }

    #[test]
    fn a_save_that_reached_the_vault_file_is_published_with_its_error() {
        let (_dir, core, password) = unlocked_core();
        save_faults::fail_once_at(SavedFile::Vault, SaveStep::SyncDir);
        assert_eq!(
            code(core.credential_add(input("Saved", &secret()))),
            "io_error"
        );
        assert_eq!(labels(&core), ["Saved"]);

        core.vault_lock().unwrap();
        core.vault_unlock(password).unwrap();
        assert_eq!(labels(&core), ["Saved"]);
    }

    #[test]
    fn a_failed_password_change_keeps_the_old_password() {
        let (_dir, core, password) = unlocked_core();
        let old_key = core.vault_key().unwrap();
        save_faults::fail_once_at(SavedFile::Vault, SaveStep::Write);
        assert_eq!(
            code(core.change_master_password(
                Reauth::Password(password.clone()),
                Uuid::new_v4().to_string()
            )),
            "io_error"
        );
        assert_eq!(core.vault_key().unwrap(), old_key);
        core.credential_add(input("After", &secret())).unwrap();

        core.vault_lock().unwrap();
        core.vault_unlock(password).unwrap();
        assert_eq!(labels(&core), ["After"]);
    }

    #[test]
    fn a_create_that_failed_before_the_vault_file_leaves_no_vault() {
        let dir = tempfile::tempdir().unwrap();
        let core = core_in(dir.path());
        for (file, step) in save_faults::EVERY_STEP {
            if save_faults::passed_commit_point(file, step) {
                continue;
            }
            save_faults::fail_once_at(file, step);
            assert_eq!(code(core.vault_create(password())), "io_error");
            assert!(!core.vault_status().unwrap().exists, "{file:?} {step:?}");
            assert!(!core.vault_status().unwrap().unlocked, "{file:?} {step:?}");
        }
        core.vault_create(password()).unwrap();
        assert!(core.vault_status().unwrap().unlocked);
    }

    #[test]
    fn a_create_that_reached_the_vault_file_is_unlocked_with_its_error() {
        let dir = tempfile::tempdir().unwrap();
        let core = core_in(dir.path());
        let password = password();
        let generation = core.unlock_generation().unwrap();
        save_faults::fail_once_at(SavedFile::Vault, SaveStep::SyncDir);
        assert_eq!(code(core.vault_create(password.clone())), "io_error");
        assert!(core.vault_status().unwrap().unlocked);
        assert_eq!(core.unlock_generation().unwrap(), generation + 1);
        core.credential_add(input("After", &secret())).unwrap();

        core.vault_lock().unwrap();
        core.vault_unlock(password).unwrap();
        assert_eq!(labels(&core), ["After"]);
    }

    #[test]
    fn a_failed_install_write_is_reported_and_keeps_the_stored_state() {
        let (dir, core, _password) = unlocked_core();
        let first = core.install_state().unwrap();
        for (file, step) in save_faults::EVERY_STEP {
            if save_faults::passed_commit_point(file, step) {
                continue;
            }
            let mut next = first.clone();
            next.exe_dir = Uuid::new_v4().to_string();
            save_faults::fail_once_at(file, step);
            assert_eq!(
                code(core.update_install_state(next)),
                "io_error",
                "{file:?} {step:?}"
            );
            assert_eq!(core.install_state().unwrap(), first, "{file:?} {step:?}");
            assert_eq!(
                core_in(dir.path()).install_state().unwrap(),
                first,
                "{file:?} {step:?}"
            );
        }

        let mut next = first.clone();
        next.exe_dir = Uuid::new_v4().to_string();
        save_faults::fail_once_at(SavedFile::Vault, SaveStep::SyncDir);
        assert_eq!(code(core.update_install_state(next.clone())), "io_error");
        assert_eq!(core.install_state().unwrap(), next);
        assert_eq!(core_in(dir.path()).install_state().unwrap(), next);
    }

    #[test]
    fn a_new_install_id_is_kept_only_once_written() {
        let dir = tempfile::tempdir().unwrap();
        Vault::create(dir.path().join("shesh.vault"), &password()).unwrap();
        let core = core_in(dir.path());
        save_faults::fail_once_at(SavedFile::Vault, SaveStep::Write);
        assert_eq!(code(core.install_state()), "io_error");

        let made = core.install_state().unwrap();
        assert_eq!(core_in(dir.path()).install_state().unwrap(), made);
    }

    #[test]
    fn creating_over_an_existing_vault_changes_no_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shesh.vault");
        let bak = dir.path().join("shesh.vault.bak");
        Vault::create(&path, &password()).unwrap();
        let vault_bytes = std::fs::read(&path).unwrap();
        let bak_bytes = std::fs::read(&bak).unwrap();

        let core = core_in(dir.path());
        assert_eq!(code(core.vault_create(password())), "vault_exists");
        assert!(!core.vault_status().unwrap().unlocked);
        assert_eq!(std::fs::read(&path).unwrap(), vault_bytes);
        assert_eq!(std::fs::read(&bak).unwrap(), bak_bytes);
    }

    #[cfg(unix)]
    #[test]
    fn an_unreachable_data_dir_is_an_error_not_a_missing_vault() {
        let dir = tempfile::tempdir().unwrap();
        let not_a_dir = dir.path().join("data");
        std::fs::write(&not_a_dir, b"").unwrap();
        let core = core_in(&not_a_dir);
        assert_eq!(code(core.install_state()), "io_error");
        assert_eq!(
            code(core.update_install_state(InstallState::default())),
            "io_error"
        );
        assert_eq!(code(core.vault_create(password())), "io_error");
        assert_eq!(code(core.install_state()), "io_error");
    }

    #[test]
    fn an_unreadable_vault_file_is_an_error_not_a_new_install() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("shesh.vault")).unwrap();
        let core = core_in(dir.path());
        assert_eq!(code(core.install_state()), "io_error");
        assert_eq!(code(core.install_state()), "io_error");
    }

    #[test]
    fn local_edits_round_trip_through_the_core() {
        let (_dir, core, password) = unlocked_core();
        let folder = core.folder_add("  Work ".into()).unwrap();
        assert_eq!(code(core.folder_add("Work".into())), "folder_name_taken");
        assert_eq!(code(core.folder_add("  ".into())), "folder_name_empty");
        let first = core
            .credential_add(CredentialInput {
                account: Some("  user@example.com ".into()),
                folder_ids: Some(vec![folder.clone()]),
                logo: Some("Generic".into()),
                ..input(" GitHub ", &secret())
            })
            .unwrap();
        let second = core.credential_add(input("Amazon", &secret())).unwrap();
        assert_eq!(
            code(core.credential_add(input(" ", &secret()))),
            "label_required"
        );
        assert_eq!(
            code(core.credential_add(input("X", " "))),
            "secret_required"
        );
        assert_eq!(
            code(core.credential_add(input("X", "not-base32!!"))),
            "invalid_secret"
        );

        core.credential_update(
            first.clone(),
            CredentialPatch {
                label: Some("GitHub Work".into()),
                digits: Some(8),
                ..CredentialPatch::default()
            },
        )
        .unwrap();
        assert_eq!(
            code(core.credential_update(Uuid::new_v4().to_string(), CredentialPatch::default())),
            "not_found"
        );
        assert_eq!(
            code(core.credential_update("not-an-id".into(), CredentialPatch::default())),
            "not_found"
        );
        assert_eq!(
            code(core.credentials_bulk_folder(
                vec![second.clone(), "not-an-id".into()],
                Some(folder.clone())
            )),
            "not_found"
        );
        assert_eq!(
            core.credentials_bulk_folder(vec![second.clone()], Some(folder.clone()))
                .unwrap(),
            1
        );
        assert_eq!(
            core.credentials_bulk_folder(vec![second.clone()], Some(folder.clone()))
                .unwrap(),
            0
        );
        core.folder_rename(folder.clone(), "Office".into()).unwrap();

        let data = core.list_data().unwrap();
        assert_eq!(data.folders.len(), 1);
        assert_eq!(data.folders[0].name, "Office");
        let github = data.credentials.iter().find(|c| c.id == first).unwrap();
        assert_eq!(github.label, "GitHub Work");
        assert_eq!(github.account.as_deref(), Some("user@example.com"));
        assert_eq!(github.logo, None);
        assert_eq!(github.digits, 8);
        assert_eq!(github.folder_ids, vec![folder.clone()]);

        core.folder_delete(folder).unwrap();
        assert_eq!(
            code(core.credentials_bulk_delete(vec![second.clone(), "not-an-id".into()])),
            "not_found"
        );
        assert_eq!(core.list_data().unwrap().credentials.len(), 2);
        assert_eq!(core.credentials_bulk_delete(vec![second]).unwrap(), 1);
        core.credential_delete(first.clone()).unwrap();
        assert_eq!(code(core.credential_delete(first)), "not_found");

        core.vault_lock().unwrap();
        core.vault_unlock(password).unwrap();
        let data = core.list_data().unwrap();
        assert!(data.credentials.is_empty());
        assert!(data.folders.is_empty());
    }

    #[test]
    fn codes_and_code_for_agree_with_the_totp_module() {
        let (_dir, core, _password) = unlocked_core();
        let secret = secret();
        let id = core.credential_add(input("Bank", &secret)).unwrap();

        let codes = core.codes_now().unwrap();
        assert_eq!(codes.len(), 1);
        assert_eq!(codes[0].id, id);
        assert_eq!(codes[0].period, 30);

        let at = 1_800_000_000;
        assert_eq!(
            core.code_for(id.clone(), at).unwrap(),
            totp::generate(&secret, "SHA1", 6, 30, at).unwrap()
        );
        assert_eq!(
            code(core.code_for(Uuid::new_v4().to_string(), at)),
            "not_found"
        );
        core.vault_lock().unwrap();
        assert_eq!(code(core.code_for(id, at)), "locked");
    }

    #[test]
    fn an_export_returns_the_file_content_after_reauthentication() {
        let (_dir, core, password) = unlocked_core();
        let secret = secret();
        core.credential_add(input("Bank", &secret)).unwrap();

        assert_eq!(
            code(core.vault_export(
                Reauth::Password(Uuid::new_v4().to_string()),
                "json".into(),
                None
            )),
            "wrong_password"
        );
        assert_eq!(
            code(core.vault_export(Reauth::Password(password.clone()), "pdf".into(), None)),
            "invalid_export_format"
        );
        let export = core
            .vault_export(Reauth::Password(password), "json".into(), None)
            .unwrap();
        assert_eq!(export.count, 1);
        let json: serde_json::Value = serde_json::from_slice(&export.content).unwrap();
        assert_eq!(json["app"], "code-shesh-desktop");
        assert_eq!(json["credentials"][0]["secret_base32"], secret.as_str());

        let key = core.vault_key().unwrap();
        let export_password = Uuid::new_v4().to_string();
        let sealed = core
            .vault_export(
                Reauth::Key(key.to_vec()),
                "aegis-encrypted".into(),
                Some(export_password.clone()),
            )
            .unwrap();
        let items = core
            .import_parse_encrypted(sealed.content.clone(), export_password)
            .unwrap();
        assert!(items.items[0].secret_base32 == secret);
        assert_eq!(
            code(core.import_parse_bytes(sealed.content, "backup.json".into())),
            "import_password_required"
        );
    }

    #[test]
    fn an_android_export_names_the_android_app() {
        let dir = tempfile::tempdir().unwrap();
        let core = Core::new(host_in(dir.path(), ClientKind::Android));
        let password = password();
        core.vault_create(password.clone()).unwrap();
        let export = core
            .vault_export(Reauth::Password(password), "json".into(), None)
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&export.content).unwrap();
        assert_eq!(json["app"], "code-shesh-android");
    }

    #[test]
    fn import_reads_text_files_and_qr_images_from_bytes() {
        let (_dir, core, _password) = unlocked_core();
        let uri = format!(
            "otpauth://totp/Acme:me@example.com?secret={}&issuer=Acme",
            secret()
        );

        let from_text = core
            .import_parse_bytes(uri.clone().into_bytes(), "codes.txt".into())
            .unwrap();
        assert_eq!(from_text.items.len(), 1);
        assert_eq!(
            code(core.import_parse_bytes(vec![0xff, 0xfe], "codes.txt".into())),
            "io_error"
        );
        assert_eq!(
            code(core.import_parse_bytes(b"not an image".to_vec(), "code.PNG".into())),
            "qr_decode_failed"
        );

        let png = crate::qr::tests::qr_png_bytes(&uri);
        let from_image = core.import_parse_bytes(png, "shot.png".into()).unwrap();
        assert!(from_image == from_text);
        assert!(core.import_parse_text(uri).unwrap() == from_text);

        let result = core.vault_import(from_image.items, true).unwrap();
        assert_eq!(result.imported, 1);
        assert_eq!(labels(&core), ["Acme"]);
    }

    #[test]
    fn a_hotp_or_steam_link_pasted_or_scanned_is_counted_and_never_read_as_a_code() {
        let (_dir, core, _password) = unlocked_core();
        let cases = [
            (
                "hotp with label",
                format!(
                    "otpauth://hotp/Acme:me@example.com?secret={}&issuer=Acme&counter=0",
                    secret()
                ),
            ),
            (
                "hotp without label",
                format!("otpauth://hotp?secret={}&counter=1", secret()),
            ),
            ("steam scheme", format!("steam://{}", secret())),
            (
                "totp with steam encoder",
                format!(
                    "otpauth://totp/Steam:me?secret={}&issuer=Steam&encoder=steam",
                    secret()
                ),
            ),
        ];
        for (kind, link) in cases {
            let pasted = core.import_parse_text(link.clone()).unwrap();
            assert_eq!((pasted.items.len(), pasted.skipped), (0, 1), "{kind}");
            let png = crate::qr::tests::qr_png_bytes(&link);
            let scanned = core.import_parse_bytes(png, "shot.png".into()).unwrap();
            assert_eq!((scanned.items.len(), scanned.skipped), (0, 1), "{kind}");
            let refusal = core.otpauth_link_fields(link).err();
            assert_eq!(
                refusal.as_ref().map(CoreError::code),
                Some("unsupported_otp_type"),
                "{kind}"
            );
        }
    }

    #[test]
    fn autolock_settings_and_the_idle_decision() {
        let (_dir, core, _password) = unlocked_core();
        assert_eq!(core.autolock_get().unwrap().minutes, 5);
        assert_eq!(core.autolock_set(15).unwrap().minutes, 15);
        assert_eq!(core.autolock_get().unwrap().ceiling, None);

        core.activity_ping();
        assert!(!core.autolock_tick());

        let generation = core.unlock_generation().unwrap();
        let later = Instant::now() + Duration::from_secs(15 * 60 + 60);
        assert!(core.autolock_tick_at(later));
        assert!(!core.vault_status().unwrap().unlocked);
        assert_eq!(core.unlock_generation().unwrap(), generation + 1);
        assert!(!core.autolock_tick());
    }

    #[test]
    fn policy_status_reports_the_host_version() {
        let (_dir, core, _password) = unlocked_core();
        let status = core.policy_status().unwrap();
        assert!(!status.locked);
        assert!(!status.managed);
        assert_eq!(status.current_version, "3.4.5");
        core.vault_lock().unwrap();
        let status = core.policy_status().unwrap();
        assert!(status.locked);
        assert_eq!(status.current_version, "3.4.5");
    }

    #[test]
    fn the_install_id_is_made_once_and_written_with_the_vault() {
        let dir = tempfile::tempdir().unwrap();
        let core = core_in(dir.path());
        let first = core.install_state().unwrap();
        assert!(!first.install_id.is_empty());
        assert_eq!(core.install_state().unwrap(), first);

        core.vault_create(password()).unwrap();
        let header = crate::vault::read_install_header(&dir.path().join("shesh.vault"))
            .unwrap()
            .unwrap();
        assert_eq!(header, first);

        let mut next = first.clone();
        next.exe_dir = "moved".into();
        core.update_install_state(next.clone()).unwrap();
        assert_eq!(core.install_state().unwrap(), next);
        assert_eq!(core_in(dir.path()).install_state().unwrap(), next);
    }

    #[test]
    fn a_vault_without_an_install_header_gets_one_written() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shesh.vault");
        Vault::create(&path, &password()).unwrap();
        assert!(crate::vault::read_install_header(&path).unwrap().is_none());

        let made = core_in(dir.path()).install_state().unwrap();
        assert_eq!(
            crate::vault::read_install_header(&path).unwrap().unwrap(),
            made
        );
        assert_eq!(core_in(dir.path()).install_state().unwrap(), made);
    }

    #[test]
    fn the_config_is_a_plain_get_of_the_clients_config_route() {
        for (kind, route) in [
            (ClientKind::Desktop, "/api/v1/desktop/config"),
            (ClientKind::Android, "/api/v1/android/config"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let core = Core::new(host_in(dir.path(), kind));
            let http = FakeHttp::answering(|_| {
                Ok(plain(
                    200,
                    r#"{"umami_url":"https://stats.example.com","umami_website_id":"site-1"}"#,
                ))
            });

            let config = core.fetch_config(&http).unwrap();
            assert_eq!(config.umami_url, "https://stats.example.com");
            assert_eq!(config.umami_website_id, "site-1");
            assert_eq!(config.from_server, "https://shesh.net");

            let sent = http.sent();
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0].method, "GET");
            assert_eq!(sent[0].url, format!("https://shesh.net{route}"));
            assert_eq!(sent[0].header("X-App-Version"), Some("3.4.5"));
            assert_eq!(
                sent[0].header("X-Policy-Key-Ids"),
                Some(crate::policy::trusted_policy_key_ids().as_str())
            );
            assert_eq!(sent[0].header("Authorization"), None);
            assert_eq!(sent[0].header("X-Shesh-Transport"), None);
            assert_eq!(sent[0].body, None);
        }
    }

    #[test]
    fn the_config_keeps_coming_from_the_linked_server_after_a_lock() {
        let (_dir, core, _password) = unlocked_core();
        link_to(&core, "https://self.example.test/");
        let http = FakeHttp::answering(|_| Ok(plain(200, "{}")));

        assert_eq!(
            core.fetch_config(&http).unwrap().from_server,
            "https://self.example.test"
        );
        core.vault_lock().unwrap();
        assert_eq!(core.update_base(), "https://self.example.test");
        core.fetch_config(&http).unwrap();
        assert_eq!(
            http.sent()[1].url,
            "https://self.example.test/api/v1/desktop/config"
        );
    }

    #[test]
    fn a_failed_config_fetch_says_why() {
        for (answer, expected) in [
            (Err(HttpError::Cancelled), "cancelled"),
            (Err(HttpError::Unreachable), "config_fetch_failed"),
            (Ok(plain(503, "{}")), "config_fetch_failed"),
            (Ok(plain(200, "<html>")), "config_fetch_failed"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let core = core_in(dir.path());
            let http = FakeHttp::answering(move |_| answer.clone());
            assert_eq!(code(core.fetch_config(&http)), expected);
        }
    }

    #[test]
    fn a_failed_config_fetch_waits_out_its_backoff_and_a_success_does_not() {
        let dir = tempfile::tempdir().unwrap();
        let core = core_in(dir.path());
        let down = FakeHttp::answering(|_| Err(HttpError::Unreachable));
        assert_eq!(code(core.fetch_config(&down)), "config_fetch_failed");
        assert_eq!(code(core.fetch_config(&down)), "config_skipped");
        assert_eq!(down.sent().len(), 1);

        let dir = tempfile::tempdir().unwrap();
        let core = core_in(dir.path());
        let up = FakeHttp::answering(|_| Ok(plain(200, "{}")));
        core.fetch_config(&up).unwrap();
        core.fetch_config(&up).unwrap();
        assert_eq!(up.sent().len(), 2);
    }

    #[test]
    fn the_dtos_keep_the_json_names_the_desktop_ui_reads() {
        let (_dir, core, _password) = unlocked_core();
        let folder = core.folder_add("Work".into()).unwrap();
        core.credential_add(CredentialInput {
            folder_ids: Some(vec![folder]),
            ..input("Bank", &secret())
        })
        .unwrap();

        let data = serde_json::to_value(core.list_data().unwrap()).unwrap();
        let keys = |v: &serde_json::Value| {
            let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
            k.sort();
            k
        };
        assert_eq!(
            keys(&data),
            ["collections", "credentials", "folders", "organization_name"]
        );
        assert_eq!(
            keys(&data["credentials"][0]),
            [
                "account",
                "algorithm",
                "collection_ids",
                "digits",
                "folder_ids",
                "id",
                "is_shared",
                "label",
                "logo",
                "period",
                "position",
                "rejected",
                "server_id",
                "shared_by"
            ]
        );
        assert_eq!(
            serde_json::to_value(crate::dto::RejectedEditDto {
                group: crate::dto::EditGroup::Totp,
                code: "invalid_value".into(),
            })
            .unwrap(),
            serde_json::json!({ "group": "totp", "code": "invalid_value" })
        );
        assert!(Uuid::parse_str(data["credentials"][0]["id"].as_str().unwrap()).is_ok());
        assert_eq!(keys(&data["folders"][0]), ["id", "name", "position"]);
        let codes = serde_json::to_value(core.codes_now().unwrap()).unwrap();
        assert_eq!(
            keys(&codes[0]),
            ["code", "id", "next_code", "period", "seconds_remaining"]
        );
        let parsed: CredentialInput = serde_json::from_value(serde_json::json!({
            "label": "L",
            "secret_base32": "S",
            "folder_ids": [Uuid::new_v4()]
        }))
        .unwrap();
        assert_eq!(parsed.folder_ids.unwrap().len(), 1);
    }
}
