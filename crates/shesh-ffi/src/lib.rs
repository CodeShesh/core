use std::collections::HashMap;
use std::sync::Arc;

use shesh_core::dto::{
    AccountUnlinkedDto, AutolockDto, CodeDto, ConfigDto, CredentialInput, CredentialPatch, DataDto,
    DeviceDto, DisconnectOutcome, DisconnectPreviewDto, ExportDto, ImportItemDto, ImportParseDto,
    ImportResultDto, LinkPollDto, LinkStartDto, LinkStatusDto, OtpauthFieldsDto, PendingLinkDto,
    PolicyStatusDto, StatusDto, SyncReport,
};
use shesh_core::install::InstallState;
use shesh_core::{CoreError, HostConfig, Http, Reauth};

uniffi::setup_scaffolding!();

#[derive(uniffi::Object)]
pub struct Core(shesh_core::Core);

#[uniffi::export]
impl Core {
    #[uniffi::constructor]
    pub fn new(host: HostConfig) -> Self {
        Core(shesh_core::Core::new(host))
    }

    pub fn unlock_generation(&self) -> Result<u64, CoreError> {
        self.0.unlock_generation()
    }

    pub fn vault_status(&self) -> Result<StatusDto, CoreError> {
        self.0.vault_status()
    }

    pub fn vault_create(&self, master_password: String) -> Result<(), CoreError> {
        self.0.vault_create(master_password)
    }

    pub fn vault_unlock(&self, master_password: String) -> Result<(), CoreError> {
        self.0.vault_unlock(master_password)
    }

    pub fn vault_unlock_with_key(&self, key: Vec<u8>) -> Result<(), CoreError> {
        self.0.vault_unlock_with_key(key)
    }

    pub fn vault_key(&self) -> Result<Vec<u8>, CoreError> {
        self.0.vault_key().map(|mut key| std::mem::take(&mut *key))
    }

    pub fn vault_lock(&self) -> Result<(), CoreError> {
        self.0.vault_lock()
    }

    pub fn list_data(&self) -> Result<DataDto, CoreError> {
        self.0.list_data()
    }

    pub fn codes_now(&self) -> Result<Vec<CodeDto>, CoreError> {
        self.0.codes_now()
    }

    pub fn code_for(&self, id: String, unix_time: u64) -> Result<String, CoreError> {
        self.0.code_for(id, unix_time)
    }

    pub fn credential_add(&self, input: CredentialInput) -> Result<String, CoreError> {
        self.0.credential_add(input)
    }

    pub fn credential_update(&self, id: String, patch: CredentialPatch) -> Result<(), CoreError> {
        self.0.credential_update(id, patch)
    }

    pub fn credential_delete(&self, id: String) -> Result<(), CoreError> {
        self.0.credential_delete(id)
    }

    pub fn credentials_bulk_folder(
        &self,
        ids: Vec<String>,
        folder_id: Option<String>,
    ) -> Result<u32, CoreError> {
        self.0.credentials_bulk_folder(ids, folder_id)
    }

    pub fn credentials_bulk_delete(&self, ids: Vec<String>) -> Result<u32, CoreError> {
        self.0.credentials_bulk_delete(ids)
    }

    pub fn credential_reveal(&self, id: String, reauth: Reauth) -> Result<String, CoreError> {
        self.0.credential_reveal(id, reauth)
    }

    pub fn folder_add(&self, name: String) -> Result<String, CoreError> {
        self.0.folder_add(name)
    }

    pub fn folder_rename(&self, id: String, name: String) -> Result<(), CoreError> {
        self.0.folder_rename(id, name)
    }

    pub fn folder_delete(&self, id: String) -> Result<(), CoreError> {
        self.0.folder_delete(id)
    }

    pub fn change_master_password(&self, current: Reauth, new: String) -> Result<(), CoreError> {
        self.0.change_master_password(current, new)
    }

    pub fn vault_export(
        &self,
        reauth: Reauth,
        format: String,
        export_password: Option<String>,
    ) -> Result<ExportDto, CoreError> {
        self.0.vault_export(reauth, format, export_password)
    }

    pub fn policy_status(&self) -> Result<PolicyStatusDto, CoreError> {
        self.0.policy_status()
    }

    pub fn autolock_get(&self) -> Result<AutolockDto, CoreError> {
        self.0.autolock_get()
    }

    pub fn autolock_set(&self, minutes: i64) -> Result<AutolockDto, CoreError> {
        self.0.autolock_set(minutes)
    }

    pub fn activity_ping(&self) {
        self.0.activity_ping()
    }

    pub fn autolock_tick(&self) -> bool {
        self.0.autolock_tick()
    }

    pub fn import_parse_text(&self, text: String) -> Result<ImportParseDto, CoreError> {
        self.0.import_parse_text(text)
    }

    pub fn otpauth_link_fields(&self, text: String) -> Result<Option<OtpauthFieldsDto>, CoreError> {
        self.0.otpauth_link_fields(text)
    }

    pub fn import_parse_bytes(
        &self,
        bytes: Vec<u8>,
        file_name: String,
    ) -> Result<ImportParseDto, CoreError> {
        self.0.import_parse_bytes(bytes, file_name)
    }

    pub fn import_parse_encrypted(
        &self,
        bytes: Vec<u8>,
        password: String,
    ) -> Result<ImportParseDto, CoreError> {
        self.0.import_parse_encrypted(bytes, password)
    }

    pub fn vault_import(
        &self,
        items: Vec<ImportItemDto>,
        skip_duplicates: bool,
    ) -> Result<ImportResultDto, CoreError> {
        self.0.vault_import(items, skip_duplicates)
    }

    pub fn install_state(&self) -> Result<InstallState, CoreError> {
        self.0.install_state()
    }

    pub fn update_install_state(&self, next: InstallState) -> Result<(), CoreError> {
        self.0.update_install_state(next)
    }

    pub fn update_base(&self) -> String {
        self.0.update_base()
    }

    pub fn fetch_config(&self, http: Arc<dyn Http>) -> Result<ConfigDto, CoreError> {
        self.0.fetch_config(http.as_ref())
    }

    pub fn analytics_track(
        &self,
        name: String,
        data: HashMap<String, u64>,
        screen: String,
    ) -> Result<(), CoreError> {
        self.0.analytics_track(name, data, screen)
    }

    pub fn analytics_flush(&self, http: Arc<dyn Http>) -> Result<(), CoreError> {
        self.0.analytics_flush(http.as_ref())
    }

    pub fn analytics_set_enabled(&self, enabled: bool) -> Result<(), CoreError> {
        self.0.analytics_set_enabled(enabled)
    }

    pub fn analytics_enabled(&self) -> Result<bool, CoreError> {
        self.0.analytics_enabled()
    }

    pub fn link_start(
        &self,
        http: Arc<dyn Http>,
        server_url: Option<String>,
    ) -> Result<LinkStartDto, CoreError> {
        self.0.link_start(http.as_ref(), server_url)
    }

    pub fn link_poll(&self, http: Arc<dyn Http>) -> Result<LinkPollDto, CoreError> {
        self.0.link_poll(http.as_ref())
    }

    pub fn pending_link(&self) -> Result<Option<PendingLinkDto>, CoreError> {
        self.0.pending_link()
    }

    pub fn link_cancel(&self) -> Result<(), CoreError> {
        self.0.link_cancel()
    }

    pub fn link_finalize(&self, http: Arc<dyn Http>) -> Result<LinkStatusDto, CoreError> {
        self.0.link_finalize(http.as_ref())
    }

    pub fn link_status(&self) -> Result<LinkStatusDto, CoreError> {
        self.0.link_status()
    }

    pub fn disconnect_preview(&self) -> Result<DisconnectPreviewDto, CoreError> {
        self.0.disconnect_preview()
    }

    pub fn disconnect(
        &self,
        http: Arc<dyn Http>,
        accepted: DisconnectPreviewDto,
    ) -> Result<DisconnectOutcome, CoreError> {
        self.0.disconnect(http.as_ref(), accepted)
    }

    pub fn take_account_unlinked(&self) -> Result<Option<AccountUnlinkedDto>, CoreError> {
        self.0.take_account_unlinked()
    }

    pub fn sync_now(&self, http: Arc<dyn Http>, forced: bool) -> Result<SyncReport, CoreError> {
        self.0.sync_now(http.as_ref(), forced)
    }

    pub fn heartbeat_tick(&self, http: Arc<dyn Http>) -> bool {
        self.0.heartbeat_tick(http.as_ref())
    }

    pub fn account_info(&self, http: Arc<dyn Http>) -> Result<String, CoreError> {
        self.0.account_info(http.as_ref())
    }

    pub fn phones_list(&self, http: Arc<dyn Http>) -> Result<String, CoreError> {
        self.0.phones_list(http.as_ref())
    }

    pub fn phone_update_pin(
        &self,
        http: Arc<dyn Http>,
        id: String,
        pin: String,
        password: String,
    ) -> Result<String, CoreError> {
        self.0.phone_update_pin(http.as_ref(), id, pin, password)
    }

    pub fn phone_reveal_pin(
        &self,
        http: Arc<dyn Http>,
        id: String,
        password: String,
    ) -> Result<String, CoreError> {
        self.0.phone_reveal_pin(http.as_ref(), id, password)
    }

    pub fn phone_set_credentials(
        &self,
        http: Arc<dyn Http>,
        id: String,
        csv: Option<String>,
    ) -> Result<String, CoreError> {
        self.0.phone_set_credentials(http.as_ref(), id, csv)
    }

    pub fn phone_assign(
        &self,
        http: Arc<dyn Http>,
        phone_id: String,
        add: Vec<String>,
        remove: Vec<String>,
    ) -> Result<String, CoreError> {
        self.0.phone_assign(http.as_ref(), phone_id, add, remove)
    }

    pub fn devices_list(&self, http: Arc<dyn Http>) -> Result<Vec<DeviceDto>, CoreError> {
        self.0.devices_list(http.as_ref())
    }

    pub fn device_revoke(&self, http: Arc<dyn Http>, id: String) -> Result<(), CoreError> {
        self.0.device_revoke(http.as_ref(), id)
    }
}

#[cfg(all(feature = "panic-probe", debug_assertions))]
#[uniffi::export]
pub fn probe_panic() {
    panic!("probe_panic");
}
