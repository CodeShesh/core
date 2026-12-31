use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, MutexGuard};

use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use super::{commit, commit_then, now_unix, parse_id, Core, State, UPDATE_REQUIRED_ERR};
use crate::api::{
    api_exchange, classify_plain, join, normalize_server, send_api_once, ApiClient, ApiErr,
    HttpErr, TransportCtx, DEFAULT_SERVER_URL, LIMIT_ERR, TRANSPORT_ERR,
};
use crate::client::ClientKind;
use crate::dto::{
    AccountUnlinkedDto, DeviceDto, DisconnectCodeDto, DisconnectOutcome, DisconnectPreviewDto,
    LinkPollDto, LinkStartDto, LinkStatusDto, PendingLinkDto, SyncReport,
};
use crate::error::{map_vault_err, CoreError};
use crate::http::{Http, HttpError, HttpHeader, HttpRequest, HttpResponse};
use crate::policy::StoredClientPolicy;
use crate::sync::{self, CredentialPush, FolderPush, NetGate, NetHealth, SyncPullResponse};
use crate::vault::{
    reached_disk, CreateState, Credential, CredentialRoom, PendingEdits, PendingLink, Vault,
};

const LOOPBACK_HOSTS: [&str; 3] = ["localhost", "127.0.0.1", "::1"];

pub(super) const CANCELLED_ERR: &str = "cancelled";

const SKIPPED_ERR: &str = "operation_skipped";

const LINK_IN_PROGRESS_ERR: &str = "link_in_progress";

const LINK_EXPIRED_ERR: &str = "link_expired";

const LINK_ACCOUNT_MISMATCH_ERR: &str = "link_account_mismatch";

const LINK_ACCOUNT_UNKNOWN_ERR: &str = "link_account_unknown";

const NETWORK_ERR: &str = "network_error";

const SYNC_IN_PROGRESS_ERR: &str = "sync_in_progress";

const DEVICE_NOT_FOUND_ERR: &str = "device_not_found";

const DEVICE_IS_THIS_DEVICE_ERR: &str = "device_is_this_device";

const CREDENTIAL_NOT_SYNCED_ERR: &str = "credential_not_synced";

const SAVE_FAILED_ERRS: [&str; 3] = ["io_error", "serialization_error", "crypto_error"];

const SUSPENSION_ERRS: [&str; 2] = [sync::DENIED_ACCOUNT_SUSPENDED, sync::DENIED_ORG_SUSPENDED];

const PENDING_LINK_WINDOW_SECONDS: i64 = 900;

const ME_ROUTE: &str = "/api/users/me";

const PHONES_ROUTE: &str = "/api/users/me/phones";

const FOLDERS_ROUTE: &str = "/api/totp/folders";

const CREDENTIALS_ROUTE: &str = "/api/totp/credentials";

const HEARTBEAT_MIN_GAP_SECONDS: u64 = 90;

#[derive(Default)]
pub(super) struct NetState {
    sync: NetGate,
    heartbeat: NetGate,
    config: NetGate,
    health: NetHealth,
}

#[derive(Clone, Copy)]
pub(super) enum NetDuty {
    Sync,
    Heartbeat,
    Config,
}

impl NetState {
    fn gate(&mut self, duty: NetDuty) -> &mut NetGate {
        match duty {
            NetDuty::Sync => &mut self.sync,
            NetDuty::Heartbeat => &mut self.heartbeat,
            NetDuty::Config => &mut self.config,
        }
    }
}

fn net_observe(state: &mut State, reachable: bool) {
    if reachable {
        state.net.health = NetHealth::default();
    } else {
        state.net.health.offline = true;
    }
}

fn mark_server_contact(state: &mut State) {
    state.last_server_contact = now_unix();
}

fn require_relink(state: &mut State) -> String {
    state.needs_reauth = true;
    "reauth_required".to_string()
}

#[derive(Clone, PartialEq)]
struct Stamp {
    unlock_generation: u64,
    link_epoch: u64,
    denials: u64,
    link: Option<sync::LinkIdentity>,
}

impl State {
    fn stamp(&self) -> Stamp {
        Stamp {
            unlock_generation: self.unlock_generation,
            link_epoch: self.link_epoch,
            denials: self.denials,
            link: self
                .vault
                .as_ref()
                .and_then(|v| sync::link_identity(v.data())),
        }
    }

    pub(super) fn bump_link_epoch(&mut self) {
        self.link_epoch += 1;
    }
}

struct Operation<'a> {
    core: &'a Core,
    http: &'a dyn Http,
    stamp: Mutex<Stamp>,
}

impl<'a> Operation<'a> {
    fn new(core: &'a Core, http: &'a dyn Http, state: &State) -> Self {
        Operation {
            core,
            http,
            stamp: Mutex::new(state.stamp()),
        }
    }

    fn rebase(&self, state: &State) {
        if let Ok(mut stamp) = self.stamp.lock() {
            *stamp = state.stamp();
        }
    }

    fn current_state(&self) -> Result<MutexGuard<'a, State>, CoreError> {
        let state = self.core.lock_state()?;
        let current = self.stamp.lock().is_ok_and(|stamp| *stamp == state.stamp());
        if current {
            Ok(state)
        } else {
            Err(SKIPPED_ERR.into())
        }
    }

    fn same_link(&self, state: &State) -> bool {
        self.stamp.lock().is_ok_and(|stamp| {
            stamp.link_epoch == state.link_epoch
                && stamp.link.is_some()
                && stamp.link == state.stamp().link
        })
    }

    fn ensure_current(&self) -> Result<(), CoreError> {
        self.current_state().map(drop)
    }

    fn cancelled(&self) -> CoreError {
        match self.ensure_current() {
            Ok(()) => CANCELLED_ERR.into(),
            Err(skipped) => skipped,
        }
    }
}

struct AuthedCall<'a> {
    op: Operation<'a>,
    server: String,
    token: String,
    tp: TransportCtx,
}

struct Assignment<'a> {
    call: AuthedCall<'a>,
    add: Vec<String>,
    remove: Vec<String>,
}

impl Http for Operation<'_> {
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        if self.ensure_current().is_err() {
            return Err(HttpError::Cancelled);
        }
        self.http.send(request)
    }
}

enum Restriction {
    Unlinked,
    Denied,
    OrgRevoked(Vec<String>),
    OrgWithdrawn(sync::OrgWithdrawal),
    OrgUnverified,
}

impl Restriction {
    fn apply(&self, vault: &mut Vault, now: i64) -> sync::OrgWipe {
        match self {
            Restriction::Unlinked => {
                sync::wipe_account_data(vault.data_mut(), now);
                sync::OrgWipe::default()
            }
            Restriction::Denied => {
                vault.set_server_denied(true);
                sync::wipe_org_material(vault.data_mut(), now, &[])
            }
            Restriction::OrgRevoked(kept) => {
                let removed = sync::wipe_org_material(vault.data_mut(), now, kept);
                vault.set_org_access(Some(sync::ORG_ACCESS_REVOKED.to_string()), None, false);
                removed
            }
            Restriction::OrgWithdrawn(withdrawal) => {
                sync::wipe_withdrawn_org_material(vault.data_mut(), now, withdrawal)
            }
            Restriction::OrgUnverified => {
                vault.set_org_access(None, None, false);
                sync::OrgWipe::default()
            }
        }
    }
}

pub(super) struct PendingRestriction {
    link: Option<sync::LinkIdentity>,
    restriction: Restriction,
}

pub(super) fn reapply_restrictions(pending: &[PendingRestriction], vault: &mut Vault) -> bool {
    let now = now_unix() as i64;
    let mut applied = false;
    for held in pending {
        if sync::link_identity(vault.data()) == held.link {
            held.restriction.apply(vault, now);
            applied = true;
        }
    }
    applied
}

fn commit_restricted(
    state: &mut State,
    restriction: Restriction,
    next: Vault,
) -> Result<(), CoreError> {
    let link = state
        .vault
        .as_ref()
        .and_then(|v| sync::link_identity(v.data()));
    if matches!(restriction, Restriction::Unlinked) {
        state.server_update_required = false;
    }
    state
        .pending_restrictions
        .push(PendingRestriction { link, restriction });
    state.bump_link_epoch();
    let saved = next.save();
    state.vault = Some(next);
    if reached_disk(&saved) {
        state.pending_restrictions.clear();
    }
    saved.map_err(map_vault_err)
}

#[derive(Clone, Copy, PartialEq)]
enum RunStop {
    Cancelled,
    Relink,
}

fn vet_link_origin(server_url: Option<String>) -> Result<String, String> {
    let typed = server_url.as_deref().map(str::trim).unwrap_or_default();
    let needs_scheme = !typed.is_empty() && !typed.contains("://");

    let normalized = normalize_server(server_url);
    let candidate = if needs_scheme {
        format!("https://{normalized}")
    } else {
        normalized
    };

    let parsed = url::Url::parse(&candidate).map_err(|_| "server_url_invalid".to_string())?;
    let host = parsed
        .host_str()
        .ok_or_else(|| "server_url_invalid".to_string())?;
    let loopback = LOOPBACK_HOSTS.contains(&host.trim_start_matches('[').trim_end_matches(']'));
    match parsed.scheme() {
        "https" => Ok(candidate),
        "http" if loopback => Ok(candidate),
        _ => Err("server_url_insecure".to_string()),
    }
}

enum RefreshOutcome {
    Token {
        token: String,
        server_public_key: Option<String>,
    },
    Unlinked,
    Suspended(&'static str),
    Refused,
    Unreachable,
    Downgraded,
    Cancelled,
}

fn refresh_token(
    client: &ApiClient<'_>,
    server: &str,
    token: &str,
    tp: &TransportCtx,
) -> RefreshOutcome {
    let (status, body) = match api_exchange(
        client,
        server,
        "POST",
        client.kind().link_refresh_route(),
        token,
        None,
        tp,
    ) {
        Ok(answer) => answer,
        Err(HttpErr::Transport) => return RefreshOutcome::Unreachable,
        Err(HttpErr::TransportDowngraded) => return RefreshOutcome::Downgraded,
        Err(HttpErr::Cancelled) => return RefreshOutcome::Cancelled,
        Err(_) => return RefreshOutcome::Refused,
    };
    if status == 401 {
        return if sync::wipes_account_data(client.kind(), Some(status), &body) {
            RefreshOutcome::Unlinked
        } else {
            RefreshOutcome::Refused
        };
    }
    if let Some(code) = sync::account_suspension(Some(status), &body) {
        return RefreshOutcome::Suspended(code);
    }
    if !(200..300).contains(&status) {
        return RefreshOutcome::Refused;
    }
    let parsed: Option<serde_json::Value> = serde_json::from_str(&body).ok();
    match parsed.as_ref().and_then(|b| {
        b.get("access_token")
            .and_then(|t| t.as_str())
            .map(String::from)
    }) {
        Some(t) => RefreshOutcome::Token {
            token: t,
            server_public_key: parsed.as_ref().and_then(|b| {
                b.get("transport_server_public_key")
                    .and_then(|k| k.as_str())
                    .map(String::from)
            }),
        },
        None => RefreshOutcome::Refused,
    }
}

fn api_get_json<T: DeserializeOwned>(
    client: &ApiClient<'_>,
    server: &str,
    path: &str,
    token: &str,
    tp: &TransportCtx,
) -> Result<T, HttpErr> {
    let (status, body) = api_exchange(client, server, "GET", path, token, None, tp)?;
    match status {
        200..=299 => serde_json::from_str(&body).map_err(|_| HttpErr::Other),
        _ => Err(classify_plain(client.kind(), status, &body)),
    }
}

fn api_send_json(
    client: &ApiClient<'_>,
    server: &str,
    method: &str,
    path: &str,
    token: &str,
    body: Option<&serde_json::Value>,
    tp: &TransportCtx,
) -> Result<serde_json::Value, HttpErr> {
    api_send_json_status(client, server, method, path, token, body, tp).map(|(_, value)| value)
}

fn api_send_json_status(
    client: &ApiClient<'_>,
    server: &str,
    method: &str,
    path: &str,
    token: &str,
    body: Option<&serde_json::Value>,
    tp: &TransportCtx,
) -> Result<(u16, serde_json::Value), HttpErr> {
    let (status, text) = api_exchange(client, server, method, path, token, body, tp)?;
    match status {
        200..=299 => Ok((
            status,
            serde_json::from_str(&text).unwrap_or(serde_json::Value::Null),
        )),
        _ => Err(classify_plain(client.kind(), status, &text)),
    }
}

enum EditAnswer {
    Applied,
    Refused(PendingEdits, String),
    Failed(HttpErr),
}

fn send_edit(
    client: &ApiClient<'_>,
    server: &str,
    request: sync::EditRequest,
    path: &str,
    token: &str,
    body: &serde_json::Value,
    tp: &TransportCtx,
) -> EditAnswer {
    let method = match request {
        sync::EditRequest::Put => "PUT",
        sync::EditRequest::Rotate => "POST",
    };
    let (status, text) = match api_exchange(client, server, method, path, token, Some(body), tp) {
        Ok(answer) => answer,
        Err(e) => return EditAnswer::Failed(e),
    };
    if (200..300).contains(&status) {
        return EditAnswer::Applied;
    }
    match classify_plain(client.kind(), status, &text) {
        HttpErr::Other => match sync::edit_refusal(request, &text) {
            Some((groups, code)) => EditAnswer::Refused(groups, code),
            None => EditAnswer::Failed(HttpErr::Other),
        },
        failure => EditAnswer::Failed(failure),
    }
}

#[derive(Debug, PartialEq)]
enum DeviceRevoke {
    Removed,
    NotRemoved,
    ServerUnreachable,
    Cancelled,
}

fn revoke_this_device(
    client: &ApiClient<'_>,
    server: &str,
    token: &str,
    tp: &TransportCtx,
) -> DeviceRevoke {
    let rows: Vec<serde_json::Value> = match api_exchange(
        client,
        server,
        "GET",
        client.kind().devices_route(),
        token,
        None,
        tp,
    ) {
        Ok((status, body)) if (200..300).contains(&status) => match serde_json::from_str(&body) {
            Ok(rows) => rows,
            Err(_) => return DeviceRevoke::NotRemoved,
        },
        Err(HttpErr::Transport) => return DeviceRevoke::ServerUnreachable,
        Err(HttpErr::Cancelled) => return DeviceRevoke::Cancelled,
        _ => return DeviceRevoke::NotRemoved,
    };

    let mine = rows
        .iter()
        .find(|row| row.get("install_id").and_then(|v| v.as_str()) == Some(tp.device_id.as_str()));
    let Some(id) = mine.and_then(|row| row.get("id")).and_then(|v| v.as_str()) else {
        return DeviceRevoke::NotRemoved;
    };
    let path = client.kind().device_route(id);
    match api_exchange(client, server, "DELETE", &path, token, None, tp) {
        Ok((status, _)) if (200..300).contains(&status) => DeviceRevoke::Removed,
        Err(HttpErr::Transport) => DeviceRevoke::ServerUnreachable,
        Err(HttpErr::Cancelled) => DeviceRevoke::Cancelled,
        _ => DeviceRevoke::NotRemoved,
    }
}

#[derive(Clone, Copy)]
pub(super) struct OwnDeviceRow {
    link_epoch: u64,
    id: Option<Uuid>,
}

#[derive(Deserialize)]
struct DeviceRow {
    id: String,
    install_id: String,
    hostname: Option<String>,
    device_model: Option<String>,
    app_version: Option<String>,
    last_seen: Option<String>,
}

impl DeviceRow {
    fn into_dto(self, kind: ClientKind, this_install_id: &str) -> DeviceDto {
        DeviceDto {
            is_this_device: self.install_id == this_install_id,
            id: self.id,
            name: match kind {
                ClientKind::Desktop => self.hostname,
                ClientKind::Android => self.device_model,
            },
            app_version: self.app_version,
            last_seen_at: self.last_seen,
        }
    }
}

#[derive(Deserialize)]
struct PhoneRow {
    id: String,
    totp_credential_ids: Option<String>,
}

fn listed_phone(
    answer: &serde_json::Value,
    phone_id: Uuid,
) -> Result<(serde_json::Value, Option<String>), CoreError> {
    let rows = answer.as_array().ok_or("request_failed")?;
    rows.iter()
        .find_map(|row| {
            let phone = PhoneRow::deserialize(row).ok()?;
            (Uuid::parse_str(&phone.id).ok()? == phone_id)
                .then(|| (row.clone(), phone.totp_credential_ids))
        })
        .ok_or_else(|| "not_found".into())
}

#[derive(Deserialize)]
struct PulledCredentialIds {
    credentials: Vec<PulledCredentialId>,
    #[serde(default)]
    withheld_ids: Vec<String>,
}

#[derive(Deserialize)]
struct PulledCredentialId {
    id: String,
    #[serde(default)]
    position: Option<u32>,
}

fn account_credential_ids(pull: &serde_json::Value) -> Result<Vec<String>, CoreError> {
    let pulled = PulledCredentialIds::deserialize(pull).map_err(|_| "request_failed")?;
    let readable = pulled
        .credentials
        .iter()
        .map(|c| (c.id.as_str(), c.position));
    Ok(sync::account_order(readable, &pulled.withheld_ids)
        .into_iter()
        .map(|(id, _)| id.to_string())
        .collect())
}

fn csv_credential_ids(csv: &str) -> Vec<String> {
    csv.split(',')
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(String::from)
        .collect()
}

fn credential_server_ids(v: &Vault, local_ids: &[String]) -> Result<Vec<String>, CoreError> {
    local_ids
        .iter()
        .map(|id| {
            let credential = v.get_credential(parse_id(id)?).ok_or("not_found")?;
            credential
                .server_id
                .clone()
                .filter(|sid| !crate::legacy_ids::is_integer_id(sid))
                .ok_or_else(|| CREDENTIAL_NOT_SYNCED_ERR.into())
        })
        .collect()
}

fn assigned_after(base: &[String], add: Vec<String>, remove: &[String]) -> Vec<String> {
    let mut next: Vec<String> = base
        .iter()
        .filter(|id| !remove.contains(id))
        .cloned()
        .collect();
    for id in add {
        if !next.contains(&id) {
            next.push(id);
        }
    }
    next
}

fn awaits_answer(pending: &PendingLink) -> bool {
    pending.access_token.is_none()
}

fn outlived_its_window(pending: &PendingLink) -> bool {
    awaits_answer(pending)
        && (now_unix() as i64).saturating_sub(pending.started_at) >= PENDING_LINK_WINDOW_SECONDS
}

fn live_pending_link(vault: &Vault) -> Option<&PendingLink> {
    vault.pending_link().filter(|p| !outlived_its_window(p))
}

fn link_poll_dto(pending: &PendingLink) -> LinkPollDto {
    LinkPollDto {
        connected: !awaits_answer(pending),
        email: pending.email.clone(),
        language: pending.language.clone(),
    }
}

fn known_user_id(id: Option<&str>) -> Option<&str> {
    id.filter(|id| !id.is_empty() && !crate::legacy_ids::is_integer_id(id))
}

fn user_id_of(me: &serde_json::Value) -> Option<String> {
    known_user_id(me.get("id").and_then(|id| id.as_str())).map(String::from)
}

fn remember_user_id(next: &mut Vault, me: &serde_json::Value) {
    if let Some(id) = user_id_of(me) {
        next.set_linked_user_id(Some(id));
    }
}

fn organization_room(me: &serde_json::Value, own_count: u64) -> Option<CredentialRoom> {
    let in_organization = me
        .get("organization_name")
        .and_then(|name| name.as_str())
        .is_some_and(|name| !name.trim().is_empty());
    let room = match me.get("credential_room")? {
        serde_json::Value::Null => None,
        room => Some(room.as_i64()?),
    };
    in_organization.then_some(CredentialRoom { room, own_count })
}

fn remember_quota(next: &mut Vault, me: &serde_json::Value) {
    if let Some(max) = me.get("plan_max_credentials").map(|max| max.as_i64()) {
        if next.plan_max_credentials() != max {
            next.set_plan_max_credentials(max);
        }
    }
    let room = organization_room(me, next.own_credential_count());
    if next.credential_room() != room {
        next.set_credential_room(room);
    }
}

fn remember_me(state: &mut State, me: &serde_json::Value) {
    let Some(v) = state.vault.as_ref() else {
        return;
    };
    let mut next = v.clone();
    remember_quota(&mut next, me);
    remember_user_id(&mut next, me);
    if next.data() != v.data() {
        let _ = commit(state, next);
    }
}

fn sync_reachability(out: &Result<SyncReport, CoreError>) -> Option<bool> {
    match out {
        Err(e) if [CANCELLED_ERR, SKIPPED_ERR, LINK_IN_PROGRESS_ERR].contains(&e.code()) => None,
        Ok(r) => Some(!r.offline),
        Err(_) => Some(true),
    }
}

fn disconnect_code(c: &Credential, shown: bool) -> DisconnectCodeDto {
    DisconnectCodeDto {
        id: c.id.to_string(),
        label: if shown {
            c.label.clone()
        } else {
            String::new()
        },
        account: c.account.clone().filter(|_| shown),
        is_shared: c.is_shared,
    }
}

fn disconnect_preview_of(v: &Vault) -> Result<DisconnectPreviewDto, CoreError> {
    sync::link_identity(v.data()).ok_or("not_linked")?;
    let now = now_unix() as i64;
    let codes_locked = v.codes_locked(now);
    let org_usable = v.org_material_usable(now);
    let code = |c: &Credential| disconnect_code(c, !codes_locked && (org_usable || !c.is_shared));
    let (kept, deleted): (Vec<&Credential>, Vec<&Credential>) = v
        .list_credentials()
        .into_iter()
        .partition(|c| sync::kept_after_unlink(c));
    let unsent_codes = sync::plan_credential_push(v.data(), &HashSet::new())
        .into_iter()
        .filter(|push| !matches!(push, CredentialPush::PurgeTombstone(_)))
        .count();
    let unsent_folders = sync::plan_folder_push(v.data())
        .into_iter()
        .filter(|push| !matches!(push, FolderPush::PurgeTombstone(_)))
        .count();
    let unsettled_deletions = v
        .data()
        .credentials
        .iter()
        .filter(|c| c.deleted && matches!(c.create_state(), CreateState::SentUnknown { .. }))
        .count();
    Ok(DisconnectPreviewDto {
        pending_changes: (unsent_codes + unsent_folders + unsettled_deletions) as u32,
        deleted_count: deleted.len() as u32,
        kept_count: kept.len() as u32,
        deleted: deleted.into_iter().map(code).collect(),
        kept: kept.into_iter().map(code).collect(),
        server_url: v.server_url().map(String::from),
        transport_public_key: v.transport_public_key().map(String::from),
        local_changes: v.local_changes(),
    })
}

fn says_account_mismatch(body: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(body)
        .is_ok_and(|value| value["detail"] == LINK_ACCOUNT_MISMATCH_ERR)
}

fn link_snapshot(state: &State) -> Result<(String, String), CoreError> {
    let v = state.vault.as_ref().ok_or("locked")?;
    if live_pending_link(v).is_some() {
        return Err(LINK_IN_PROGRESS_ERR.into());
    }
    sync::link_identity(v.data()).ok_or("not_linked")?;
    Ok((
        v.server_url().unwrap_or(DEFAULT_SERVER_URL).to_string(),
        v.access_token().unwrap_or_default().to_string(),
    ))
}

enum FolderJob {
    Create {
        local_id: uuid::Uuid,
        name: String,
    },
    Update {
        local_id: uuid::Uuid,
        server_id: String,
        name: String,
    },
    Delete {
        local_id: uuid::Uuid,
        server_id: String,
    },
}

enum CredentialJob {
    Create {
        client_reference: String,
        payload: serde_json::Value,
        sent: Box<Credential>,
        folders_sent: bool,
    },
    Update {
        server_id: String,
        plan: sync::UpdatePlan,
        sent: Box<Credential>,
    },
    Delete {
        local_id: uuid::Uuid,
        server_id: String,
    },
}

struct CreateAnswer {
    client_reference: String,
    outcome: CreateOutcome,
}

enum CreateOutcome {
    Created {
        server_id: String,
        replayed: bool,
        sent: Box<Credential>,
        folders_sent: bool,
    },
    InTrash,
    LimitReached,
}

impl CreateAnswer {
    fn settle(self, data: &mut crate::vault::VaultData) {
        let reference = Some(self.client_reference.as_str());
        let unsettled = |c: &Credential| c.server_id.is_none() && c.client_reference() == reference;
        match self.outcome {
            CreateOutcome::InTrash => data.credentials.retain(|c| !unsettled(c)),
            CreateOutcome::LimitReached => {
                if let Some(attempt) = data
                    .credentials
                    .iter_mut()
                    .find(|c| unsettled(c))
                    .and_then(|c| c.create_attempt.as_mut())
                {
                    attempt.sent = false;
                }
            }
            CreateOutcome::Created {
                server_id,
                replayed,
                sent,
                folders_sent,
            } => {
                let holds = if replayed {
                    sync::ServerHolds::Unknown
                } else {
                    sync::ServerHolds::Sent {
                        snapshot: &sent,
                        folders_sent,
                    }
                };
                if let Some(c) = data.credentials.iter_mut().find(|c| unsettled(c)) {
                    sync::settle_create(c, &server_id, holds);
                }
            }
        }
    }
}

impl Core {
    fn api_client<'a>(&'a self, http: &'a dyn Http, legacy_id_map: bool) -> ApiClient<'a> {
        ApiClient {
            http,
            host: &self.host,
            legacy_id_map,
        }
    }

    pub(super) fn net_begin(&self, duty: NetDuty, forced: bool) -> bool {
        let now = now_unix();
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        state.net.gate(duty).try_begin(now, forced)
    }

    pub(super) fn net_finish(&self, duty: NetDuty, reachable: Option<bool>) {
        let now = now_unix();
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        let g = &mut state.net;
        let Some(reachable) = reachable else {
            g.gate(duty).release();
            return;
        };
        g.gate(duty).finish(now, reachable);
        if reachable {
            g.health = NetHealth::default();
        } else {
            g.health.offline = true;
            g.health.consecutive_failures = g.health.consecutive_failures.saturating_add(1);
            let next = g.sync.next_allowed_at().max(g.heartbeat.next_allowed_at());
            g.health.next_retry_at = if next > now { next } else { 0 };
        }
    }

    fn transport_snapshot(&self, state: &mut State) -> Option<TransportCtx> {
        let (device_private_key, server_public_key) = {
            let v = state.vault.as_ref()?;
            (
                v.transport_private_key()?.to_string(),
                v.transport_server_public_key()?.to_string(),
            )
        };
        let device_id = self.resolve_install(state).ok()?.install_id;
        Some(TransportCtx {
            device_private_key,
            server_public_key,
            device_id,
        })
    }

    fn sealed_transport(&self, state: &mut State) -> Result<TransportCtx, String> {
        match self.transport_snapshot(state) {
            Some(tp) => Ok(tp),
            None => Err(require_relink(state)),
        }
    }

    fn apply_account_denied(&self, op: &Operation) -> Result<(), CoreError> {
        let mut state = op.current_state()?;
        state.denials += 1;
        let mut next = state.vault.as_ref().ok_or("locked")?.clone();
        Restriction::Denied.apply(&mut next, now_unix() as i64);
        commit_restricted(&mut state, Restriction::Denied, next)
    }

    fn suspended_code(&self, op: &Operation, code: &str) -> CoreError {
        match self.apply_account_denied(op) {
            Ok(()) => code.into(),
            Err(e) => e,
        }
    }

    fn persist_refresh(
        &self,
        op: &Operation,
        token: String,
        server_public_key: Option<String>,
    ) -> Result<(), CoreError> {
        {
            let mut state = self.lock_state()?;
            if op.same_link(&state) {
                let mut next = state.vault.as_ref().ok_or("locked")?.clone();
                next.set_access_token(token);
                if let Some(key) = server_public_key {
                    if next.transport_private_key().is_some() {
                        next.set_transport_server_public_key(key);
                    }
                }
                let _ = next.save();
                state.vault = Some(next);
                state.needs_reauth = false;
            }
        }
        op.ensure_current()
    }

    fn apply_remote_unlink(&self, op: &Operation) -> Result<(), CoreError> {
        let mut state = op.current_state()?;
        let mut next = state.vault.as_ref().ok_or("locked")?.clone();
        let stats = sync::wipe_account_data(next.data_mut(), now_unix() as i64);
        state.needs_reauth = false;
        state.update_base = None;
        state.account_unlinked = Some(AccountUnlinkedDto {
            credentials_removed: stats.credentials_removed as u32,
            folders_removed: stats.folders_removed as u32,
            credentials_kept: stats.credentials_kept as u32,
        });
        commit_restricted(&mut state, Restriction::Unlinked, next)
    }

    fn run_failure(
        &self,
        op: &Operation,
        report: &mut SyncReport,
        failure: HttpErr,
        failed: Option<&str>,
    ) -> Result<Option<RunStop>, CoreError> {
        match failure {
            HttpErr::Unlinked => self.sync_unlinked(op).map(|_| None),
            HttpErr::Suspended(code) => Err(self.suspended_code(op, code)),
            HttpErr::Cancelled => Ok(Some(RunStop::Cancelled)),
            HttpErr::TransportKeyRequired => {
                report
                    .errors
                    .push(require_relink(&mut *op.current_state()?));
                Ok(Some(RunStop::Relink))
            }
            failure => {
                if let Some(failed) = failed {
                    report.offline |= matches!(failure, HttpErr::Transport);
                    report.errors.push(failed.to_string());
                }
                Ok(None)
            }
        }
    }

    fn sync_unlinked(&self, op: &Operation) -> Result<SyncReport, CoreError> {
        self.apply_remote_unlink(op)?;
        Err(self.host.client.unlinked_code().into())
    }

    fn unlinked_code(&self, op: &Operation) -> CoreError {
        match self.apply_remote_unlink(op) {
            Ok(()) => self.host.client.unlinked_code().into(),
            Err(e) => e,
        }
    }

    pub fn take_account_unlinked(&self) -> Result<Option<AccountUnlinkedDto>, CoreError> {
        Ok(self.lock_state()?.account_unlinked.take())
    }

    pub fn link_start(
        &self,
        http: &dyn Http,
        server_url: Option<String>,
    ) -> Result<LinkStartDto, CoreError> {
        let server = vet_link_origin(server_url)?;
        let kind = self.host.client;

        let (relink, user_id_known) = {
            let state = self.lock_state()?;
            let v = state.vault.as_ref().ok_or("locked")?;
            (v.is_linked(), known_user_id(v.linked_user_id()).is_some())
        };
        if relink && !user_id_known {
            if let Err(e) = self.authed_api(http, "GET", ME_ROUTE, None, |state, me| {
                remember_me(state, me)
            }) {
                let dead_link = ["reauth_required", kind.unlinked_code()];
                if !dead_link.contains(&e.code()) {
                    return Err(e);
                }
            }
        }

        let keys = crate::transport::generate_keypair();

        let install_id = self.install_state()?.install_id;
        let (op, expected_user_id) = {
            let mut state = self.lock_state()?;
            let v = state.vault.as_ref().ok_or("locked")?;
            let expected_user_id = if relink || v.is_linked() {
                Some(
                    known_user_id(v.linked_user_id())
                        .ok_or(LINK_ACCOUNT_UNKNOWN_ERR)?
                        .to_string(),
                )
            } else {
                None
            };
            state.bump_link_epoch();
            (Operation::new(self, http, &state), expected_user_id)
        };
        let client = self.api_client(&op, false);
        let mut init = json!({
            "device": {
                "install_id": install_id.clone(),
                "hostname": self.host.device.hostname,
                "os_version": self.host.device.os_version,
                "arch": self.host.device.arch,
                "app_version": self.host.app_version,
                "transport_public_key": keys.public_key.clone(),
            }
        });
        if let Some(id) = &expected_user_id {
            init["expected_user_id"] = json!(id);
        }

        let mut req = client.request("POST", join(&server, kind.link_init_route()));
        req.headers
            .push(HttpHeader::new("Content-Type", "application/json"));
        req.body = Some(serde_json::to_vec(&init).map_err(|_| "link_init_failed")?);
        let resp = op.send(req).map_err(|e| match e {
            HttpError::Cancelled => op.cancelled(),
            HttpError::Unreachable => NETWORK_ERR.into(),
        })?;
        if !(200..300).contains(&resp.status) {
            return Err("link_init_failed".into());
        }
        let body: serde_json::Value =
            serde_json::from_slice(&resp.body).map_err(|_| "link_init_failed")?;
        let token = body
            .get("token")
            .and_then(|t| t.as_str())
            .ok_or("link_init_failed")?
            .to_string();

        let connect_url = kind.approval_url(&server, &token);

        let mut state = op.current_state()?;
        let mut next = state.vault.as_ref().ok_or("locked")?.clone();
        next.set_pending_link(Some(PendingLink {
            server_url: server,
            token: token.clone(),
            started_at: now_unix() as i64,
            install_id,
            transport_private_key: keys.private_key,
            transport_public_key: keys.public_key,
            access_token: None,
            email: None,
            language: None,
            transport_server_public_key: None,
            expected_user_id,
            user_id: None,
        }));
        commit_then(&mut state, next, State::bump_link_epoch)?;

        Ok(LinkStartDto { token, connect_url })
    }

    pub fn pending_link(&self) -> Result<Option<PendingLinkDto>, CoreError> {
        let state = self.lock_state()?;
        let v = state.vault.as_ref().ok_or("locked")?;
        Ok(live_pending_link(v).map(|p| PendingLinkDto {
            server_url: p.server_url.clone(),
            connect_url: self.host.client.approval_url(&p.server_url, &p.token),
            started_at: p.started_at,
        }))
    }

    pub fn link_cancel(&self) -> Result<(), CoreError> {
        let mut state = self.lock_state()?;
        let v = state.vault.as_ref().ok_or("locked")?;
        if v.pending_link().is_none() {
            state.bump_link_epoch();
            return Ok(());
        }
        let mut next = v.clone();
        next.set_pending_link(None);
        commit_then(&mut state, next, State::bump_link_epoch)
    }

    fn settle_pending_link(
        &self,
        token: &str,
        settle: impl FnOnce(PendingLink) -> Option<PendingLink>,
    ) -> Result<(), CoreError> {
        let mut state = self.lock_state()?;
        let v = state.vault.as_ref().ok_or(SKIPPED_ERR)?;
        let pending = v
            .pending_link()
            .filter(|p| p.token == token && awaits_answer(p))
            .cloned()
            .ok_or(SKIPPED_ERR)?;
        let settled = settle(pending);
        let ended = settled.is_none();
        let mut next = v.clone();
        next.set_pending_link(settled);
        commit_then(&mut state, next, |state| {
            if ended {
                state.bump_link_epoch();
            }
        })
    }

    fn refuse_pending_link(
        &self,
        op: &Operation,
        refusal: &str,
    ) -> Result<LinkStatusDto, CoreError> {
        let mut state = op.current_state()?;
        let mut next = state.vault.as_ref().ok_or("locked")?.clone();
        next.set_pending_link(None);
        commit_then(&mut state, next, State::bump_link_epoch)?;
        Err(refusal.into())
    }

    fn new_link_me(
        &self,
        op: &Operation,
        pending: &PendingLink,
    ) -> Result<Option<serde_json::Value>, CoreError> {
        let (Some(token), Some(server_public_key)) = (
            pending.access_token.as_deref(),
            pending.transport_server_public_key.clone(),
        ) else {
            return Ok(None);
        };
        let tp = TransportCtx {
            device_private_key: pending.transport_private_key.clone(),
            server_public_key,
            device_id: pending.install_id.clone(),
        };
        let client = self.api_client(op, false);
        match send_api_once(
            &client,
            &pending.server_url,
            "GET",
            ME_ROUTE,
            token,
            None,
            &tp,
        ) {
            Ok(me) => Ok(Some(me)),
            Err(ApiErr::Detail(code)) => Err(code.into()),
            Err(ApiErr::Suspended(code)) => Err(code.into()),
            Err(ApiErr::Network) => Err(NETWORK_ERR.into()),
            Err(ApiErr::Cancelled) => Err(op.cancelled()),
            Err(_) => Err("request_failed".into()),
        }
    }

    pub fn link_poll(&self, http: &dyn Http) -> Result<LinkPollDto, CoreError> {
        let (op, server, token, install_id, private_key, relink) = {
            let mut state = self.lock_state()?;
            let v = state.vault.as_ref().ok_or("locked")?;
            let pl = v.pending_link().ok_or("no_pending_link")?;
            if !awaits_answer(pl) {
                return Ok(link_poll_dto(pl));
            }
            if outlived_its_window(pl) {
                let mut next = v.clone();
                next.set_pending_link(None);
                commit(&mut state, next)?;
                return Err(LINK_EXPIRED_ERR.into());
            }
            (
                Operation::new(self, http, &state),
                pl.server_url.clone(),
                pl.token.clone(),
                pl.install_id.clone(),
                pl.transport_private_key.clone(),
                v.is_linked(),
            )
        };

        let kind = self.host.client;
        let nonce = crate::transport::new_request_nonce();
        let client = self.api_client(&op, false);
        let mut req = client.request("POST", join(&server, kind.link_check_route()));
        req.headers.push(HttpHeader::new(
            crate::transport::TRANSPORT_HEADER,
            crate::transport::SEALED_V1,
        ));
        req.headers
            .push(HttpHeader::new(crate::transport::NONCE_HEADER, &nonce));
        req.headers
            .push(HttpHeader::new("Content-Type", "application/json"));
        req.body =
            Some(serde_json::to_vec(&json!({ "token": token })).map_err(|_| "network_error")?);
        let resp = op.send(req).map_err(|e| match e {
            HttpError::Cancelled => op.cancelled(),
            HttpError::Unreachable => NETWORK_ERR.into(),
        })?;
        if !(200..300).contains(&resp.status) {
            let text = String::from_utf8_lossy(&resp.body);
            if let Some(code) = sync::account_suspension(Some(resp.status), &text) {
                return Err(if relink {
                    self.suspended_code(&op, code)
                } else {
                    code.into()
                });
            }
            if says_account_mismatch(&resp.body) {
                self.settle_pending_link(&token, |_| None)?;
                return Err(LINK_ACCOUNT_MISMATCH_ERR.into());
            }
            return Ok(LinkPollDto {
                connected: false,
                email: None,
                language: None,
            });
        }
        let mut body: serde_json::Value =
            serde_json::from_slice(&resp.body).map_err(|_| "network_error")?;
        if crate::transport::looks_sealed(&body) {
            let aad = crate::transport::response_aad(
                kind,
                "POST",
                kind.link_check_route(),
                200,
                &install_id,
                &nonce,
            );
            let (_media, plain) = crate::transport::open_response(kind, &private_key, &body, &aad)
                .map_err(|_| "link_transport_failed")?;
            body = serde_json::from_slice(&plain).map_err(|_| "link_transport_failed")?;
        }
        let flag = |name: &str| body.get(name).and_then(|c| c.as_bool()).unwrap_or(false);
        let text = |name: &str| body.get(name).and_then(|t| t.as_str()).map(String::from);

        if let (true, Some(access_token)) = (flag("connected"), text("access_token")) {
            let (email, language) = (text("email"), text("language"));
            let server_public_key = text("transport_server_public_key");
            let user_id = text("user_id");
            let (answered_email, answered_language) = (email.clone(), language.clone());
            self.settle_pending_link(&token, |pending| {
                Some(PendingLink {
                    access_token: Some(access_token),
                    email: answered_email,
                    language: answered_language,
                    transport_server_public_key: server_public_key,
                    user_id,
                    ..pending
                })
            })?;
            return Ok(LinkPollDto {
                connected: true,
                email,
                language,
            });
        }

        if flag("expired") {
            self.settle_pending_link(&token, |_| None)?;
            return Err(LINK_EXPIRED_ERR.into());
        }

        Ok(LinkPollDto {
            connected: false,
            email: None,
            language: None,
        })
    }

    pub fn link_status(&self) -> Result<LinkStatusDto, CoreError> {
        let state = self.lock_state()?;
        let needs = state.needs_reauth;
        let health = state.net.health.clone();
        match state.vault.as_ref() {
            Some(v) => Ok(LinkStatusDto {
                linked: v.is_linked(),
                email: v.linked_email().map(String::from),
                language: v.linked_language().map(String::from),
                server_url: v.server_url().map(String::from),
                last_sync_at: v.last_sync_at(),
                needs_reauth: needs,
                plan_max_credentials: if v.is_linked() {
                    v.plan_max_credentials()
                } else {
                    None
                },
                credentials_used: v.own_credential_count() as u32,
                credential_room: if v.is_linked() {
                    super::credential_quota_left(v).map(|left| left as u32)
                } else {
                    None
                },
                offline: v.is_linked() && health.offline,
                next_retry_at: health.next_retry_at,
            }),
            None => Ok(LinkStatusDto {
                linked: false,
                email: None,
                language: None,
                server_url: None,
                last_sync_at: None,
                needs_reauth: needs,
                plan_max_credentials: None,
                credentials_used: 0,
                credential_room: None,
                offline: false,
                next_retry_at: 0,
            }),
        }
    }

    pub fn link_finalize(&self, http: &dyn Http) -> Result<LinkStatusDto, CoreError> {
        let (op, pending, access_token, relink) = {
            let state = self.lock_state()?;
            let v = state.vault.as_ref().ok_or("locked")?;
            let pending = v.pending_link().cloned().ok_or("no_pending_link")?;
            let access_token = pending.access_token.clone().ok_or("no_pending_link")?;
            let relink = v.is_linked() || pending.expected_user_id.is_some();
            (
                Operation::new(self, http, &state),
                pending,
                access_token,
                relink,
            )
        };

        let (found, me) = match known_user_id(pending.user_id.as_deref()) {
            Some(id) => (Some(id.to_string()), None),
            None => match self.new_link_me(&op, &pending) {
                Ok(me) => (me.as_ref().and_then(user_id_of), me),
                Err(e) if e.code() == LINK_ACCOUNT_MISMATCH_ERR => {
                    return self.refuse_pending_link(&op, LINK_ACCOUNT_MISMATCH_ERR);
                }
                Err(e) if relink || [CANCELLED_ERR, SKIPPED_ERR].contains(&e.code()) => {
                    return Err(e);
                }
                Err(e) if SUSPENSION_ERRS.contains(&e.code()) => {
                    return self.refuse_pending_link(&op, e.code());
                }
                Err(_) => (None, None),
            },
        };
        if relink {
            match (
                known_user_id(pending.expected_user_id.as_deref()),
                found.as_deref(),
            ) {
                (Some(expected), Some(found)) if expected == found => {}
                (Some(_), Some(_)) => {
                    return self.refuse_pending_link(&op, LINK_ACCOUNT_MISMATCH_ERR);
                }
                _ => return self.refuse_pending_link(&op, LINK_ACCOUNT_UNKNOWN_ERR),
            }
        }

        {
            let mut state = op.current_state()?;
            let mut next = state.vault.as_ref().ok_or("locked")?.clone();
            next.set_link(
                pending.server_url,
                access_token,
                pending.email,
                pending.language,
            );
            next.set_transport_device_keys(
                pending.transport_private_key,
                pending.transport_public_key,
            );
            if let Some(server_key) = pending.transport_server_public_key {
                next.set_transport_server_public_key(server_key);
            }
            next.set_linked_user_id(found);
            next.set_pending_link(None);
            sync::forget_unsettled_deletions(next.data_mut());
            if let Some(me) = &me {
                remember_quota(&mut next, me);
            }
            commit_then(&mut state, next, |state| {
                state.needs_reauth = false;
                state.bump_link_epoch();
            })?;
        }
        self.link_status()
    }

    pub fn disconnect_preview(&self) -> Result<DisconnectPreviewDto, CoreError> {
        let state = self.lock_state()?;
        disconnect_preview_of(state.vault.as_ref().ok_or("locked")?)
    }

    pub fn disconnect(
        &self,
        http: &dyn Http,
        accepted: DisconnectPreviewDto,
    ) -> Result<DisconnectOutcome, CoreError> {
        if !self.net_begin(NetDuty::Sync, true) {
            return Err(SYNC_IN_PROGRESS_ERR.into());
        }
        let synced = self.sync_now_inner(http);
        let out = match &synced {
            Err(e) if [CANCELLED_ERR, SKIPPED_ERR].contains(&e.code()) => Err(e.clone()),
            Err(e) if e.code() == self.host.client.unlinked_code() => Err(e.clone()),
            Err(e) if SAVE_FAILED_ERRS.contains(&e.code()) => Err(e.clone()),
            _ => self.disconnect_after_sync(http, &accepted),
        };
        self.net_finish(NetDuty::Sync, sync_reachability(&synced));
        out
    }

    fn disconnect_after_sync(
        &self,
        http: &dyn Http,
        accepted: &DisconnectPreviewDto,
    ) -> Result<DisconnectOutcome, CoreError> {
        let (op, server, token, tp, saved) = {
            let mut state = self.lock_state()?;
            let v = state.vault.as_ref().ok_or("locked")?;
            let current = disconnect_preview_of(v)?;
            if !current.still_describes(accepted) {
                return Ok(DisconnectOutcome::DisconnectChanged { preview: current });
            }
            let server = v.server_url().map(String::from);
            let token = v.access_token().map(String::from);
            let tp = self.transport_snapshot(&mut state);
            let mut next = state.vault.as_ref().ok_or("locked")?.clone();
            Restriction::Unlinked.apply(&mut next, now_unix() as i64);
            state.update_base = None;
            state.needs_reauth = false;
            let saved = commit_restricted(&mut state, Restriction::Unlinked, next);
            (Operation::new(self, http, &state), server, token, tp, saved)
        };

        let server_unreachable = match (server, token, tp) {
            (Some(server), Some(token), Some(tp)) => matches!(
                revoke_this_device(&self.api_client(&op, false), &server, &token, &tp),
                DeviceRevoke::ServerUnreachable | DeviceRevoke::Cancelled
            ),
            (Some(_), Some(_), None) => true,
            _ => false,
        };
        saved?;
        Ok(DisconnectOutcome::Disconnected { server_unreachable })
    }

    pub fn sync_now(&self, http: &dyn Http, forced: bool) -> Result<SyncReport, CoreError> {
        if !self.net_begin(NetDuty::Sync, forced) {
            return Ok(SyncReport::skipped());
        }
        let out = self.sync_now_inner(http);
        self.net_finish(NetDuty::Sync, sync_reachability(&out));
        match out {
            Err(e) if e.code() == SKIPPED_ERR => Ok(SyncReport::skipped()),
            out => out,
        }
    }

    fn fetch_pull(
        &self,
        op: &Operation,
        client: &ApiClient,
        server: &str,
        token: &mut String,
        tp: &mut TransportCtx,
        report: &mut SyncReport,
    ) -> Result<Option<SyncPullResponse>, CoreError> {
        let sync_route = self.host.client.sync_route();
        let stopped = || op.ensure_current().map(|()| None);

        match api_get_json(client, server, sync_route, token, tp) {
            Ok(pull) => Ok(Some(pull)),
            Err(HttpErr::Unlinked) => self.sync_unlinked(op).map(|_| None),
            Err(HttpErr::Unauthorized) => match refresh_token(client, server, token, tp) {
                RefreshOutcome::Token {
                    token: new_tok,
                    server_public_key,
                } => {
                    *token = new_tok.clone();
                    if let Some(key) = &server_public_key {
                        tp.server_public_key = key.clone();
                    }
                    self.persist_refresh(op, new_tok, server_public_key)?;
                    match api_get_json(client, server, sync_route, token, tp) {
                        Ok(pull) => Ok(Some(pull)),
                        Err(HttpErr::Unlinked) => self.sync_unlinked(op).map(|_| None),
                        Err(HttpErr::UpdateRequired) => {
                            op.current_state()?.server_update_required = true;
                            report.errors.push(UPDATE_REQUIRED_ERR.to_string());
                            Ok(None)
                        }
                        Err(HttpErr::Suspended(code)) => Err(self.suspended_code(op, code)),
                        Err(HttpErr::TransportDowngraded) => {
                            report.errors.push(TRANSPORT_ERR.to_string());
                            stopped()
                        }
                        Err(HttpErr::TransportKeyRequired) => {
                            report
                                .errors
                                .push(require_relink(&mut *op.current_state()?));
                            Ok(None)
                        }
                        Err(HttpErr::Cancelled) => Err(op.cancelled()),
                        Err(_) => {
                            report.errors.push("sync_pull_failed".to_string());
                            stopped()
                        }
                    }
                }
                RefreshOutcome::Unlinked => self.sync_unlinked(op).map(|_| None),
                RefreshOutcome::Suspended(code) => Err(self.suspended_code(op, code)),
                RefreshOutcome::Refused => {
                    op.current_state()?.needs_reauth = true;
                    report.errors.push("reauth_required".to_string());
                    Ok(None)
                }
                RefreshOutcome::Unreachable => {
                    report.errors.push("sync_pull_failed".to_string());
                    report.offline = true;
                    stopped()
                }
                RefreshOutcome::Downgraded => {
                    report.errors.push(TRANSPORT_ERR.to_string());
                    stopped()
                }
                RefreshOutcome::Cancelled => Err(op.cancelled()),
            },
            Err(HttpErr::Transport) => {
                report.errors.push("sync_pull_failed".to_string());
                report.offline = true;
                stopped()
            }
            Err(HttpErr::UpdateRequired) => {
                op.current_state()?.server_update_required = true;
                report.errors.push(UPDATE_REQUIRED_ERR.to_string());
                Ok(None)
            }
            Err(HttpErr::Suspended(code)) => Err(self.suspended_code(op, code)),
            Err(HttpErr::TransportKeyRequired) => {
                report
                    .errors
                    .push(require_relink(&mut *op.current_state()?));
                Ok(None)
            }
            Err(HttpErr::TransportDowngraded) => {
                report.errors.push(TRANSPORT_ERR.to_string());
                stopped()
            }
            Err(HttpErr::Cancelled) => Err(op.cancelled()),
            Err(_) => {
                report.errors.push("sync_pull_failed".to_string());
                stopped()
            }
        }
    }

    fn answered_policy(
        &self,
        pull: &SyncPullResponse,
        stored: Option<StoredClientPolicy>,
        user_id: Option<&str>,
        now: i64,
    ) -> (Option<StoredClientPolicy>, bool) {
        let policy_blob = pull
            .policy
            .as_ref()
            .filter(|value| !value.is_null())
            .and_then(|value| serde_json::to_string(value).ok());
        let (policy, outcome) = crate::policy::apply_response(
            self.host.client,
            stored,
            policy_blob.as_deref(),
            pull.org_access.as_deref(),
            user_id,
            now,
        );
        (policy, outcome == crate::policy::ApplyOutcome::Accepted)
    }

    fn merge_answer(
        &self,
        op: &Operation,
        state: &mut State,
        pull: &SyncPullResponse,
        now: i64,
        report: &mut SyncReport,
    ) -> Result<Option<Vault>, CoreError> {
        state.server_update_required = false;
        let mut v = state.vault.as_ref().ok_or("locked")?.clone();
        let last_sync_at = v.last_sync_at().unwrap_or(0);

        if !crate::legacy_ids::convert(v.data_mut(), pull.legacy_id_map.as_ref()) {
            report.errors.push("sync_pull_failed".to_string());
            return Ok(None);
        }

        let (next_policy, policy_in_answer) = self.answered_policy(
            pull,
            v.client_policy().cloned(),
            known_user_id(v.linked_user_id()),
            now,
        );
        let turned_off = v.org_access_granted()
            && !crate::vault::grants_org_access(
                next_policy.as_ref(),
                pull.org_access.as_deref(),
                pull.organization_id.as_deref(),
                policy_in_answer,
            );
        let restriction = match sync::revoked_org_grant(pull) {
            Some(kept) => Some(Restriction::OrgRevoked(kept)),
            None => turned_off.then_some(Restriction::OrgUnverified),
        };
        if let Some(restriction) = restriction {
            let removed = restriction.apply(&mut v, now);
            report.deleted += removed.credentials_removed as u32;
            if turned_off || removed.credentials_removed + removed.collections_removed > 0 {
                commit_restricted(state, restriction, v.clone())?;
                op.rebase(state);
            }
        }

        let before_merge = v.clone();
        let pull_stats = sync::merge_pull(v.data_mut(), pull, now, last_sync_at);
        report.pulled += pull_stats.pulled as u32;
        report.deleted += pull_stats.deleted as u32;
        if let Some(withdrawal) = sync::OrgWithdrawal::between(before_merge.data(), v.data()) {
            let restriction = Restriction::OrgWithdrawn(withdrawal);
            let mut trimmed = before_merge;
            restriction.apply(&mut trimmed, now);
            commit_restricted(state, restriction, trimmed)?;
            op.rebase(state);
        }
        v.set_client_policy(next_policy);
        v.set_org_access(
            pull.org_access.clone(),
            pull.organization_id.clone(),
            policy_in_answer,
        );
        Ok(Some(v))
    }

    fn sync_now_inner(&self, http: &dyn Http) -> Result<SyncReport, CoreError> {
        let mut report = SyncReport::default();
        let (op, server, mut token, wants_id_map, mut tp) = {
            let mut state = self.lock_state()?;
            let (server, token) = link_snapshot(&state)?;
            let v = state.vault.as_ref().ok_or("locked")?;
            let wants_id_map = crate::legacy_ids::holds_integer_ids(v.data());
            mark_server_contact(&mut state);
            let tp = match self.sealed_transport(&mut state) {
                Ok(tp) => tp,
                Err(code) => {
                    report.errors.push(code);
                    return Ok(report);
                }
            };
            (
                Operation::new(self, http, &state),
                server,
                token,
                wants_id_map,
                tp,
            )
        };

        let client = self.api_client(&op, wants_id_map);
        let Some(pull) =
            self.fetch_pull(&op, &client, &server, &mut token, &mut tp, &mut report)?
        else {
            return Ok(report);
        };

        let now = now_unix() as i64;
        let folder_jobs: Vec<FolderJob> = {
            let mut state = op.current_state()?;
            let Some(mut v) = self.merge_answer(&op, &mut state, &pull, now, &mut report)? else {
                return Ok(report);
            };

            let mut jobs = Vec::new();
            let folder_plan = sync::plan_folder_push(v.data());
            for action in sync::order_folder_push(folder_plan, v.data(), &pull.folders) {
                match action {
                    FolderPush::Create(uuid) => {
                        if let Some(name) = v
                            .data()
                            .folders
                            .iter()
                            .find(|f| f.id == uuid)
                            .map(|f| f.name.clone())
                        {
                            jobs.push(FolderJob::Create {
                                local_id: uuid,
                                name,
                            });
                        }
                    }
                    FolderPush::Update {
                        local_id,
                        server_id,
                    } => {
                        if let Some(name) = v
                            .data()
                            .folders
                            .iter()
                            .find(|f| f.id == local_id)
                            .map(|f| f.name.clone())
                        {
                            jobs.push(FolderJob::Update {
                                local_id,
                                server_id,
                                name,
                            });
                        }
                    }
                    FolderPush::Delete {
                        local_id,
                        server_id,
                    } => jobs.push(FolderJob::Delete {
                        local_id,
                        server_id,
                    }),
                    FolderPush::Park {
                        local_id,
                        server_id,
                        name,
                    } => jobs.push(FolderJob::Update {
                        local_id,
                        server_id,
                        name,
                    }),
                    FolderPush::PurgeTombstone(local_id) => {
                        v.data_mut().folders.retain(|f| f.id != local_id)
                    }
                }
            }
            commit(&mut state, v)?;
            jobs
        };

        let mut stop: Option<RunStop> = None;
        let mut folder_ids_resolved: Vec<(uuid::Uuid, String)> = Vec::new();
        let mut folder_tombstones_done: Vec<uuid::Uuid> = Vec::new();
        let mut folder_names_sent: Vec<(uuid::Uuid, String)> = Vec::new();
        for job in folder_jobs {
            if stop.is_some() {
                break;
            }
            match job {
                FolderJob::Create { local_id, name } => {
                    let body = json!({ "name": name });
                    match api_send_json(
                        &client,
                        &server,
                        "POST",
                        FOLDERS_ROUTE,
                        &token,
                        Some(&body),
                        &tp,
                    ) {
                        Ok(resp) => {
                            if let Some(sid) = resp.get("id").and_then(|x| x.as_str()) {
                                folder_ids_resolved.push((local_id, sid.to_string()));
                                folder_names_sent.push((local_id, name));
                                report.pushed += 1;
                            }
                        }
                        Err(e) => {
                            stop =
                                self.run_failure(&op, &mut report, e, Some("folder_push_failed"))?
                        }
                    }
                }
                FolderJob::Update {
                    local_id,
                    server_id,
                    name,
                } => {
                    let body = json!({ "name": name });
                    match api_send_json(
                        &client,
                        &server,
                        "PUT",
                        &format!("{FOLDERS_ROUTE}/{}", server_id),
                        &token,
                        Some(&body),
                        &tp,
                    ) {
                        Ok(_) => {
                            folder_names_sent.push((local_id, name));
                            report.pushed += 1;
                        }
                        Err(e) => {
                            stop =
                                self.run_failure(&op, &mut report, e, Some("folder_push_failed"))?
                        }
                    }
                }
                FolderJob::Delete {
                    local_id,
                    server_id,
                } => {
                    match api_send_json(
                        &client,
                        &server,
                        "DELETE",
                        &format!("{FOLDERS_ROUTE}/{}", server_id),
                        &token,
                        None,
                        &tp,
                    ) {
                        Ok(_) | Err(HttpErr::NotFound) => {
                            folder_tombstones_done.push(local_id);
                            report.pushed += 1;
                        }
                        Err(e) => {
                            stop =
                                self.run_failure(&op, &mut report, e, Some("folder_delete_failed"))?
                        }
                    }
                }
            }
        }

        let cred_jobs: Vec<CredentialJob> = {
            let mut state = op.current_state()?;
            let mut v = state.vault.as_ref().ok_or("locked")?.clone();
            for (local_id, sid) in folder_ids_resolved {
                if let Some(f) = v.data_mut().folders.iter_mut().find(|f| f.id == local_id) {
                    f.server_id = Some(sid);
                }
            }
            for (local_id, name) in folder_names_sent {
                if let Some(f) = v.data_mut().folders.iter_mut().find(|f| f.id == local_id) {
                    sync::confirm_folder_rename(f, &name);
                }
            }
            for local_id in folder_tombstones_done {
                v.data_mut().folders.retain(|f| f.id != local_id);
            }

            let folder_id_map: HashMap<uuid::Uuid, String> = v
                .data()
                .folders
                .iter()
                .filter(|f| !f.deleted)
                .filter_map(|f| f.server_id.clone().map(|sid| (f.id, sid)))
                .collect();

            let mut jobs = Vec::new();
            if stop.is_none() {
                let withheld: HashSet<String> = pull.withheld_ids.iter().cloned().collect();
                for action in sync::plan_credential_push(v.data(), &withheld) {
                    match action {
                        CredentialPush::Create(uuid) => {
                            if let Some(c) =
                                v.data_mut().credentials.iter_mut().find(|c| c.id == uuid)
                            {
                                let client_reference = c.mark_create_sent().to_string();
                                let folder_ids: Vec<&str> = c
                                    .folder_ids
                                    .iter()
                                    .filter_map(|fid| folder_id_map.get(fid).map(String::as_str))
                                    .collect();
                                let payload = json!({
                                    "label": sync::compose_site_label(&c.label, c.account.as_deref()),
                                    "secret_base32": c.secret_base32,
                                    "logo": c.logo,
                                    "folder_ids": folder_ids,
                                    "algorithm": c.algorithm,
                                    "digits": c.digits,
                                    "period": c.period,
                                    "client_reference": client_reference,
                                });
                                jobs.push(CredentialJob::Create {
                                    folders_sent: folder_ids.len() == c.folder_ids.len(),
                                    client_reference,
                                    payload,
                                    sent: Box::new(c.clone()),
                                });
                            }
                        }
                        CredentialPush::Update {
                            local_id,
                            server_id,
                        } => {
                            if let Some(c) = v.data().credentials.iter().find(|c| c.id == local_id)
                            {
                                let plan = sync::plan_credential_update(c, &folder_id_map);
                                if plan.put.is_some() || plan.rotate.is_some() {
                                    jobs.push(CredentialJob::Update {
                                        server_id,
                                        plan,
                                        sent: Box::new(c.clone()),
                                    });
                                }
                            }
                        }
                        CredentialPush::Delete {
                            local_id,
                            server_id,
                        } => jobs.push(CredentialJob::Delete {
                            local_id,
                            server_id,
                        }),
                        CredentialPush::PurgeTombstone(local_id) => {
                            v.data_mut().credentials.retain(|c| c.id != local_id)
                        }
                    }
                }
            }
            commit(&mut state, v)?;
            jobs
        };

        let mut creates_answered: Vec<CreateAnswer> = Vec::new();
        let mut cred_tombstones_done: Vec<uuid::Uuid> = Vec::new();
        let mut cred_groups_sent: Vec<(Credential, PendingEdits)> = Vec::new();
        let mut cred_refusals: Vec<(Credential, PendingEdits, String)> = Vec::new();
        for job in cred_jobs {
            if stop.is_some() {
                break;
            }
            match job {
                CredentialJob::Create {
                    client_reference,
                    payload,
                    sent,
                    folders_sent,
                } => {
                    match api_send_json_status(
                        &client,
                        &server,
                        "POST",
                        CREDENTIALS_ROUTE,
                        &token,
                        Some(&payload),
                        &tp,
                    ) {
                        Ok((status, resp)) => {
                            if let Some(sid) = resp
                                .get("id")
                                .and_then(|x| x.as_str())
                                .filter(|sid| !sid.is_empty())
                            {
                                creates_answered.push(CreateAnswer {
                                    client_reference,
                                    outcome: CreateOutcome::Created {
                                        server_id: sid.to_string(),
                                        replayed: status != 201,
                                        sent,
                                        folders_sent,
                                    },
                                });
                                report.pushed += 1;
                            }
                        }
                        Err(HttpErr::InTrash) => creates_answered.push(CreateAnswer {
                            client_reference,
                            outcome: CreateOutcome::InTrash,
                        }),
                        Err(HttpErr::LimitReached) => {
                            creates_answered.push(CreateAnswer {
                                client_reference,
                                outcome: CreateOutcome::LimitReached,
                            });
                            if !report.errors.iter().any(|e| e == LIMIT_ERR) {
                                report.errors.push(LIMIT_ERR.to_string());
                            }
                        }
                        Err(e) => {
                            stop =
                                self.run_failure(&op, &mut report, e, Some("cred_push_failed"))?
                        }
                    }
                }
                CredentialJob::Update {
                    server_id,
                    plan,
                    sent,
                } => {
                    let mut groups = PendingEdits::default();
                    let calls = [
                        (
                            sync::EditRequest::Rotate,
                            format!("{CREDENTIALS_ROUTE}/{}/rotate", server_id),
                            plan.rotate,
                            PendingEdits {
                                totp: true,
                                ..PendingEdits::default()
                            },
                        ),
                        (
                            sync::EditRequest::Put,
                            format!("{CREDENTIALS_ROUTE}/{}", server_id),
                            plan.put,
                            plan.put_groups,
                        ),
                    ];
                    for (request, path, body, sending) in calls {
                        if stop.is_some() {
                            break;
                        }
                        let Some(body) = body else { continue };
                        match send_edit(&client, &server, request, &path, &token, &body, &tp) {
                            EditAnswer::Applied => {
                                groups.identity |= sending.identity;
                                groups.folders |= sending.folders;
                                groups.totp |= sending.totp;
                                report.pushed += 1;
                            }
                            EditAnswer::Refused(refused, code) => {
                                cred_refusals.push((sent.as_ref().clone(), refused, code));
                                break;
                            }
                            EditAnswer::Failed(e) => {
                                stop = self.run_failure(
                                    &op,
                                    &mut report,
                                    e,
                                    Some("cred_push_failed"),
                                )?;
                                break;
                            }
                        }
                    }
                    if groups.any() {
                        cred_groups_sent.push((*sent, groups));
                    }
                }
                CredentialJob::Delete {
                    local_id,
                    server_id,
                } => {
                    match api_send_json(
                        &client,
                        &server,
                        "DELETE",
                        &format!("{CREDENTIALS_ROUTE}/{}", server_id),
                        &token,
                        None,
                        &tp,
                    ) {
                        Ok(_) | Err(HttpErr::NotFound) => {
                            cred_tombstones_done.push(local_id);
                            report.pushed += 1;
                        }
                        Err(e) => {
                            stop =
                                self.run_failure(&op, &mut report, e, Some("cred_delete_failed"))?
                        }
                    }
                }
            }
        }

        let me = if stop.is_some() {
            None
        } else {
            match api_get_json::<serde_json::Value>(&client, &server, ME_ROUTE, &token, &tp) {
                Ok(me) => Some(me),
                Err(e) => {
                    stop = self.run_failure(&op, &mut report, e, None)?;
                    None
                }
            }
        };

        let account_list_changed = !cred_tombstones_done.is_empty()
            || creates_answered
                .iter()
                .any(|answer| matches!(answer.outcome, CreateOutcome::Created { .. }));

        {
            let mut state = op.current_state()?;
            let mut v = state.vault.as_ref().ok_or("locked")?.clone();
            for answer in creates_answered {
                answer.settle(v.data_mut());
            }
            for local_id in cred_tombstones_done {
                v.data_mut().credentials.retain(|c| c.id != local_id);
            }
            for (sent, groups) in cred_groups_sent {
                if let Some(c) = v
                    .data_mut()
                    .credentials
                    .iter_mut()
                    .find(|c| c.id == sent.id && !c.deleted)
                {
                    sync::clear_sent_groups(c, &sent, &groups);
                }
            }
            for (sent, groups, code) in cred_refusals {
                if let Some(c) = v
                    .data_mut()
                    .credentials
                    .iter_mut()
                    .find(|c| c.id == sent.id && !c.deleted)
                {
                    sync::reject_sent_groups(c, &sent, &groups, &code);
                }
            }
            if let Some(me) = me {
                if let Some(lang) = me.get("language").and_then(|l| l.as_str()) {
                    if !lang.is_empty() {
                        v.set_linked_language(lang.to_string());
                    }
                }
                remember_quota(&mut v, &me);
                let id_was_known = known_user_id(v.linked_user_id()).is_some();
                remember_user_id(&mut v, &me);
                let learned_id = known_user_id(v.linked_user_id()).map(String::from);
                if let (false, Some(user_id)) = (id_was_known, learned_id) {
                    let (checked, policy_in_answer) = self.answered_policy(
                        &pull,
                        v.client_policy().cloned(),
                        Some(&user_id),
                        now,
                    );
                    v.set_client_policy(checked);
                    v.set_org_access(
                        pull.org_access.clone(),
                        pull.organization_id.clone(),
                        policy_in_answer,
                    );
                }
            }

            v.set_last_sync_at(now);
            v.set_last_server_check(now);
            v.set_server_denied(false);
            commit(&mut state, v)?;
            if stop.is_none() && report.errors.is_empty() {
                state.needs_reauth = false;
            }
        }

        if stop == Some(RunStop::Cancelled) {
            return Err(CANCELLED_ERR.into());
        }
        if stop.is_none() && account_list_changed {
            if let Some(pull) =
                self.fetch_pull(&op, &client, &server, &mut token, &mut tp, &mut report)?
            {
                let mut state = op.current_state()?;
                let now = now_unix() as i64;
                if let Some(v) = self.merge_answer(&op, &mut state, &pull, now, &mut report)? {
                    commit(&mut state, v)?;
                }
            }
        }
        Ok(report)
    }

    fn authed_call<'a>(
        &'a self,
        http: &'a dyn Http,
        state: &mut State,
    ) -> Result<AuthedCall<'a>, CoreError> {
        let (server, token) = link_snapshot(state)?;
        let tp = self.sealed_transport(state)?;
        mark_server_contact(state);
        Ok(AuthedCall {
            op: Operation::new(self, http, state),
            server,
            token,
            tp,
        })
    }

    fn authed_api(
        &self,
        http: &dyn Http,
        method: &str,
        path: &str,
        body: Option<&serde_json::Value>,
        answered: impl FnOnce(&mut State, &serde_json::Value),
    ) -> Result<serde_json::Value, CoreError> {
        let mut call = self.authed_call(http, &mut *self.lock_state()?)?;
        self.send_authed(&mut call, method, path, body, answered)
    }

    fn send_authed(
        &self,
        call: &mut AuthedCall,
        method: &str,
        path: &str,
        body: Option<&serde_json::Value>,
        answered: impl FnOnce(&mut State, &serde_json::Value),
    ) -> Result<serde_json::Value, CoreError> {
        let AuthedCall {
            op,
            server,
            token,
            tp,
        } = call;
        let op = &*op;
        let client = self.api_client(op, false);
        match send_api_once(&client, server, method, path, token, body, tp) {
            Ok(v) => {
                let mut state = op.current_state()?;
                net_observe(&mut state, true);
                answered(&mut state, &v);
                Ok(v)
            }
            Err(ApiErr::Detail(code)) => {
                net_observe(&mut *op.current_state()?, true);
                Err(code.into())
            }
            Err(ApiErr::Suspended(code)) => {
                net_observe(&mut *op.current_state()?, true);
                Err(self.suspended_code(op, code))
            }
            Err(ApiErr::Network) => {
                net_observe(&mut *op.current_state()?, false);
                Err("network_error".into())
            }
            Err(ApiErr::RelinkRequired) => {
                let mut state = op.current_state()?;
                net_observe(&mut state, true);
                Err(require_relink(&mut state).into())
            }
            Err(ApiErr::Unlinked) => Err(self.unlinked_code(op)),
            Err(ApiErr::Cancelled) => Err(op.cancelled()),
            Err(ApiErr::Unauthorized) => match refresh_token(&client, server, token, tp) {
                RefreshOutcome::Token {
                    token: new_token,
                    server_public_key,
                } => {
                    if let Some(key) = &server_public_key {
                        tp.server_public_key = key.clone();
                    }
                    *token = new_token.clone();
                    self.persist_refresh(op, new_token, server_public_key)?;
                    match send_api_once(&client, server, method, path, token, body, tp) {
                        Ok(v) => {
                            answered(&mut *op.current_state()?, &v);
                            Ok(v)
                        }
                        Err(ApiErr::Detail(code)) => {
                            op.ensure_current()?;
                            Err(code.into())
                        }
                        Err(ApiErr::Unlinked) => Err(self.unlinked_code(op)),
                        Err(ApiErr::Suspended(code)) => Err(self.suspended_code(op, code)),
                        Err(ApiErr::RelinkRequired) => {
                            Err(require_relink(&mut *op.current_state()?).into())
                        }
                        Err(ApiErr::Cancelled) => Err(op.cancelled()),
                        _ => {
                            op.ensure_current()?;
                            Err("request_failed".into())
                        }
                    }
                }
                RefreshOutcome::Unlinked => Err(self.unlinked_code(op)),
                RefreshOutcome::Suspended(code) => Err(self.suspended_code(op, code)),
                RefreshOutcome::Refused => {
                    op.current_state()?.needs_reauth = true;
                    Err("reauth_required".into())
                }
                RefreshOutcome::Unreachable => {
                    net_observe(&mut *op.current_state()?, false);
                    Err("network_error".into())
                }
                RefreshOutcome::Downgraded => {
                    op.ensure_current()?;
                    Err(TRANSPORT_ERR.into())
                }
                RefreshOutcome::Cancelled => Err(op.cancelled()),
            },
        }
    }

    pub fn heartbeat_tick(&self, http: &dyn Http) -> bool {
        let due = match self.state.lock() {
            Ok(state) => {
                state
                    .vault
                    .as_ref()
                    .is_some_and(|v| v.is_linked() && live_pending_link(v).is_none())
                    && now_unix().saturating_sub(state.last_server_contact)
                        >= HEARTBEAT_MIN_GAP_SECONDS
            }
            Err(_) => false,
        };
        if !due {
            return false;
        }

        if !self.net_begin(NetDuty::Heartbeat, false) {
            return false;
        }
        let res = self.authed_api(http, "GET", ME_ROUTE, None, |state, me| {
            remember_me(state, me)
        });
        let reachable = match &res {
            Err(e) if [CANCELLED_ERR, SKIPPED_ERR, LINK_IN_PROGRESS_ERR].contains(&e.code()) => {
                None
            }
            Err(e) => Some(e.code() != "network_error"),
            Ok(_) => Some(true),
        };
        self.net_finish(NetDuty::Heartbeat, reachable);
        true
    }

    pub fn phones_list(&self, http: &dyn Http) -> Result<String, CoreError> {
        self.authed_api(http, "GET", PHONES_ROUTE, None, |_, _| {})
            .map(|v| v.to_string())
    }

    pub fn account_info(&self, http: &dyn Http) -> Result<String, CoreError> {
        let me = self.authed_api(http, "GET", ME_ROUTE, None, |state, me| {
            remember_me(state, me)
        })?;
        Ok(me.to_string())
    }

    pub fn phone_update_pin(
        &self,
        http: &dyn Http,
        id: String,
        pin: String,
        password: String,
    ) -> Result<String, CoreError> {
        let path = format!("{PHONES_ROUTE}/{}/pin", parse_id(&id)?);
        let body = json!({ "pin": pin, "password": password });
        self.authed_api(http, "PATCH", &path, Some(&body), |_, _| {})
            .map(|v| v.to_string())
    }

    pub fn phone_reveal_pin(
        &self,
        http: &dyn Http,
        id: String,
        password: String,
    ) -> Result<String, CoreError> {
        let path = format!("{PHONES_ROUTE}/{}/reveal", parse_id(&id)?);
        let body = json!({ "password": password });
        self.authed_api(http, "POST", &path, Some(&body), |_, _| {})
            .map(|v| v.to_string())
    }

    pub fn phone_set_credentials(
        &self,
        http: &dyn Http,
        id: String,
        csv: Option<String>,
    ) -> Result<String, CoreError> {
        let path = format!("{PHONES_ROUTE}/{}/credential", parse_id(&id)?);
        let body = json!({ "totp_credential_ids": csv });
        self.authed_api(http, "PATCH", &path, Some(&body), |_, _| {})
            .map(|v| v.to_string())
    }

    pub fn phone_assign(
        &self,
        http: &dyn Http,
        phone_id: String,
        add: Vec<String>,
        remove: Vec<String>,
    ) -> Result<String, CoreError> {
        let phone_id = parse_id(&phone_id)?;
        let mut assignment = self.assignment(http, &add, &remove)?;
        self.send_assignment(&mut assignment, phone_id)
    }

    fn assignment<'a>(
        &'a self,
        http: &'a dyn Http,
        add: &[String],
        remove: &[String],
    ) -> Result<Assignment<'a>, CoreError> {
        let mut state = self.lock_state()?;
        link_snapshot(&state)?;
        let v = state.vault.as_ref().ok_or("locked")?;
        let add = credential_server_ids(v, add)?;
        let remove = credential_server_ids(v, remove)?;
        Ok(Assignment {
            call: self.authed_call(http, &mut state)?,
            add,
            remove,
        })
    }

    fn send_assignment(
        &self,
        assignment: &mut Assignment,
        phone_id: Uuid,
    ) -> Result<String, CoreError> {
        let call = &mut assignment.call;
        let phones = self.send_authed(call, "GET", PHONES_ROUTE, None, |_, _| {})?;
        let (phone, assigned) = listed_phone(&phones, phone_id)?;
        let (base, add) = match assigned {
            Some(csv) => (csv_credential_ids(&csv), assignment.add.clone()),
            None if assignment.remove.is_empty() => return Ok(phone.to_string()),
            None => {
                let sync_route = self.host.client.sync_route();
                let pull = self.send_authed(call, "GET", sync_route, None, |_, _| {})?;
                (account_credential_ids(&pull)?, Vec::new())
            }
        };
        let next = assigned_after(&base, add, &assignment.remove);
        if next == base {
            return Ok(phone.to_string());
        }
        let path = format!("{PHONES_ROUTE}/{phone_id}/credential");
        let body = json!({ "totp_credential_ids": next.join(",") });
        self.send_authed(call, "PATCH", &path, Some(&body), |_, _| {})
            .map(|v| v.to_string())
    }

    pub fn devices_list(&self, http: &dyn Http) -> Result<Vec<DeviceDto>, CoreError> {
        let kind = self.host.client;
        let mut listed = None;
        self.authed_api(http, "GET", kind.devices_route(), None, |state, answer| {
            listed = self.remember_devices(state, answer);
        })?;
        listed.ok_or_else(|| "request_failed".into())
    }

    fn remember_devices(
        &self,
        state: &mut State,
        answer: &serde_json::Value,
    ) -> Option<Vec<DeviceDto>> {
        let rows = Vec::<DeviceRow>::deserialize(answer).ok()?;
        let this_install_id = self.resolve_install(state).ok()?.install_id;
        let devices: Vec<DeviceDto> = rows
            .into_iter()
            .map(|row| row.into_dto(self.host.client, &this_install_id))
            .collect();
        state.own_device_row = Some(OwnDeviceRow {
            link_epoch: state.link_epoch,
            id: devices
                .iter()
                .find(|d| d.is_this_device)
                .and_then(|d| Uuid::parse_str(&d.id).ok()),
        });
        Some(devices)
    }

    fn listed_own_row(state: &State) -> Option<Option<Uuid>> {
        state
            .own_device_row
            .filter(|row| row.link_epoch == state.link_epoch)
            .map(|row| row.id)
    }

    fn revoke_call<'a>(
        &'a self,
        http: &'a dyn Http,
        id: Uuid,
    ) -> Result<AuthedCall<'a>, CoreError> {
        let mut state = self.lock_state()?;
        let own = Self::listed_own_row(&state).ok_or(SKIPPED_ERR)?;
        if own == Some(id) {
            return Err(DEVICE_IS_THIS_DEVICE_ERR.into());
        }
        self.authed_call(http, &mut state)
    }

    pub fn device_revoke(&self, http: &dyn Http, id: String) -> Result<(), CoreError> {
        let id = parse_id(&id)?;
        if Self::listed_own_row(&*self.lock_state()?).is_none() {
            self.devices_list(http)?;
        }
        let mut call = self.revoke_call(http, id)?;
        let kind = self.host.client;
        let path = kind.device_route(&id.to_string());
        match self.send_authed(&mut call, "DELETE", &path, None, |_, _| {}) {
            Err(e) if e.code() == kind.device_not_found_code() => Err(DEVICE_NOT_FOUND_ERR.into()),
            answer => answer.map(drop),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use serde_json::Value;
    use uuid::Uuid;

    use super::*;
    use crate::client::ClientKind;
    use crate::core::tests::host_in;
    use crate::core::Reauth;
    use crate::dto::{CredentialInput, CredentialPatch};
    use crate::http::fake::{plain, FakeHttp};
    use crate::http::{HttpRequest, HttpResponse};
    use crate::policy::test_trust::PolicySigner;
    use crate::transport::{
        generate_keypair, request_aad, response_aad, server_open_request, server_seal_response,
        NONCE_HEADER, SEALED_V1, TRANSPORT_HEADER,
    };
    use crate::vault::OrgCollection;
    use crate::vault::{save_faults, SaveStep, SavedFile};

    const SERVER: &str = "https://shesh.example.test";

    fn random_id() -> String {
        Uuid::new_v4().to_string()
    }

    fn secret() -> String {
        data_encoding::BASE32_NOPAD.encode(&rand::random::<[u8; 10]>())
    }

    fn path_of(req: &HttpRequest) -> String {
        req.url.strip_prefix(SERVER).unwrap().to_string()
    }

    fn line(req: &HttpRequest) -> String {
        format!("{} {}", req.method, path_of(req))
    }

    #[derive(Clone)]
    struct Wire {
        kind: ClientKind,
        server_private: String,
        device_public: String,
        install_id: String,
    }

    impl Wire {
        fn sealed(&self, req: &HttpRequest, status: u16, body: &Value) -> HttpResponse {
            let nonce = req.header(NONCE_HEADER).unwrap();
            let aad = response_aad(
                self.kind,
                &req.method,
                &path_of(req),
                status,
                &self.install_id,
                nonce,
            );
            let envelope = server_seal_response(
                self.kind,
                &self.device_public,
                "application/json",
                &serde_json::to_vec(body).unwrap(),
                &aad,
            )
            .unwrap();
            HttpResponse {
                status,
                headers: vec![HttpHeader::new(TRANSPORT_HEADER, SEALED_V1)],
                body: serde_json::to_vec(&envelope).unwrap(),
            }
        }

        fn opened(&self, req: &HttpRequest) -> Value {
            let nonce = req.header(NONCE_HEADER).unwrap();
            let aad = request_aad(
                self.kind,
                &req.method,
                &path_of(req),
                &self.install_id,
                nonce,
            );
            let envelope: Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
            let (_media, plain) =
                server_open_request(self.kind, &self.server_private, &envelope, &aad).unwrap();
            serde_json::from_slice(&plain).unwrap()
        }
    }

    struct Linked {
        dir: tempfile::TempDir,
        core: Arc<Core>,
        wire: Wire,
        token: String,
        password: String,
        user_id: String,
    }

    fn linked(kind: ClientKind) -> Linked {
        let dir = tempfile::tempdir().unwrap();
        let core = Arc::new(Core::new(host_in(dir.path(), kind)));
        let password = random_id();
        core.vault_create(password.clone()).unwrap();
        let server_keys = generate_keypair();
        let device = generate_keypair();
        let token = random_id();
        let user_id = random_id();
        let device_public = device.public_key.clone();
        let server_public = server_keys.public_key.clone();
        let stored_token = token.clone();
        core.edit(|v| {
            v.set_link(
                SERVER.to_string(),
                stored_token,
                Some("user@example.com".into()),
                None,
            );
            v.set_linked_user_id(Some(user_id.clone()));
            v.set_transport_device_keys(device.private_key, device.public_key);
            v.set_transport_server_public_key(server_public);
            Ok(((), true))
        })
        .unwrap();
        let install_id = core.install_state().unwrap().install_id;
        Linked {
            dir,
            core,
            wire: Wire {
                kind,
                server_private: server_keys.private_key,
                device_public,
                install_id,
            },
            token,
            password,
            user_id,
        }
    }

    fn relock(core: &Core, password: &str) {
        core.vault_lock().unwrap();
        core.vault_unlock(password.to_string()).unwrap();
    }

    fn reopened(account: &Linked) -> Core {
        let core = Core::new(host_in(account.dir.path(), account.wire.kind));
        core.vault_unlock(account.password.clone()).unwrap();
        core
    }

    fn held_across_a_lock_until_a_save_succeeds(
        account: &Linked,
        restricted: impl Fn(&Core) -> bool,
    ) {
        assert!(restricted(&account.core));
        save_faults::fail_once_at(SavedFile::Vault, SaveStep::Write);
        relock(&account.core, &account.password);
        assert!(restricted(&account.core));
        assert!(!restricted(&reopened(account)));

        relock(&account.core, &account.password);
        assert!(restricted(&account.core));
        assert!(account
            .core
            .lock_state()
            .unwrap()
            .pending_restrictions
            .is_empty());
        assert!(restricted(&reopened(account)));
    }

    fn with_vault<T>(core: &Core, read: impl FnOnce(&Vault) -> T) -> T {
        read(core.lock_state().unwrap().vault.as_ref().unwrap())
    }

    fn org_member(account: &Linked, shared_id: &str) {
        account
            .core
            .edit(|v| {
                v.add_credential(credential("Shared", Some(shared_id.to_string()), true));
                v.data_mut().org_collections.push(OrgCollection {
                    id: random_id(),
                    name: "Team".into(),
                });
                v.set_client_policy(Some(StoredClientPolicy {
                    payload: None,
                    fail_closed: true,
                }));
                Ok(((), true))
            })
            .unwrap();
    }

    fn holds_shared_codes(core: &Core) -> bool {
        with_vault(core, |v| v.list_credentials().iter().any(|c| c.is_shared))
    }

    fn unlocked(kind: ClientKind) -> (tempfile::TempDir, Arc<Core>) {
        let dir = tempfile::tempdir().unwrap();
        let core = Arc::new(Core::new(host_in(dir.path(), kind)));
        core.vault_create(random_id()).unwrap();
        (dir, core)
    }

    fn unreachable() -> FakeHttp {
        FakeHttp::answering(|_| Err(HttpError::Unreachable))
    }

    fn lock_is_free(core: &Core) {
        assert!(
            core.state.try_lock().is_ok(),
            "the core mutex was held across a network call"
        );
    }

    fn code<T: std::fmt::Debug>(result: Result<T, CoreError>) -> String {
        result.unwrap_err().code().to_string()
    }

    fn access_token(core: &Core) -> String {
        core.state
            .lock()
            .unwrap()
            .vault
            .as_ref()
            .unwrap()
            .access_token()
            .unwrap()
            .to_string()
    }

    fn needs_reauth(core: &Core) -> bool {
        core.link_status().unwrap().needs_reauth
    }

    fn add_local(core: &Core, label: &str) -> String {
        core.credential_add(CredentialInput {
            label: label.to_string(),
            secret_base32: secret(),
            ..CredentialInput::default()
        })
        .unwrap()
    }

    fn server_credential(id: &str, label: &str) -> Value {
        json!({
            "id": id,
            "label": label,
            "secret_base32": secret(),
            "updated_at": now_unix(),
            "revision": 1,
        })
    }

    fn credential(label: &str, server_id: Option<String>, is_shared: bool) -> Credential {
        Credential {
            id: uuid::Uuid::nil(),
            label: label.to_string(),
            account: None,
            secret_base32: secret(),
            algorithm: "SHA1".to_string(),
            digits: 6,
            period: 30,
            folder_ids: Vec::new(),
            logo: None,
            server_id,
            created_at: 0,
            updated_at: 0,
            deleted: false,
            is_shared,
            shared_by: None,
            collection_ids: Vec::new(),
            server_revision: Some(1),
            pending: PendingEdits::default(),
            create_attempt: None,
            rejected: Default::default(),
            position: None,
        }
    }

    fn labels(core: &Core) -> Vec<String> {
        let mut labels: Vec<String> = core
            .list_data()
            .unwrap()
            .credentials
            .into_iter()
            .map(|c| c.label)
            .collect();
        labels.sort();
        labels
    }

    fn pull_body(credentials: Vec<Value>) -> Value {
        json!({
            "credentials": credentials,
            "folders": [],
            "collections": [],
            "withheld_ids": [],
        })
    }

    fn numbered(mut rows: Vec<Value>) -> Vec<Value> {
        for (index, row) in rows.iter_mut().enumerate() {
            row["position"] = json!(index + 1);
        }
        rows
    }

    #[derive(Clone, Default)]
    struct StoredCodes(Arc<Mutex<Vec<Value>>>);

    impl StoredCodes {
        fn store(&self, id: &str, created: Value) {
            let mut row = created;
            row["id"] = json!(id);
            row["updated_at"] = json!(now_unix());
            row["revision"] = json!(1);
            self.0.lock().unwrap().push(row);
        }

        fn pull(&self) -> Value {
            pull_body(numbered(self.0.lock().unwrap().clone()))
        }
    }

    #[test]
    fn typed_link_accepts_https_and_trims_the_trailing_slash() {
        assert_eq!(
            vet_link_origin(Some("https://shesh.net/".into())).unwrap(),
            "https://shesh.net"
        );
        assert_eq!(
            vet_link_origin(Some("  https://self.hosted.example:8443  ".into())).unwrap(),
            "https://self.hosted.example:8443"
        );
    }

    #[test]
    fn typed_link_falls_back_to_the_default_when_empty() {
        assert_eq!(vet_link_origin(None).unwrap(), DEFAULT_SERVER_URL);
        assert_eq!(
            vet_link_origin(Some("   ".into())).unwrap(),
            DEFAULT_SERVER_URL
        );
    }

    #[test]
    fn typed_link_refuses_plaintext_origins() {
        for url in [
            "http://shesh.net",
            "http://192.0.2.10:8091",
            "http://localhost.evil.example",
            "ftp://shesh.net",
        ] {
            assert_eq!(
                vet_link_origin(Some(url.into())).unwrap_err(),
                "server_url_insecure",
                "{url} must not be allowed to link"
            );
        }
    }

    #[test]
    fn typed_link_allows_the_developer_loopback_over_http() {
        for url in [
            "http://localhost:8091",
            "http://127.0.0.1:8091",
            "http://[::1]:8091",
        ] {
            assert_eq!(vet_link_origin(Some(url.into())).unwrap(), url);
        }
    }

    #[test]
    fn typed_link_reads_a_bare_host_as_https() {
        assert_eq!(
            vet_link_origin(Some("shesh.net".into())).unwrap(),
            "https://shesh.net"
        );
        assert_eq!(
            vet_link_origin(Some("shesh.net/".into())).unwrap(),
            "https://shesh.net"
        );
    }

    #[test]
    fn typed_link_reports_an_unparseable_address_separately() {
        assert_eq!(
            vet_link_origin(Some("https://".into())).unwrap_err(),
            "server_url_invalid"
        );
    }

    #[test]
    fn typed_link_never_reads_a_loopback_name_from_the_user_part() {
        for url in [
            "http://localhost@evil.example",
            "http://localhost:8091@evil.example",
            "http://evil.example\\@localhost",
            "http://local host",
            "https://host:99999",
            "http://[::1",
        ] {
            assert!(vet_link_origin(Some(url.into())).is_err(), "{url}");
        }
        assert_eq!(
            vet_link_origin(Some("HTTP://LOCALHOST:8091".into())).unwrap(),
            "HTTP://LOCALHOST:8091"
        );
    }

    fn revoke_against(list: Option<Value>) -> (DeviceRevoke, Vec<String>, String) {
        let account = linked(ClientKind::Desktop);
        let wire = account.wire.clone();
        let own_row = random_id();
        let own = wire.install_id.clone();
        let row = own_row.clone();
        let list = list.map(|rows| match rows {
            Value::Array(mut rows) => {
                rows.push(json!({ "id": row, "install_id": own }));
                Value::Array(rows)
            }
            other => other,
        });
        let http = FakeHttp::answering(move |req| match (req.method.as_str(), &list) {
            ("GET", Some(list)) => Ok(wire.sealed(req, 200, list)),
            ("GET", None) => Err(HttpError::Unreachable),
            _ => Ok(plain(200, "")),
        });
        let tp = {
            let mut state = account.core.lock_state().unwrap();
            account.core.transport_snapshot(&mut state).unwrap()
        };
        let client = account.core.api_client(&http, false);
        let revoked = revoke_this_device(&client, SERVER, &account.token, &tp);
        (revoked, http.sent().iter().map(line).collect(), own_row)
    }

    #[test]
    fn deletes_its_own_row_by_the_public_id_the_list_names() {
        let (revoked, requests, own_row) = revoke_against(Some(json!([
            { "id": random_id(), "install_id": random_id() },
        ])));

        assert_eq!(revoked, DeviceRevoke::Removed);
        assert_eq!(
            requests,
            vec![
                "GET /api/users/me/desktop-devices".to_string(),
                format!("DELETE /api/users/me/desktop-devices/{own_row}"),
            ]
        );
    }

    #[test]
    fn leaves_the_other_computers_alone_when_its_own_row_is_gone() {
        let account = linked(ClientKind::Desktop);
        let wire = account.wire.clone();
        let http = FakeHttp::answering(move |req| {
            Ok(wire.sealed(
                req,
                200,
                &json!([{ "id": random_id(), "install_id": random_id() }]),
            ))
        });
        let tp = {
            let mut state = account.core.lock_state().unwrap();
            account.core.transport_snapshot(&mut state).unwrap()
        };

        let revoked = revoke_this_device(
            &account.core.api_client(&http, false),
            SERVER,
            &account.token,
            &tp,
        );

        assert_eq!(revoked, DeviceRevoke::NotRemoved);
        assert_eq!(
            http.sent().iter().map(line).collect::<Vec<_>>(),
            vec!["GET /api/users/me/desktop-devices".to_string()]
        );
    }

    #[test]
    fn reports_the_server_unreachable_when_the_list_never_arrives() {
        let (revoked, requests, _) = revoke_against(None);

        assert_eq!(revoked, DeviceRevoke::ServerUnreachable);
        assert_eq!(
            requests,
            vec!["GET /api/users/me/desktop-devices".to_string()]
        );
    }

    #[test]
    fn leaves_the_other_computers_alone_when_the_list_is_unreadable() {
        let (revoked, requests, _) = revoke_against(Some(json!("not a device list")));

        assert_eq!(revoked, DeviceRevoke::NotRemoved);
        assert_eq!(
            requests,
            vec!["GET /api/users/me/desktop-devices".to_string()]
        );
    }

    #[test]
    fn disconnecting_without_a_server_unlinks_here_and_says_the_server_was_unreachable() {
        let account = linked(ClientKind::Desktop);
        let http = FakeHttp::answering(|_| Err(HttpError::Unreachable));

        let outcome = disconnect_now(&account.core, &http).unwrap();

        assert_eq!(outcome, disconnected(true));
        assert!(!account.core.link_status().unwrap().linked);
    }

    #[test]
    fn disconnecting_with_the_server_answering_says_nothing_about_the_server() {
        for kind in [ClientKind::Desktop, ClientKind::Android] {
            let account = linked(kind);
            let wire = account.wire.clone();
            let own_row = random_id();
            let rows = json!([{ "id": own_row.clone(), "install_id": wire.install_id.clone() }]);
            let core = Arc::clone(&account.core);
            let http = FakeHttp::answering(move |req| {
                lock_is_free(&core);
                let path = path_of(req);
                if path == kind.sync_route() {
                    return Ok(wire.sealed(req, 200, &pull_body(Vec::new())));
                }
                if path == ME_ROUTE {
                    return Ok(wire.sealed(req, 200, &json!({})));
                }
                match req.method.as_str() {
                    "GET" => Ok(wire.sealed(req, 200, &rows)),
                    _ => Ok(plain(200, "")),
                }
            });

            let outcome = disconnect_now(&account.core, &http).unwrap();

            assert_eq!(outcome, disconnected(false));
            assert!(!account.core.link_status().unwrap().linked);
            assert_eq!(
                http.sent().iter().map(line).collect::<Vec<_>>(),
                vec![
                    format!("GET {}", kind.sync_route()),
                    format!("GET {ME_ROUTE}"),
                    format!("GET {}", kind.devices_route()),
                    format!("DELETE {}", kind.device_route(&own_row)),
                ]
            );
        }
    }

    #[test]
    fn disconnecting_without_a_transport_key_unlinks_here_without_asking_the_server() {
        let (_dir, core) = unlocked(ClientKind::Desktop);
        core.edit(|v| {
            v.set_link(SERVER.to_string(), random_id(), None, None);
            Ok(((), true))
        })
        .unwrap();
        let http = FakeHttp::answering(|_| Ok(plain(200, "")));

        let outcome = disconnect_now(&core, &http).unwrap();

        assert_eq!(outcome, disconnected(true));
        assert!(!core.link_status().unwrap().linked);
        assert!(http.sent().is_empty());
    }

    #[test]
    fn a_cancelled_disconnect_keeps_the_link() {
        let account = linked(ClientKind::Desktop);
        let http = FakeHttp::answering(|_| Err(HttpError::Cancelled));

        assert_eq!(code(disconnect_now(&account.core, &http)), "cancelled");
        assert!(account.core.link_status().unwrap().linked);
    }

    #[test]
    fn a_fail_closed_organization_policy_does_not_stop_the_disconnect() {
        let account = linked(ClientKind::Desktop);
        account
            .core
            .edit(|v| {
                v.set_client_policy(Some(StoredClientPolicy {
                    payload: None,
                    fail_closed: true,
                }));
                Ok(((), true))
            })
            .unwrap();
        let mut pull = pull_body(Vec::new());
        pull["org_access"] = json!("active");
        let http = account_server(&account, pull);

        let outcome = disconnect_now(&account.core, &http).unwrap();

        assert_eq!(outcome, disconnected(false));
        assert!(!account.core.link_status().unwrap().linked);
        assert!(revoked(&http));
    }

    #[test]
    fn a_link_without_its_transport_keys_must_be_relinked() {
        let (_dir, core) = unlocked(ClientKind::Desktop);
        core.edit(|v| {
            v.set_link(SERVER.to_string(), random_id(), None, None);
            Ok(((), true))
        })
        .unwrap();

        {
            let mut state = core.lock_state().unwrap();
            assert_eq!(
                core.sealed_transport(&mut state).err().as_deref(),
                Some("reauth_required")
            );
        }
        assert!(needs_reauth(&core));

        let keys = generate_keypair();
        core.edit(|v| {
            v.set_transport_device_keys(keys.private_key, keys.public_key);
            Ok(((), true))
        })
        .unwrap();
        core.lock_state().unwrap().needs_reauth = false;
        {
            let mut state = core.lock_state().unwrap();
            assert_eq!(
                core.sealed_transport(&mut state).err().as_deref(),
                Some("reauth_required")
            );
        }
        assert!(needs_reauth(&core));
    }

    #[test]
    fn a_link_with_both_keys_uses_the_sealed_transport() {
        let account = linked(ClientKind::Desktop);

        let tp = {
            let mut state = account.core.lock_state().unwrap();
            account.core.sealed_transport(&mut state).unwrap()
        };

        assert_eq!(tp.device_id, account.wire.install_id);
        assert!(!needs_reauth(&account.core));
    }

    #[test]
    fn a_whole_link_starts_polls_and_finalizes_through_the_hosts_http() {
        for kind in [ClientKind::Desktop, ClientKind::Android] {
            let (_dir, core) = unlocked(kind);
            let install_id = core.install_state().unwrap().install_id;
            let server_keys = generate_keypair();
            let link_token = random_id();
            let access = random_id();
            let device_public: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

            let answer_core = Arc::clone(&core);
            let answer_token = link_token.clone();
            let answer_access = access.clone();
            let answer_install = install_id.clone();
            let server_public = server_keys.public_key.clone();
            let answer_device = Arc::clone(&device_public);
            let http = FakeHttp::answering(move |req| {
                lock_is_free(&answer_core);
                let body: Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
                let path = path_of(req);
                if path == kind.link_init_route() {
                    let device = &body["device"];
                    assert_eq!(device["install_id"], answer_install.as_str());
                    assert_eq!(device["hostname"], "host.example.test");
                    assert_eq!(device["os_version"], "Test OS 1");
                    assert_eq!(device["arch"], "x86_64");
                    assert_eq!(device["app_version"], "3.4.5");
                    *answer_device.lock().unwrap() =
                        Some(device["transport_public_key"].as_str().unwrap().to_string());
                    return Ok(plain(200, &json!({ "token": answer_token }).to_string()));
                }
                assert_eq!(path, kind.link_check_route());
                assert_eq!(body, json!({ "token": answer_token }));
                let nonce = req.header(NONCE_HEADER).unwrap();
                let aad = response_aad(kind, "POST", &path, 200, &answer_install, nonce);
                let result = json!({
                    "connected": true,
                    "access_token": answer_access,
                    "email": "user@example.com",
                    "language": "he",
                    "user_id": random_id(),
                    "transport_server_public_key": server_public,
                });
                let device = answer_device.lock().unwrap().clone().unwrap();
                let envelope = server_seal_response(
                    kind,
                    &device,
                    "application/json",
                    &serde_json::to_vec(&result).unwrap(),
                    &aad,
                )
                .unwrap();
                Ok(plain(200, &envelope.to_string()))
            });

            let started = core.link_start(&http, Some(format!("{SERVER}/"))).unwrap();
            assert_eq!(started.token, link_token);
            assert_eq!(started.connect_url, kind.approval_url(SERVER, &link_token));

            let polled = core.link_poll(&http).unwrap();
            assert_eq!(
                polled,
                LinkPollDto {
                    connected: true,
                    email: Some("user@example.com".into()),
                    language: Some("he".into()),
                }
            );

            let status = core.link_finalize(&http).unwrap();
            assert!(status.linked && !status.needs_reauth);
            assert_eq!(status.server_url.as_deref(), Some(SERVER));
            assert_eq!(status.email.as_deref(), Some("user@example.com"));
            assert_eq!(access_token(&core), access);
            {
                let state = core.lock_state().unwrap();
                let v = state.vault.as_ref().unwrap();
                assert_eq!(
                    v.transport_public_key(),
                    device_public.lock().unwrap().as_deref()
                );
                assert_eq!(
                    v.transport_server_public_key(),
                    Some(server_keys.public_key.as_str())
                );
            }
            assert_eq!(code(core.link_poll(&http)), "no_pending_link");
            assert_eq!(code(core.link_finalize(&http)), "no_pending_link");

            let sent = http.sent();
            assert_eq!(sent.len(), 2);
            for req in &sent {
                assert_eq!(req.method, "POST");
                assert_eq!(req.header("Content-Type"), Some("application/json"));
                assert_eq!(req.header("X-App-Version"), Some("3.4.5"));
                assert_eq!(req.header("Authorization"), None);
            }
            assert_eq!(sent[0].header(TRANSPORT_HEADER), None);
            assert_eq!(sent[1].header(TRANSPORT_HEADER), Some(SEALED_V1));
            assert!(sent[1].header(NONCE_HEADER).is_some());
        }
    }

    #[test]
    fn a_link_that_cannot_start_says_why() {
        let never = FakeHttp::answering(|_| Ok(plain(200, "{}")));
        let empty = tempfile::tempdir().unwrap();
        let without_vault = Core::new(host_in(empty.path(), ClientKind::Desktop));
        assert_eq!(
            code(without_vault.link_start(&never, Some(SERVER.into()))),
            "locked"
        );
        let (_dir, core) = unlocked(ClientKind::Desktop);
        assert_eq!(
            code(core.link_start(&never, Some("http://shesh.example.test".into()))),
            "server_url_insecure"
        );
        assert!(never.sent().is_empty());

        for (answer, expected) in [
            (Err(HttpError::Cancelled), "cancelled"),
            (Err(HttpError::Unreachable), "network_error"),
            (Ok(plain(500, "{}")), "link_init_failed"),
            (Ok(plain(200, "<html>")), "link_init_failed"),
            (Ok(plain(200, "{}")), "link_init_failed"),
        ] {
            let http = FakeHttp::answering(move |_| answer.clone());
            assert_eq!(code(core.link_start(&http, Some(SERVER.into()))), expected);
        }
        assert_eq!(code(core.link_poll(&never)), "no_pending_link");
    }

    #[test]
    fn a_poll_before_the_approval_is_not_connected_and_cannot_finalize() {
        let (_dir, core) = unlocked(ClientKind::Desktop);
        let link_token = random_id();
        let start = FakeHttp::answering(move |_| {
            Ok(plain(200, &json!({ "token": link_token }).to_string()))
        });
        core.link_start(&start, Some(SERVER.into())).unwrap();

        for answer in [
            Ok(plain(404, "{}")),
            Ok(plain(200, r#"{"connected":false}"#)),
        ] {
            let http = FakeHttp::answering(move |_| answer.clone());
            assert!(!core.link_poll(&http).unwrap().connected);
        }
        let down = FakeHttp::answering(|_| Err(HttpError::Unreachable));
        assert_eq!(code(core.link_poll(&down)), "network_error");
        let stranger = generate_keypair().public_key;
        let forged = FakeHttp::answering(move |req| {
            let nonce = req.header(NONCE_HEADER).unwrap();
            let aad = response_aad(
                ClientKind::Desktop,
                "POST",
                ClientKind::Desktop.link_check_route(),
                200,
                "another-install.example.test",
                nonce,
            );
            let envelope = server_seal_response(
                ClientKind::Desktop,
                &stranger,
                "application/json",
                br#"{"connected":true}"#,
                &aad,
            )
            .unwrap();
            Ok(plain(200, &envelope.to_string()))
        });
        assert_eq!(code(core.link_poll(&forged)), "link_transport_failed");
        assert_eq!(code(core.link_finalize(&forged)), "no_pending_link");
        assert!(!core.link_status().unwrap().linked);
    }

    #[test]
    fn a_whole_sync_pulls_merges_pushes_and_reads_the_account() {
        for kind in [ClientKind::Desktop, ClientKind::Android] {
            let account = linked(kind);
            let local_id = add_local(&account.core, "Local");
            let remote_id = random_id();
            let created_id = random_id();
            let user_id = random_id();
            let folder_id = random_id();
            let wire = account.wire.clone();
            let core = Arc::clone(&account.core);
            let pushed: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
            let pushed_seen = Arc::clone(&pushed);
            let stored = StoredCodes::default();
            stored.store(&remote_id, server_credential(&remote_id, "Remote"));
            let (created, user, folder) = (created_id.clone(), user_id.clone(), folder_id.clone());
            let http = FakeHttp::answering(move |req| {
                lock_is_free(&core);
                let path = path_of(req);
                if path == kind.sync_route() {
                    let mut body = stored.pull();
                    body["folders"] = json!([{ "id": folder, "name": "Work" }]);
                    Ok(wire.sealed(req, 200, &body))
                } else if path == CREDENTIALS_ROUTE {
                    stored.store(&created, wire.opened(req));
                    *pushed_seen.lock().unwrap() = Some(wire.opened(req));
                    Ok(wire.sealed(req, 201, &json!({ "id": created })))
                } else if path == ME_ROUTE {
                    Ok(wire.sealed(
                        req,
                        200,
                        &json!({ "id": user, "language": "he", "plan_max_credentials": 10 }),
                    ))
                } else {
                    panic!("unexpected {}", line(req));
                }
            });

            let report = account.core.sync_now(&http, false).unwrap();

            assert_eq!(report.errors, Vec::<String>::new());
            assert_eq!((report.pulled, report.pushed), (2, 1));
            assert!(!report.skipped && !report.offline);
            assert_eq!(
                http.sent().iter().map(line).collect::<Vec<_>>(),
                vec![
                    format!("GET {}", kind.sync_route()),
                    format!("POST {CREDENTIALS_ROUTE}"),
                    format!("GET {ME_ROUTE}"),
                    format!("GET {}", kind.sync_route()),
                ]
            );
            for req in http.sent() {
                assert_eq!(
                    req.header("Authorization"),
                    Some(format!("Bearer {}", account.token).as_str())
                );
                assert_eq!(req.header(crate::legacy_ids::MAP_HEADER), None);
            }
            let pushed = pushed.lock().unwrap().clone().unwrap();
            assert_eq!(pushed["label"], "Local");
            assert_eq!(labels(&account.core), ["Local", "Remote"]);
            let data = account.core.list_data().unwrap();
            let local = data.credentials.iter().find(|c| c.id == local_id).unwrap();
            assert_eq!(local.server_id.as_deref(), Some(created_id.as_str()));
            assert_eq!(data.folders.len(), 1);
            let status = account.core.link_status().unwrap();
            assert!(status.last_sync_at.is_some());
            assert_eq!(status.language.as_deref(), Some("he"));
            assert_eq!(status.plan_max_credentials, Some(10));
            assert!(!status.needs_reauth && !status.offline);
            let state = account.core.lock_state().unwrap();
            let v = state.vault.as_ref().unwrap();
            assert_eq!(v.linked_user_id(), Some(user_id.as_str()));
            assert!(v.last_server_check().is_some());
        }
    }

    #[test]
    fn an_unlink_answer_in_the_middle_of_a_run_wipes_the_account_data() {
        let account = linked(ClientKind::Desktop);
        add_local(&account.core, "Local");
        let remote_id = random_id();
        let wire = account.wire.clone();
        let http = FakeHttp::answering(move |req| {
            if path_of(req) == ClientKind::Desktop.sync_route() {
                Ok(wire.sealed(
                    req,
                    200,
                    &pull_body(vec![server_credential(&remote_id, "Remote")]),
                ))
            } else {
                Ok(plain(401, r#"{"detail":"desktop_unlinked"}"#))
            }
        });

        assert_eq!(
            code(account.core.sync_now(&http, false)),
            "desktop_unlinked"
        );

        assert_eq!(
            account.core.take_account_unlinked().unwrap(),
            Some(AccountUnlinkedDto {
                credentials_removed: 1,
                folders_removed: 0,
                credentials_kept: 1,
            })
        );
        assert_eq!(account.core.take_account_unlinked().unwrap(), None);
        assert_eq!(labels(&account.core), ["Local"]);
        let status = account.core.link_status().unwrap();
        assert!(!status.linked && !status.needs_reauth);
        assert_eq!(account.core.update_base(), DEFAULT_SERVER_URL);
    }

    #[test]
    fn an_unlink_whose_save_failed_is_applied_and_held_until_a_save_succeeds() {
        let account = linked(ClientKind::Desktop);
        add_local(&account.core, "Local");
        let http = FakeHttp::answering(|_| {
            save_faults::fail_once_at(SavedFile::Vault, SaveStep::Write);
            Ok(plain(401, r#"{"detail":"desktop_unlinked"}"#))
        });

        assert_eq!(code(account.core.sync_now(&http, false)), "io_error");

        assert!(account.core.take_account_unlinked().unwrap().is_some());
        held_across_a_lock_until_a_save_succeeds(&account, |core| {
            !core.link_status().unwrap().linked
        });
        assert_eq!(labels(&account.core), ["Local"]);
    }

    #[test]
    fn a_denial_whose_save_failed_is_applied_and_held_until_a_save_succeeds() {
        for suspension in SUSPENSIONS {
            for server_check in [false, true] {
                let (account, server) = org_linked(true);
                synced(&account, server.granting_checked(&account, server_check));
                let wire = account.wire.clone();
                let http = FakeHttp::answering(move |req| {
                    save_faults::fail_once_at(SavedFile::Vault, SaveStep::Write);
                    Ok(wire.sealed(req, 403, &json!({ "detail": suspension })))
                });

                assert_eq!(code(account.core.sync_now(&http, true)), "io_error");

                held_across_a_lock_until_a_save_succeeds(&account, |core| {
                    with_vault(core, |v| {
                        v.server_denied() && v.org_collections().is_empty()
                    }) && !holds_shared_codes(core)
                        && core.list_data().unwrap().credentials.is_empty()
                });
            }
        }
    }

    #[test]
    fn a_revocation_whose_save_failed_is_applied_and_held_until_a_save_succeeds() {
        let account = linked(ClientKind::Desktop);
        org_member(&account, &random_id());
        let wire = account.wire.clone();
        let http = FakeHttp::answering(move |req| {
            save_faults::fail_once_at(SavedFile::Vault, SaveStep::Write);
            let mut body = pull_body(Vec::new());
            body["org_access"] = json!("revoked");
            Ok(wire.sealed(req, 200, &body))
        });

        assert_eq!(code(account.core.sync_now(&http, false)), "io_error");

        held_across_a_lock_until_a_save_succeeds(&account, |core| {
            !holds_shared_codes(core) && with_vault(core, |v| v.org_collections().is_empty())
        });
        assert!(account.core.link_status().unwrap().linked);
    }

    #[test]
    fn a_later_sync_of_the_same_link_lifts_an_unsaved_denial() {
        let account = linked(ClientKind::Desktop);
        org_member(&account, &random_id());
        let denied = FakeHttp::answering(|_| {
            save_faults::fail_once_at(SavedFile::Vault, SaveStep::Write);
            Ok(plain(403, r#"{"detail":"account_suspended"}"#))
        });
        assert_eq!(code(account.core.sync_now(&denied, false)), "io_error");
        let wire = account.wire.clone();
        let answered = FakeHttp::answering(move |req| {
            if path_of(req) == ME_ROUTE {
                return Ok(wire.sealed(req, 200, &json!({})));
            }
            Ok(wire.sealed(req, 200, &pull_body(Vec::new())))
        });

        assert_eq!(
            account.core.sync_now(&answered, true).unwrap().errors,
            Vec::<String>::new()
        );

        assert!(account
            .core
            .lock_state()
            .unwrap()
            .pending_restrictions
            .is_empty());
        relock(&account.core, &account.password);
        assert!(!with_vault(&account.core, |v| v.server_denied()));
    }

    fn approved_pending_link(access: &str) -> PendingLink {
        let device = generate_keypair();
        PendingLink {
            server_url: SERVER.to_string(),
            token: random_id(),
            started_at: now_unix() as i64,
            install_id: random_id(),
            transport_private_key: device.private_key,
            transport_public_key: device.public_key,
            access_token: Some(access.to_string()),
            email: Some("user@example.com".into()),
            language: None,
            transport_server_public_key: Some(generate_keypair().public_key),
            expected_user_id: None,
            user_id: None,
        }
    }

    fn seed_pending_link(core: &Core, pending: PendingLink) {
        core.edit(|v| {
            v.set_pending_link(Some(pending));
            Ok(((), true))
        })
        .unwrap();
    }

    fn disconnect_now(core: &Core, http: &dyn Http) -> Result<DisconnectOutcome, CoreError> {
        let preview = core.disconnect_preview()?;
        core.disconnect(http, preview)
    }

    fn disconnected(server_unreachable: bool) -> DisconnectOutcome {
        DisconnectOutcome::Disconnected { server_unreachable }
    }

    fn unlink_here(core: &Core) {
        let mut state = core.lock_state().unwrap();
        let mut next = state.vault.as_ref().unwrap().clone();
        Restriction::Unlinked.apply(&mut next, now_unix() as i64);
        commit_restricted(&mut state, Restriction::Unlinked, next).unwrap();
    }

    fn link_again(core: &Core) {
        seed_pending_link(core, approved_pending_link(&random_id()));
        core.link_finalize(&unreachable()).unwrap();
    }

    fn deny_from_another_operation(core: &Core) {
        let other = FakeHttp::answering(|_| Err(HttpError::Unreachable));
        let op = Operation::new(core, &other, &core.lock_state().unwrap());
        core.apply_account_denied(&op).unwrap();
    }

    #[test]
    fn a_lock_during_a_pull_applies_nothing_from_its_answer() {
        for unlock_again in [false, true] {
            let account = linked(ClientKind::Desktop);
            add_local(&account.core, "Local");
            let remote = random_id();
            let wire = account.wire.clone();
            let core = Arc::clone(&account.core);
            let password = account.password.clone();
            let http = FakeHttp::answering(move |req| {
                core.vault_lock().unwrap();
                if unlock_again {
                    core.vault_unlock(password.clone()).unwrap();
                }
                Ok(wire.sealed(
                    req,
                    200,
                    &pull_body(vec![server_credential(&remote, "Remote")]),
                ))
            });

            let report = account.core.sync_now(&http, false);

            if !unlock_again {
                account.core.vault_unlock(account.password.clone()).unwrap();
            }
            assert_eq!(labels(&account.core), ["Local"]);
            assert_eq!(
                http.sent().iter().map(line).collect::<Vec<_>>(),
                vec!["GET /api/v1/desktop/sync".to_string()]
            );
            assert!(report.unwrap().skipped);
            let status = account.core.link_status().unwrap();
            assert_eq!(status.last_sync_at, None);
            assert!(!status.offline);
            let wire = account.wire.clone();
            let quiet = FakeHttp::answering(move |req| {
                if path_of(req) == CREDENTIALS_ROUTE {
                    return Ok(wire.sealed(req, 201, &json!({ "id": random_id() })));
                }
                Ok(wire.sealed(req, 200, &pull_body(Vec::new())))
            });
            assert!(!account.core.sync_now(&quiet, false).unwrap().skipped);
        }
    }

    #[test]
    fn a_lock_during_a_push_stops_the_run_and_its_confirmed_create_is_not_sent_again() {
        for echoes in ECHOES {
            let account = linked(ClientKind::Desktop);
            let first = add_local(&account.core, "First");
            let second = add_local(&account.core, "Second");
            let server = CodeServer::new(&account, echoes);
            let (inner, core, password) = (
                server.clone(),
                Arc::clone(&account.core),
                account.password.clone(),
            );
            let http = FakeHttp::answering(move |req| {
                let answer = inner.answer(req);
                if path_of(req) == CREDENTIALS_ROUTE {
                    relock(&core, &password);
                }
                answer
            });

            let report = account.core.sync_now(&http, false);

            assert_eq!(
                sent_lines(&http),
                vec![
                    "GET /api/v1/desktop/sync".to_string(),
                    format!("POST {CREDENTIALS_ROUTE}"),
                ]
            );
            assert!(report.unwrap().skipped);
            let confirmed = server.rows()[0].clone();
            let first_reference = confirmed["client_reference"].as_str().unwrap().to_string();
            let unsettled = stored(&account.core, &first).unwrap();
            assert_eq!(unsettled.server_id, None);
            assert_eq!(unsettled.client_reference(), Some(first_reference.as_str()));
            let second_reference = stored(&account.core, &second)
                .unwrap()
                .client_reference()
                .unwrap()
                .to_string();

            let next = server.http();
            let report = account.core.sync_now(&next, true).unwrap();

            assert_eq!(report.errors, Vec::<String>::new());
            if echoes {
                assert_eq!(server.references_sent(&next), vec![second_reference]);
                assert_eq!(server.rows().len(), 2);
                assert_eq!(
                    stored(&account.core, &first).unwrap().server_id.as_deref(),
                    confirmed["id"].as_str()
                );
                assert_eq!(labels(&account.core), ["First", "Second"]);
            } else {
                assert_eq!(
                    server.references_sent(&next),
                    vec![first_reference, second_reference]
                );
                assert_eq!(server.rows().len(), 3);
                assert_eq!(labels(&account.core), ["First", "First", "Second"]);
            }
        }
    }

    #[test]
    fn a_stale_unlink_answer_wipes_nothing() {
        let link_starts = |core: &Core| {
            let token = random_id();
            let start = FakeHttp::answering(move |_| {
                Ok(plain(200, &json!({ "token": token }).to_string()))
            });
            core.link_start(&start, Some(SERVER.into())).unwrap();
        };
        let relocks = |core: &Core, password: &str| relock(core, password);
        for interrupt in [0, 1] {
            let account = linked(ClientKind::Desktop);
            let core = Arc::clone(&account.core);
            let password = account.password.clone();
            let http = FakeHttp::answering(move |_| {
                if interrupt == 0 {
                    relocks(&core, &password);
                } else {
                    link_starts(&core);
                }
                Ok(plain(401, r#"{"detail":"desktop_unlinked"}"#))
            });

            let report = account.core.sync_now(&http, false);

            assert!(account.core.link_status().unwrap().linked);
            assert_eq!(account.core.take_account_unlinked().unwrap(), None);
            assert!(report.unwrap().skipped);
        }
    }

    #[test]
    fn a_token_refreshed_across_a_lock_and_unlock_is_kept_for_the_same_link() {
        let account = linked(ClientKind::Desktop);
        let fresh = random_id();
        let wire = account.wire.clone();
        let old = account.token.clone();
        let core = Arc::clone(&account.core);
        let password = account.password.clone();
        let answer_fresh = fresh.clone();
        let http = FakeHttp::answering(move |req| {
            if path_of(req) == ClientKind::Desktop.link_refresh_route() {
                relock(&core, &password);
                return Ok(wire.sealed(req, 200, &json!({ "access_token": answer_fresh })));
            }
            if req.header("Authorization") == Some(format!("Bearer {old}").as_str()) {
                return Ok(plain(401, r#"{"detail":"invalid_token"}"#));
            }
            Ok(wire.sealed(req, 200, &pull_body(Vec::new())))
        });

        assert!(account.core.sync_now(&http, false).unwrap().skipped);

        assert_eq!(access_token(&account.core), fresh);
        relock(&account.core, &account.password);
        assert_eq!(access_token(&account.core), fresh);
    }

    #[test]
    fn a_disconnect_during_a_pending_relink_forgets_the_pending_link() {
        let account = linked(ClientKind::Desktop);
        let token = random_id();
        let start =
            FakeHttp::answering(move |_| Ok(plain(200, &json!({ "token": token }).to_string())));
        account
            .core
            .link_start(&start, Some(SERVER.into()))
            .unwrap();
        assert!(account.core.pending_link().unwrap().is_some());

        let down = FakeHttp::answering(|_| Err(HttpError::Unreachable));
        disconnect_now(&account.core, &down).unwrap();

        assert_eq!(account.core.pending_link().unwrap(), None);
        relock(&account.core, &account.password);
        assert_eq!(account.core.pending_link().unwrap(), None);
    }

    #[test]
    fn a_stale_unlink_after_a_new_link_keeps_it_and_the_offline_backoff() {
        let account = linked(ClientKind::Desktop);
        let offline = FakeHttp::answering(|_| Err(HttpError::Unreachable));
        assert!(account.core.sync_now(&offline, false).unwrap().offline);
        let before = account.core.link_status().unwrap();
        let core = Arc::clone(&account.core);
        let http = FakeHttp::answering(move |_| {
            unlink_here(&core);
            link_again(&core);
            Ok(plain(401, r#"{"detail":"desktop_unlinked"}"#))
        });

        let report = account.core.sync_now(&http, true);

        let after = account.core.link_status().unwrap();
        assert!(after.linked && after.offline);
        assert_eq!(after.next_retry_at, before.next_retry_at);
        assert_eq!(account.core.take_account_unlinked().unwrap(), None);
        assert!(report.unwrap().skipped);
    }

    #[test]
    fn a_revoking_pull_keeps_its_own_run_going() {
        let account = linked(ClientKind::Desktop);
        org_member(&account, &random_id());
        let local = add_local(&account.core, "Local");
        let created = random_id();
        let wire = account.wire.clone();
        let answer_created = created.clone();
        let stored = StoredCodes::default();
        let http = FakeHttp::answering(move |req| {
            let path = path_of(req);
            if path == ClientKind::Desktop.sync_route() {
                let mut body = stored.pull();
                body["org_access"] = json!("revoked");
                return Ok(wire.sealed(req, 200, &body));
            }
            if path == CREDENTIALS_ROUTE {
                stored.store(&answer_created, wire.opened(req));
                return Ok(wire.sealed(req, 201, &json!({ "id": answer_created })));
            }
            Ok(wire.sealed(req, 200, &json!({})))
        });

        let report = account.core.sync_now(&http, false).unwrap();

        assert_eq!(report.errors, Vec::<String>::new());
        assert!(!report.skipped);
        assert_eq!((report.deleted, report.pushed), (1, 1));
        assert!(!holds_shared_codes(&account.core));
        let server_id = with_vault(&account.core, |v| {
            v.list_credentials()
                .iter()
                .find(|c| c.id.to_string() == local)
                .and_then(|c| c.server_id.clone())
        });
        assert_eq!(server_id, Some(created));
        assert!(account.core.link_status().unwrap().last_sync_at.is_some());
    }

    #[test]
    fn a_stale_heartbeat_keeps_the_offline_backoff() {
        let account = linked(ClientKind::Desktop);
        let offline = FakeHttp::answering(|_| Err(HttpError::Unreachable));
        assert!(account.core.sync_now(&offline, false).unwrap().offline);
        let before = account.core.link_status().unwrap();
        account.core.lock_state().unwrap().last_server_contact = 0;
        let wire = account.wire.clone();
        let core = Arc::clone(&account.core);
        let password = account.password.clone();
        let http = FakeHttp::answering(move |req| {
            relock(&core, &password);
            Ok(wire.sealed(req, 200, &json!({})))
        });

        assert!(account.core.heartbeat_tick(&http));

        let after = account.core.link_status().unwrap();
        assert!(after.offline);
        assert_eq!(after.next_retry_at, before.next_retry_at);
    }

    #[test]
    fn a_stale_denial_denies_nothing() {
        let account = linked(ClientKind::Desktop);
        org_member(&account, &random_id());
        let core = Arc::clone(&account.core);
        let password = account.password.clone();
        let http = FakeHttp::answering(move |_| {
            relock(&core, &password);
            Ok(plain(403, r#"{"detail":"account_suspended"}"#))
        });

        let report = account.core.sync_now(&http, false);

        assert!(!with_vault(&account.core, |v| v.server_denied()));
        assert!(holds_shared_codes(&account.core));
        assert!(report.unwrap().skipped);
    }

    #[test]
    fn a_pull_that_started_before_a_denial_cannot_bring_back_what_it_removed() {
        let account = linked(ClientKind::Desktop);
        let shared_id = random_id();
        org_member(&account, &shared_id);
        let wire = account.wire.clone();
        let core = Arc::clone(&account.core);
        let http = FakeHttp::answering(move |req| {
            deny_from_another_operation(&core);
            let mut shared = server_credential(&shared_id, "Shared");
            shared["is_shared"] = json!(true);
            let mut body = pull_body(vec![shared]);
            body["org_access"] = json!("active");
            Ok(wire.sealed(req, 200, &body))
        });

        let report = account.core.sync_now(&http, false);

        assert!(with_vault(&account.core, |v| v.server_denied()));
        assert!(!holds_shared_codes(&account.core));
        assert_eq!(http.sent().len(), 1);
        assert!(report.unwrap().skipped);
    }

    #[test]
    fn account_and_link_calls_that_went_stale_are_skipped() {
        let account = linked(ClientKind::Desktop);
        let wire = account.wire.clone();
        let core = Arc::clone(&account.core);
        let password = account.password.clone();
        let http = FakeHttp::answering(move |req| {
            relock(&core, &password);
            if path_of(req) == ClientKind::Desktop.devices_route() {
                return Ok(wire.sealed(req, 200, &json!([])));
            }
            Ok(wire.sealed(req, 200, &json!({ "plan_max_credentials": 3 })))
        });

        let info = account.core.account_info(&http);
        assert_eq!(
            account.core.link_status().unwrap().plan_max_credentials,
            None
        );
        assert_eq!(code(info), "operation_skipped");
        assert_eq!(code(account.core.phones_list(&http)), "operation_skipped");
        let disconnect = disconnect_now(&account.core, &http);
        assert!(account.core.link_status().unwrap().linked);
        assert_eq!(code(disconnect), "operation_skipped");
    }

    #[test]
    fn an_unlink_saved_before_the_directory_sync_failed_is_applied_with_its_error() {
        let account = linked(ClientKind::Desktop);
        assert_eq!(account.core.update_base(), SERVER);
        let http = FakeHttp::answering(|_| {
            save_faults::fail_once_at(SavedFile::Vault, SaveStep::SyncDir);
            Ok(plain(401, r#"{"detail":"desktop_unlinked"}"#))
        });

        assert_eq!(code(account.core.sync_now(&http, false)), "io_error");

        assert!(account.core.take_account_unlinked().unwrap().is_some());
        assert!(!account.core.link_status().unwrap().linked);
        assert_eq!(account.core.update_base(), DEFAULT_SERVER_URL);
    }

    #[test]
    fn a_refreshed_token_whose_save_failed_is_still_used_by_the_next_call() {
        let account = linked(ClientKind::Desktop);
        let fresh = random_id();
        let wire = account.wire.clone();
        let old = account.token.clone();
        let answer_fresh = fresh.clone();
        let http = FakeHttp::answering(move |req| {
            let path = path_of(req);
            let bearer = req.header("Authorization").unwrap().to_string();
            if path == ClientKind::Desktop.link_refresh_route() {
                save_faults::fail_once_at(SavedFile::Vault, SaveStep::Write);
                return Ok(wire.sealed(req, 200, &json!({ "access_token": answer_fresh })));
            }
            if bearer == format!("Bearer {old}") {
                return Ok(plain(401, r#"{"detail":"invalid_token"}"#));
            }
            assert_eq!(bearer, format!("Bearer {answer_fresh}"));
            Ok(wire.sealed(req, 200, &json!({})))
        });

        account.core.account_info(&http).unwrap();
        account.core.account_info(&http).unwrap();

        assert_eq!(
            http.sent().iter().map(line).collect::<Vec<_>>(),
            vec![
                format!("GET {ME_ROUTE}"),
                "POST /api/auth/desktop/refresh".to_string(),
                format!("GET {ME_ROUTE}"),
                format!("GET {ME_ROUTE}"),
            ]
        );
        assert_eq!(access_token(&account.core), fresh);
        assert!(!needs_reauth(&account.core));
    }

    #[test]
    fn a_finalize_saved_before_the_directory_sync_failed_ends_the_pending_link() {
        let (_dir, core) = unlocked(ClientKind::Desktop);
        let access = random_id();
        seed_pending_link(&core, approved_pending_link(&access));
        core.lock_state().unwrap().needs_reauth = true;

        save_faults::fail_once_at(SavedFile::Vault, SaveStep::SyncDir);
        assert_eq!(code(core.link_finalize(&unreachable())), "io_error");

        let status = core.link_status().unwrap();
        assert!(status.linked && !status.needs_reauth);
        assert_eq!(access_token(&core), access);
        assert_eq!(code(core.link_finalize(&unreachable())), "no_pending_link");
    }

    #[test]
    fn a_disconnect_saved_before_the_directory_sync_failed_forgets_the_server() {
        let account = linked(ClientKind::Desktop);
        account.core.lock_state().unwrap().needs_reauth = true;
        assert_eq!(account.core.update_base(), SERVER);
        let http = FakeHttp::answering(|_| Err(HttpError::Unreachable));

        save_faults::fail_once_at(SavedFile::Vault, SaveStep::SyncDir);
        assert_eq!(code(disconnect_now(&account.core, &http)), "io_error");

        let status = account.core.link_status().unwrap();
        assert!(!status.linked && !status.needs_reauth);
        assert_eq!(account.core.update_base(), DEFAULT_SERVER_URL);
    }

    #[test]
    fn a_disconnect_whose_save_failed_is_applied_and_held_until_a_save_succeeds() {
        let account = linked(ClientKind::Desktop);
        add_local(&account.core, "Local");
        account
            .core
            .edit(|v| {
                v.add_credential(credential("Synced", Some(random_id()), false));
                Ok(((), true))
            })
            .unwrap();
        let http = FakeHttp::answering(|req| {
            if path_of(req) == ClientKind::Desktop.sync_route() {
                save_faults::fail_once_at(SavedFile::Vault, SaveStep::Write);
            }
            Err(HttpError::Unreachable)
        });

        assert_eq!(code(disconnect_now(&account.core, &http)), "io_error");

        assert_eq!(labels(&account.core), ["Local"]);
        assert_eq!(account.core.update_base(), DEFAULT_SERVER_URL);
        held_across_a_lock_until_a_save_succeeds(&account, |core| {
            !core.link_status().unwrap().linked && labels(core) == ["Local"]
        });
    }

    #[test]
    fn a_cancelled_run_after_a_failure_keeps_the_offline_backoff() {
        let account = linked(ClientKind::Desktop);
        let offline = FakeHttp::answering(|_| Err(HttpError::Unreachable));
        assert!(account.core.sync_now(&offline, false).unwrap().offline);
        let before = account.core.link_status().unwrap();
        assert!(before.offline);

        let cancelled = FakeHttp::answering(|_| Err(HttpError::Cancelled));
        assert_eq!(code(account.core.sync_now(&cancelled, true)), "cancelled");

        let after = account.core.link_status().unwrap();
        assert!(after.offline);
        assert_eq!(after.next_retry_at, before.next_retry_at);
        assert!(account.core.sync_now(&offline, false).unwrap().skipped);
    }

    #[test]
    fn an_android_link_is_unlinked_only_by_the_android_code() {
        let account = linked(ClientKind::Android);
        let desktop_code =
            FakeHttp::answering(|_| Ok(plain(401, r#"{"detail":"desktop_unlinked"}"#)));
        let report = account.core.sync_now(&desktop_code, true).unwrap();
        assert_eq!(report.errors, ["reauth_required"]);
        assert!(account.core.link_status().unwrap().linked);

        let android_code =
            FakeHttp::answering(|_| Ok(plain(401, r#"{"detail":"android_unlinked"}"#)));
        assert_eq!(
            code(account.core.sync_now(&android_code, true)),
            "android_unlinked"
        );
        assert!(!account.core.link_status().unwrap().linked);
    }

    #[test]
    fn an_expired_token_is_refreshed_and_the_pull_retried_with_the_new_one() {
        let account = linked(ClientKind::Desktop);
        let fresh = random_id();
        let new_server_key = generate_keypair().public_key;
        let wire = account.wire.clone();
        let old = account.token.clone();
        let (answer_fresh, answer_key) = (fresh.clone(), new_server_key.clone());
        let http = FakeHttp::answering(move |req| {
            let path = path_of(req);
            let bearer = req.header("Authorization").unwrap().to_string();
            if path == ClientKind::Desktop.link_refresh_route() {
                assert_eq!(bearer, format!("Bearer {old}"));
                assert_eq!(req.body, Some(Vec::new()));
                return Ok(wire.sealed(
                    req,
                    200,
                    &json!({ "access_token": answer_fresh, "transport_server_public_key": answer_key }),
                ));
            }
            if bearer == format!("Bearer {old}") {
                return Ok(plain(401, r#"{"detail":"invalid_token"}"#));
            }
            if path == ME_ROUTE {
                return Ok(wire.sealed(req, 200, &json!({})));
            }
            Ok(wire.sealed(req, 200, &pull_body(Vec::new())))
        });

        let report = account.core.sync_now(&http, false).unwrap();

        assert_eq!(report.errors, Vec::<String>::new());
        assert_eq!(
            http.sent().iter().map(line).collect::<Vec<_>>(),
            vec![
                "GET /api/v1/desktop/sync".to_string(),
                "POST /api/auth/desktop/refresh".to_string(),
                "GET /api/v1/desktop/sync".to_string(),
                format!("GET {ME_ROUTE}"),
            ]
        );
        assert_eq!(access_token(&account.core), fresh);
        let state = account.core.lock_state().unwrap();
        assert_eq!(
            state.vault.as_ref().unwrap().transport_server_public_key(),
            Some(new_server_key.as_str())
        );
    }

    #[test]
    fn a_vault_with_number_ids_asks_for_the_map_on_every_request_of_the_run() {
        let account = linked(ClientKind::Desktop);
        let public_id = random_id();
        account
            .core
            .edit(|v| {
                v.add_credential(credential("Old", Some("42".into()), false));
                Ok(((), true))
            })
            .unwrap();
        let wire = account.wire.clone();
        let old = account.token.clone();
        let fresh = random_id();
        let answer_public = public_id.clone();
        let http = FakeHttp::answering(move |req| {
            let path = path_of(req);
            if path == ClientKind::Desktop.link_refresh_route() {
                return Ok(wire.sealed(req, 200, &json!({ "access_token": fresh })));
            }
            if req.header("Authorization") == Some(format!("Bearer {old}").as_str()) {
                return Ok(plain(401, "{}"));
            }
            if path == ME_ROUTE {
                return Ok(wire.sealed(req, 200, &json!({})));
            }
            let mut body = pull_body(vec![server_credential(&answer_public, "Old")]);
            body["legacy_id_map"] = json!({ "codes": { "42": answer_public }, "folders": {} });
            Ok(wire.sealed(req, 200, &body))
        });

        let report = account.core.sync_now(&http, false).unwrap();

        assert_eq!(report.errors, Vec::<String>::new());
        let sent = http.sent();
        assert_eq!(sent.len(), 4);
        for req in &sent {
            assert_eq!(
                req.header(crate::legacy_ids::MAP_HEADER),
                Some("1"),
                "{}",
                line(req)
            );
        }
        let data = account.core.list_data().unwrap();
        assert_eq!(data.credentials.len(), 1);
        assert_eq!(
            data.credentials[0].server_id.as_deref(),
            Some(public_id.as_str())
        );
    }

    #[test]
    fn a_vault_with_number_ids_and_no_map_in_the_answer_changes_nothing() {
        let account = linked(ClientKind::Desktop);
        account
            .core
            .edit(|v| {
                v.add_credential(credential("Old", Some("42".into()), false));
                Ok(((), true))
            })
            .unwrap();
        let wire = account.wire.clone();
        let http =
            FakeHttp::answering(move |req| Ok(wire.sealed(req, 200, &pull_body(Vec::new()))));

        let report = account.core.sync_now(&http, false).unwrap();

        assert_eq!(report.errors, ["sync_pull_failed"]);
        assert_eq!(http.sent().len(), 1);
        assert_eq!(
            account.core.list_data().unwrap().credentials[0]
                .server_id
                .as_deref(),
            Some("42")
        );
    }

    #[test]
    fn a_cancelled_run_stops_its_requests_and_keeps_what_the_server_confirmed() {
        let account = linked(ClientKind::Desktop);
        let first = add_local(&account.core, "First");
        let second = add_local(&account.core, "Second");
        let created = random_id();
        let wire = account.wire.clone();
        let answer_created = created.clone();
        let stored = StoredCodes::default();
        let creates = Arc::new(Mutex::new(0u32));
        let http = FakeHttp::answering(move |req| {
            let path = path_of(req);
            if path == ClientKind::Desktop.sync_route() {
                return Ok(wire.sealed(req, 200, &stored.pull()));
            }
            if path == ME_ROUTE {
                return Ok(wire.sealed(req, 200, &json!({})));
            }
            let mut count = creates.lock().unwrap();
            *count += 1;
            match *count {
                2 => Err(HttpError::Cancelled),
                count => {
                    let id = if count == 1 {
                        answer_created.clone()
                    } else {
                        random_id()
                    };
                    stored.store(&id, wire.opened(req));
                    Ok(wire.sealed(req, 201, &json!({ "id": id })))
                }
            }
        });

        assert_eq!(code(account.core.sync_now(&http, false)), "cancelled");

        assert_eq!(
            http.sent().iter().map(line).collect::<Vec<_>>(),
            vec![
                "GET /api/v1/desktop/sync".to_string(),
                format!("POST {CREDENTIALS_ROUTE}"),
                format!("POST {CREDENTIALS_ROUTE}"),
            ]
        );
        let server_id = |id: &str| {
            account
                .core
                .list_data()
                .unwrap()
                .credentials
                .into_iter()
                .find(|c| c.id == id)
                .unwrap()
                .server_id
        };
        assert_eq!(server_id(&first), Some(created));
        assert_eq!(server_id(&second), None);
        let status = account.core.link_status().unwrap();
        assert!(status.linked && !status.needs_reauth && !status.offline);

        let report = account.core.sync_now(&http, false).unwrap();
        assert_eq!(report.errors, Vec::<String>::new());
        assert_eq!(report.pushed, 1);
        assert!(server_id(&second).is_some());
        assert_eq!(http.sent().len(), 7);
    }

    #[test]
    fn a_run_cancelled_before_the_merge_changes_nothing() {
        let account = linked(ClientKind::Desktop);
        add_local(&account.core, "Local");
        let http = FakeHttp::answering(|_| Err(HttpError::Cancelled));

        assert_eq!(code(account.core.sync_now(&http, false)), "cancelled");
        assert_eq!(http.sent().len(), 1);
        let status = account.core.link_status().unwrap();
        assert!(status.linked && !status.needs_reauth && !status.offline);
        assert_eq!(status.last_sync_at, None);
        assert_eq!(
            account.core.list_data().unwrap().credentials[0].server_id,
            None
        );
    }

    #[test]
    fn a_cancelled_refresh_does_not_ask_for_a_new_link() {
        let account = linked(ClientKind::Desktop);
        let http = FakeHttp::answering(|req| {
            if req.method == "POST" {
                Err(HttpError::Cancelled)
            } else {
                Ok(plain(401, "{}"))
            }
        });

        assert_eq!(code(account.core.sync_now(&http, false)), "cancelled");
        assert!(!needs_reauth(&account.core));
        assert_eq!(code(account.core.account_info(&http)), "cancelled");
        assert!(!needs_reauth(&account.core));
    }

    #[test]
    fn an_unreachable_server_in_the_middle_of_a_run_is_reported_offline_and_backs_off() {
        let account = linked(ClientKind::Desktop);
        add_local(&account.core, "Local");
        let wire = account.wire.clone();
        let http = FakeHttp::answering(move |req| {
            let path = path_of(req);
            if path == ClientKind::Desktop.sync_route() {
                Ok(wire.sealed(req, 200, &pull_body(Vec::new())))
            } else if path == ME_ROUTE {
                Ok(wire.sealed(req, 200, &json!({})))
            } else {
                Err(HttpError::Unreachable)
            }
        });

        let report = account.core.sync_now(&http, false).unwrap();

        assert!(report.offline);
        assert_eq!(report.errors, ["cred_push_failed"]);
        assert_eq!(http.sent().len(), 3);
        let status = account.core.link_status().unwrap();
        assert!(status.offline);
        assert!(status.next_retry_at > now_unix());
        assert!(status.last_sync_at.is_some());

        assert!(account.core.sync_now(&http, false).unwrap().skipped);
        assert_eq!(http.sent().len(), 3);
        assert!(!account.core.sync_now(&http, true).unwrap().skipped);
        assert_eq!(http.sent().len(), 6);
    }

    #[test]
    fn answers_that_stop_a_run_before_the_merge_say_why() {
        for (answer, expected, reauth) in [
            (
                plain(409, r#"{"detail":"desktop_transport_key_required"}"#),
                "reauth_required",
                true,
            ),
            (plain(426, "{}"), UPDATE_REQUIRED_ERR, false),
            (plain(500, "{}"), "sync_pull_failed", false),
            (plain(200, r#"{"credentials":[]}"#), TRANSPORT_ERR, false),
        ] {
            let account = linked(ClientKind::Desktop);
            let http = FakeHttp::answering(move |_| Ok(answer.clone()));

            let report = account.core.sync_now(&http, false).unwrap();

            assert_eq!(report.errors, [expected]);
            assert_eq!(needs_reauth(&account.core), reauth);
            assert_eq!(
                account.core.policy_status().unwrap().update_required,
                expected == UPDATE_REQUIRED_ERR
            );
        }
    }

    #[test]
    fn a_refused_refresh_asks_for_a_new_link_and_an_unreachable_one_is_offline() {
        let account = linked(ClientKind::Desktop);
        let refused = FakeHttp::answering(|_| Ok(plain(401, "{}")));
        let report = account.core.sync_now(&refused, false).unwrap();
        assert_eq!(report.errors, ["reauth_required"]);
        assert!(needs_reauth(&account.core));

        let account = linked(ClientKind::Desktop);
        let down = FakeHttp::answering(|req| {
            if req.method == "POST" {
                Err(HttpError::Unreachable)
            } else {
                Ok(plain(401, "{}"))
            }
        });
        let report = account.core.sync_now(&down, false).unwrap();
        assert_eq!(report.errors, ["sync_pull_failed"]);
        assert!(report.offline);
        assert!(!needs_reauth(&account.core));
    }

    #[test]
    fn a_run_needs_an_unlocked_linked_vault() {
        let dir = tempfile::tempdir().unwrap();
        let core = Core::new(host_in(dir.path(), ClientKind::Desktop));
        let http = FakeHttp::answering(|_| Ok(plain(200, "{}")));
        assert_eq!(code(core.sync_now(&http, false)), "locked");
        core.vault_create(random_id()).unwrap();
        assert_eq!(code(core.sync_now(&http, false)), "not_linked");
        assert_eq!(code(core.account_info(&http)), "not_linked");
        assert!(!core.heartbeat_tick(&http));
        assert!(http.sent().is_empty());
    }

    #[test]
    fn account_info_returns_the_answer_text_and_keeps_the_plan_limit() {
        let account = linked(ClientKind::Desktop);
        let wire = account.wire.clone();
        let core = Arc::clone(&account.core);
        let http = FakeHttp::answering(move |req| {
            lock_is_free(&core);
            assert_eq!(path_of(req), ME_ROUTE);
            assert_eq!(req.header(crate::legacy_ids::MAP_HEADER), None);
            Ok(wire.sealed(
                req,
                200,
                &json!({ "email": "user@example.com", "plan_max_credentials": 7 }),
            ))
        });

        let text = account.core.account_info(&http).unwrap();

        let me: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            me,
            json!({ "email": "user@example.com", "plan_max_credentials": 7 })
        );
        assert_eq!(
            account.core.link_status().unwrap().plan_max_credentials,
            Some(7)
        );
    }

    #[test]
    fn an_account_call_with_an_expired_token_is_refreshed_and_retried() {
        let account = linked(ClientKind::Desktop);
        let wire = account.wire.clone();
        let old = account.token.clone();
        let fresh = random_id();
        let answer_fresh = fresh.clone();
        let http = FakeHttp::answering(move |req| {
            if path_of(req) == ClientKind::Desktop.link_refresh_route() {
                return Ok(wire.sealed(req, 200, &json!({ "access_token": answer_fresh })));
            }
            if req.header("Authorization") == Some(format!("Bearer {old}").as_str()) {
                return Ok(plain(401, "{}"));
            }
            Ok(wire.sealed(req, 200, &json!([{ "id": "phone-1" }])))
        });

        let text = account.core.phones_list(&http).unwrap();

        assert_eq!(
            serde_json::from_str::<Value>(&text).unwrap(),
            json!([{ "id": "phone-1" }])
        );
        assert_eq!(access_token(&account.core), fresh);
        assert_eq!(http.sent().len(), 3);
    }

    #[test]
    fn account_calls_report_relink_offline_unlinked_and_server_codes() {
        let account = linked(ClientKind::Desktop);
        let relink = FakeHttp::answering(|_| {
            Ok(plain(409, r#"{"detail":"desktop_transport_key_required"}"#))
        });
        assert_eq!(code(account.core.account_info(&relink)), "reauth_required");
        assert!(needs_reauth(&account.core));

        let down = FakeHttp::answering(|_| Err(HttpError::Unreachable));
        assert_eq!(code(account.core.phones_list(&down)), "network_error");
        assert!(account.core.link_status().unwrap().offline);

        let detail = FakeHttp::answering(|_| Ok(plain(400, r#"{"detail":"phone_not_found"}"#)));
        assert_eq!(code(account.core.phones_list(&detail)), "phone_not_found");
        assert!(!account.core.link_status().unwrap().offline);

        let refused = FakeHttp::answering(|_| Ok(plain(401, "{}")));
        account.core.lock_state().unwrap().needs_reauth = false;
        assert_eq!(code(account.core.phones_list(&refused)), "reauth_required");
        assert!(needs_reauth(&account.core));

        let unlinked = FakeHttp::answering(|_| Ok(plain(401, r#"{"detail":"desktop_unlinked"}"#)));
        assert_eq!(
            code(account.core.phones_list(&unlinked)),
            "desktop_unlinked"
        );
        assert!(account.core.take_account_unlinked().unwrap().is_some());
        assert_eq!(code(account.core.phones_list(&unlinked)), "not_linked");
    }

    #[test]
    fn phone_calls_send_their_fields_sealed_to_the_phone_route() {
        let account = linked(ClientKind::Desktop);
        let wire = account.wire.clone();
        let phone = random_id();
        let pin = format!("{:06}", rand::random::<u32>() % 1_000_000);
        let password = random_id();
        let opened: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&opened);
        let http = FakeHttp::answering(move |req| {
            seen.lock().unwrap().push((line(req), wire.opened(req)));
            Ok(wire.sealed(req, 200, &json!({ "ok": true })))
        });

        assert_eq!(
            code(account.core.phone_update_pin(
                &http,
                "phone-1".into(),
                pin.clone(),
                password.clone()
            )),
            "not_found"
        );
        assert!(http.sent().is_empty());

        let text = account
            .core
            .phone_update_pin(&http, phone.clone(), pin.clone(), password.clone())
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&text).unwrap(),
            json!({ "ok": true })
        );
        account
            .core
            .phone_reveal_pin(&http, phone.clone(), password.clone())
            .unwrap();
        account
            .core
            .phone_set_credentials(&http, phone.clone(), Some("a,b".into()))
            .unwrap();
        account
            .core
            .phone_set_credentials(&http, phone.clone(), None)
            .unwrap();

        assert_eq!(
            *opened.lock().unwrap(),
            vec![
                (
                    format!("PATCH {PHONES_ROUTE}/{phone}/pin"),
                    json!({ "pin": pin, "password": password })
                ),
                (
                    format!("POST {PHONES_ROUTE}/{phone}/reveal"),
                    json!({ "password": password })
                ),
                (
                    format!("PATCH {PHONES_ROUTE}/{phone}/credential"),
                    json!({ "totp_credential_ids": "a,b" })
                ),
                (
                    format!("PATCH {PHONES_ROUTE}/{phone}/credential"),
                    json!({ "totp_credential_ids": null })
                ),
            ]
        );
        for req in http.sent() {
            let wire_body = String::from_utf8(req.body.unwrap()).unwrap();
            assert!(!wire_body.contains(&password));
        }
    }

    struct PhoneCodes {
        account: Linked,
        own: Vec<String>,
    }

    fn phone_codes(kind: ClientKind) -> PhoneCodes {
        let account = linked(kind);
        let own: Vec<String> = (0..3).map(|_| random_id()).collect();
        synced(
            &account,
            pull_body(own.iter().map(|id| server_credential(id, "Own")).collect()),
        );
        PhoneCodes { account, own }
    }

    impl PhoneCodes {
        fn local(&self, server_id: &str) -> String {
            with_vault(&self.account.core, |v| {
                v.data()
                    .credentials
                    .iter()
                    .find(|c| c.server_id.as_deref() == Some(server_id))
                    .unwrap()
                    .id
                    .to_string()
            })
        }

        fn server(&self, phone: &Value, pull: Value) -> FakeHttp {
            let wire = self.account.wire.clone();
            let phones = json!([{ "id": random_id(), "totp_credential_ids": "" }, phone]);
            FakeHttp::answering(move |req| {
                let path = path_of(req);
                if path == PHONES_ROUTE {
                    return Ok(wire.sealed(req, 200, &phones));
                }
                if path == wire.kind.sync_route() {
                    return Ok(wire.sealed(req, 200, &pull));
                }
                Ok(wire.sealed(req, 200, &json!({ "patched": wire.opened(req) })))
            })
        }

        fn assign(
            &self,
            http: &FakeHttp,
            phone: &Value,
            add: &[&str],
            remove: &[&str],
        ) -> Result<Value, CoreError> {
            let locals = |ids: &[&str]| ids.iter().map(|id| self.local(id)).collect();
            self.account
                .core
                .phone_assign(
                    http,
                    phone["id"].as_str().unwrap().to_string(),
                    locals(add),
                    locals(remove),
                )
                .map(|text| serde_json::from_str(&text).unwrap())
        }
    }

    fn phone(assigned: Option<String>) -> Value {
        json!({ "id": random_id(), "phone_e164": "+15550100", "totp_credential_ids": assigned })
    }

    fn shared_credential(id: &str) -> Value {
        let mut shared = server_credential(id, "Shared");
        shared["is_shared"] = json!(true);
        shared
    }

    fn patched_csv(account: &Linked, http: &FakeHttp) -> Vec<Value> {
        http.sent()
            .iter()
            .filter(|req| req.method == "PATCH")
            .map(|req| account.wire.opened(req)["totp_credential_ids"].clone())
            .collect()
    }

    #[test]
    fn removing_a_code_from_an_all_codes_phone_keeps_every_other_account_code_in_server_order() {
        for kind in [ClientKind::Desktop, ClientKind::Android] {
            let codes = phone_codes(kind);
            let [a, b, c] = [&codes.own[0], &codes.own[1], &codes.own[2]];
            let unseen = random_id();
            let shared = random_id();
            let withheld = random_id();
            let mut pull = pull_body(vec![
                server_credential(&unseen, "Website only"),
                server_credential(a, "Own"),
                shared_credential(&shared),
                server_credential(b, "Own"),
                server_credential(c, "Own"),
            ]);
            pull["withheld_ids"] = json!([withheld]);
            let all = phone(None);
            let http = codes.server(&all, pull);

            let answer = codes.assign(&http, &all, &[], &[b]).unwrap();

            let csv = format!("{unseen},{a},{shared},{c},{withheld}");
            assert_eq!(
                answer,
                json!({ "patched": { "totp_credential_ids": csv.clone() } })
            );
            assert_eq!(
                sent_lines(&http),
                [
                    format!("GET {PHONES_ROUTE}"),
                    format!("GET {}", kind.sync_route()),
                    format!(
                        "PATCH {PHONES_ROUTE}/{}/credential",
                        all["id"].as_str().unwrap()
                    ),
                ]
            );
            assert_eq!(patched_csv(&codes.account, &http), [json!(csv)]);
        }
    }

    #[test]
    fn an_explicit_phone_keeps_unknown_codes_and_its_order_and_appends_the_added_code() {
        let codes = phone_codes(ClientKind::Desktop);
        let [a, b, c] = [&codes.own[0], &codes.own[1], &codes.own[2]];
        let (first, second) = (random_id(), random_id());
        let explicit = phone(Some(format!("{first}, {a},{second},{b}")));
        let http = codes.server(&explicit, json!({}));

        codes.assign(&http, &explicit, &[c], &[a]).unwrap();

        assert_eq!(
            patched_csv(&codes.account, &http),
            [json!(format!("{first},{second},{b},{c}"))]
        );
        assert!(!sent_lines(&http).contains(&format!("GET {}", ClientKind::Desktop.sync_route())));

        let last = phone(Some(a.clone()));
        let http = codes.server(&last, json!({}));
        codes.assign(&http, &last, &[], &[a]).unwrap();
        assert_eq!(patched_csv(&codes.account, &http), [json!("")]);
    }

    #[test]
    fn an_assignment_that_changes_nothing_reads_only_the_phone_list_and_returns_the_phone() {
        let codes = phone_codes(ClientKind::Desktop);
        let [a, b, c] = [&codes.own[0], &codes.own[1], &codes.own[2]];
        let pull = pull_body(
            codes
                .own
                .iter()
                .map(|id| server_credential(id, "Own"))
                .collect(),
        );
        let explicit = phone(Some(format!("{a},{b}")));
        let all = phone(None);

        for (assigned, add, remove) in [
            (&explicit, a, None),
            (&explicit, a, Some(c)),
            (&all, b, None),
            (&all, c, None),
        ] {
            let http = codes.server(assigned, pull.clone());
            let remove: Vec<&str> = remove.map(String::as_str).into_iter().collect();

            let answer = codes.assign(&http, assigned, &[add], &remove).unwrap();

            assert_eq!(&answer, assigned);
            assert_eq!(sent_lines(&http), [format!("GET {PHONES_ROUTE}")]);
        }
    }

    #[test]
    fn an_all_codes_phone_ignores_codes_the_server_no_longer_lists() {
        let codes = phone_codes(ClientKind::Desktop);
        let [a, b, gone] = [&codes.own[0], &codes.own[1], &codes.own[2]];
        let pull = pull_body(vec![
            server_credential(a, "Own"),
            server_credential(b, "Own"),
        ]);
        let all = phone(None);

        let http = codes.server(&all, pull.clone());
        let answer = codes.assign(&http, &all, &[gone], &[gone]).unwrap();
        assert_eq!(answer, all);
        assert!(patched_csv(&codes.account, &http).is_empty());

        let http = codes.server(&all, pull);
        codes.assign(&http, &all, &[gone], &[b]).unwrap();
        assert_eq!(patched_csv(&codes.account, &http), [json!(a.to_string())]);
    }

    #[test]
    fn an_unsynced_or_unknown_code_is_refused_before_any_request() {
        let codes = phone_codes(ClientKind::Desktop);
        let core = &codes.account.core;
        let synced_code = codes.local(&codes.own[0]);
        let unsent = add_local(core, "Unsent");
        let unsettled = add_local(core, "Unsettled");
        let legacy = codes.local(&codes.own[1]);
        let deleted = codes.local(&codes.own[2]);
        core.edit(|v| {
            for c in v.data_mut().credentials.iter_mut() {
                if c.id.to_string() == unsettled {
                    c.mark_create_sent();
                }
                if c.id.to_string() == legacy {
                    c.server_id = Some(rand::random::<u32>().to_string());
                }
            }
            Ok(((), true))
        })
        .unwrap();
        core.credential_delete(deleted.clone()).unwrap();
        assert!(stored(core, &deleted).is_some());
        let http = FakeHttp::answering(|_| Ok(plain(200, "[]")));
        let assign = |add: &str, remove: &str| {
            code(core.phone_assign(
                &http,
                random_id(),
                vec![synced_code.clone(), add.to_string()],
                vec![remove.to_string()],
            ))
        };

        for (local, expected) in [
            (&unsent, CREDENTIAL_NOT_SYNCED_ERR),
            (&unsettled, CREDENTIAL_NOT_SYNCED_ERR),
            (&legacy, CREDENTIAL_NOT_SYNCED_ERR),
            (&deleted, "not_found"),
            (&random_id(), "not_found"),
            (&"not-an-id".to_string(), "not_found"),
        ] {
            assert_eq!(assign(local, &synced_code), expected, "{local}");
            assert_eq!(assign(&synced_code, local), expected, "{local}");
        }
        assert!(matches!(
            stored(core, &unsettled).unwrap().create_state(),
            CreateState::SentUnknown { .. }
        ));
        assert!(http.sent().is_empty());
    }

    #[test]
    fn a_phone_missing_from_the_list_or_an_unreadable_sync_answer_sends_no_patch() {
        let codes = phone_codes(ClientKind::Desktop);
        let a = &codes.own[0];
        let listed = phone(None);
        let http = codes.server(&listed, json!({}));

        assert_eq!(
            code(
                codes
                    .account
                    .core
                    .phone_assign(&http, random_id(), vec![], vec![codes.local(a)])
            ),
            "not_found"
        );
        assert_eq!(sent_lines(&http), [format!("GET {PHONES_ROUTE}")]);

        for unreadable in [
            json!({ "folders": [], "withheld_ids": [] }),
            json!({ "credentials": [{ "label": "No id" }] }),
            json!([]),
        ] {
            let http = codes.server(&listed, unreadable);
            assert_eq!(
                code(codes.assign(&http, &listed, &[], &[a])),
                "request_failed"
            );
            assert!(patched_csv(&codes.account, &http).is_empty());
        }
    }

    #[test]
    fn the_sync_answer_read_for_an_all_codes_phone_leaves_the_vault_as_it_was() {
        let codes = phone_codes(ClientKind::Desktop);
        let a = &codes.own[0];
        let before = with_vault(&codes.account.core, |v| v.data().clone());
        let status = codes.account.core.link_status().unwrap();
        let mut pull = pull_body(vec![
            server_credential(a, "Renamed on the website"),
            server_credential(&random_id(), "Website only"),
        ]);
        pull["org_access"] = json!(sync::ORG_ACCESS_REVOKED);
        let all = phone(None);
        let http = codes.server(&all, pull);

        codes.assign(&http, &all, &[], &[a]).unwrap();

        assert_eq!(patched_csv(&codes.account, &http).len(), 1);
        assert_eq!(
            with_vault(&codes.account.core, |v| v.data().clone()),
            before
        );
        assert_eq!(codes.account.core.link_status().unwrap(), status);
    }

    #[test]
    fn a_relock_or_link_change_during_an_assignment_stops_it_before_the_patch() {
        type LinkChange = fn(&Core, &str, &str);
        let changes: [Option<LinkChange>; 4] = [
            None,
            Some(|core, password, _| relock(core, password)),
            Some(|core, _, _| start_link(core, &random_id())),
            Some(|core, _, user_id| {
                seed_pending_link(
                    core,
                    PendingLink {
                        expected_user_id: Some(user_id.to_string()),
                        user_id: Some(user_id.to_string()),
                        ..approved_pending_link(&random_id())
                    },
                );
                core.link_finalize(&unreachable()).unwrap();
            }),
        ];
        for (index, change) in changes.into_iter().enumerate() {
            let codes = phone_codes(ClientKind::Desktop);
            let a = &codes.own[0];
            let pull = pull_body(
                codes
                    .own
                    .iter()
                    .map(|id| server_credential(id, "Own"))
                    .collect(),
            );
            let all = phone(None);
            let wire = codes.account.wire.clone();
            let core = Arc::clone(&codes.account.core);
            let password = codes.account.password.clone();
            let user_id = codes.account.user_id.clone();
            let phones = json!([all]);
            let http = FakeHttp::answering(move |req| {
                if path_of(req) == PHONES_ROUTE {
                    return Ok(wire.sealed(req, 200, &phones));
                }
                if path_of(req) != wire.kind.sync_route() {
                    return Ok(wire.sealed(req, 200, &json!({})));
                }
                if let Some(change) = change {
                    change(&core, &password, &user_id);
                }
                Ok(wire.sealed(req, 200, &pull))
            });

            let answer = codes.assign(&http, &all, &[], &[a]);

            let patches = patched_csv(&codes.account, &http);
            if change.is_none() {
                assert!(answer.is_ok());
                assert_eq!(patches.len(), 1);
            } else {
                assert_eq!(code(answer), SKIPPED_ERR, "change {index}");
                assert!(patches.is_empty(), "change {index}");
            }
        }
    }

    #[test]
    fn an_assignment_prepared_before_a_link_change_sends_nothing() {
        let codes = phone_codes(ClientKind::Desktop);
        let core = &codes.account.core;
        let all = phone(None);
        let http = codes.server(&all, pull_body(vec![]));
        let mut assignment = core
            .assignment(&http, &[], &[codes.local(&codes.own[0])])
            .unwrap();
        core.lock_state().unwrap().bump_link_epoch();

        let phone_id = parse_id(all["id"].as_str().unwrap()).unwrap();
        assert_eq!(
            code(core.send_assignment(&mut assignment, phone_id)),
            SKIPPED_ERR
        );
        assert!(http.sent().is_empty());
    }

    #[test]
    fn a_token_refreshed_during_an_assignment_is_used_for_the_rest_of_it() {
        let codes = phone_codes(ClientKind::Desktop);
        let [a, b] = [&codes.own[0], &codes.own[1]];
        let wire = codes.account.wire.clone();
        let old = codes.account.token.clone();
        let fresh = random_id();
        let answer_fresh = fresh.clone();
        let all = phone(None);
        let phones = json!([all]);
        let pull = pull_body(vec![
            server_credential(a, "Own"),
            server_credential(b, "Own"),
        ]);
        let http = FakeHttp::answering(move |req| {
            let path = path_of(req);
            if path == ClientKind::Desktop.link_refresh_route() {
                return Ok(wire.sealed(req, 200, &json!({ "access_token": answer_fresh })));
            }
            if req.header("Authorization") == Some(format!("Bearer {old}").as_str()) {
                return Ok(plain(401, "{}"));
            }
            if path == PHONES_ROUTE {
                return Ok(wire.sealed(req, 200, &phones));
            }
            if path == ClientKind::Desktop.sync_route() {
                return Ok(wire.sealed(req, 200, &pull));
            }
            Ok(wire.sealed(req, 200, &json!({})))
        });

        codes.assign(&http, &all, &[], &[b]).unwrap();

        assert_eq!(
            sent_lines(&http),
            [
                format!("GET {PHONES_ROUTE}"),
                format!("POST {}", ClientKind::Desktop.link_refresh_route()),
                format!("GET {PHONES_ROUTE}"),
                format!("GET {}", ClientKind::Desktop.sync_route()),
                format!(
                    "PATCH {PHONES_ROUTE}/{}/credential",
                    all["id"].as_str().unwrap()
                ),
            ]
        );
        assert_eq!(patched_csv(&codes.account, &http), [json!(a)]);
        assert_eq!(access_token(&codes.account.core), fresh);
    }

    #[test]
    fn an_unlink_answered_to_an_assignment_unlinks_like_any_account_call() {
        let codes = phone_codes(ClientKind::Desktop);
        let a = &codes.own[0];
        let all = phone(None);
        let unlinked = FakeHttp::answering(|_| Ok(plain(401, r#"{"detail":"desktop_unlinked"}"#)));

        assert_eq!(
            code(codes.assign(&unlinked, &all, &[], &[a])),
            "desktop_unlinked"
        );
        assert!(codes
            .account
            .core
            .take_account_unlinked()
            .unwrap()
            .is_some());
        assert_eq!(sent_lines(&unlinked), [format!("GET {PHONES_ROUTE}")]);
        let unsent = add_local(&codes.account.core, "Local");
        assert_eq!(
            code(
                codes
                    .account
                    .core
                    .phone_assign(&unlinked, random_id(), vec![unsent], vec![])
            ),
            "not_linked"
        );
        assert_eq!(unlinked.sent().len(), 1);
    }

    fn listed_without_this_device(core: &Core) {
        let mut state = core.lock_state().unwrap();
        state.own_device_row = Some(OwnDeviceRow {
            link_epoch: state.link_epoch,
            id: None,
        });
    }

    struct DeviceRows {
        own: String,
        other: String,
        bare: String,
        answer: Value,
    }

    fn device_rows(wire: &Wire) -> DeviceRows {
        let name_field = match wire.kind {
            ClientKind::Desktop => "hostname",
            ClientKind::Android => "device_model",
        };
        let (own, other, bare) = (random_id(), random_id(), random_id());
        let mut second = json!({
            "id": other,
            "install_id": random_id(),
            "os_version": "Test OS 2",
            "app_version": "2.0.0",
            "last_ip": "192.0.2.10",
            "last_country": "ZZ",
            "last_isp": "Example ISP",
            "linked_at": "2026-12-01T10:00:00Z",
            "last_seen": "2026-12-18T09:30:00Z",
        });
        second[name_field] = json!("Second device");
        let mut this = json!({
            "id": own,
            "install_id": wire.install_id,
            "app_version": "1.0.0",
            "last_seen": "2026-12-17T08:00:00Z",
        });
        this[name_field] = json!("This device");
        let answer = json!([
            second,
            this,
            { "id": bare, "install_id": random_id(), "last_seen": null },
        ]);
        DeviceRows {
            own,
            other,
            bare,
            answer,
        }
    }

    fn devices_server(wire: &Wire, rows: &Value, deleted: (u16, Value)) -> FakeHttp {
        let wire = wire.clone();
        let rows = rows.clone();
        FakeHttp::answering(move |req| {
            Ok(match req.method.as_str() {
                "GET" => wire.sealed(req, 200, &rows),
                _ => wire.sealed(req, deleted.0, &deleted.1),
            })
        })
    }

    fn revoke_answer() -> (u16, Value) {
        (200, json!({ "message": "Device revoked", "remaining": 2 }))
    }

    #[test]
    fn the_devices_list_reads_each_kinds_rows_in_the_servers_order() {
        for kind in [ClientKind::Desktop, ClientKind::Android] {
            let account = linked(kind);
            let rows = device_rows(&account.wire);
            let http = devices_server(&account.wire, &rows.answer, revoke_answer());

            let devices = account.core.devices_list(&http).unwrap();

            assert_eq!(
                devices,
                vec![
                    DeviceDto {
                        id: rows.other,
                        name: Some("Second device".into()),
                        app_version: Some("2.0.0".into()),
                        last_seen_at: Some("2026-12-18T09:30:00Z".into()),
                        is_this_device: false,
                    },
                    DeviceDto {
                        id: rows.own,
                        name: Some("This device".into()),
                        app_version: Some("1.0.0".into()),
                        last_seen_at: Some("2026-12-17T08:00:00Z".into()),
                        is_this_device: true,
                    },
                    DeviceDto {
                        id: rows.bare,
                        name: None,
                        app_version: None,
                        last_seen_at: None,
                        is_this_device: false,
                    },
                ],
                "{kind:?}"
            );
            assert_eq!(
                http.sent().iter().map(line).collect::<Vec<_>>(),
                [format!("GET {}", kind.devices_route())],
                "{kind:?}"
            );
        }
    }

    #[test]
    fn a_devices_answer_that_is_not_a_list_of_rows_fails() {
        let account = linked(ClientKind::Android);
        let http = devices_server(
            &account.wire,
            &json!([{ "install_id": random_id() }]),
            revoke_answer(),
        );

        assert_eq!(code(account.core.devices_list(&http)), "request_failed");
    }

    #[test]
    fn a_revoke_deletes_the_row_on_each_kinds_route() {
        for kind in [ClientKind::Desktop, ClientKind::Android] {
            let account = linked(kind);
            let rows = device_rows(&account.wire);
            let http = devices_server(&account.wire, &rows.answer, revoke_answer());
            account.core.devices_list(&http).unwrap();

            account
                .core
                .device_revoke(&http, rows.other.clone())
                .unwrap();

            assert_eq!(
                http.sent().iter().map(line).collect::<Vec<_>>(),
                [
                    format!("GET {}", kind.devices_route()),
                    format!("DELETE {}", kind.device_route(&rows.other)),
                ],
                "{kind:?}"
            );
            assert_eq!(
                kind.device_route(&rows.other),
                format!("{}/{}", kind.devices_route(), rows.other)
            );
        }
    }

    #[test]
    fn a_revoke_of_this_device_is_refused_without_a_request() {
        for kind in [ClientKind::Desktop, ClientKind::Android] {
            let account = linked(kind);
            let rows = device_rows(&account.wire);
            let http = devices_server(&account.wire, &rows.answer, revoke_answer());
            account.core.devices_list(&http).unwrap();

            for id in [rows.own.clone(), rows.own.to_uppercase()] {
                assert_eq!(
                    code(account.core.device_revoke(&http, id)),
                    "device_is_this_device",
                    "{kind:?}"
                );
            }
            assert_eq!(
                code(account.core.device_revoke(&http, "row-1".into())),
                "not_found"
            );
            assert_eq!(http.sent().len(), 1, "{kind:?}");
        }
    }

    #[test]
    fn a_revoke_before_any_list_reads_the_list_and_never_deletes_this_device() {
        let account = linked(ClientKind::Android);
        let rows = device_rows(&account.wire);
        let http = devices_server(&account.wire, &rows.answer, revoke_answer());

        assert_eq!(
            code(account.core.device_revoke(&http, rows.own.clone())),
            "device_is_this_device"
        );

        assert_eq!(
            http.sent().iter().map(line).collect::<Vec<_>>(),
            [format!("GET {}", ClientKind::Android.devices_route())]
        );
    }

    #[test]
    fn a_list_from_before_a_new_link_does_not_name_this_device() {
        let account = linked(ClientKind::Desktop);
        let rows = device_rows(&account.wire);
        let http = devices_server(&account.wire, &rows.answer, revoke_answer());
        account.core.devices_list(&http).unwrap();
        account.core.lock_state().unwrap().bump_link_epoch();

        assert_eq!(
            code(account.core.device_revoke(&http, rows.own.clone())),
            "device_is_this_device"
        );

        assert_eq!(
            http.sent().iter().map(line).collect::<Vec<_>>(),
            [
                format!("GET {}", ClientKind::Desktop.devices_route()),
                format!("GET {}", ClientKind::Desktop.devices_route()),
            ]
        );
    }

    #[test]
    fn a_link_changed_after_the_list_sends_no_revoke() {
        let account = linked(ClientKind::Desktop);
        let rows = device_rows(&account.wire);
        let http = devices_server(&account.wire, &rows.answer, revoke_answer());
        let other = Uuid::parse_str(&rows.other).unwrap();
        let revoke_path = ClientKind::Desktop.device_route(&rows.other);

        account.core.devices_list(&http).unwrap();
        account.core.lock_state().unwrap().bump_link_epoch();
        assert_eq!(
            account.core.revoke_call(&http, other).err(),
            Some(SKIPPED_ERR.into())
        );

        account.core.devices_list(&http).unwrap();
        let mut call = account.core.revoke_call(&http, other).unwrap();
        account.core.lock_state().unwrap().bump_link_epoch();
        assert_eq!(
            code(
                account
                    .core
                    .send_authed(&mut call, "DELETE", &revoke_path, None, |_, _| {})
            ),
            SKIPPED_ERR
        );

        assert!(!revoked(&http));
    }

    #[test]
    fn a_revoke_of_a_row_the_server_does_not_know_is_device_not_found() {
        for kind in [ClientKind::Desktop, ClientKind::Android] {
            let account = linked(kind);
            let rows = device_rows(&account.wire);
            let missing = (404, json!({ "detail": kind.device_not_found_code() }));
            let http = devices_server(&account.wire, &rows.answer, missing);

            assert_eq!(
                code(account.core.device_revoke(&http, random_id())),
                "device_not_found",
                "{kind:?}"
            );
            assert_eq!(http.sent().len(), 2, "{kind:?}");
        }
    }

    #[test]
    fn device_calls_answered_unlinked_wipe_the_account_like_any_account_call() {
        for call in [AccountCall::Devices, AccountCall::DeviceRevoke] {
            for kind in [ClientKind::Desktop, ClientKind::Android] {
                let account = linked(kind);
                let wire = account.wire.clone();
                let http = FakeHttp::answering(move |req| {
                    Ok(wire.sealed(req, 401, &json!({ "detail": kind.unlinked_code() })))
                });

                assert_eq!(
                    code(call.run(&account.core, &http)),
                    kind.unlinked_code(),
                    "{call:?} {kind:?}"
                );

                assert!(account.core.take_account_unlinked().unwrap().is_some());
                assert!(!account.core.link_status().unwrap().linked);
                assert_eq!(code(call.run(&account.core, &http)), "not_linked");
                assert_eq!(http.sent().len(), 1, "{call:?} {kind:?}");
            }
        }
    }

    #[test]
    fn the_heartbeat_reads_the_account_only_after_a_quiet_gap() {
        let account = linked(ClientKind::Desktop);
        let wire = account.wire.clone();
        let http = FakeHttp::answering(move |req| Ok(wire.sealed(req, 200, &json!({}))));

        assert!(account.core.heartbeat_tick(&http));
        assert_eq!(
            http.sent().iter().map(line).collect::<Vec<_>>(),
            vec![format!("GET {ME_ROUTE}")]
        );
        assert!(!account.core.heartbeat_tick(&http));
        assert_eq!(http.sent().len(), 1);

        account.core.lock_state().unwrap().last_server_contact =
            now_unix() - HEARTBEAT_MIN_GAP_SECONDS;
        assert!(account.core.heartbeat_tick(&http));
        assert_eq!(http.sent().len(), 2);
    }

    #[test]
    fn an_unreachable_heartbeat_backs_off_and_marks_the_link_offline() {
        let account = linked(ClientKind::Desktop);
        let http = FakeHttp::answering(|_| Err(HttpError::Unreachable));

        assert!(account.core.heartbeat_tick(&http));
        account.core.lock_state().unwrap().last_server_contact = 0;
        assert!(!account.core.heartbeat_tick(&http));
        assert_eq!(http.sent().len(), 1);
        let status = account.core.link_status().unwrap();
        assert!(status.offline);
        assert!(status.next_retry_at > now_unix());
    }

    #[test]
    fn the_account_dtos_keep_the_json_names_the_desktop_ui_reads() {
        let keys = |v: Value| {
            let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
            k.sort();
            k
        };
        assert_eq!(
            keys(serde_json::to_value(SyncReport::skipped()).unwrap()),
            ["deleted", "errors", "offline", "pulled", "pushed", "skipped"]
        );
        let (_dir, core) = unlocked(ClientKind::Desktop);
        assert_eq!(
            keys(serde_json::to_value(core.link_status().unwrap()).unwrap()),
            [
                "credential_room",
                "credentials_used",
                "email",
                "language",
                "last_sync_at",
                "linked",
                "needs_reauth",
                "next_retry_at",
                "offline",
                "plan_max_credentials",
                "server_url"
            ]
        );
        assert_eq!(
            keys(
                serde_json::to_value(LinkStartDto {
                    token: String::new(),
                    connect_url: String::new()
                })
                .unwrap()
            ),
            ["connect_url", "token"]
        );
        assert_eq!(
            keys(
                serde_json::to_value(LinkPollDto {
                    connected: false,
                    email: None,
                    language: None
                })
                .unwrap()
            ),
            ["connected", "email", "language"]
        );
        assert_eq!(
            keys(
                serde_json::to_value(DisconnectOutcome::Disconnected {
                    server_unreachable: false
                })
                .unwrap()
            ),
            ["outcome", "server_unreachable"]
        );
        assert_eq!(
            keys(
                serde_json::to_value(AccountUnlinkedDto {
                    credentials_removed: 0,
                    folders_removed: 0,
                    credentials_kept: 0
                })
                .unwrap()
            ),
            ["credentials_kept", "credentials_removed", "folders_removed"]
        );
    }

    fn start_link(core: &Core, token: &str) {
        let token = token.to_string();
        let start =
            FakeHttp::answering(move |_| Ok(plain(200, &json!({ "token": token }).to_string())));
        core.link_start(&start, Some(SERVER.into())).unwrap();
    }

    fn pending_wire(core: &Core, kind: ClientKind) -> Wire {
        Wire {
            kind,
            server_private: generate_keypair().private_key,
            device_public: with_vault(core, |v| {
                v.pending_link().unwrap().transport_public_key.clone()
            }),
            install_id: core.install_state().unwrap().install_id,
        }
    }

    fn approval(access: &str) -> Value {
        json!({
            "connected": true,
            "access_token": access,
            "email": "user@example.com",
            "language": "he",
            "transport_server_public_key": generate_keypair().public_key,
        })
    }

    fn age_pending_link(core: &Core, seconds: i64) {
        core.edit(|v| {
            let mut pending = v.pending_link().unwrap().clone();
            pending.started_at = now_unix() as i64 - seconds;
            v.set_pending_link(Some(pending));
            Ok(((), true))
        })
        .unwrap();
    }

    #[test]
    fn a_pending_link_survives_a_restart_and_finishes_there() {
        for kind in [ClientKind::Desktop, ClientKind::Android] {
            let dir = tempfile::tempdir().unwrap();
            let password = random_id();
            let reopen = || {
                let core = Core::new(host_in(dir.path(), kind));
                core.vault_unlock(password.clone()).unwrap();
                core
            };
            let first = Core::new(host_in(dir.path(), kind));
            first.vault_create(password.clone()).unwrap();
            let token = random_id();
            start_link(&first, &token);
            drop(first);

            let core = Core::new(host_in(dir.path(), kind));
            assert_eq!(code(core.pending_link()), "locked");
            core.vault_unlock(password.clone()).unwrap();
            let pending = core.pending_link().unwrap().unwrap();
            assert_eq!(pending.server_url, SERVER);
            assert_eq!(pending.connect_url, kind.approval_url(SERVER, &token));
            assert!((now_unix() as i64 - pending.started_at) < 60);
            let access = random_id();
            let wire = pending_wire(&core, kind);
            let answer = approval(&access);
            let http = FakeHttp::answering(move |req| Ok(wire.sealed(req, 200, &answer)));
            assert!(core.link_poll(&http).unwrap().connected);
            drop(core);

            let core = reopen();
            let consumed =
                FakeHttp::answering(|_| Ok(plain(200, r#"{"connected":false,"expired":true}"#)));
            assert!(core.link_poll(&consumed).unwrap().connected);
            assert!(consumed.sent().is_empty());
            let status = core.link_finalize(&unreachable()).unwrap();
            assert!(status.linked);
            assert_eq!(access_token(&core), access);
            assert_eq!(core.pending_link().unwrap(), None);
            assert!(reopen().link_status().unwrap().linked);
        }
    }

    #[test]
    fn account_operations_wait_while_a_link_is_pending_and_resume_after_a_cancel() {
        let account = linked(ClientKind::Desktop);
        let offline = FakeHttp::answering(|_| Err(HttpError::Unreachable));
        assert!(account.core.sync_now(&offline, false).unwrap().offline);
        let before = account.core.link_status().unwrap();
        start_link(&account.core, &random_id());
        account.core.lock_state().unwrap().last_server_contact = 0;
        let phone = random_id();
        let http = FakeHttp::answering(|_| Ok(plain(200, "{}")));

        assert_eq!(
            code(account.core.sync_now(&http, true)),
            LINK_IN_PROGRESS_ERR
        );
        assert_eq!(code(account.core.account_info(&http)), LINK_IN_PROGRESS_ERR);
        assert_eq!(code(account.core.phones_list(&http)), LINK_IN_PROGRESS_ERR);
        assert_eq!(
            code(
                account
                    .core
                    .phone_update_pin(&http, phone.clone(), random_id(), random_id())
            ),
            LINK_IN_PROGRESS_ERR
        );
        assert_eq!(
            code(
                account
                    .core
                    .phone_reveal_pin(&http, phone.clone(), random_id())
            ),
            LINK_IN_PROGRESS_ERR
        );
        assert_eq!(
            code(
                account
                    .core
                    .phone_set_credentials(&http, phone.clone(), None)
            ),
            LINK_IN_PROGRESS_ERR
        );
        assert_eq!(
            code(
                account
                    .core
                    .phone_assign(&http, phone, Vec::new(), Vec::new())
            ),
            LINK_IN_PROGRESS_ERR
        );
        assert!(!account.core.heartbeat_tick(&http));

        assert!(http.sent().is_empty());
        let after = account.core.link_status().unwrap();
        assert!(after.linked && after.offline);
        assert_eq!(after.next_retry_at, before.next_retry_at);

        account.core.link_cancel().unwrap();
        assert_eq!(account.core.pending_link().unwrap(), None);
        let wire = account.wire.clone();
        let answered = FakeHttp::answering(move |req| Ok(wire.sealed(req, 200, &json!({}))));
        account.core.account_info(&answered).unwrap();
        account.core.lock_state().unwrap().last_server_contact = 0;
        assert!(account.core.heartbeat_tick(&answered));
        assert_eq!(answered.sent().len(), 2);
    }

    #[test]
    fn a_pending_link_without_an_answer_lapses_after_its_window() {
        let account = linked(ClientKind::Desktop);
        let wire = account.wire.clone();
        let answered = FakeHttp::answering(move |req| Ok(wire.sealed(req, 200, &json!({}))));
        start_link(&account.core, &random_id());

        age_pending_link(&account.core, PENDING_LINK_WINDOW_SECONDS - 60);
        assert!(account.core.pending_link().unwrap().is_some());
        assert_eq!(
            code(account.core.account_info(&answered)),
            LINK_IN_PROGRESS_ERR
        );

        age_pending_link(&account.core, PENDING_LINK_WINDOW_SECONDS);
        assert_eq!(account.core.pending_link().unwrap(), None);
        account.core.account_info(&answered).unwrap();
        assert_eq!(answered.sent().len(), 1);
        let never = FakeHttp::answering(|_| Ok(plain(200, "{}")));
        assert_eq!(code(account.core.link_poll(&never)), LINK_EXPIRED_ERR);
        assert_eq!(code(account.core.link_poll(&never)), "no_pending_link");
        assert!(never.sent().is_empty());

        let access = random_id();
        let mut approved = approved_pending_link(&access);
        approved.started_at -= 10 * PENDING_LINK_WINDOW_SECONDS;
        approved.expected_user_id = Some(account.user_id.clone());
        approved.user_id = Some(account.user_id.clone());
        seed_pending_link(&account.core, approved);
        assert!(account.core.pending_link().unwrap().is_some());
        account.core.link_finalize(&unreachable()).unwrap();
        assert_eq!(access_token(&account.core), access);
    }

    #[test]
    fn only_a_definite_check_answer_ends_a_pending_link() {
        for (answer, ends) in [
            (r#"{"connected":false,"expired":true}"#, true),
            (r#"{"connected":false,"expired":false}"#, false),
            (r#"{"connected":false}"#, false),
            (r#"{"connected":true}"#, false),
        ] {
            let (_dir, core) = unlocked(ClientKind::Desktop);
            start_link(&core, &random_id());
            let http = FakeHttp::answering(move |_| Ok(plain(200, answer)));

            let polled = core.link_poll(&http);

            if ends {
                assert_eq!(code(polled), LINK_EXPIRED_ERR);
                assert_eq!(core.pending_link().unwrap(), None);
                assert_eq!(code(core.account_info(&http)), "not_linked");
            } else {
                assert!(!polled.unwrap().connected);
                assert!(core.pending_link().unwrap().is_some());
                assert_eq!(code(core.account_info(&http)), LINK_IN_PROGRESS_ERR);
            }
        }
    }

    #[test]
    fn a_cancel_voids_the_link_start_and_the_poll_it_overlaps() {
        let (_dir, core) = unlocked(ClientKind::Desktop);
        let token = random_id();
        let canceller = Arc::clone(&core);
        let start = FakeHttp::answering(move |_| {
            canceller.link_cancel().unwrap();
            Ok(plain(200, &json!({ "token": token }).to_string()))
        });
        assert_eq!(
            code(core.link_start(&start, Some(SERVER.into()))),
            "operation_skipped"
        );
        assert_eq!(core.pending_link().unwrap(), None);

        start_link(&core, &random_id());
        let wire = pending_wire(&core, ClientKind::Desktop);
        let answer = approval(&random_id());
        let canceller = Arc::clone(&core);
        let http = FakeHttp::answering(move |req| {
            canceller.link_cancel().unwrap();
            Ok(wire.sealed(req, 200, &answer))
        });

        assert_eq!(code(core.link_poll(&http)), "operation_skipped");

        assert_eq!(core.pending_link().unwrap(), None);
        assert_eq!(code(core.link_finalize(&unreachable())), "no_pending_link");
        assert!(!core.link_status().unwrap().linked);
    }

    #[test]
    fn a_poll_answer_for_another_link_token_applies_nothing() {
        let (_dir, core) = unlocked(ClientKind::Desktop);
        start_link(&core, &random_id());
        let wire = pending_wire(&core, ClientKind::Desktop);
        let answer = approval(&random_id());
        let newer = random_id();
        let restarter = Arc::clone(&core);
        let restart_token = newer.clone();
        let http = FakeHttp::answering(move |req| {
            start_link(&restarter, &restart_token);
            Ok(wire.sealed(req, 200, &answer))
        });

        assert_eq!(code(core.link_poll(&http)), "operation_skipped");

        assert_eq!(
            core.pending_link().unwrap().unwrap().connect_url,
            ClientKind::Desktop.approval_url(SERVER, &newer)
        );
        assert_eq!(code(core.link_finalize(&unreachable())), "no_pending_link");
        assert!(!core.link_status().unwrap().linked);
    }

    #[test]
    fn a_late_expired_answer_keeps_an_approval_already_saved() {
        let (_dir, core) = unlocked(ClientKind::Desktop);
        start_link(&core, &random_id());
        let access = random_id();
        let approver = Arc::clone(&core);
        let saved_access = access.clone();
        let http = FakeHttp::answering(move |_| {
            approver
                .edit(|v| {
                    let mut pending = v.pending_link().unwrap().clone();
                    pending.access_token = Some(saved_access.clone());
                    v.set_pending_link(Some(pending));
                    Ok(((), true))
                })
                .unwrap();
            Ok(plain(200, r#"{"connected":false,"expired":true}"#))
        });

        assert_eq!(code(core.link_poll(&http)), "operation_skipped");

        assert!(core.link_finalize(&unreachable()).unwrap().linked);
        assert_eq!(access_token(&core), access);
    }

    #[test]
    fn a_link_start_whose_save_failed_returns_no_approval_url() {
        let (_dir, core) = unlocked(ClientKind::Desktop);
        let token = random_id();
        let http = FakeHttp::answering(move |_| {
            save_faults::fail_once_at(SavedFile::Vault, SaveStep::Write);
            Ok(plain(200, &json!({ "token": token }).to_string()))
        });

        assert_eq!(
            code(core.link_start(&http, Some(SERVER.into()))),
            "io_error"
        );

        assert_eq!(core.pending_link().unwrap(), None);
        assert_eq!(code(core.account_info(&http)), "not_linked");
    }

    #[test]
    fn a_sync_that_started_while_the_link_start_waited_for_init_is_skipped() {
        let account = linked(ClientKind::Desktop);
        let (begin_tx, begin_rx) = std::sync::mpsc::channel::<()>();
        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let core = Arc::clone(&account.core);
        let sync = std::thread::spawn(move || {
            begin_rx.recv().unwrap();
            let started_tx = Mutex::new(started_tx);
            let release_rx = Mutex::new(release_rx);
            let http = FakeHttp::answering(move |_| {
                let _ = started_tx.lock().unwrap().send(());
                let _ = release_rx.lock().unwrap().recv();
                Ok(plain(401, r#"{"detail":"desktop_unlinked"}"#))
            });
            core.sync_now(&http, true)
        });
        let token = random_id();
        let begin_tx = Mutex::new(begin_tx);
        let started_rx = Mutex::new(started_rx);
        let init = FakeHttp::answering(move |_| {
            begin_tx.lock().unwrap().send(()).unwrap();
            started_rx.lock().unwrap().recv().unwrap();
            Ok(plain(200, &json!({ "token": token }).to_string()))
        });

        account.core.link_start(&init, Some(SERVER.into())).unwrap();
        release_tx.send(()).unwrap();
        drop(release_tx);
        let report = sync.join().unwrap();

        assert!(report.as_ref().is_ok_and(|r| r.skipped), "{report:?}");
        assert!(account.core.pending_link().unwrap().is_some());
        assert!(account.core.link_status().unwrap().linked);
        assert_eq!(account.core.take_account_unlinked().unwrap(), None);
    }

    #[test]
    fn a_replaced_device_key_asks_for_a_relink_without_refreshing_or_wiping() {
        for kind in [ClientKind::Desktop, ClientKind::Android] {
            let account = linked(kind);
            add_local(&account.core, "Local");
            account
                .core
                .edit(|v| {
                    v.add_credential(credential("Synced", Some(random_id()), false));
                    Ok(((), true))
                })
                .unwrap();
            let stale = json!({ "detail": kind.replaced_key_code() }).to_string();
            let unlinked = json!({ "detail": kind.unlinked_code() }).to_string();
            let refresh_unlinks = unlinked.clone();
            let http = FakeHttp::answering(move |req| {
                if path_of(req) == kind.link_refresh_route() {
                    return Ok(plain(401, &refresh_unlinks));
                }
                Ok(plain(401, &stale))
            });

            assert_eq!(
                account.core.sync_now(&http, false).unwrap().errors,
                ["reauth_required"]
            );
            assert!(needs_reauth(&account.core));
            account.core.lock_state().unwrap().needs_reauth = false;
            assert_eq!(code(account.core.account_info(&http)), "reauth_required");
            assert!(needs_reauth(&account.core));
            assert_eq!(code(account.core.phones_list(&http)), "reauth_required");

            assert_eq!(
                http.sent().iter().map(line).collect::<Vec<_>>(),
                vec![
                    format!("GET {}", kind.sync_route()),
                    format!("GET {ME_ROUTE}"),
                    format!("GET {PHONES_ROUTE}"),
                ]
            );
            assert!(account.core.link_status().unwrap().linked);
            assert_eq!(account.core.take_account_unlinked().unwrap(), None);
            assert_eq!(labels(&account.core), ["Local", "Synced"]);

            let gone = FakeHttp::answering(move |_| Ok(plain(401, &unlinked)));
            assert_eq!(
                code(account.core.sync_now(&gone, true)),
                kind.unlinked_code()
            );
            assert!(!account.core.link_status().unwrap().linked);
            assert_eq!(labels(&account.core), ["Local"]);
        }
    }

    #[test]
    fn a_replaced_device_key_in_the_middle_of_a_run_stops_it_and_keeps_the_codes() {
        for stage in ["folder", "create", "edit", "edit second step", "me"] {
            let account = linked(ClientKind::Desktop);
            let kind = account.wire.kind;
            let synced_id = random_id();
            account.core.folder_add("Work".into()).unwrap();
            add_local(&account.core, "Local");
            account
                .core
                .edit(|v| {
                    let mut edited = credential("Synced", Some(synced_id.clone()), false);
                    edited.pending.identity = true;
                    edited.pending.totp = true;
                    v.add_credential(edited);
                    Ok(((), true))
                })
                .unwrap();
            let stopping = match stage {
                "folder" => format!("POST {FOLDERS_ROUTE}"),
                "create" => format!("POST {CREDENTIALS_ROUTE}"),
                "edit" => format!("PUT {CREDENTIALS_ROUTE}/{synced_id}"),
                "edit second step" => format!("POST {CREDENTIALS_ROUTE}/{synced_id}/rotate"),
                _ => format!("GET {ME_ROUTE}"),
            };
            let wire = account.wire.clone();
            let stale = json!({ "detail": kind.replaced_key_code() }).to_string();
            let stop_at = stopping.clone();
            let http = FakeHttp::answering(move |req| {
                if line(req) == stop_at {
                    return Ok(plain(401, &stale));
                }
                let body = if path_of(req) == kind.sync_route() {
                    pull_body(vec![server_credential(&synced_id, "Synced before")])
                } else {
                    json!({ "id": random_id() })
                };
                Ok(wire.sealed(req, 200, &body))
            });

            let report = account.core.sync_now(&http, true).unwrap();

            assert_eq!(report.errors, ["reauth_required"], "{stage}");
            assert_eq!(http.sent().last().map(line), Some(stopping), "{stage}");
            assert!(needs_reauth(&account.core), "{stage}");
            assert!(account.core.link_status().unwrap().linked, "{stage}");
            assert_eq!(account.core.take_account_unlinked().unwrap(), None);
            assert_eq!(labels(&account.core), ["Local", "Synced"], "{stage}");
        }
    }

    #[test]
    fn a_run_stopped_in_the_folder_phase_keeps_its_unsent_codes_not_sent() {
        for stopped_by in ["replaced key", "cancel"] {
            let account = linked(ClientKind::Desktop);
            let kind = account.wire.kind;
            account.core.folder_add("First".into()).unwrap();
            account.core.folder_add("Second".into()).unwrap();
            let id = add_local(&account.core, "Local");
            let wire = account.wire.clone();
            let stale = json!({ "detail": kind.replaced_key_code() }).to_string();
            let folder_posts = Arc::new(Mutex::new(0));
            let http = FakeHttp::answering(move |req| {
                if path_of(req) == kind.sync_route() {
                    return Ok(wire.sealed(req, 200, &pull_body(Vec::new())));
                }
                assert_eq!(line(req), format!("POST {FOLDERS_ROUTE}"));
                let mut posts = folder_posts.lock().unwrap();
                *posts += 1;
                match (*posts, stopped_by) {
                    (1, _) => Ok(wire.sealed(req, 200, &json!({ "id": random_id() }))),
                    (_, "cancel") => Err(HttpError::Cancelled),
                    _ => Ok(plain(401, &stale)),
                }
            });

            let outcome = account.core.sync_now(&http, true);

            match stopped_by {
                "cancel" => assert_eq!(code(outcome), CANCELLED_ERR),
                _ => assert_eq!(outcome.unwrap().errors, ["reauth_required"]),
            }
            assert_eq!(
                stored(&account.core, &id).unwrap().create_state(),
                CreateState::NotSent,
                "{stopped_by}"
            );
            assert_eq!(
                account.core.list_data().unwrap().folders.len(),
                2,
                "{stopped_by}"
            );
            assert_eq!(
                with_vault(&account.core, |v| v
                    .data()
                    .folders
                    .iter()
                    .filter(|f| f.server_id.is_some())
                    .count()),
                1,
                "{stopped_by}"
            );
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum IdFrom {
        LinkResult,
        Me,
    }

    const ID_SOURCES: [IdFrom; 2] = [IdFrom::LinkResult, IdFrom::Me];

    type Answer = Result<HttpResponse, HttpError>;

    struct LinkServer {
        kind: ClientKind,
        install_id: String,
        new_access: String,
        new_user: Option<String>,
        id_from: IdFrom,
        check_answer: Option<Answer>,
        new_me_answer: Option<Answer>,
        me_fields: Value,
    }

    impl LinkServer {
        fn new(core: &Core, new_user: Option<String>, id_from: IdFrom) -> Self {
            LinkServer {
                kind: ClientKind::Desktop,
                install_id: core.install_state().unwrap().install_id,
                new_access: random_id(),
                new_user,
                id_from,
                check_answer: None,
                new_me_answer: None,
                me_fields: json!({}),
            }
        }

        fn http(self) -> FakeHttp {
            let device: Mutex<Option<String>> = Mutex::new(None);
            let server_public = generate_keypair().public_key;
            FakeHttp::answering(move |req| {
                let path = path_of(req);
                if path == self.kind.link_init_route() {
                    let body: Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
                    *device.lock().unwrap() = body["device"]["transport_public_key"]
                        .as_str()
                        .map(String::from);
                    return Ok(plain(200, &json!({ "token": random_id() }).to_string()));
                }
                let wire = Wire {
                    kind: self.kind,
                    server_private: String::new(),
                    device_public: device.lock().unwrap().clone().unwrap(),
                    install_id: self.install_id.clone(),
                };
                let reported = |from: IdFrom| match (&self.new_user, self.id_from == from) {
                    (Some(user), true) => Some(user.clone()),
                    _ => None,
                };
                if path == self.kind.link_check_route() {
                    if let Some(answer) = &self.check_answer {
                        return answer.clone();
                    }
                    let mut result = json!({
                        "connected": true,
                        "access_token": self.new_access,
                        "email": "other@example.com",
                        "language": "he",
                        "transport_server_public_key": server_public,
                    });
                    if let Some(user) = reported(IdFrom::LinkResult) {
                        result["user_id"] = json!(user);
                    }
                    return Ok(wire.sealed(req, 200, &result));
                }
                let new_bearer = format!("Bearer {}", self.new_access);
                if path == ME_ROUTE && req.header("Authorization") == Some(new_bearer.as_str()) {
                    if let Some(answer) = &self.new_me_answer {
                        return answer.clone();
                    }
                    let mut me = match reported(IdFrom::Me) {
                        Some(user) => json!({ "id": user }),
                        None => json!({}),
                    };
                    for (field, value) in self.me_fields.as_object().unwrap() {
                        me[field] = value.clone();
                    }
                    return Ok(wire.sealed(req, 200, &me));
                }
                panic!("unexpected {}", line(req));
            })
        }
    }

    fn mismatch_answer() -> Answer {
        Ok(plain(409, r#"{"detail":"link_account_mismatch"}"#))
    }

    fn init_body(http: &FakeHttp) -> Value {
        let init = http
            .sent()
            .into_iter()
            .find(|req| path_of(req) == ClientKind::Desktop.link_init_route())
            .unwrap();
        serde_json::from_slice(init.body.as_ref().unwrap()).unwrap()
    }

    fn link_fields(core: &Core) -> Vec<Option<String>> {
        with_vault(core, |v| {
            vec![
                v.server_url().map(String::from),
                v.access_token().map(String::from),
                v.linked_email().map(String::from),
                v.linked_user_id().map(String::from),
                v.transport_private_key().map(String::from),
                v.transport_public_key().map(String::from),
                v.transport_server_public_key().map(String::from),
            ]
        })
    }

    fn with_two_codes(account: &Linked) {
        add_local(&account.core, "Local");
        account
            .core
            .edit(|v| {
                v.add_credential(credential("Synced", Some(random_id()), false));
                Ok(((), true))
            })
            .unwrap();
    }

    fn assert_old_link_kept(core: &Core, before: &[Option<String>]) {
        assert_eq!(link_fields(core), before);
        assert_eq!(core.pending_link().unwrap(), None);
        assert_eq!(labels(core), ["Local", "Synced"]);
    }

    fn expected_requests(id_from: IdFrom) -> Vec<String> {
        let mut lines = vec![
            "POST /api/auth/desktop/init".to_string(),
            "POST /api/auth/desktop/check".to_string(),
        ];
        if id_from == IdFrom::Me {
            lines.push(format!("GET {ME_ROUTE}"));
        }
        lines
    }

    #[test]
    fn a_relink_to_the_same_account_keeps_the_link_and_its_codes() {
        for id_from in ID_SOURCES {
            let account = linked(ClientKind::Desktop);
            with_two_codes(&account);
            account.core.lock_state().unwrap().needs_reauth = true;
            let server = LinkServer::new(&account.core, Some(account.user_id.clone()), id_from);
            let new_access = server.new_access.clone();
            let http = server.http();

            account.core.link_start(&http, Some(SERVER.into())).unwrap();
            assert!(account.core.link_poll(&http).unwrap().connected);
            let status = account.core.link_finalize(&http).unwrap();

            assert!(status.linked && !status.needs_reauth, "{id_from:?}");
            assert_eq!(access_token(&account.core), new_access);
            assert_eq!(
                with_vault(&account.core, |v| v
                    .transport_public_key()
                    .map(String::from)),
                init_body(&http)["device"]["transport_public_key"]
                    .as_str()
                    .map(String::from)
            );
            assert_eq!(
                with_vault(&account.core, |v| v.linked_user_id().map(String::from)),
                Some(account.user_id.clone())
            );
            assert_eq!(labels(&account.core), ["Local", "Synced"]);
            assert_eq!(
                http.sent().iter().map(line).collect::<Vec<_>>(),
                expected_requests(id_from)
            );
        }
    }

    #[test]
    fn a_relink_to_another_account_is_refused_and_keeps_the_old_link() {
        for id_from in ID_SOURCES {
            for restart in [false, true] {
                let account = linked(ClientKind::Desktop);
                with_two_codes(&account);
                account.core.lock_state().unwrap().needs_reauth = true;
                let before = link_fields(&account.core);
                let http = LinkServer::new(&account.core, Some(random_id()), id_from).http();

                account.core.link_start(&http, Some(SERVER.into())).unwrap();
                let reopened_core;
                let core = if restart {
                    reopened_core = reopened(&account);
                    &reopened_core
                } else {
                    &*account.core
                };
                assert!(core.link_poll(&http).unwrap().connected);

                assert_eq!(
                    code(core.link_finalize(&http)),
                    LINK_ACCOUNT_MISMATCH_ERR,
                    "{id_from:?} restart {restart}"
                );

                assert_old_link_kept(core, &before);
                assert_eq!(needs_reauth(core), !restart);
                assert_old_link_kept(&reopened(&account), &before);
                assert_eq!(code(core.link_finalize(&http)), "no_pending_link");
                assert_eq!(
                    http.sent().iter().map(line).collect::<Vec<_>>(),
                    expected_requests(id_from)
                );
            }
        }
    }

    #[test]
    fn a_server_mismatch_answer_is_refused_the_same_way() {
        for (on_check, id_from) in [
            (true, IdFrom::LinkResult),
            (true, IdFrom::Me),
            (false, IdFrom::Me),
        ] {
            let account = linked(ClientKind::Desktop);
            with_two_codes(&account);
            let before = link_fields(&account.core);
            let mut server = LinkServer::new(&account.core, Some(account.user_id.clone()), id_from);
            if on_check {
                server.check_answer = Some(mismatch_answer());
            } else {
                server.new_me_answer = Some(mismatch_answer());
            }
            let http = server.http();
            account.core.link_start(&http, Some(SERVER.into())).unwrap();

            let refused = if on_check {
                account.core.link_poll(&http).map(|_| ())
            } else {
                assert!(account.core.link_poll(&http).unwrap().connected);
                account.core.link_finalize(&http).map(|_| ())
            };

            assert_eq!(
                code(refused),
                LINK_ACCOUNT_MISMATCH_ERR,
                "{on_check} {id_from:?}"
            );
            assert_old_link_kept(&account.core, &before);
            assert_old_link_kept(&reopened(&account), &before);
            assert_eq!(code(account.core.link_finalize(&http)), "no_pending_link");
        }
    }

    #[test]
    fn a_relink_sends_the_expected_account_and_a_first_link_does_not() {
        let account = linked(ClientKind::Desktop);
        let relink = LinkServer::new(&account.core, None, IdFrom::Me).http();
        account
            .core
            .link_start(&relink, Some(SERVER.into()))
            .unwrap();
        assert_eq!(
            init_body(&relink)["expected_user_id"],
            json!(account.user_id)
        );
        assert_eq!(
            with_vault(&account.core, |v| v
                .pending_link()
                .unwrap()
                .expected_user_id
                .clone()),
            Some(account.user_id.clone())
        );

        let (_dir, core) = unlocked(ClientKind::Desktop);
        let first = LinkServer::new(&core, None, IdFrom::Me).http();
        core.link_start(&first, Some(SERVER.into())).unwrap();
        assert!(init_body(&first).get("expected_user_id").is_none());
        assert_eq!(
            with_vault(&core, |v| v
                .pending_link()
                .unwrap()
                .expected_user_id
                .clone()),
            None
        );
    }

    fn relink_learning_from(
        account: &Linked,
        me: Value,
    ) -> (Result<LinkStartDto, CoreError>, FakeHttp) {
        let wire = account.wire.clone();
        let old = format!("Bearer {}", account.token);
        let http = FakeHttp::answering(move |req| {
            let path = path_of(req);
            if path == ME_ROUTE {
                assert_eq!(req.header("Authorization"), Some(old.as_str()));
                return Ok(wire.sealed(req, 200, &me));
            }
            assert_eq!(path, ClientKind::Desktop.link_init_route());
            Ok(plain(200, &json!({ "token": random_id() }).to_string()))
        });
        (account.core.link_start(&http, Some(SERVER.into())), http)
    }

    #[test]
    fn an_unknown_account_id_is_learned_by_me_before_the_browser() {
        for stored in [None, Some("42".to_string())] {
            let account = linked(ClientKind::Desktop);
            account
                .core
                .edit(|v| {
                    v.set_linked_user_id(stored.clone());
                    Ok(((), true))
                })
                .unwrap();

            let (started, http) = relink_learning_from(&account, json!({ "id": account.user_id }));

            started.unwrap();
            assert_eq!(
                http.sent().iter().map(line).collect::<Vec<_>>(),
                vec![
                    format!("GET {ME_ROUTE}"),
                    "POST /api/auth/desktop/init".to_string(),
                ],
                "{stored:?}"
            );
            assert_eq!(init_body(&http)["expected_user_id"], json!(account.user_id));
            assert_eq!(
                with_vault(&reopened(&account), |v| v
                    .linked_user_id()
                    .map(String::from)),
                Some(account.user_id.clone())
            );
        }
    }

    #[test]
    fn a_relink_whose_account_id_stays_unknown_is_refused_before_the_browser() {
        for (stored, me) in [
            (None, json!({})),
            (None, json!({ "id": "77" })),
            (None, json!({ "id": 77 })),
            (
                Some("42".to_string()),
                json!({ "email": "user@example.com" }),
            ),
        ] {
            let account = linked(ClientKind::Desktop);
            account
                .core
                .edit(|v| {
                    v.set_linked_user_id(stored.clone());
                    Ok(((), true))
                })
                .unwrap();
            let before = link_fields(&account.core);

            let (started, http) = relink_learning_from(&account, me.clone());

            assert_eq!(code(started), LINK_ACCOUNT_UNKNOWN_ERR, "{me}");
            assert_eq!(
                http.sent().iter().map(line).collect::<Vec<_>>(),
                vec![format!("GET {ME_ROUTE}")]
            );
            assert_eq!(account.core.pending_link().unwrap(), None);
            assert_eq!(link_fields(&account.core), before);
        }

        let account = linked(ClientKind::Desktop);
        account
            .core
            .edit(|v| {
                v.set_linked_user_id(None);
                Ok(((), true))
            })
            .unwrap();
        let unlinked = FakeHttp::answering(|_| Ok(plain(401, r#"{"detail":"desktop_unlinked"}"#)));
        assert_eq!(
            code(account.core.link_start(&unlinked, Some(SERVER.into()))),
            LINK_ACCOUNT_UNKNOWN_ERR
        );
        assert_eq!(unlinked.sent().len(), 1);
        assert_eq!(account.core.pending_link().unwrap(), None);
    }

    #[test]
    fn a_relink_whose_account_read_failed_for_now_says_why_and_sends_no_init() {
        for (answer, expected) in [
            (Err(HttpError::Unreachable), NETWORK_ERR),
            (Ok(plain(503, r#"{"detail":"maintenance"}"#)), "maintenance"),
        ] {
            let account = linked(ClientKind::Desktop);
            forget_user_id(&account);
            let http = FakeHttp::answering(move |_| answer.clone());

            assert_eq!(
                code(account.core.link_start(&http, Some(SERVER.into()))),
                expected
            );
            assert_eq!(
                http.sent().iter().map(line).collect::<Vec<_>>(),
                vec![format!("GET {ME_ROUTE}")]
            );
            assert_eq!(account.core.pending_link().unwrap(), None);
        }
    }

    #[test]
    fn a_pending_link_that_ends_voids_the_operations_that_started_before() {
        for ending in ["poll mismatch", "expired", "finalize mismatch"] {
            let account = linked(ClientKind::Desktop);
            let mut server = LinkServer::new(&account.core, Some(random_id()), IdFrom::Me);
            match ending {
                "poll mismatch" => server.check_answer = Some(mismatch_answer()),
                "expired" => {
                    server.check_answer =
                        Some(Ok(plain(200, r#"{"connected":false,"expired":true}"#)))
                }
                _ => {}
            }
            let http = server.http();
            account.core.link_start(&http, Some(SERVER.into())).unwrap();
            if ending == "finalize mismatch" {
                account.core.link_poll(&http).unwrap();
            }
            let other = unreachable();
            let earlier =
                Operation::new(&account.core, &other, &account.core.lock_state().unwrap());

            let ended = if ending == "finalize mismatch" {
                account.core.link_finalize(&http).map(|_| ())
            } else {
                account.core.link_poll(&http).map(|_| ())
            };

            assert!(ended.is_err());
            assert_eq!(account.core.pending_link().unwrap(), None);
            assert_eq!(code(earlier.ensure_current()), SKIPPED_ERR, "{ending}");
        }
    }

    #[test]
    fn a_first_link_learns_its_account_id_from_the_result_or_from_me() {
        for id_from in ID_SOURCES {
            let (_dir, core) = unlocked(ClientKind::Desktop);
            let user = random_id();
            let http = LinkServer::new(&core, Some(user.clone()), id_from).http();

            core.link_start(&http, Some(SERVER.into())).unwrap();
            assert!(core.link_poll(&http).unwrap().connected);
            assert!(core.link_finalize(&http).unwrap().linked);

            assert_eq!(
                with_vault(&core, |v| v.linked_user_id().map(String::from)),
                Some(user),
                "{id_from:?}"
            );
            assert_eq!(
                http.sent().iter().map(line).collect::<Vec<_>>(),
                expected_requests(id_from)
            );
        }

        for new_me_answer in [Ok(plain(500, "{}")), Err(HttpError::Unreachable)] {
            let (_dir, core) = unlocked(ClientKind::Desktop);
            let mut server = LinkServer::new(&core, None, IdFrom::Me);
            server.new_me_answer = Some(new_me_answer);
            let access = server.new_access.clone();
            let http = server.http();

            core.link_start(&http, Some(SERVER.into())).unwrap();
            core.link_poll(&http).unwrap();
            assert!(core.link_finalize(&http).unwrap().linked);

            assert_eq!(access_token(&core), access);
            assert_eq!(
                with_vault(&core, |v| v.linked_user_id().map(String::from)),
                None
            );
        }
    }

    #[test]
    fn a_relink_whose_new_account_id_is_not_answered_keeps_the_old_link() {
        for (answer, expected) in [
            (Err(HttpError::Unreachable), NETWORK_ERR),
            (Ok(plain(503, "{}")), "request_failed"),
            (Ok(plain(401, "{}")), "request_failed"),
            (
                Ok(plain(403, r#"{"detail":"account_suspended"}"#)),
                "account_suspended",
            ),
            (
                Ok(plain(403, r#"{"detail":"organization_suspended"}"#)),
                "organization_suspended",
            ),
        ] {
            let account = linked(ClientKind::Desktop);
            with_two_codes(&account);
            let before = link_fields(&account.core);
            let mut server = LinkServer::new(&account.core, None, IdFrom::Me);
            server.new_me_answer = Some(answer);
            let http = server.http();
            account.core.link_start(&http, Some(SERVER.into())).unwrap();
            account.core.link_poll(&http).unwrap();

            assert_eq!(code(account.core.link_finalize(&http)), expected);
            assert!(account.core.pending_link().unwrap().is_some());
            assert_eq!(link_fields(&account.core), before);
            assert_eq!(labels(&account.core), ["Local", "Synced"]);
            assert!(!with_vault(&account.core, |v| v.server_denied()));
        }

        let account = linked(ClientKind::Desktop);
        with_two_codes(&account);
        let before = link_fields(&account.core);
        start_link(&account.core, &random_id());
        let access = random_id();
        let mut pending = with_vault(&account.core, |v| v.pending_link().unwrap().clone());
        pending.access_token = Some(access);
        pending.transport_server_public_key = Some(generate_keypair().public_key);
        seed_pending_link(&account.core, pending);

        let device_public = with_vault(&account.core, |v| {
            v.pending_link().unwrap().transport_public_key.clone()
        });
        let wire = Wire {
            kind: ClientKind::Desktop,
            server_private: String::new(),
            device_public,
            install_id: account.wire.install_id.clone(),
        };
        let silent = FakeHttp::answering(move |req| Ok(wire.sealed(req, 200, &json!({}))));
        assert_eq!(
            code(account.core.link_finalize(&silent)),
            LINK_ACCOUNT_UNKNOWN_ERR
        );
        assert_old_link_kept(&account.core, &before);
    }

    fn me_with(account: &Linked, me: Value) -> FakeHttp {
        let wire = account.wire.clone();
        FakeHttp::answering(move |req| {
            assert_eq!(path_of(req), ME_ROUTE);
            Ok(wire.sealed(req, 200, &me))
        })
    }

    fn forget_user_id(account: &Linked) {
        account
            .core
            .edit(|v| {
                v.set_linked_user_id(None);
                Ok(((), true))
            })
            .unwrap();
    }

    fn stored_user_id(account: &Linked) -> Option<String> {
        with_vault(&reopened(account), |v| v.linked_user_id().map(String::from))
    }

    #[test]
    fn the_heartbeat_stores_the_account_id() {
        let account = linked(ClientKind::Desktop);
        forget_user_id(&account);

        assert!(account
            .core
            .heartbeat_tick(&me_with(&account, json!({ "id": account.user_id }))));

        assert_eq!(stored_user_id(&account), Some(account.user_id.clone()));
    }

    #[test]
    fn account_info_stores_the_account_id() {
        let account = linked(ClientKind::Desktop);
        forget_user_id(&account);

        account
            .core
            .account_info(&me_with(&account, json!({ "id": account.user_id })))
            .unwrap();

        assert_eq!(stored_user_id(&account), Some(account.user_id.clone()));
    }

    #[test]
    fn an_all_digit_account_id_from_me_is_not_stored() {
        let account = linked(ClientKind::Desktop);
        forget_user_id(&account);

        account
            .core
            .account_info(&me_with(&account, json!({ "id": "42" })))
            .unwrap();

        assert_eq!(stored_user_id(&account), None);
    }

    const SERVER_NAMES_THE_ORG: [bool; 2] = [true, false];

    struct OrgServer {
        signer: PolicySigner,
        org_id: String,
        own_id: String,
        shared_id: String,
        collection_id: String,
        names_org: bool,
    }

    impl OrgServer {
        fn new(names_org: bool) -> Self {
            OrgServer {
                signer: PolicySigner::trusted(),
                org_id: random_id(),
                own_id: random_id(),
                shared_id: random_id(),
                collection_id: random_id(),
                names_org,
            }
        }

        fn policy(&self, account: &Linked, org_id: &str) -> Value {
            self.policy_for(&account.user_id, org_id, json!({}))
        }

        fn policy_for(&self, subject_user_id: &str, org_id: &str, policies: Value) -> Value {
            self.signer.envelope(
                ClientKind::Desktop,
                org_id,
                subject_user_id,
                policies,
                now_unix() as i64,
            )
        }

        fn answer(&self, account: &Linked, org_access: &str, policy_org: Option<&str>) -> Value {
            let mut shared = server_credential(&self.shared_id, "Shared");
            shared["is_shared"] = json!(true);
            shared["collection_ids"] = json!([self.collection_id]);
            let mut body = pull_body(vec![server_credential(&self.own_id, "Own"), shared]);
            body["collections"] = json!([{ "id": self.collection_id, "name": "Team" }]);
            body["org_access"] = json!(org_access);
            if self.names_org {
                body["organization_id"] = json!(self.org_id);
            }
            if let Some(org_id) = policy_org {
                body["policy"] = self.policy(account, org_id);
            }
            body
        }

        fn granting(&self, account: &Linked) -> Value {
            self.answer(account, "active", Some(&self.org_id))
        }

        fn granting_checked(&self, account: &Linked, server_check: bool) -> Value {
            let mut body = self.granting(account);
            if server_check {
                body["policy"] = self.policy_for(
                    &account.user_id,
                    &self.org_id,
                    json!({ "require_server_check": true, "offline_grace_hours": 1 }),
                );
            }
            body
        }

        fn without_a_policy(&self, account: &Linked) -> Value {
            self.answer(account, "active", None)
        }

        fn shared_local_id(&self, core: &Core) -> String {
            with_vault(core, |v| {
                v.list_credentials()
                    .iter()
                    .find(|c| c.server_id.as_deref() == Some(self.shared_id.as_str()))
                    .map(|c| c.id.to_string())
                    .unwrap()
            })
        }
    }

    fn sync_answering(
        account: &Linked,
        body: Value,
        me: Value,
        failed_save: bool,
    ) -> Result<SyncReport, CoreError> {
        let wire = account.wire.clone();
        let http = FakeHttp::answering(move |req| {
            let path = path_of(req);
            if path == wire.kind.sync_route() {
                if failed_save {
                    save_faults::fail_once_at(SavedFile::Vault, SaveStep::Write);
                }
                return Ok(wire.sealed(req, 200, &body));
            }
            assert_eq!(path, ME_ROUTE);
            Ok(wire.sealed(req, 200, &me))
        });
        account.core.sync_now(&http, true)
    }

    fn synced(account: &Linked, body: Value) {
        assert_eq!(
            sync_answering(account, body, json!({}), false)
                .unwrap()
                .errors,
            Vec::<String>::new()
        );
    }

    fn shared_visible(core: &Core) -> bool {
        let data = core.list_data().unwrap();
        let codes = core.codes_now().unwrap();
        assert!(data.credentials.iter().any(|c| c.label == "Own"));
        assert_eq!(codes.len(), data.credentials.len());
        let listed = data.credentials.iter().any(|c| c.is_shared);
        assert_eq!(listed, !data.collections.is_empty());
        listed
    }

    fn org_linked(names_org: bool) -> (Linked, OrgServer) {
        let account = linked(ClientKind::Desktop);
        let server = OrgServer::new(names_org);
        account
            .core
            .edit(|v| {
                v.add_credential(credential("Own", Some(server.own_id.clone()), false));
                Ok(((), true))
            })
            .unwrap();
        (account, server)
    }

    #[test]
    fn an_old_vault_hides_its_shared_codes_until_its_first_pull() {
        for names_org in SERVER_NAMES_THE_ORG {
            let (account, server) = org_linked(names_org);
            let envelope = server.policy(&account, &server.org_id).to_string();
            let (stored, _) = crate::policy::apply_response(
                ClientKind::Desktop,
                None,
                Some(&envelope),
                Some("active"),
                Some(&account.user_id),
                now_unix() as i64,
            );
            account
                .core
                .edit(|v| {
                    v.add_credential(credential("Shared", Some(server.shared_id.clone()), true));
                    v.data_mut().org_collections.push(OrgCollection {
                        id: server.collection_id.clone(),
                        name: "Team".into(),
                    });
                    v.set_client_policy(stored);
                    Ok(((), true))
                })
                .unwrap();

            assert!(!shared_visible(&account.core), "names org: {names_org}");
            assert!(
                !shared_visible(&reopened(&account)),
                "names org: {names_org}"
            );

            synced(&account, server.granting(&account));

            assert!(shared_visible(&account.core), "names org: {names_org}");
        }
    }

    #[test]
    fn a_stored_policy_alone_unlocks_shared_codes_only_when_the_server_names_the_org() {
        for names_org in SERVER_NAMES_THE_ORG {
            let (account, server) = org_linked(names_org);
            synced(&account, server.granting(&account));
            assert!(shared_visible(&account.core), "names org: {names_org}");

            synced(&account, server.without_a_policy(&account));

            assert!(with_vault(&account.core, |v| {
                crate::policy::valid_payload(v.client_policy())
                    .is_some_and(|p| p.org_id == server.org_id)
            }));
            assert_eq!(
                shared_visible(&account.core),
                names_org,
                "names org: {names_org}"
            );
        }
    }

    #[test]
    fn a_policy_of_another_organization_does_not_unlock_shared_codes_the_server_names() {
        for names_org in SERVER_NAMES_THE_ORG {
            let (account, server) = org_linked(names_org);
            let other_org = random_id();

            synced(
                &account,
                server.answer(&account, "active", Some(&other_org)),
            );
            assert_eq!(
                shared_visible(&account.core),
                !names_org,
                "names org: {names_org}"
            );

            synced(&account, server.granting(&account));
            assert!(shared_visible(&account.core), "names org: {names_org}");
        }
    }

    #[test]
    fn reveal_code_and_export_of_a_shared_code_follow_the_organization_access() {
        for names_org in SERVER_NAMES_THE_ORG {
            let (account, mut server) = org_linked(names_org);
            let reauth = || Reauth::Password(account.password.clone());
            let own = with_vault(&account.core, |v| {
                v.list_credentials()
                    .iter()
                    .find(|c| c.label == "Own")
                    .map(|c| c.id.to_string())
                    .unwrap()
            });
            let exported = || {
                let export = account
                    .core
                    .vault_export(reauth(), "json".into(), None)
                    .unwrap();
                let text = String::from_utf8(export.content).unwrap();
                (export.count, text.contains("Shared"), text.contains("Own"))
            };
            synced(&account, server.granting(&account));
            let shared = server.shared_local_id(&account.core);

            assert!(account
                .core
                .credential_reveal(shared.clone(), reauth())
                .is_ok());
            assert!(account.core.code_for(shared.clone(), now_unix()).is_ok());
            assert_eq!(exported(), (2, true, true));

            let granting_org = std::mem::replace(&mut server.org_id, random_id());
            synced(&account, server.without_a_policy(&account));

            assert_eq!(
                code(account.core.credential_reveal(shared.clone(), reauth())),
                "shared_code_unavailable"
            );
            assert_eq!(
                code(account.core.code_for(shared.clone(), now_unix())),
                "shared_code_unavailable"
            );
            assert_eq!(exported(), (1, false, true));
            assert!(account
                .core
                .credential_reveal(own.clone(), reauth())
                .is_ok());
            assert!(account.core.code_for(own.clone(), now_unix()).is_ok());

            server.org_id = granting_org;
            synced(&account, server.granting(&account));
            assert!(account
                .core
                .credential_reveal(shared.clone(), reauth())
                .is_ok());
            assert!(account.core.code_for(shared, now_unix()).is_ok());
            assert_eq!(exported(), (2, true, true));
        }
    }

    #[test]
    fn the_organization_access_survives_a_restart() {
        for names_org in SERVER_NAMES_THE_ORG {
            let (account, mut server) = org_linked(names_org);
            synced(&account, server.granting(&account));
            assert!(
                shared_visible(&reopened(&account)),
                "names org: {names_org}"
            );

            server.org_id = random_id();
            synced(&account, server.without_a_policy(&account));
            assert!(
                !shared_visible(&reopened(&account)),
                "names org: {names_org}"
            );
        }
    }

    #[test]
    fn an_organization_turn_off_whose_save_failed_is_held_until_a_save_succeeds() {
        for names_org in SERVER_NAMES_THE_ORG {
            for org_access in ["active", "revoked"] {
                let (account, mut server) = org_linked(names_org);
                synced(&account, server.granting(&account));
                assert!(shared_visible(&account.core));
                server.org_id = random_id();
                let turn_off = server.answer(&account, org_access, None);

                assert_eq!(
                    code(sync_answering(&account, turn_off, json!({}), true)),
                    "io_error",
                    "names org: {names_org}, {org_access}"
                );

                held_across_a_lock_until_a_save_succeeds(&account, |core| !shared_visible(core));
            }
        }
    }

    #[test]
    fn a_shared_code_and_collection_removed_by_a_pull_whose_save_failed_are_held_until_a_save_succeeds(
    ) {
        for names_org in SERVER_NAMES_THE_ORG {
            let (account, server) = org_linked(names_org);
            let other_shared = random_id();
            let other_collection = random_id();
            let with_other = |mut body: Value| {
                let mut shared = server_credential(&other_shared, "Other shared");
                shared["is_shared"] = json!(true);
                shared["collection_ids"] = json!([other_collection]);
                body["credentials"].as_array_mut().unwrap().push(shared);
                body["collections"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({ "id": other_collection, "name": "Other team" }));
                body
            };
            synced(&account, with_other(server.granting(&account)));
            let mut removal = with_other(server.granting(&account));
            removal["credentials"]
                .as_array_mut()
                .unwrap()
                .retain(|c| c["id"] != json!(server.shared_id));
            removal["collections"]
                .as_array_mut()
                .unwrap()
                .retain(|c| c["id"] != json!(server.collection_id));

            assert_eq!(
                code(sync_answering(&account, removal, json!({}), true)),
                "io_error",
                "names org: {names_org}"
            );

            held_across_a_lock_until_a_save_succeeds(&account, |core| {
                with_vault(core, |v| {
                    let shared: Vec<Option<String>> = v
                        .list_credentials()
                        .iter()
                        .filter(|c| c.is_shared)
                        .map(|c| c.server_id.clone())
                        .collect();
                    let collections: Vec<String> =
                        v.org_collections().iter().map(|c| c.id.clone()).collect();
                    shared == [Some(other_shared.clone())]
                        && collections == [other_collection.clone()]
                }) && shared_visible(core)
            });
        }
    }

    #[test]
    fn a_withheld_shared_code_is_not_removed_by_a_pull_whose_save_failed() {
        let (account, server) = org_linked(true);
        synced(&account, server.granting(&account));
        let mut withheld = server.granting(&account);
        withheld["credentials"]
            .as_array_mut()
            .unwrap()
            .retain(|c| c["id"] != json!(server.shared_id));
        withheld["withheld_ids"] = json!([server.shared_id]);

        assert_eq!(
            code(sync_answering(&account, withheld, json!({}), true)),
            "io_error"
        );

        assert!(holds_shared_codes(&account.core));
        assert!(account
            .core
            .lock_state()
            .unwrap()
            .pending_restrictions
            .is_empty());
        relock(&account.core, &account.password);
        assert!(holds_shared_codes(&account.core));
    }

    #[test]
    fn shared_codes_stay_hidden_unless_the_answer_says_the_access_is_active() {
        for names_org in SERVER_NAMES_THE_ORG {
            for org_access in [Some("revoked"), None] {
                let (account, server) = org_linked(names_org);
                let mut answer = server.granting(&account);
                match org_access {
                    Some(org_access) => answer["org_access"] = json!(org_access),
                    None => drop(answer.as_object_mut().unwrap().remove("org_access")),
                }

                synced(&account, answer);

                assert!(holds_shared_codes(&account.core));
                assert!(
                    !shared_visible(&account.core),
                    "names org: {names_org}, {org_access:?}"
                );
            }
        }
    }

    #[test]
    fn a_policy_accepted_before_the_account_id_was_known_is_checked_once_it_is() {
        for names_org in SERVER_NAMES_THE_ORG {
            let (account, server) = org_linked(names_org);
            forget_user_id(&account);
            let mut answer = server.granting(&account);
            answer["policy"] = server.policy_for(&random_id(), &server.org_id, json!({}));

            let report =
                sync_answering(&account, answer, json!({ "id": account.user_id }), false).unwrap();

            assert_eq!(report.errors, Vec::<String>::new());
            assert!(with_vault(&account.core, |v| {
                v.client_policy().is_some_and(|p| p.fail_closed)
            }));
            assert!(!shared_visible(&account.core), "names org: {names_org}");
        }
    }

    #[derive(Clone, Copy, PartialEq)]
    enum CreateFate {
        Refused,
        AnswerLost,
    }

    #[derive(Clone)]
    struct CodeServer {
        wire: Wire,
        echoes: bool,
        rows: Arc<Mutex<Vec<Value>>>,
        fates: Arc<Mutex<Vec<CreateFate>>>,
    }

    impl CodeServer {
        fn new(account: &Linked, echoes: bool) -> Self {
            CodeServer {
                wire: account.wire.clone(),
                echoes,
                rows: Arc::new(Mutex::new(Vec::new())),
                fates: Arc::new(Mutex::new(Vec::new())),
            }
        }

        fn then(&self, fate: CreateFate) {
            self.fates.lock().unwrap().push(fate);
        }

        fn rows(&self) -> Vec<Value> {
            self.rows.lock().unwrap().clone()
        }

        fn answer(&self, req: &HttpRequest) -> Result<HttpResponse, HttpError> {
            let path = path_of(req);
            if path == self.wire.kind.sync_route() {
                let rows = self
                    .rows()
                    .into_iter()
                    .map(|mut row| {
                        if !self.echoes {
                            row.as_object_mut().unwrap().remove("client_reference");
                        }
                        row
                    })
                    .collect();
                return Ok(self.wire.sealed(req, 200, &pull_body(numbered(rows))));
            }
            if path == ME_ROUTE {
                return Ok(self.wire.sealed(req, 200, &json!({})));
            }
            if path == CREDENTIALS_ROUTE {
                let fate = {
                    let mut fates = self.fates.lock().unwrap();
                    (!fates.is_empty()).then(|| fates.remove(0))
                };
                if fate == Some(CreateFate::Refused) {
                    return Err(HttpError::Unreachable);
                }
                let body = self.wire.opened(req);
                let mut rows = self.rows.lock().unwrap();
                let replayed = rows
                    .iter()
                    .find(|row| self.echoes && row["client_reference"] == body["client_reference"])
                    .map(|row| row["id"].clone());
                let (status, id) = match replayed {
                    Some(id) => (200, id),
                    None => {
                        let id = json!(random_id());
                        rows.push(json!({
                            "id": id,
                            "label": body["label"],
                            "secret_base32": body["secret_base32"],
                            "algorithm": body["algorithm"],
                            "digits": body["digits"],
                            "period": body["period"],
                            "folder_ids": body["folder_ids"],
                            "logo": body["logo"],
                            "updated_at": now_unix(),
                            "revision": 1,
                            "client_reference": body["client_reference"],
                        }));
                        (201, id)
                    }
                };
                if fate == Some(CreateFate::AnswerLost) {
                    return Err(HttpError::Unreachable);
                }
                return Ok(self.wire.sealed(req, status, &json!({ "id": id })));
            }
            if let Some(id) = path.strip_prefix(&format!("{CREDENTIALS_ROUTE}/")) {
                if req.method == "DELETE" {
                    self.rows.lock().unwrap().retain(|row| row["id"] != id);
                    return Ok(self.wire.sealed(req, 200, &json!({})));
                }
            }
            panic!("unexpected {}", line(req));
        }

        fn http(&self) -> FakeHttp {
            let server = self.clone();
            FakeHttp::answering(move |req| server.answer(req))
        }

        fn references_sent(&self, http: &FakeHttp) -> Vec<String> {
            http.sent()
                .iter()
                .filter(|req| req.method == "POST" && path_of(req) == CREDENTIALS_ROUTE)
                .map(|req| {
                    self.wire.opened(req)["client_reference"]
                        .as_str()
                        .unwrap()
                        .to_string()
                })
                .collect()
        }
    }

    const ECHOES: [bool; 2] = [false, true];

    fn stored(core: &Core, id: &str) -> Option<Credential> {
        with_vault(core, |v| {
            v.data()
                .credentials
                .iter()
                .find(|c| c.id.to_string() == id)
                .cloned()
        })
    }

    fn sent_lines(http: &FakeHttp) -> Vec<String> {
        http.sent().iter().map(line).collect()
    }

    fn methods_sent(http: &FakeHttp) -> Vec<String> {
        http.sent().iter().map(|req| req.method.clone()).collect()
    }

    fn shown(core: &Core) -> Vec<(String, Option<u32>)> {
        core.list_data()
            .unwrap()
            .credentials
            .into_iter()
            .map(|c| (c.label, c.position))
            .collect()
    }

    fn numbers(rows: &[(&str, Option<u32>)]) -> Vec<(String, Option<u32>)> {
        rows.iter()
            .map(|(label, number)| (label.to_string(), *number))
            .collect()
    }

    fn holding(labels: &[&str]) -> (Linked, CodeServer) {
        let account = linked(ClientKind::Desktop);
        let server = CodeServer::new(&account, true);
        for label in labels {
            server
                .rows
                .lock()
                .unwrap()
                .push(server_credential(&random_id(), label));
        }
        let report = account.core.sync_now(&server.http(), true).unwrap();
        assert_eq!(report.errors, Vec::<String>::new());
        (account, server)
    }

    fn delete_shown(core: &Core, label: &str) {
        let data = core.list_data().unwrap();
        let id = &data
            .credentials
            .iter()
            .find(|c| c.label == label)
            .unwrap()
            .id;
        core.credential_delete(id.clone()).unwrap();
    }

    fn interrupting_the_last_read(
        server: &CodeServer,
        interrupt: impl Fn(&HttpRequest) -> Option<Result<HttpResponse, HttpError>>
            + Send
            + Sync
            + 'static,
    ) -> FakeHttp {
        let server = server.clone();
        let reads = Mutex::new(0u32);
        FakeHttp::answering(move |req| {
            if path_of(req) == server.wire.kind.sync_route() {
                *reads.lock().unwrap() += 1;
            }
            let last_read_began = *reads.lock().unwrap() > 1;
            last_read_began
                .then(|| interrupt(req))
                .flatten()
                .unwrap_or_else(|| server.answer(req))
        })
    }

    #[test]
    fn an_order_changed_on_the_server_is_shown_and_saved() {
        let (account, server) = holding(&["First", "Second", "Third"]);
        add_local(&account.core, "Local");
        server.rows.lock().unwrap().rotate_right(1);
        server.then(CreateFate::Refused);

        let report = account.core.sync_now(&server.http(), true).unwrap();

        assert_eq!((report.pulled, report.deleted), (0, 0));
        let expected = numbers(&[
            ("Third", Some(1)),
            ("First", Some(2)),
            ("Second", Some(3)),
            ("Local", None),
        ]);
        assert_eq!(shown(&account.core), expected);
        assert_eq!(shown(&reopened(&account)), expected);
        let listed = serde_json::to_value(account.core.list_data().unwrap()).unwrap();
        assert_eq!(listed["credentials"][0]["position"], json!(1));
        assert_eq!(listed["credentials"][3]["position"], Value::Null);
    }

    #[test]
    fn a_sync_that_deletes_and_creates_ends_with_the_numbers_of_the_server() {
        let (account, server) = holding(&["First", "Second", "Third"]);
        delete_shown(&account.core, "First");
        add_local(&account.core, "New");
        let http = server.http();

        let report = account.core.sync_now(&http, true).unwrap();

        assert_eq!(report.errors, Vec::<String>::new());
        assert_eq!(report.pushed, 2);
        assert_eq!(
            shown(&account.core),
            numbers(&[("Second", Some(1)), ("Third", Some(2)), ("New", Some(3))])
        );
        assert_eq!(methods_sent(&http), ["GET", "DELETE", "POST", "GET", "GET"]);
        assert_eq!(sent_lines(&http)[4], sync_line());
    }

    #[test]
    fn a_sync_that_only_deletes_ends_with_the_numbers_of_the_server() {
        for status in [204, 404] {
            let (account, server) = holding(&["First", "Second"]);
            delete_shown(&account.core, "First");
            let inner = server.clone();
            let http = FakeHttp::answering(move |req| {
                let answer = inner.answer(req);
                if req.method == "DELETE" {
                    return Ok(inner.wire.sealed(req, status, &json!({})));
                }
                answer
            });

            let report = account.core.sync_now(&http, true).unwrap();

            assert_eq!(report.errors, Vec::<String>::new());
            assert_eq!(methods_sent(&http), ["GET", "DELETE", "GET", "GET"]);
            assert_eq!(
                shown(&reopened(&account)),
                numbers(&[("Second", Some(1))]),
                "{status}"
            );
        }
    }

    #[test]
    fn a_create_the_server_already_stored_ends_with_the_numbers_of_the_server() {
        let (account, server) = holding(&["First"]);
        add_local(&account.core, "New");
        let inner = server.clone();
        let http = FakeHttp::answering(move |req| {
            if path_of(req) == CREDENTIALS_ROUTE {
                assert_eq!(inner.answer(req).unwrap().status, 201);
                let replayed = inner.answer(req).unwrap();
                assert_eq!(replayed.status, 200);
                return Ok(replayed);
            }
            inner.answer(req)
        });

        let report = account.core.sync_now(&http, true).unwrap();

        assert_eq!(report.errors, Vec::<String>::new());
        assert_eq!(methods_sent(&http), ["GET", "POST", "GET", "GET"]);
        assert_eq!(
            shown(&reopened(&account)),
            numbers(&[("First", Some(1)), ("New", Some(2))])
        );
    }

    #[test]
    fn a_create_that_failed_does_not_hold_back_the_number_of_the_next_one() {
        for (fate, expected) in [
            (
                CreateFate::Refused,
                numbers(&[("Two", Some(1)), ("One", None)]),
            ),
            (
                CreateFate::AnswerLost,
                numbers(&[("One", Some(1)), ("Two", Some(2))]),
            ),
        ] {
            let (account, server) = holding(&[]);
            let locals = [
                add_local(&account.core, "One"),
                add_local(&account.core, "Two"),
            ];
            server.then(fate);
            let http = server.http();

            let report = account.core.sync_now(&http, true).unwrap();

            assert_eq!(report.errors, ["cred_push_failed"]);
            assert_eq!(server.references_sent(&http).len(), 2);
            assert_eq!(shown(&account.core), expected);
            for id in &locals {
                assert!(stored(&account.core, id).is_some());
            }
        }
    }

    #[test]
    fn a_delete_whose_answer_was_lost_leaves_no_number_twice() {
        let (account, server) = holding(&["First", "Second"]);
        delete_shown(&account.core, "First");
        add_local(&account.core, "New");
        let inner = server.clone();
        let http = FakeHttp::answering(move |req| {
            let answer = inner.answer(req);
            if req.method == "DELETE" {
                return Err(HttpError::Unreachable);
            }
            answer
        });

        let report = account.core.sync_now(&http, true).unwrap();

        assert_eq!(report.errors, ["cred_delete_failed"]);
        assert_eq!(
            shown(&account.core),
            numbers(&[("Second", Some(1)), ("New", Some(2))])
        );
    }

    #[test]
    fn a_failed_last_read_keeps_the_limit_error_and_what_was_settled() {
        let (account, server) = holding(&["First"]);
        let uploaded = add_local(&account.core, "Fits");
        let refused = add_local(&account.core, "Over the limit");
        let wire = account.wire.clone();
        let inner = server.clone();
        let http = interrupting_the_last_read(&server, |_| Some(Err(HttpError::Unreachable)));
        let http = FakeHttp::answering(move |req| {
            if path_of(req) == CREDENTIALS_ROUTE && inner.rows().len() == 2 {
                return Ok(wire.sealed(req, 403, &json!({ "detail": LIMIT_ERR })));
            }
            http.send(req.clone())
        });

        let report = account.core.sync_now(&http, true).unwrap();

        assert_eq!(report.errors, [LIMIT_ERR, "sync_pull_failed"]);
        assert!(report.offline);
        assert!(stored(&account.core, &uploaded)
            .unwrap()
            .server_id
            .is_some());
        assert!(stored(&account.core, &refused).unwrap().server_id.is_none());
        assert_eq!(
            shown(&account.core),
            numbers(&[("First", Some(1)), ("Fits", None), ("Over the limit", None)])
        );
    }

    #[test]
    fn organization_access_that_ends_before_the_last_read_takes_the_shared_code() {
        let (account, server) = org_linked(true);
        synced(&account, server.granting(&account));
        assert!(shared_visible(&account.core));
        add_local(&account.core, "Local");
        let granting = server.granting(&account);
        let wire = account.wire.clone();
        let stored = StoredCodes::default();
        let http = FakeHttp::answering(move |req| match path_of(req).as_str() {
            CREDENTIALS_ROUTE => {
                let id = random_id();
                stored.store(&id, wire.opened(req));
                Ok(wire.sealed(req, 201, &json!({ "id": id })))
            }
            ME_ROUTE => Ok(wire.sealed(req, 200, &json!({}))),
            _ => {
                let created = stored.0.lock().unwrap().clone();
                if created.is_empty() {
                    return Ok(wire.sealed(req, 200, &granting));
                }
                let mut revoked = stored.pull();
                revoked["org_access"] = json!("revoked");
                Ok(wire.sealed(req, 200, &revoked))
            }
        });

        account.core.sync_now(&http, true).unwrap();

        assert!(!holds_shared_codes(&account.core));
        assert_eq!(shown(&account.core), numbers(&[("Local", Some(1))]));
        assert!(!holds_shared_codes(&reopened(&account)));
    }

    #[test]
    fn a_token_that_expires_before_the_last_read_is_refreshed() {
        let (account, server) = holding(&["First"]);
        add_local(&account.core, "New");
        let fresh = random_id();
        let (wire, answered, old) = (account.wire.clone(), fresh.clone(), account.token.clone());
        let http = interrupting_the_last_read(&server, move |req| {
            if path_of(req) == wire.kind.link_refresh_route() {
                return Some(Ok(wire.sealed(
                    req,
                    200,
                    &json!({ "access_token": answered }),
                )));
            }
            (req.header("Authorization") == Some(format!("Bearer {old}").as_str()))
                .then(|| Ok(plain(401, r#"{"detail":"invalid_token"}"#)))
        });

        let report = account.core.sync_now(&http, true).unwrap();

        assert_eq!(report.errors, Vec::<String>::new());
        assert_eq!(access_token(&account.core), fresh);
        assert_eq!(
            shown(&account.core),
            numbers(&[("First", Some(1)), ("New", Some(2))])
        );
    }

    #[test]
    fn an_unlink_in_the_last_read_takes_the_uploaded_code_and_leaves_no_number() {
        let (account, server) = holding(&["First"]);
        add_local(&account.core, "Not sent");
        add_local(&account.core, "Uploaded");
        server.then(CreateFate::Refused);
        let http = interrupting_the_last_read(&server, |_| {
            Some(Ok(plain(401, r#"{"detail":"desktop_unlinked"}"#)))
        });

        assert_eq!(code(account.core.sync_now(&http, true)), "desktop_unlinked");

        assert_eq!(shown(&account.core), numbers(&[("Not sent", None)]));
        assert_eq!(shown(&reopened(&account)), numbers(&[("Not sent", None)]));
    }

    #[test]
    fn a_lock_during_the_last_read_ends_the_run_and_keeps_the_uploaded_code() {
        let (account, server) = holding(&["First"]);
        let id = add_local(&account.core, "New");
        let (core, password) = (Arc::clone(&account.core), account.password.clone());
        let http = interrupting_the_last_read(&server, move |_| {
            relock(&core, &password);
            None
        });

        assert!(account.core.sync_now(&http, true).unwrap().skipped);

        assert!(stored(&account.core, &id).unwrap().server_id.is_some());
        account.core.sync_now(&server.http(), true).unwrap();
        assert_eq!(
            shown(&account.core),
            numbers(&[("First", Some(1)), ("New", Some(2))])
        );
    }

    #[test]
    fn an_edit_made_during_the_last_read_stays_pending() {
        let (account, server) = holding(&["First"]);
        let id = add_local(&account.core, "New");
        let (core, edited) = (Arc::clone(&account.core), id.clone());
        let http = interrupting_the_last_read(&server, move |_| {
            core.credential_update(
                edited.clone(),
                crate::dto::CredentialPatch {
                    label: Some("Renamed".into()),
                    ..Default::default()
                },
            )
            .unwrap();
            None
        });

        account.core.sync_now(&http, true).unwrap();

        assert!(stored(&account.core, &id).unwrap().pending.identity);
        assert_eq!(
            shown(&account.core),
            numbers(&[("First", Some(1)), ("Renamed", Some(2))])
        );
    }

    #[test]
    fn a_server_that_does_not_number_its_sync_answer_gives_no_numbers() {
        let account = linked(ClientKind::Desktop);
        add_local(&account.core, "New");
        let wire = account.wire.clone();
        let created = StoredCodes::default();
        let http = FakeHttp::answering(move |req| match path_of(req).as_str() {
            CREDENTIALS_ROUTE => {
                let id = random_id();
                created.store(&id, wire.opened(req));
                Ok(wire.sealed(req, 201, &json!({ "id": id, "position": 7 })))
            }
            ME_ROUTE => Ok(wire.sealed(req, 200, &json!({}))),
            _ => {
                let rows = created.0.lock().unwrap().clone();
                Ok(wire.sealed(req, 200, &pull_body(rows)))
            }
        });

        account.core.sync_now(&http, true).unwrap();

        assert_eq!(shown(&account.core), numbers(&[("New", None)]));
    }

    #[test]
    fn a_phone_that_leaves_all_codes_keeps_a_withheld_code_in_its_place() {
        let codes = phone_codes(ClientKind::Desktop);
        let [a, b, c] = [&codes.own[0], &codes.own[1], &codes.own[2]];
        let withheld = random_id();
        let row = |id: &str, position: u32| {
            let mut row = server_credential(id, "Own");
            row["position"] = json!(position);
            row
        };
        let mut pull = pull_body(vec![row(a, 1), row(b, 3), row(c, 4)]);
        pull["withheld_ids"] = json!([withheld]);
        let all = phone(None);
        let http = codes.server(&all, pull);

        codes.assign(&http, &all, &[], &[b]).unwrap();

        assert_eq!(
            patched_csv(&codes.account, &http),
            [json!(format!("{a},{withheld},{c}"))]
        );
    }

    #[test]
    fn a_create_reference_is_saved_before_its_request_and_reused_on_every_retry() {
        for echoes in ECHOES {
            let account = linked(ClientKind::Desktop);
            let id = add_local(&account.core, "Local");
            let server = CodeServer::new(&account, echoes);
            server.then(CreateFate::Refused);
            server.then(CreateFate::Refused);
            let vault_path = account.dir.path().join("shesh.vault");
            let password = account.password.clone();
            let on_disk: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
            let (inner, seen) = (server.clone(), Arc::clone(&on_disk));
            let http = FakeHttp::answering(move |req| {
                if req.method == "POST" && path_of(req) == CREDENTIALS_ROUTE {
                    let vault = Vault::unlock(&vault_path, &password).unwrap();
                    let reference = vault
                        .list_credentials()
                        .first()
                        .and_then(|c| c.client_reference())
                        .map(String::from);
                    seen.lock().unwrap().push(reference);
                }
                inner.answer(req)
            });

            account.core.sync_now(&http, false).unwrap();
            account.core.sync_now(&http, true).unwrap();
            let restarted = reopened(&account);
            assert!(matches!(
                stored(&restarted, &id).unwrap().create_state(),
                CreateState::SentUnknown { .. }
            ));
            restarted.sync_now(&http, true).unwrap();

            let sent = server.references_sent(&http);
            assert_eq!(sent.len(), 3);
            assert!(sent.iter().all(|reference| *reference == sent[0]));
            assert_eq!(*on_disk.lock().unwrap(), vec![Some(sent[0].clone()); 3]);
            let settled = stored(&restarted, &id).unwrap();
            assert_eq!(settled.create_state(), CreateState::Confirmed);
            assert_eq!(server.rows().len(), 1);
            assert_eq!(
                settled.server_id.as_deref(),
                server.rows()[0]["id"].as_str()
            );
        }
    }

    #[test]
    fn a_create_whose_reference_could_not_be_saved_is_not_sent() {
        let account = linked(ClientKind::Desktop);
        let folder = account.core.folder_add("Work".into()).unwrap();
        let id = account
            .core
            .credential_add(CredentialInput {
                label: "Local".into(),
                secret_base32: secret(),
                folder_ids: Some(vec![folder]),
                ..CredentialInput::default()
            })
            .unwrap();
        let wire = account.wire.clone();
        let http = FakeHttp::answering(move |req| {
            let path = path_of(req);
            if path == FOLDERS_ROUTE {
                save_faults::fail_once_at(SavedFile::Vault, SaveStep::Write);
                return Ok(wire.sealed(req, 201, &json!({ "id": random_id() })));
            }
            Ok(wire.sealed(req, 200, &pull_body(Vec::new())))
        });

        assert!(account.core.sync_now(&http, false).is_err());

        assert_eq!(
            sent_lines(&http),
            vec![
                "GET /api/v1/desktop/sync".to_string(),
                format!("POST {FOLDERS_ROUTE}"),
            ]
        );
        assert_eq!(
            stored(&account.core, &id).unwrap().create_state(),
            CreateState::NotSent
        );
    }

    #[test]
    fn a_lost_create_answer_is_adopted_from_an_echoing_pull_without_a_second_create() {
        for echoes in ECHOES {
            let account = linked(ClientKind::Desktop);
            let id = add_local(&account.core, "Local");
            let server = CodeServer::new(&account, echoes);
            server.then(CreateFate::AnswerLost);
            let first = server.http();
            account.core.sync_now(&first, false).unwrap();
            let reference = server.references_sent(&first)[0].clone();

            let second = server.http();
            let report = account.core.sync_now(&second, true).unwrap();

            assert_eq!(report.errors, Vec::<String>::new());
            let local = stored(&account.core, &id).unwrap();
            assert_eq!(local.create_state(), CreateState::Confirmed);
            if echoes {
                assert_eq!(server.references_sent(&second), Vec::<String>::new());
                assert_eq!(server.rows().len(), 1);
                assert_eq!(local.server_id.as_deref(), server.rows()[0]["id"].as_str());
                assert_eq!(local.pending, PendingEdits::default());
                assert_eq!(labels(&account.core), ["Local"]);
            } else {
                assert_eq!(server.references_sent(&second), vec![reference]);
                assert_eq!(server.rows().len(), 2);
                assert_eq!(labels(&account.core), ["Local", "Local"]);
            }
        }
    }

    #[test]
    fn a_201_keeps_an_edit_made_after_the_send_and_a_200_keeps_every_group_pending() {
        for replayed in [false, true] {
            let account = linked(ClientKind::Desktop);
            let id = add_local(&account.core, "Local");
            let server_id = random_id();
            let (wire, core, local, answered_id) = (
                account.wire.clone(),
                Arc::clone(&account.core),
                id.clone(),
                server_id.clone(),
            );
            let pulled = Mutex::new(false);
            let http = FakeHttp::answering(move |req| {
                let path = path_of(req);
                if path == ClientKind::Desktop.sync_route() {
                    if std::mem::replace(&mut *pulled.lock().unwrap(), true) {
                        return Err(HttpError::Unreachable);
                    }
                    return Ok(wire.sealed(req, 200, &pull_body(Vec::new())));
                }
                if path == ME_ROUTE {
                    return Ok(wire.sealed(req, 200, &json!({})));
                }
                if !replayed {
                    core.credential_update(
                        local.clone(),
                        crate::dto::CredentialPatch {
                            label: Some("Renamed".into()),
                            ..Default::default()
                        },
                    )
                    .unwrap();
                }
                let status = if replayed { 200 } else { 201 };
                Ok(wire.sealed(req, status, &json!({ "id": answered_id })))
            });

            account.core.sync_now(&http, false).unwrap();

            let settled = stored(&account.core, &id).unwrap();
            assert_eq!(settled.server_id.as_deref(), Some(server_id.as_str()));
            assert_eq!(settled.create_state(), CreateState::Confirmed);
            let every_group = PendingEdits {
                identity: true,
                folders: true,
                totp: true,
            };
            let renamed_only = PendingEdits {
                identity: true,
                ..PendingEdits::default()
            };
            assert_eq!(
                settled.pending,
                if replayed { every_group } else { renamed_only }
            );
        }
    }

    #[test]
    fn a_replayed_create_is_compared_by_the_next_full_pull() {
        let account = linked(ClientKind::Desktop);
        let id = add_local(&account.core, "Local");
        let server_id = random_id();
        let (wire, answered_id) = (account.wire.clone(), server_id.clone());
        let pulled = Mutex::new(false);
        let replay = FakeHttp::answering(move |req| match path_of(req).as_str() {
            CREDENTIALS_ROUTE => Ok(wire.sealed(req, 200, &json!({ "id": answered_id }))),
            ME_ROUTE => Ok(wire.sealed(req, 200, &json!({}))),
            _ if std::mem::replace(&mut *pulled.lock().unwrap(), true) => {
                Err(HttpError::Unreachable)
            }
            _ => Ok(wire.sealed(req, 200, &pull_body(Vec::new()))),
        });
        account.core.sync_now(&replay, false).unwrap();
        let local = stored(&account.core, &id).unwrap();
        let mut row = server_credential(&server_id, "Local");
        row["secret_base32"] = json!(local.secret_base32);
        let wire = account.wire.clone();
        let pull = FakeHttp::answering(move |req| match path_of(req).as_str() {
            ME_ROUTE => Ok(wire.sealed(req, 200, &json!({}))),
            _ => Ok(wire.sealed(req, 200, &pull_body(vec![row.clone()]))),
        });

        account.core.sync_now(&pull, true).unwrap();

        assert_eq!(
            sent_lines(&pull),
            vec![
                "GET /api/v1/desktop/sync".to_string(),
                format!("GET {ME_ROUTE}"),
            ]
        );
        assert_eq!(
            stored(&account.core, &id).unwrap().pending,
            PendingEdits::default()
        );
    }

    fn create_answered(status: u16, body: Value) -> (Linked, String, SyncReport, Vec<String>) {
        let account = linked(ClientKind::Desktop);
        let id = add_local(&account.core, "Local");
        let wire = account.wire.clone();
        let http = FakeHttp::answering(move |req| match path_of(req).as_str() {
            CREDENTIALS_ROUTE => Ok(wire.sealed(req, status, &body)),
            ME_ROUTE => Ok(wire.sealed(req, 200, &json!({}))),
            _ => Ok(wire.sealed(req, 200, &pull_body(Vec::new()))),
        });
        let report = account.core.sync_now(&http, false).unwrap();
        let references = CodeServer::new(&account, false).references_sent(&http);
        (account, id, report, references)
    }

    #[test]
    fn a_create_in_the_server_trash_removes_the_local_code() {
        let (account, id, _report, _) =
            create_answered(409, json!({ "detail": crate::api::IN_TRASH_ERR }));

        assert_eq!(stored(&account.core, &id), None);
        assert_eq!(labels(&account.core), Vec::<String>::new());
    }

    #[test]
    fn a_create_over_the_limit_returns_to_not_sent_and_keeps_its_reference() {
        let (account, id, report, sent) = create_answered(403, json!({ "detail": LIMIT_ERR }));

        assert_eq!(report.errors, vec![LIMIT_ERR.to_string()]);
        let refused = stored(&account.core, &id).unwrap();
        assert_eq!(refused.create_state(), CreateState::NotSent);
        assert_eq!(refused.client_reference(), Some(sent[0].as_str()));

        let server = CodeServer::new(&account, true);
        let retry = server.http();
        account.core.sync_now(&retry, true).unwrap();
        assert_eq!(server.references_sent(&retry), sent);
        assert_eq!(
            stored(&account.core, &id).unwrap().create_state(),
            CreateState::Confirmed
        );
    }

    #[test]
    fn a_create_answered_without_a_readable_id_stays_sent_unknown() {
        for (status, body) in [
            (201, json!({})),
            (200, json!({ "id": "" })),
            (201, json!(7)),
        ] {
            let (account, id, _report, sent) = create_answered(status, body);

            assert_eq!(
                stored(&account.core, &id).unwrap().create_state(),
                CreateState::SentUnknown {
                    client_reference: &sent[0]
                }
            );
        }
    }

    #[test]
    fn a_deleted_unsettled_create_stays_hidden_until_an_echoing_pull_lets_it_be_deleted() {
        for echoes in ECHOES {
            let account = linked(ClientKind::Desktop);
            let id = add_local(&account.core, "Local");
            let server = CodeServer::new(&account, echoes);
            server.then(CreateFate::Refused);
            let first = server.http();
            account.core.sync_now(&first, false).unwrap();
            let reference = server.references_sent(&first)[0].clone();

            account.core.credential_delete(id.clone()).unwrap();

            let reauth = || Reauth::Password(account.password.clone());
            assert_eq!(labels(&account.core), Vec::<String>::new());
            assert!(account.core.codes_now().unwrap().is_empty());
            assert_eq!(
                account
                    .core
                    .vault_export(reauth(), "json".into(), None)
                    .unwrap()
                    .count,
                0
            );
            assert_eq!(
                code(account.core.credential_reveal(id.clone(), reauth())),
                "not_found"
            );
            assert!(account.core.code_for(id.clone(), now_unix()).is_err());
            assert_eq!(account.core.link_status().unwrap().credentials_used, 0);

            let absent = server.http();
            account.core.sync_now(&absent, true).unwrap();
            assert!(matches!(
                stored(&account.core, &id),
                Some(tombstone) if tombstone.deleted
                    && tombstone.secret_base32.is_empty()
                    && tombstone.client_reference() == Some(reference.as_str())
            ));
            assert_eq!(
                sent_lines(&absent),
                vec![
                    "GET /api/v1/desktop/sync".to_string(),
                    format!("GET {ME_ROUTE}"),
                ]
            );

            let mut late_row = server_credential(&random_id(), "Local");
            late_row["client_reference"] = json!(reference);
            server.rows.lock().unwrap().push(late_row.clone());
            let shown = server.http();
            account.core.sync_now(&shown, true).unwrap();

            if echoes {
                assert!(sent_lines(&shown).contains(&format!(
                    "DELETE {CREDENTIALS_ROUTE}/{}",
                    late_row["id"].as_str().unwrap()
                )));
                assert_eq!(server.rows(), Vec::<Value>::new());
                assert_eq!(stored(&account.core, &id), None);
                assert_eq!(labels(&account.core), Vec::<String>::new());
            } else {
                assert!(!sent_lines(&shown).iter().any(|l| l.starts_with("DELETE")));
                assert!(stored(&account.core, &id).unwrap().deleted);
                assert_eq!(labels(&account.core), ["Local"]);
            }
        }
    }

    #[test]
    fn a_lost_create_moved_into_an_organization_follows_the_shared_code_rules() {
        for change in ["none", "edit", "delete"] {
            for granted in [true, false] {
                let case = format!("{change}, granted: {granted}");
                let (account, mut org) = org_linked(true);
                let id = add_local(&account.core, "Local");
                let reference: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
                let (wire, seen, first) = (
                    account.wire.clone(),
                    Arc::clone(&reference),
                    org.granting(&account),
                );
                let lost = FakeHttp::answering(move |req| match path_of(req).as_str() {
                    CREDENTIALS_ROUTE => {
                        *seen.lock().unwrap() = wire.opened(req)["client_reference"]
                            .as_str()
                            .map(String::from);
                        Err(HttpError::Unreachable)
                    }
                    ME_ROUTE => Ok(wire.sealed(req, 200, &json!({}))),
                    _ => Ok(wire.sealed(req, 200, &first)),
                });
                account.core.sync_now(&lost, true).unwrap();
                let reference = reference.lock().unwrap().clone().unwrap();
                let secret = stored(&account.core, &id).unwrap().secret_base32;
                match change {
                    "edit" => account
                        .core
                        .credential_update(
                            id.clone(),
                            CredentialPatch {
                                label: Some("Renamed".into()),
                                ..CredentialPatch::default()
                            },
                        )
                        .unwrap(),
                    "delete" => account.core.credential_delete(id.clone()).unwrap(),
                    _ => {}
                }
                if !granted {
                    org.org_id = random_id();
                }
                let shared_id = random_id();
                let mut moved = server_credential(&shared_id, "Local");
                moved["secret_base32"] = json!(secret);
                moved["is_shared"] = json!(true);
                moved["collection_ids"] = json!([org.collection_id]);
                moved["shared_by"] = json!("manager@example.com");
                moved["client_reference"] = json!(reference);
                let mut answer = if granted {
                    org.granting(&account)
                } else {
                    org.without_a_policy(&account)
                };
                answer["credentials"].as_array_mut().unwrap().push(moved);
                let wire = account.wire.clone();
                let pull = FakeHttp::answering(move |req| match path_of(req).as_str() {
                    ME_ROUTE => Ok(wire.sealed(req, 200, &json!({}))),
                    _ => Ok(wire.sealed(req, 200, &answer)),
                });

                account.core.sync_now(&pull, true).unwrap();

                assert_eq!(
                    sent_lines(&pull),
                    vec![
                        format!("GET {}", ClientKind::Desktop.sync_route()),
                        format!("GET {ME_ROUTE}"),
                    ],
                    "{case}"
                );
                let local = with_vault(&account.core, |v| {
                    v.data()
                        .credentials
                        .iter()
                        .find(|c| c.server_id.as_deref() == Some(shared_id.as_str()))
                        .cloned()
                })
                .unwrap();
                assert!(local.is_shared && !local.deleted, "{case}");
                assert_eq!(local.collection_ids, [org.collection_id.clone()], "{case}");
                assert_eq!(
                    local.shared_by.as_deref(),
                    Some("manager@example.com"),
                    "{case}"
                );
                assert_eq!(local.label, "Local", "{case}");
                assert_eq!(local.pending, PendingEdits::default(), "{case}");
                assert_eq!(
                    account
                        .core
                        .code_for(local.id.to_string(), now_unix())
                        .is_ok(),
                    granted,
                    "{case}"
                );
            }
        }
    }

    #[test]
    fn a_new_link_drops_the_tombstones_of_unsettled_creates() {
        let (_dir, core) = unlocked(ClientKind::Desktop);
        let deleted = add_local(&core, "Deleted");
        let kept = add_local(&core, "Kept");
        core.edit(|v| {
            for c in v.data_mut().credentials.iter_mut() {
                c.mark_create_sent();
            }
            Ok(((), true))
        })
        .unwrap();
        core.credential_delete(deleted.clone()).unwrap();
        assert!(stored(&core, &deleted).is_some());

        link_again(&core);

        assert_eq!(stored(&core, &deleted), None);
        assert!(matches!(
            stored(&core, &kept).unwrap().create_state(),
            CreateState::SentUnknown { .. }
        ));
    }

    const SUSPENSIONS: [&str; 2] = ["account_suspended", "organization_suspended"];

    #[derive(Clone, Copy, Debug)]
    enum AccountCall {
        Sync,
        Account,
        Phones,
        PhoneAssign,
        Devices,
        DeviceRevoke,
    }

    impl AccountCall {
        const ALL: [AccountCall; 6] = [
            AccountCall::Sync,
            AccountCall::Account,
            AccountCall::Phones,
            AccountCall::PhoneAssign,
            AccountCall::Devices,
            AccountCall::DeviceRevoke,
        ];

        fn run(self, core: &Core, http: &FakeHttp) -> Result<(), CoreError> {
            match self {
                AccountCall::Sync => core.sync_now(http, true).map(drop),
                AccountCall::Account => core.account_info(http).map(drop),
                AccountCall::Phones => core.phones_list(http).map(drop),
                AccountCall::PhoneAssign => core
                    .phone_assign(http, random_id(), Vec::new(), Vec::new())
                    .map(drop),
                AccountCall::Devices => core.devices_list(http).map(drop),
                AccountCall::DeviceRevoke => {
                    listed_without_this_device(core);
                    core.device_revoke(http, random_id())
                }
            }
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum SuspendedAt {
        FirstAnswer,
        Refresh,
        RetryAfterRefresh,
    }

    fn suspending(wire: &Wire, suspension: &'static str, at: SuspendedAt) -> FakeHttp {
        let wire = wire.clone();
        let fresh = random_id();
        FakeHttp::answering(move |req| {
            let refusal = wire.sealed(req, 403, &json!({ "detail": suspension }));
            let refresh = path_of(req) == wire.kind.link_refresh_route();
            let with_fresh =
                req.header("Authorization") == Some(format!("Bearer {fresh}").as_str());
            Ok(match at {
                SuspendedAt::FirstAnswer => refusal,
                SuspendedAt::Refresh if refresh => refusal,
                SuspendedAt::RetryAfterRefresh if refresh => {
                    wire.sealed(req, 200, &json!({ "access_token": fresh }))
                }
                SuspendedAt::RetryAfterRefresh if with_fresh => refusal,
                _ => plain(401, r#"{"detail":"invalid_token"}"#),
            })
        })
    }

    fn local_id(core: &Core, label: &str) -> String {
        with_vault(core, |v| {
            v.list_credentials()
                .iter()
                .find(|c| c.label == label)
                .map(|c| c.id.to_string())
                .unwrap()
        })
    }

    fn assert_denied_and_locked(account: &Linked, own: &str, context: &str) {
        let core = &account.core;
        assert!(
            with_vault(core, |v| v.server_denied()
                && v.org_collections().is_empty()
                && v.get_credential(parse_id(own).unwrap()).is_some()),
            "{context}"
        );
        assert!(!holds_shared_codes(core), "{context}");
        let data = core.list_data().unwrap();
        assert!(
            data.credentials.is_empty() && data.collections.is_empty(),
            "{context}"
        );
        assert!(core.codes_now().unwrap().is_empty(), "{context}");
        assert!(core.policy_status().unwrap().codes_locked, "{context}");
        assert_eq!(
            code(core.code_for(own.to_string(), now_unix())),
            crate::core::CODES_LOCKED_ERR,
            "{context}"
        );
        assert_eq!(
            code(
                core.credential_reveal(own.to_string(), Reauth::Password(account.password.clone()))
            ),
            crate::core::CODES_LOCKED_ERR,
            "{context}"
        );
    }

    #[test]
    fn a_suspension_answered_to_any_account_call_denies_and_locks_every_code() {
        for suspension in SUSPENSIONS {
            for server_check in [false, true] {
                let (account, server) = org_linked(true);
                let own = local_id(&account.core, "Own");
                for call in AccountCall::ALL {
                    for at in [
                        SuspendedAt::FirstAnswer,
                        SuspendedAt::Refresh,
                        SuspendedAt::RetryAfterRefresh,
                    ] {
                        let context =
                            format!("{suspension}, check {server_check}, {call:?}, {at:?}");
                        synced(&account, server.granting_checked(&account, server_check));
                        assert!(shared_visible(&account.core), "{context}");
                        let http = suspending(&account.wire, suspension, at);

                        assert_eq!(
                            code(call.run(&account.core, &http)),
                            suspension,
                            "{context}"
                        );

                        assert_denied_and_locked(&account, &own, &context);
                        assert!(!needs_reauth(&account.core), "{context}");
                        assert!(account.core.link_status().unwrap().linked, "{context}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_suspension_in_the_middle_of_a_run_stops_it_and_denies() {
        for suspension in SUSPENSIONS {
            let (account, server) = org_linked(true);
            synced(&account, server.granting(&account));
            let own = local_id(&account.core, "Own");
            add_local(&account.core, "Unsent");
            let wire = account.wire.clone();
            let answer = server.granting(&account);
            let http = FakeHttp::answering(move |req| {
                if path_of(req) == wire.kind.sync_route() {
                    return Ok(wire.sealed(req, 200, &answer));
                }
                Ok(wire.sealed(req, 403, &json!({ "detail": suspension })))
            });

            assert_eq!(code(account.core.sync_now(&http, true)), suspension);

            assert_eq!(
                http.sent().iter().map(line).collect::<Vec<_>>(),
                [
                    "GET /api/v1/desktop/sync".to_string(),
                    format!("POST {CREDENTIALS_ROUTE}"),
                ]
            );
            assert_denied_and_locked(&account, &own, suspension);
        }
    }

    #[test]
    fn an_operation_that_started_before_a_suspension_is_skipped() {
        for server_check in [false, true] {
            let (account, server) = org_linked(true);
            synced(&account, server.granting_checked(&account, server_check));
            let own = local_id(&account.core, "Own");
            let wire = account.wire.clone();
            let core = Arc::clone(&account.core);
            let answer = server.granting_checked(&account, server_check);
            let http = FakeHttp::answering(move |req| {
                let suspend = suspending(&wire, "organization_suspended", SuspendedAt::FirstAnswer);
                assert_eq!(code(core.phones_list(&suspend)), "organization_suspended");
                Ok(wire.sealed(req, 200, &answer))
            });

            let report = account.core.sync_now(&http, true).unwrap();

            assert!(report.skipped);
            assert_eq!(http.sent().len(), 1);
            assert_denied_and_locked(&account, &own, &format!("check {server_check}"));
        }
    }

    #[test]
    fn only_a_sync_that_started_after_a_suspension_lifts_it() {
        for server_check in [false, true] {
            let (account, server) = org_linked(true);
            synced(&account, server.granting_checked(&account, server_check));
            let own = local_id(&account.core, "Own");
            let suspend = suspending(&account.wire, "account_suspended", SuspendedAt::FirstAnswer);
            assert_eq!(
                code(account.core.account_info(&suspend)),
                "account_suspended"
            );

            let me = me_with(&account, json!({ "id": account.user_id }));
            account.core.account_info(&me).unwrap();
            assert_denied_and_locked(&account, &own, &format!("check {server_check}"));

            synced(&account, server.granting_checked(&account, server_check));

            assert!(!with_vault(&account.core, |v| v.server_denied()));
            assert!(shared_visible(&account.core));
            assert!(account.core.code_for(own, now_unix()).is_ok());
            relock(&account.core, &account.password);
            assert!(shared_visible(&account.core));
        }
    }

    #[test]
    fn a_relink_poll_answering_a_suspension_denies_the_link_it_would_replace() {
        for suspension in SUSPENSIONS {
            let (account, server) = org_linked(true);
            synced(&account, server.granting(&account));
            let own = local_id(&account.core, "Own");
            start_link(&account.core, &random_id());
            let http = FakeHttp::answering(move |_| {
                Ok(plain(403, &json!({ "detail": suspension }).to_string()))
            });

            assert_eq!(code(account.core.link_poll(&http)), suspension);

            assert_denied_and_locked(&account, &own, suspension);
            assert!(account.core.link_status().unwrap().linked);
        }
    }

    #[test]
    fn a_first_link_whose_account_read_answers_a_suspension_ends_unlinked_and_locks_nothing() {
        for suspension in SUSPENSIONS {
            let (_dir, core) = unlocked(ClientKind::Desktop);
            let own = add_local(&core, "Own");
            let mut server = LinkServer::new(&core, None, IdFrom::Me);
            server.new_me_answer =
                Some(Ok(plain(403, &json!({ "detail": suspension }).to_string())));
            let http = server.http();
            core.link_start(&http, Some(SERVER.into())).unwrap();
            assert!(core.link_poll(&http).unwrap().connected);

            assert_eq!(code(core.link_finalize(&http)), suspension);

            assert!(!core.link_status().unwrap().linked);
            assert_eq!(core.pending_link().unwrap(), None);
            assert!(!with_vault(&core, |v| v.server_denied()));
            assert!(core.code_for(own, now_unix()).is_ok());
            assert!(!core.policy_status().unwrap().codes_locked);
        }
    }

    #[test]
    fn a_first_link_poll_answering_a_suspension_locks_nothing() {
        for suspension in SUSPENSIONS {
            let (_dir, core) = unlocked(ClientKind::Desktop);
            let own = add_local(&core, "Own");
            start_link(&core, &random_id());
            let http = FakeHttp::answering(move |_| {
                Ok(plain(403, &json!({ "detail": suspension }).to_string()))
            });

            assert_eq!(code(core.link_poll(&http)), suspension);

            assert!(!with_vault(&core, |v| v.server_denied()));
            assert!(core.pending_link().unwrap().is_some());
            assert_eq!(labels(&core), ["Own"]);
            assert!(core.code_for(own, now_unix()).is_ok());
            assert!(!core.policy_status().unwrap().codes_locked);
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum CodesLock {
        Denied,
        CheckOverdue,
    }

    #[test]
    fn reveal_export_and_code_for_refuse_own_and_shared_codes_while_the_codes_are_locked() {
        for lock in [CodesLock::Denied, CodesLock::CheckOverdue] {
            let (account, server) = org_linked(true);
            let server_check = matches!(lock, CodesLock::CheckOverdue);
            synced(&account, server.granting_checked(&account, server_check));
            let own = local_id(&account.core, "Own");
            let shared = server.shared_local_id(&account.core);
            let reauth = || Reauth::Password(account.password.clone());
            let export = || account.core.vault_export(reauth(), "json".into(), None);
            assert_eq!(export().unwrap().count, 2);
            for id in [&own, &shared] {
                assert!(account.core.credential_reveal(id.clone(), reauth()).is_ok());
                assert!(account.core.code_for(id.clone(), now_unix()).is_ok());
            }

            match lock {
                CodesLock::Denied => {
                    let suspend = suspending(
                        &account.wire,
                        "organization_suspended",
                        SuspendedAt::FirstAnswer,
                    );
                    assert_eq!(
                        code(account.core.phones_list(&suspend)),
                        "organization_suspended"
                    );
                }
                CodesLock::CheckOverdue => account
                    .core
                    .edit(|v| {
                        v.set_last_server_check(now_unix() as i64 - 2 * 3600);
                        Ok(((), true))
                    })
                    .unwrap(),
            }

            assert_eq!(code(export()), crate::core::CODES_LOCKED_ERR, "{lock:?}");
            for id in [&own, &shared] {
                assert_eq!(
                    code(account.core.credential_reveal(id.clone(), reauth())),
                    crate::core::CODES_LOCKED_ERR,
                    "{lock:?}"
                );
                assert_eq!(
                    code(account.core.code_for(id.clone(), now_unix())),
                    crate::core::CODES_LOCKED_ERR,
                    "{lock:?}"
                );
            }
        }
    }

    fn opened_with(wire: &Wire, req: &HttpRequest) -> Option<Value> {
        let nonce = req.header(NONCE_HEADER)?;
        let aad = request_aad(
            wire.kind,
            &req.method,
            &path_of(req),
            &wire.install_id,
            nonce,
        );
        let envelope: Value = serde_json::from_slice(req.body.as_ref()?).ok()?;
        let (_media, plain) =
            server_open_request(wire.kind, &wire.server_private, &envelope, &aad).ok()?;
        serde_json::from_slice(&plain).ok()
    }

    struct RotatedKey {
        http: FakeHttp,
        bodies: Arc<Mutex<Vec<Value>>>,
    }

    fn rotating_the_server_key_on_refresh(
        account: &Linked,
        answer: impl Fn(&HttpRequest) -> Value + Send + Sync + 'static,
    ) -> RotatedKey {
        let rotated = generate_keypair();
        let new_wire = Wire {
            server_private: rotated.private_key,
            ..account.wire.clone()
        };
        let old = account.token.clone();
        let fresh = random_id();
        let bodies = Arc::new(Mutex::new(Vec::new()));
        let opened = Arc::clone(&bodies);
        let http = FakeHttp::answering(move |req| {
            if path_of(req) == new_wire.kind.link_refresh_route() {
                return Ok(new_wire.sealed(
                    req,
                    200,
                    &json!({ "access_token": fresh, "transport_server_public_key": rotated.public_key }),
                ));
            }
            if req.header("Authorization") == Some(format!("Bearer {old}").as_str()) {
                return Ok(plain(401, r#"{"detail":"invalid_token"}"#));
            }
            if req.body.as_ref().is_some_and(|b| !b.is_empty()) {
                match opened_with(&new_wire, req) {
                    Some(body) => opened.lock().unwrap().push(body),
                    None => {
                        return Ok(plain(
                            400,
                            r#"{"detail":"desktop_transport_request_invalid"}"#,
                        ))
                    }
                }
            }
            Ok(new_wire.sealed(req, 200, &answer(req)))
        });
        RotatedKey { http, bodies }
    }

    #[test]
    fn a_run_seals_every_body_after_a_refresh_with_the_server_key_it_returned() {
        let account = linked(ClientKind::Desktop);
        add_local(&account.core, "Local");
        let created = random_id();
        let answer_id = created.clone();
        let stored = StoredCodes::default();
        let rotated =
            rotating_the_server_key_on_refresh(&account, move |req| match path_of(req).as_str() {
                CREDENTIALS_ROUTE => {
                    stored.store(&answer_id, server_credential(&answer_id, "Local"));
                    json!({ "id": answer_id })
                }
                ME_ROUTE => json!({}),
                _ => stored.pull(),
            });

        let report = account.core.sync_now(&rotated.http, false).unwrap();

        assert_eq!(report.errors, Vec::<String>::new());
        assert_eq!(report.pushed, 1);
        assert_eq!(
            rotated.http.sent().iter().map(line).collect::<Vec<_>>(),
            [
                "GET /api/v1/desktop/sync".to_string(),
                "POST /api/auth/desktop/refresh".to_string(),
                "GET /api/v1/desktop/sync".to_string(),
                format!("POST {CREDENTIALS_ROUTE}"),
                format!("GET {ME_ROUTE}"),
                "GET /api/v1/desktop/sync".to_string(),
            ]
        );
        assert_eq!(rotated.bodies.lock().unwrap()[0]["label"], "Local");
        assert!(with_vault(&account.core, |v| v
            .list_credentials()
            .iter()
            .any(|c| c.server_id.as_deref() == Some(created.as_str()))));
    }

    #[test]
    fn an_account_call_retried_after_a_refresh_seals_with_the_server_key_it_returned() {
        let account = linked(ClientKind::Desktop);
        let rotated = rotating_the_server_key_on_refresh(&account, |_| json!({ "ok": true }));
        let pin = format!("{:06}", rand::random::<u32>() % 1_000_000);

        account
            .core
            .phone_update_pin(&rotated.http, random_id(), pin.clone(), random_id())
            .unwrap();

        assert_eq!(rotated.http.sent().len(), 3);
        assert_eq!(rotated.bodies.lock().unwrap()[0]["pin"], pin);
    }

    fn edited_code(
        account: &Linked,
        server_id: &str,
        pending: PendingEdits,
        rejected: crate::vault::RejectedEdits,
    ) -> String {
        let mut code = credential("Synced", Some(server_id.to_string()), false);
        code.pending = pending;
        code.rejected = rejected;
        let mut id = None;
        account
            .core
            .edit(|v| {
                id = Some(v.add_credential(code));
                Ok(((), true))
            })
            .unwrap();
        id.unwrap().to_string()
    }

    fn editing(
        account: &Linked,
        server_id: &str,
        edit_answer: impl Fn(&HttpRequest) -> (u16, Value) + Send + Sync + 'static,
    ) -> FakeHttp {
        let wire = account.wire.clone();
        let row = server_credential(server_id, "Synced before");
        FakeHttp::answering(move |req| {
            let path = path_of(req);
            let (status, body) = if path == wire.kind.sync_route() {
                (200, pull_body(vec![row.clone()]))
            } else if path == ME_ROUTE {
                (200, json!({}))
            } else {
                edit_answer(req)
            };
            Ok(wire.sealed(req, status, &body))
        })
    }

    fn accepting(account: &Linked, server_id: &str) -> FakeHttp {
        editing(account, server_id, |_| (200, json!({})))
    }

    fn rotate_line(server_id: &str) -> String {
        format!("POST {CREDENTIALS_ROUTE}/{server_id}/rotate")
    }

    fn put_line(server_id: &str) -> String {
        format!("PUT {CREDENTIALS_ROUTE}/{server_id}")
    }

    fn sync_line() -> String {
        format!("GET {}", ClientKind::Desktop.sync_route())
    }

    fn me_line() -> String {
        format!("GET {ME_ROUTE}")
    }

    fn renamed_with_a_new_secret() -> PendingEdits {
        PendingEdits {
            identity: true,
            totp: true,
            ..PendingEdits::default()
        }
    }

    fn rejected_shown(core: &Core, id: &str) -> Vec<crate::dto::RejectedEditDto> {
        core.list_data()
            .unwrap()
            .credentials
            .into_iter()
            .find(|c| c.id == id)
            .unwrap()
            .rejected
    }

    fn rejected_with(group: crate::dto::EditGroup, code: &str) -> Vec<crate::dto::RejectedEditDto> {
        vec![crate::dto::RejectedEditDto {
            group,
            code: code.to_string(),
        }]
    }

    fn secret_rejected(code: &str) -> crate::vault::RejectedEdits {
        crate::vault::RejectedEdits {
            totp: Some(code.to_string()),
            ..Default::default()
        }
    }

    #[test]
    fn an_edit_sends_the_new_secret_before_the_new_name() {
        let account = linked(ClientKind::Desktop);
        let server_id = random_id();
        let id = edited_code(
            &account,
            &server_id,
            renamed_with_a_new_secret(),
            Default::default(),
        );
        let http = accepting(&account, &server_id);

        let report = account.core.sync_now(&http, false).unwrap();

        assert_eq!(report.errors, Vec::<String>::new());
        assert_eq!(
            sent_lines(&http),
            [
                sync_line(),
                rotate_line(&server_id),
                put_line(&server_id),
                me_line()
            ]
        );
        assert_eq!(
            stored(&account.core, &id).unwrap().pending,
            PendingEdits::default()
        );
    }

    #[test]
    fn no_name_is_sent_while_the_secret_change_is_pending_or_rejected() {
        let account = linked(ClientKind::Desktop);
        let server_id = random_id();
        let id = edited_code(
            &account,
            &server_id,
            renamed_with_a_new_secret(),
            Default::default(),
        );
        let failing = editing(&account, &server_id, |_| (503, json!({ "detail": "busy" })));

        let report = account.core.sync_now(&failing, false).unwrap();

        assert_eq!(report.errors, ["cred_push_failed"]);
        assert_eq!(
            sent_lines(&failing),
            [sync_line(), rotate_line(&server_id), me_line()]
        );
        let kept = stored(&account.core, &id).unwrap();
        assert_eq!(kept.pending, renamed_with_a_new_secret());
        assert!(kept.rejected.is_empty());

        let account = linked(ClientKind::Desktop);
        let server_id = random_id();
        edited_code(
            &account,
            &server_id,
            renamed_with_a_new_secret(),
            secret_rejected("invalid_base32_secret"),
        );
        let http = accepting(&account, &server_id);

        account.core.sync_now(&http, false).unwrap();

        assert_eq!(sent_lines(&http), [sync_line(), me_line()]);
    }

    #[test]
    fn a_rejected_secret_change_still_sends_the_folder_move_alone() {
        let account = linked(ClientKind::Desktop);
        let (server_id, folder_server_id) = (random_id(), random_id());
        let folder = Uuid::new_v4();
        let mut moved = credential("Synced", Some(server_id.clone()), false);
        moved.folder_ids = vec![folder];
        moved.pending = PendingEdits {
            identity: true,
            folders: true,
            totp: true,
        };
        moved.rejected = secret_rejected("invalid_base32_secret");
        let mut id = None;
        account
            .core
            .edit(|v| {
                v.data_mut().folders.push(crate::vault::Folder {
                    id: folder,
                    name: "Work".into(),
                    server_id: Some(folder_server_id.clone()),
                    position: 0,
                    updated_at: 0,
                    deleted: false,
                    pending_rename: false,
                });
                id = Some(v.add_credential(moved));
                Ok(((), true))
            })
            .unwrap();
        let id = id.unwrap().to_string();
        let wire = account.wire.clone();
        let (row, folder_row) = (
            server_credential(&server_id, "Synced before"),
            json!([{ "id": folder_server_id, "name": "Work" }]),
        );
        let http = FakeHttp::answering(move |req| {
            let body = if path_of(req) == wire.kind.sync_route() {
                let mut pull = pull_body(vec![row.clone()]);
                pull["folders"] = folder_row.clone();
                pull
            } else {
                json!({})
            };
            Ok(wire.sealed(req, 200, &body))
        });

        account.core.sync_now(&http, false).unwrap();

        assert_eq!(
            sent_lines(&http),
            [sync_line(), put_line(&server_id), me_line()]
        );
        let put = http
            .sent()
            .into_iter()
            .find(|req| req.method == "PUT")
            .unwrap();
        assert_eq!(
            account.wire.opened(&put),
            json!({ "folder_ids": [folder_server_id] })
        );
        let kept = stored(&account.core, &id).unwrap();
        assert_eq!(kept.pending, renamed_with_a_new_secret());
        assert_eq!(kept.rejected, secret_rejected("invalid_base32_secret"));
    }

    #[test]
    fn a_known_refusal_code_marks_its_group_rejected_and_the_run_goes_on() {
        let cases = [
            (
                PendingEdits {
                    totp: true,
                    ..PendingEdits::default()
                },
                "POST",
                400,
                "invalid_base32_secret",
                crate::dto::EditGroup::Totp,
            ),
            (
                PendingEdits {
                    totp: true,
                    ..PendingEdits::default()
                },
                "POST",
                403,
                "vault_credential_read_only",
                crate::dto::EditGroup::Totp,
            ),
            (
                PendingEdits {
                    identity: true,
                    ..PendingEdits::default()
                },
                "PUT",
                403,
                "vault_credential_label_read_only",
                crate::dto::EditGroup::Identity,
            ),
        ];
        for (pending, refused_method, status, detail, group) in cases {
            let account = linked(ClientKind::Desktop);
            let server_id = random_id();
            let id = edited_code(&account, &server_id, pending.clone(), Default::default());
            let http = editing(&account, &server_id, move |req| {
                if req.method == refused_method {
                    (status, json!({ "detail": detail }))
                } else {
                    (200, json!({}))
                }
            });

            let report = account.core.sync_now(&http, false).unwrap();

            assert_eq!(report.errors, Vec::<String>::new(), "{detail}");
            assert_eq!(sent_lines(&http).last(), Some(&me_line()), "{detail}");
            assert_eq!(
                rejected_shown(&account.core, &id),
                rejected_with(group, detail),
                "{detail}"
            );
            assert_eq!(stored(&account.core, &id).unwrap().pending, pending);
        }
    }

    #[test]
    fn a_validation_answer_rejects_the_group_of_the_field_it_names() {
        let cases = [
            ("PUT", "label", crate::dto::EditGroup::Identity),
            ("POST", "digits", crate::dto::EditGroup::Totp),
        ];
        for (refused_method, field, group) in cases {
            let account = linked(ClientKind::Desktop);
            let server_id = random_id();
            let pending = if refused_method == "PUT" {
                PendingEdits {
                    identity: true,
                    ..PendingEdits::default()
                }
            } else {
                PendingEdits {
                    totp: true,
                    ..PendingEdits::default()
                }
            };
            let id = edited_code(&account, &server_id, pending, Default::default());
            let http = editing(&account, &server_id, move |req| {
                assert_eq!(req.method, refused_method);
                (
                    422,
                    json!({ "detail": [{
                        "loc": ["body", field],
                        "msg": "Value error",
                        "type": "value_error",
                    }] }),
                )
            });

            account.core.sync_now(&http, false).unwrap();

            assert_eq!(
                rejected_shown(&account.core, &id),
                rejected_with(group, crate::sync::INVALID_VALUE_ERR),
                "{field}"
            );
        }
    }

    #[test]
    fn any_other_answer_to_an_edit_is_retried() {
        let answers = [
            (400, json!({ "detail": "unknown_refusal" })),
            (403, json!({ "detail": "not_allowed_to_manage_collection" })),
            (404, json!({ "detail": "credential_not_found" })),
            (409, json!({ "detail": "org_vault_locked" })),
            (
                422,
                json!({ "detail": [{ "loc": ["body"], "msg": "m", "type": "t" }] }),
            ),
            (429, json!({ "detail": "too_many_requests" })),
            (500, json!({ "detail": "internal_error" })),
            (502, json!("bad gateway")),
        ];
        for (status, body) in answers {
            let account = linked(ClientKind::Desktop);
            let server_id = random_id();
            let id = edited_code(
                &account,
                &server_id,
                PendingEdits {
                    totp: true,
                    ..PendingEdits::default()
                },
                Default::default(),
            );
            let refusing = editing(&account, &server_id, move |_| (status, body.clone()));
            account.core.sync_now(&refusing, false).unwrap();
            assert!(rejected_shown(&account.core, &id).is_empty(), "{status}");

            let http = accepting(&account, &server_id);
            account.core.sync_now(&http, true).unwrap();

            assert_eq!(
                sent_lines(&http),
                [sync_line(), rotate_line(&server_id), me_line()],
                "{status}"
            );
            assert_eq!(
                stored(&account.core, &id).unwrap().pending,
                PendingEdits::default()
            );
        }
    }

    #[test]
    fn a_rejection_survives_a_restart_and_a_pull_and_is_not_retried() {
        let account = linked(ClientKind::Desktop);
        let server_id = random_id();
        let id = edited_code(
            &account,
            &server_id,
            renamed_with_a_new_secret(),
            Default::default(),
        );
        let refusing = editing(&account, &server_id, |_| {
            (400, json!({ "detail": "invalid_base32_secret" }))
        });
        account.core.sync_now(&refusing, false).unwrap();
        assert_eq!(
            sent_lines(&refusing),
            [sync_line(), rotate_line(&server_id), me_line()]
        );

        let restarted = reopened(&account);
        let expected = rejected_with(crate::dto::EditGroup::Totp, "invalid_base32_secret");
        assert_eq!(rejected_shown(&restarted, &id), expected);

        let http = accepting(&account, &server_id);
        restarted.sync_now(&http, true).unwrap();

        assert_eq!(sent_lines(&http), [sync_line(), me_line()]);
        assert_eq!(rejected_shown(&restarted, &id), expected);
        assert_eq!(rejected_shown(&reopened(&account), &id), expected);
    }

    #[test]
    fn the_next_user_edit_of_a_rejected_group_clears_it() {
        let account = linked(ClientKind::Desktop);
        let server_id = random_id();
        let id = edited_code(
            &account,
            &server_id,
            PendingEdits {
                folders: true,
                totp: true,
                ..PendingEdits::default()
            },
            crate::vault::RejectedEdits {
                folders: Some("invalid_value".into()),
                totp: Some("invalid_base32_secret".into()),
                ..Default::default()
            },
        );

        account
            .core
            .credential_update(
                id.clone(),
                CredentialPatch {
                    label: Some("Renamed".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(rejected_shown(&account.core, &id).len(), 2);

        account
            .core
            .credentials_bulk_folder(
                vec![id.clone()],
                Some(account.core.folder_add("Work".into()).unwrap()),
            )
            .unwrap();
        assert_eq!(
            rejected_shown(&account.core, &id),
            rejected_with(crate::dto::EditGroup::Totp, "invalid_base32_secret")
        );

        account
            .core
            .credential_update(
                id.clone(),
                CredentialPatch {
                    secret_base32: Some(secret()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(rejected_shown(&account.core, &id).is_empty());

        let http = accepting(&account, &server_id);
        account.core.sync_now(&http, false).unwrap();
        assert!(sent_lines(&http).contains(&rotate_line(&server_id)));
    }

    #[test]
    fn a_refusal_rejects_nothing_when_the_value_changed_after_the_send() {
        let account = linked(ClientKind::Desktop);
        let server_id = random_id();
        let id = edited_code(
            &account,
            &server_id,
            PendingEdits {
                totp: true,
                ..PendingEdits::default()
            },
            Default::default(),
        );
        let (core, local) = (Arc::clone(&account.core), id.clone());
        let http = editing(&account, &server_id, move |_| {
            core.credential_update(
                local.clone(),
                CredentialPatch {
                    secret_base32: Some(secret()),
                    ..Default::default()
                },
            )
            .unwrap();
            (400, json!({ "detail": "invalid_base32_secret" }))
        });

        account.core.sync_now(&http, false).unwrap();

        let kept = stored(&account.core, &id).unwrap();
        assert!(kept.rejected.is_empty());
        assert!(kept.pending.totp);
    }

    fn me_answering(account: &Linked, me: Value) {
        let wire = account.wire.clone();
        let http = FakeHttp::answering(move |req| Ok(wire.sealed(req, 200, &me)));
        account.core.account_info(&http).unwrap();
    }

    fn try_add(core: &Core) -> Result<String, CoreError> {
        core.credential_add(CredentialInput {
            label: random_id(),
            secret_base32: secret(),
            ..CredentialInput::default()
        })
    }

    fn room_left(core: &Core) -> Option<u32> {
        core.link_status().unwrap().credential_room
    }

    fn import_items(count: usize) -> Vec<crate::dto::ImportItemDto> {
        (0..count)
            .map(|_| crate::dto::ImportItemDto {
                label: random_id(),
                account: None,
                secret_base32: secret(),
                logo: None,
                tags: Vec::new(),
                algorithm: None,
                digits: None,
                period: None,
            })
            .collect()
    }

    fn add_synced(core: &Core, label: &str, server_id: &str, is_shared: bool) -> String {
        core.edit(|v| {
            Ok((
                v.add_credential(credential(label, Some(server_id.to_string()), is_shared))
                    .to_string(),
                true,
            ))
        })
        .unwrap()
    }

    #[test]
    fn a_personal_account_counts_only_its_own_codes_against_the_plan() {
        let account = linked(ClientKind::Desktop);
        add_synced(&account.core, "Shared", &random_id(), true);
        add_local(&account.core, "Own");
        me_answering(
            &account,
            json!({ "plan_max_credentials": 2, "credential_room": 50 }),
        );

        assert_eq!(room_left(&account.core), Some(1));
        try_add(&account.core).unwrap();
        assert_eq!(code(try_add(&account.core)), LIMIT_ERR);
        let status = account.core.link_status().unwrap();
        assert_eq!(status.credentials_used, 2);
        assert_eq!(status.credential_room, Some(0));
    }

    #[test]
    fn an_organization_room_of_null_is_unlimited() {
        let account = linked(ClientKind::Desktop);
        me_answering(
            &account,
            json!({
                "organization_name": "Acme Ltd",
                "plan_max_credentials": 1,
                "credential_room": null,
            }),
        );

        for _ in 0..3 {
            try_add(&account.core).unwrap();
        }
        assert_eq!(room_left(&account.core), None);
        assert_eq!(
            account
                .core
                .vault_import(import_items(2), false)
                .unwrap()
                .imported,
            2
        );
    }

    #[test]
    fn an_organization_room_is_used_up_by_codes_added_since_the_account_answer() {
        let account = linked(ClientKind::Desktop);
        add_synced(&account.core, "Shared", &random_id(), true);
        add_local(&account.core, "Own");
        me_answering(
            &account,
            json!({
                "organization_name": "Acme Ltd",
                "plan_max_credentials": 100,
                "credential_room": 2,
            }),
        );

        assert_eq!(room_left(&account.core), Some(2));
        try_add(&account.core).unwrap();
        try_add(&account.core).unwrap();
        assert_eq!(room_left(&account.core), Some(0));
        assert_eq!(code(try_add(&account.core)), LIMIT_ERR);
    }

    #[test]
    fn an_organization_room_is_used_up_by_an_import_since_the_account_answer() {
        let account = linked(ClientKind::Desktop);
        me_answering(
            &account,
            json!({
                "organization_name": "Acme Ltd",
                "plan_max_credentials": 100,
                "credential_room": 2,
            }),
        );

        let result = account.core.vault_import(import_items(3), false).unwrap();

        assert_eq!((result.imported, result.limit_skipped), (2, 1));
        assert_eq!(room_left(&account.core), Some(0));
        assert_eq!(code(try_add(&account.core)), LIMIT_ERR);
    }

    #[test]
    fn an_organization_room_is_used_up_by_codes_a_later_pull_brings() {
        let account = linked(ClientKind::Desktop);
        add_local(&account.core, "Own");
        me_answering(
            &account,
            json!({
                "organization_name": "Acme Ltd",
                "plan_max_credentials": 100,
                "credential_room": 3,
            }),
        );
        let wire = account.wire.clone();
        let stored = StoredCodes::default();
        for label in ["Web one", "Web two"] {
            let id = random_id();
            stored.store(&id, server_credential(&id, label));
        }
        let http = FakeHttp::answering(move |req| match path_of(req).as_str() {
            CREDENTIALS_ROUTE => {
                let id = random_id();
                stored.store(&id, wire.opened(req));
                Ok(wire.sealed(req, 201, &json!({ "id": id })))
            }
            ME_ROUTE => Ok(plain(500, "")),
            _ => Ok(wire.sealed(req, 200, &stored.pull())),
        });

        account.core.sync_now(&http, true).unwrap();

        assert!(with_vault(&account.core, |v| v
            .list_credentials()
            .iter()
            .all(|c| c.server_id.is_some())));
        assert_eq!(room_left(&account.core), Some(1));
        try_add(&account.core).unwrap();
        assert_eq!(code(try_add(&account.core)), LIMIT_ERR);
    }

    #[test]
    fn a_create_a_later_pull_confirms_uses_the_room_once() {
        let account = linked(ClientKind::Desktop);
        me_answering(
            &account,
            json!({ "organization_name": "Acme Ltd", "credential_room": 2 }),
        );
        let id = add_local(&account.core, "Local");
        assert_eq!(room_left(&account.core), Some(1));
        let server = CodeServer::new(&account, true);
        server.then(CreateFate::AnswerLost);
        let without_me = {
            let server = server.clone();
            FakeHttp::answering(move |req| match path_of(req).as_str() {
                ME_ROUTE => Ok(plain(500, "")),
                _ => server.answer(req),
            })
        };

        account.core.sync_now(&without_me, true).unwrap();
        assert!(matches!(
            stored(&account.core, &id).unwrap().create_state(),
            CreateState::SentUnknown { .. }
        ));
        account.core.sync_now(&without_me, true).unwrap();

        assert_eq!(
            stored(&account.core, &id).unwrap().create_state(),
            CreateState::Confirmed
        );
        assert_eq!(server.rows().len(), 1);
        assert_eq!(room_left(&account.core), Some(1));
        try_add(&account.core).unwrap();
        assert_eq!(code(try_add(&account.core)), LIMIT_ERR);
    }

    #[test]
    fn a_disconnect_forgets_the_stored_room() {
        let account = linked(ClientKind::Desktop);
        me_answering(
            &account,
            json!({ "organization_name": "Acme Ltd", "credential_room": 2 }),
        );
        assert!(with_vault(&account.core, |v| v.credential_room()).is_some());

        disconnect_now(&account.core, &unreachable()).unwrap();

        assert_eq!(with_vault(&account.core, |v| v.credential_room()), None);
        assert_eq!(
            with_vault(&reopened(&account), |v| v.credential_room()),
            None
        );
    }

    #[test]
    fn an_organization_answer_without_the_room_falls_back_to_the_plan() {
        let account = linked(ClientKind::Desktop);
        me_answering(
            &account,
            json!({ "organization_name": "Acme Ltd", "plan_max_credentials": 1 }),
        );

        assert_eq!(room_left(&account.core), Some(1));
        try_add(&account.core).unwrap();
        assert_eq!(code(try_add(&account.core)), LIMIT_ERR);
    }

    #[test]
    fn the_next_account_answer_replaces_the_room_and_its_count() {
        let account = linked(ClientKind::Desktop);
        let org = |room: i64| {
            json!({
                "organization_name": "Acme Ltd",
                "plan_max_credentials": 100,
                "credential_room": room,
            })
        };
        me_answering(&account, org(1));
        try_add(&account.core).unwrap();
        assert_eq!(room_left(&account.core), Some(0));

        me_answering(&account, org(3));
        assert_eq!(room_left(&account.core), Some(3));
        try_add(&account.core).unwrap();
        assert_eq!(room_left(&account.core), Some(2));

        me_answering(&account, json!({ "plan_max_credentials": 3 }));
        assert_eq!(room_left(&account.core), Some(1));
    }

    #[test]
    fn a_sync_stores_the_organization_room_with_the_codes_it_settled() {
        let account = linked(ClientKind::Desktop);
        add_local(&account.core, "Own");
        let wire = account.wire.clone();
        let stored = StoredCodes::default();
        let http = FakeHttp::answering(move |req| match path_of(req).as_str() {
            CREDENTIALS_ROUTE => {
                let id = random_id();
                stored.store(&id, wire.opened(req));
                Ok(wire.sealed(req, 201, &json!({ "id": id })))
            }
            ME_ROUTE => Ok(wire.sealed(
                req,
                200,
                &json!({ "organization_name": "Acme Ltd", "credential_room": 1 }),
            )),
            _ => Ok(wire.sealed(req, 200, &stored.pull())),
        });

        account.core.sync_now(&http, true).unwrap();

        assert_eq!(room_left(&account.core), Some(1));
        try_add(&account.core).unwrap();
        assert_eq!(code(try_add(&account.core)), LIMIT_ERR);
    }

    #[test]
    fn a_link_keeps_the_organization_room_its_account_read_answers() {
        let (_dir, first) = unlocked(ClientKind::Desktop);
        let again = linked(ClientKind::Desktop);
        for (core, user) in [(&first, random_id()), (&again.core, again.user_id.clone())] {
            let mut server = LinkServer::new(core, Some(user), IdFrom::Me);
            server.me_fields = json!({ "organization_name": "Acme Ltd", "credential_room": 0 });
            let http = server.http();
            core.link_start(&http, Some(SERVER.into())).unwrap();
            assert!(core.link_poll(&http).unwrap().connected);
            assert!(core.link_finalize(&http).unwrap().linked);

            assert_eq!(room_left(core), Some(0));
            assert_eq!(code(try_add(core)), LIMIT_ERR);
        }
    }

    fn account_server(account: &Linked, pull: Value) -> FakeHttp {
        let wire = account.wire.clone();
        let row = random_id();
        let stored = StoredCodes::default();
        FakeHttp::answering(move |req| {
            let path = path_of(req);
            if path == wire.kind.sync_route() {
                let mut body = pull.clone();
                let rows = body["credentials"].as_array_mut().unwrap();
                rows.extend(stored.0.lock().unwrap().clone());
                *rows = numbered(std::mem::take(rows));
                return Ok(wire.sealed(req, 200, &body));
            }
            if path == wire.kind.devices_route() {
                let rows = json!([{ "id": row, "install_id": wire.install_id }]);
                return Ok(wire.sealed(req, 200, &rows));
            }
            if path == CREDENTIALS_ROUTE {
                let id = random_id();
                stored.store(&id, wire.opened(req));
                return Ok(wire.sealed(req, 201, &json!({ "id": id })));
            }
            Ok(wire.sealed(req, 200, &json!({})))
        })
    }

    fn sent_unknown(label: &str) -> Credential {
        let mut c = credential(label, None, false);
        c.server_revision = None;
        c.mark_create_sent();
        c
    }

    fn listed(codes: &[crate::dto::DisconnectCodeDto]) -> Vec<String> {
        let mut labels: Vec<String> = codes.iter().map(|c| c.label.clone()).collect();
        labels.sort();
        labels
    }

    fn revoked(http: &FakeHttp) -> bool {
        http.sent().iter().any(|req| req.method == "DELETE")
    }

    #[test]
    fn the_disconnect_preview_lists_what_is_deleted_and_what_stays() {
        let account = linked(ClientKind::Desktop);
        add_synced(&account.core, "Synced", &random_id(), false);
        add_synced(&account.core, "Shared", &random_id(), true);
        add_local(&account.core, "Local");
        account
            .core
            .edit(|v| Ok((v.add_credential(sent_unknown("Pending")), true)))
            .unwrap();
        let gone = add_synced(&account.core, "Gone", &random_id(), false);
        account.core.credential_delete(gone).unwrap();

        let preview = account.core.disconnect_preview().unwrap();

        assert_eq!(listed(&preview.deleted), ["", "Synced"]);
        assert_eq!(listed(&preview.kept), ["Local", "Pending"]);
        assert_eq!((preview.deleted_count, preview.kept_count), (2, 2));
        let shared = preview.deleted.iter().find(|c| c.is_shared).unwrap();
        assert_eq!(shared.label, "");
        assert!(!labels(&account.core).contains(&"Shared".to_string()));
        assert_eq!(preview.pending_changes, 3);
        assert_eq!(preview.server_url.as_deref(), Some(SERVER));
        assert_eq!(
            preview.local_changes,
            with_vault(&account.core, |v| v.local_changes())
        );
        let unlinked = unlocked(ClientKind::Desktop).1;
        assert_eq!(code(unlinked.disconnect_preview()), "not_linked");
    }

    #[test]
    fn deleting_a_code_whose_upload_is_unsettled_counts_as_a_pending_change() {
        let account = linked(ClientKind::Desktop);
        let id = account
            .core
            .edit(|v| Ok((v.add_credential(sent_unknown("Pending")), true)))
            .unwrap();
        let before = account.core.disconnect_preview().unwrap().pending_changes;

        account.core.credential_delete(id.to_string()).unwrap();

        let preview = account.core.disconnect_preview().unwrap();
        assert_eq!(preview.pending_changes, before);
        assert!(preview.pending_changes > 0);
    }

    #[test]
    fn the_disconnect_preview_hides_names_while_codes_are_locked() {
        let account = linked(ClientKind::Desktop);
        add_synced(&account.core, "Synced", &random_id(), false);
        add_local(&account.core, "Local");
        account
            .core
            .edit(|v| {
                v.set_server_denied(true);
                Ok(((), true))
            })
            .unwrap();

        let preview = account.core.disconnect_preview().unwrap();

        assert_eq!(listed(&preview.deleted), [""]);
        assert_eq!(listed(&preview.kept), [""]);
        assert!(preview
            .deleted
            .iter()
            .chain(&preview.kept)
            .all(|c| c.account.is_none()));
        assert_eq!((preview.deleted_count, preview.kept_count), (1, 1));
    }

    #[test]
    fn every_local_edit_counts_as_a_change() {
        let account = linked(ClientKind::Desktop);
        let id = add_local(&account.core, "Local");
        let before = with_vault(&account.core, |v| v.local_changes());

        for label in ["First", "Second"] {
            account
                .core
                .credential_update(
                    id.clone(),
                    CredentialPatch {
                        label: Some(label.to_string()),
                        ..CredentialPatch::default()
                    },
                )
                .unwrap();
        }

        assert_eq!(with_vault(&account.core, |v| v.local_changes()), before + 2);
        relock(&account.core, &account.password);
        assert_eq!(with_vault(&account.core, |v| v.local_changes()), before + 2);
    }

    #[test]
    fn an_accepted_preview_that_still_holds_disconnects() {
        let account = linked(ClientKind::Desktop);
        let synced = random_id();
        let shared = random_id();
        add_synced(&account.core, "Synced", &synced, false);
        add_synced(&account.core, "Shared", &shared, true);
        let preview = account.core.disconnect_preview().unwrap();
        let mut shared_row = server_credential(&shared, "Shared");
        shared_row["is_shared"] = json!(true);
        let http = account_server(
            &account,
            pull_body(vec![server_credential(&synced, "Synced"), shared_row]),
        );

        let outcome = account.core.disconnect(&http, preview).unwrap();

        assert_eq!(outcome, disconnected(false));
        assert!(!account.core.link_status().unwrap().linked);
        assert_eq!(labels(&account.core), Vec::<String>::new());
        assert!(revoked(&http));
    }

    #[test]
    fn an_edit_after_the_preview_returns_the_new_preview_and_deletes_nothing() {
        let account = linked(ClientKind::Desktop);
        let synced = random_id();
        let id = add_synced(&account.core, "Synced", &synced, false);
        let preview = account.core.disconnect_preview().unwrap();
        account
            .core
            .credential_update(
                id,
                CredentialPatch {
                    label: Some("Renamed".to_string()),
                    ..CredentialPatch::default()
                },
            )
            .unwrap();
        let http = account_server(
            &account,
            pull_body(vec![server_credential(&synced, "Synced")]),
        );

        let outcome = account.core.disconnect(&http, preview).unwrap();

        let DisconnectOutcome::DisconnectChanged { preview: fresh } = outcome else {
            panic!("the edit was not caught: {outcome:?}");
        };
        assert_eq!(fresh, account.core.disconnect_preview().unwrap());
        assert!(account.core.link_status().unwrap().linked);
        assert_eq!(labels(&account.core), ["Renamed"]);
        assert!(!revoked(&http));
        assert!(!account.core.sync_now(&http, false).unwrap().skipped);

        assert_eq!(
            account.core.disconnect(&http, fresh).unwrap(),
            disconnected(false)
        );
    }

    #[test]
    fn a_second_edit_of_the_same_code_after_the_preview_is_caught() {
        let account = linked(ClientKind::Desktop);
        let synced = random_id();
        let id = add_synced(&account.core, "Synced", &synced, false);
        let rename = |label: &str| {
            account
                .core
                .credential_update(
                    id.clone(),
                    CredentialPatch {
                        label: Some(label.to_string()),
                        ..CredentialPatch::default()
                    },
                )
                .unwrap()
        };
        rename("First");
        let preview = account.core.disconnect_preview().unwrap();
        rename("Second");
        let http = account_server(
            &account,
            pull_body(vec![server_credential(&synced, "Synced")]),
        );

        let outcome = account.core.disconnect(&http, preview).unwrap();

        assert!(matches!(
            outcome,
            DisconnectOutcome::DisconnectChanged { .. }
        ));
        assert!(account.core.link_status().unwrap().linked);
        assert!(!revoked(&http));
    }

    #[test]
    fn a_preview_of_another_link_is_not_accepted() {
        let account = linked(ClientKind::Desktop);
        add_synced(&account.core, "Synced", &random_id(), false);
        let preview = account.core.disconnect_preview().unwrap();
        {
            let mut state = account.core.lock_state().unwrap();
            let mut next = state.vault.as_ref().unwrap().clone();
            let keys = generate_keypair();
            next.set_transport_device_keys(keys.private_key, keys.public_key);
            commit(&mut state, next).unwrap();
        }

        let outcome = account.core.disconnect(&unreachable(), preview).unwrap();

        assert!(matches!(
            outcome,
            DisconnectOutcome::DisconnectChanged { .. }
        ));
        assert!(account.core.link_status().unwrap().linked);
        assert_eq!(labels(&account.core), ["Synced"]);
    }

    #[test]
    fn a_policy_the_sync_brings_that_still_carries_require_account_link_does_not_stop_the_disconnect(
    ) {
        let account = linked(ClientKind::Desktop);
        let server = OrgServer::new(true);
        add_synced(&account.core, "Own", &server.own_id, false);
        add_synced(&account.core, "Shared", &server.shared_id, true);
        let preview = account.core.disconnect_preview().unwrap();
        let mut pull = server.granting(&account);
        pull["policy"] = server.policy_for(
            &account.user_id,
            &server.org_id,
            json!({ "require_account_link": true }),
        );
        let http = account_server(&account, pull);

        let outcome = account.core.disconnect(&http, preview).unwrap();

        assert_eq!(outcome, disconnected(false));
        assert!(!account.core.link_status().unwrap().linked);
        assert!(revoked(&http));
        let wiped = |core: &Core| {
            with_vault(core, |v| {
                v.data().credentials.is_empty() && v.data().org_collections.is_empty()
            })
        };
        assert!(wiped(&account.core));
        relock(&account.core, &account.password);
        assert!(wiped(&account.core));
    }

    #[test]
    fn a_sync_whose_save_failed_ends_the_disconnect_before_any_wipe() {
        let account = linked(ClientKind::Desktop);
        let server = OrgServer::new(true);
        add_synced(&account.core, "Own", &server.own_id, false);
        let preview = account.core.disconnect_preview().unwrap();
        let mut pull = server.granting(&account);
        pull["policy"] = server.policy_for(
            &account.user_id,
            &server.org_id,
            json!({ "require_account_link": true }),
        );
        let wire = account.wire.clone();
        let http = FakeHttp::answering(move |req| {
            if path_of(req) == wire.kind.sync_route() {
                save_faults::fail_once_at(SavedFile::Vault, SaveStep::Write);
                return Ok(wire.sealed(req, 200, &pull));
            }
            Ok(wire.sealed(req, 200, &json!({})))
        });

        assert_eq!(code(account.core.disconnect(&http, preview)), "io_error");

        assert!(account.core.link_status().unwrap().linked);
        assert!(labels(&account.core).contains(&"Own".to_string()));
        assert!(!revoked(&http));
    }

    #[test]
    fn a_failed_sync_keeps_the_codes_whose_upload_is_unsettled() {
        let account = linked(ClientKind::Desktop);
        add_synced(&account.core, "Synced", &random_id(), false);
        add_local(&account.core, "Local");
        account
            .core
            .edit(|v| Ok((v.add_credential(sent_unknown("Pending")), true)))
            .unwrap();
        let preview = account.core.disconnect_preview().unwrap();
        assert_eq!(listed(&preview.kept), ["Local", "Pending"]);

        let outcome = account.core.disconnect(&unreachable(), preview).unwrap();

        assert_eq!(outcome, disconnected(true));
        assert!(!account.core.link_status().unwrap().linked);
        assert_eq!(labels(&account.core), ["Local", "Pending"]);
    }

    #[test]
    fn a_code_the_sync_uploads_is_shown_for_deletion_before_it_goes() {
        let account = linked(ClientKind::Desktop);
        add_local(&account.core, "Local");
        let preview = account.core.disconnect_preview().unwrap();
        assert_eq!(listed(&preview.kept), ["Local"]);
        let http = account_server(&account, pull_body(Vec::new()));

        let outcome = account.core.disconnect(&http, preview).unwrap();

        let DisconnectOutcome::DisconnectChanged { preview: fresh } = outcome else {
            panic!("the upload was not caught: {outcome:?}");
        };
        assert_eq!(listed(&fresh.deleted), ["Local"]);
        assert_eq!(shown(&account.core), [("Local".to_string(), Some(1))]);
        assert!(!revoked(&http));
    }

    #[test]
    fn the_device_is_revoked_after_the_wipe_and_its_failure_reported() {
        let account = linked(ClientKind::Desktop);
        let synced = random_id();
        add_synced(&account.core, "Synced", &synced, false);
        let preview = account.core.disconnect_preview().unwrap();
        let wire = account.wire.clone();
        let core = Arc::clone(&account.core);
        let pull = pull_body(vec![server_credential(&synced, "Synced")]);
        let http = FakeHttp::answering(move |req| {
            let path = path_of(req);
            if path == wire.kind.devices_route() {
                assert!(!core.link_status().unwrap().linked);
                assert_eq!(labels(&core), Vec::<String>::new());
                return Err(HttpError::Unreachable);
            }
            if path == wire.kind.sync_route() {
                return Ok(wire.sealed(req, 200, &pull));
            }
            Ok(wire.sealed(req, 200, &json!({})))
        });

        let outcome = account.core.disconnect(&http, preview).unwrap();

        assert_eq!(outcome, disconnected(true));
        assert!(http
            .sent()
            .iter()
            .any(|req| path_of(req) == ClientKind::Desktop.devices_route()));
    }

    #[test]
    fn no_other_sync_runs_while_a_disconnect_holds_the_sync_gate() {
        let account = linked(ClientKind::Desktop);
        let preview = account.core.disconnect_preview().unwrap();
        let wire = account.wire.clone();
        let core = Arc::clone(&account.core);
        let other = Arc::new(unreachable());
        let tried = Arc::clone(&other);
        let accepted = preview.clone();
        let http = FakeHttp::answering(move |req| {
            let path = path_of(req);
            if path == wire.kind.sync_route() || path == wire.kind.devices_route() {
                assert!(core.sync_now(tried.as_ref(), true).unwrap().skipped);
                assert_eq!(
                    code(core.disconnect(tried.as_ref(), accepted.clone())),
                    SYNC_IN_PROGRESS_ERR
                );
            }
            if path == wire.kind.sync_route() {
                return Ok(wire.sealed(req, 200, &pull_body(Vec::new())));
            }
            Ok(wire.sealed(req, 200, &json!([])))
        });

        assert_eq!(
            account.core.disconnect(&http, preview).unwrap(),
            disconnected(false)
        );
        assert!(other.sent().is_empty());
        assert!(http
            .sent()
            .iter()
            .any(|req| path_of(req) == ClientKind::Desktop.devices_route()));
        assert!(!account.core.lock_state().unwrap().net.sync.is_in_flight());
    }

    #[test]
    fn an_unlink_the_disconnect_sync_meets_ends_it_with_that_unlink() {
        let account = linked(ClientKind::Desktop);
        add_local(&account.core, "Local");
        let preview = account.core.disconnect_preview().unwrap();
        let http = FakeHttp::answering(|_| Ok(plain(401, r#"{"detail":"desktop_unlinked"}"#)));

        assert_eq!(
            code(account.core.disconnect(&http, preview)),
            "desktop_unlinked"
        );
        assert!(account.core.take_account_unlinked().unwrap().is_some());
        assert_eq!(labels(&account.core), ["Local"]);
        assert_eq!(http.sent().len(), 1);
    }

    const FLOOR_ABOVE_THE_RUNNING_VERSION: &str = "99.0.0";

    struct OrgCodes {
        account: Linked,
        local: String,
        shared: String,
    }

    fn org_codes_under(account: Linked, server: OrgServer, policies: Value) -> OrgCodes {
        let mut body = server.granting(&account);
        body["policy"] = server.policy_for(&account.user_id, &server.org_id, policies);
        synced(&account, body);
        let local = add_local(&account.core, "Local");
        let shared = server.shared_local_id(&account.core);
        OrgCodes {
            account,
            local,
            shared,
        }
    }

    fn store_policy(account: &Linked, policies: Value) {
        let signer = PolicySigner::trusted();
        let now = now_unix() as i64;
        let envelope = signer
            .envelope(
                ClientKind::Desktop,
                &random_id(),
                &account.user_id,
                policies,
                now,
            )
            .to_string();
        let (stored, _) = crate::policy::apply_response(
            ClientKind::Desktop,
            None,
            Some(&envelope),
            Some("active"),
            Some(&account.user_id),
            now,
        );
        assert!(stored.as_ref().is_some_and(|s| s.payload.is_some()));
        account
            .core
            .edit(|v| {
                v.set_client_policy(stored);
                Ok(((), true))
            })
            .unwrap();
    }

    fn valid_reauth(account: &Linked) -> Reauth {
        Reauth::Password(account.password.clone())
    }

    fn export_json(account: &Linked, reauth: Reauth) -> Result<crate::dto::ExportDto, CoreError> {
        account.core.vault_export(reauth, "json".into(), None)
    }

    fn refuses_code_secret_and_export(account: &Linked, ids: &[&String], expected: &str) {
        for id in ids {
            assert_eq!(
                code(account.core.code_for(id.to_string(), now_unix())),
                expected
            );
            assert_eq!(
                code(
                    account
                        .core
                        .credential_reveal(id.to_string(), valid_reauth(account))
                ),
                expected
            );
        }
        assert_eq!(code(export_json(account, valid_reauth(account))), expected);
    }

    fn update_refusing_server(account: &Linked, failed_save: bool) -> FakeHttp {
        let wire = account.wire.clone();
        let row = random_id();
        FakeHttp::answering(move |req| {
            let path = path_of(req);
            if path == wire.kind.sync_route() {
                if failed_save {
                    save_faults::fail_once_at(SavedFile::Vault, SaveStep::Write);
                }
                return Ok(plain(426, "{}"));
            }
            if path == wire.kind.devices_route() {
                let rows = json!([{ "id": row, "install_id": wire.install_id }]);
                return Ok(wire.sealed(req, 200, &rows));
            }
            Ok(plain(200, ""))
        })
    }

    fn update_required(core: &Core) -> bool {
        core.policy_status().unwrap().update_required
    }

    #[test]
    fn no_code_secret_or_export_comes_out_while_the_organization_requires_an_update() {
        let (account, server) = org_linked(true);
        let org = org_codes_under(
            account,
            server,
            json!({ "min_app_version": FLOOR_ABOVE_THE_RUNNING_VERSION }),
        );
        let core = &org.account.core;
        assert!(update_required(core));
        assert!(!core.lock_state().unwrap().server_update_required);

        assert_eq!(code(core.codes_now()), UPDATE_REQUIRED_ERR);
        refuses_code_secret_and_export(
            &org.account,
            &[&org.local, &org.shared],
            UPDATE_REQUIRED_ERR,
        );

        assert_eq!(labels(core), ["Local", "Own", "Shared"]);
        assert_eq!(core.disconnect_preview().unwrap().kept_count, 1);
        let status = core.policy_status().unwrap();
        assert!(status.update_required && !status.codes_locked);
    }

    #[test]
    fn no_code_secret_or_export_comes_out_while_the_server_requires_an_update() {
        let (account, server) = org_linked(true);
        let org = org_codes_under(account, server, json!({}));
        let core = &org.account.core;
        assert_eq!(core.codes_now().unwrap().len(), 3);
        let refusing = FakeHttp::answering(|_| Ok(plain(426, "{}")));

        assert_eq!(
            core.sync_now(&refusing, true).unwrap().errors,
            [UPDATE_REQUIRED_ERR]
        );

        let status = core.policy_status().unwrap();
        assert!(status.update_required);
        assert_eq!(status.min_app_version, None);
        assert_eq!(code(core.codes_now()), UPDATE_REQUIRED_ERR);
        refuses_code_secret_and_export(
            &org.account,
            &[&org.local, &org.shared],
            UPDATE_REQUIRED_ERR,
        );
        assert_eq!(labels(core), ["Local", "Own", "Shared"]);
        assert_eq!(core.disconnect_preview().unwrap().kept_count, 1);
    }

    #[test]
    fn a_version_floor_equal_to_the_running_version_leaves_codes_secrets_and_export_available() {
        let (account, server) = org_linked(true);
        let running = account.core.policy_status().unwrap().current_version;
        let org = org_codes_under(account, server, json!({ "min_app_version": running }));
        let core = &org.account.core;
        let status = core.policy_status().unwrap();
        assert_eq!(status.min_app_version, Some(running));
        assert!(!status.update_required);

        assert_eq!(core.codes_now().unwrap().len(), 3);
        for id in [&org.local, &org.shared] {
            core.code_for(id.clone(), now_unix()).unwrap();
            core.credential_reveal(id.clone(), valid_reauth(&org.account))
                .unwrap();
        }
        assert_eq!(
            export_json(&org.account, valid_reauth(&org.account))
                .unwrap()
                .count,
            3
        );
    }

    #[test]
    fn the_older_refusals_still_answer_first_while_an_update_is_required() {
        let locked = linked(ClientKind::Desktop);
        let local = add_local(&locked.core, "Local");
        store_policy(
            &locked,
            json!({
                "min_app_version": FLOOR_ABOVE_THE_RUNNING_VERSION,
                "require_server_check": true,
                "offline_grace_hours": 1,
            }),
        );
        let status = locked.core.policy_status().unwrap();
        assert!(status.update_required && status.codes_locked);
        assert!(locked.core.codes_now().unwrap().is_empty());
        refuses_code_secret_and_export(&locked, &[&local], "codes_locked");

        let reauth_failing = linked(ClientKind::Desktop);
        let local = add_local(&reauth_failing.core, "Local");
        store_policy(
            &reauth_failing,
            json!({ "min_app_version": FLOOR_ABOVE_THE_RUNNING_VERSION }),
        );
        assert!(update_required(&reauth_failing.core));
        let wrong = Reauth::Password(random_id());
        assert_eq!(
            code(reauth_failing.core.credential_reveal(local, wrong.clone())),
            "wrong_password"
        );
        assert_eq!(code(export_json(&reauth_failing, wrong)), "wrong_password");

        let export_forbidden = linked(ClientKind::Desktop);
        add_local(&export_forbidden.core, "Local");
        store_policy(
            &export_forbidden,
            json!({
                "min_app_version": FLOOR_ABOVE_THE_RUNNING_VERSION,
                "forbid_export": true,
            }),
        );
        assert!(update_required(&export_forbidden.core));
        assert_eq!(
            code(export_json(
                &export_forbidden,
                valid_reauth(&export_forbidden)
            )),
            "export_forbidden_by_org"
        );
    }

    #[test]
    fn a_disconnect_under_an_update_required_answer_leaves_no_update_wall() {
        let account = linked(ClientKind::Desktop);
        let local = add_local(&account.core, "Local");
        store_policy(
            &account,
            json!({
                "min_app_version": FLOOR_ABOVE_THE_RUNNING_VERSION,
                "require_server_check": true,
                "offline_grace_hours": 1,
            }),
        );
        let before = account.core.policy_status().unwrap();
        assert!(before.codes_locked && before.update_required);
        let http = update_refusing_server(&account, false);

        assert_eq!(
            disconnect_now(&account.core, &http).unwrap(),
            disconnected(false)
        );

        assert_eq!(
            line(&http.sent()[0]),
            format!("GET {}", ClientKind::Desktop.sync_route())
        );
        assert!(revoked(&http));
        assert!(!account.core.link_status().unwrap().linked);
        let after = account.core.policy_status().unwrap();
        assert!(!after.update_required);
        assert!(!after.codes_locked);
        account.core.code_for(local, now_unix()).unwrap();
    }

    #[test]
    fn a_server_unlink_after_an_update_required_answer_leaves_no_update_wall() {
        let account = linked(ClientKind::Desktop);
        let local = add_local(&account.core, "Local");
        let refusing = FakeHttp::answering(|_| Ok(plain(426, "{}")));
        assert_eq!(
            account.core.sync_now(&refusing, true).unwrap().errors,
            [UPDATE_REQUIRED_ERR]
        );
        assert!(update_required(&account.core));
        let unlinked = json!({ "detail": ClientKind::Desktop.unlinked_code() }).to_string();
        let unlinking = FakeHttp::answering(move |_| Ok(plain(401, &unlinked)));

        assert_eq!(
            code(account.core.sync_now(&unlinking, true)),
            ClientKind::Desktop.unlinked_code()
        );

        assert!(!account.core.link_status().unwrap().linked);
        assert!(!update_required(&account.core));
        account.core.code_for(local, now_unix()).unwrap();
    }

    #[test]
    fn a_disconnect_whose_save_fails_after_an_update_required_answer_leaves_no_update_wall() {
        let account = linked(ClientKind::Desktop);
        let local = add_local(&account.core, "Local");
        let http = update_refusing_server(&account, true);

        assert_eq!(code(disconnect_now(&account.core, &http)), "io_error");

        assert!(!account.core.link_status().unwrap().linked);
        assert!(!update_required(&account.core));
        account.core.code_for(local.clone(), now_unix()).unwrap();
        held_across_a_lock_until_a_save_succeeds(&account, |core| {
            !core.link_status().unwrap().linked && !update_required(core)
        });
        account.core.code_for(local, now_unix()).unwrap();
    }
}
