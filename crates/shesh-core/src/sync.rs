use std::collections::{HashMap, HashSet};

use serde::Deserialize;
use uuid::Uuid;

use crate::client::ClientKind;
use crate::vault::{
    normalized_secret, server_name_key, CreateState, Credential, Folder, OrgCollection,
    PendingEdits, VaultData,
};

fn default_algorithm() -> String {
    "SHA1".to_string()
}
fn default_digits() -> u32 {
    6
}
fn default_period() -> u64 {
    30
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerCredential {
    pub id: String,
    pub label: String,
    #[serde(default)]
    pub account: Option<String>,
    pub secret_base32: String,
    #[serde(default = "default_algorithm")]
    pub algorithm: String,
    #[serde(default = "default_digits")]
    pub digits: u32,
    #[serde(default = "default_period")]
    pub period: u64,
    #[serde(default)]
    pub folder_ids: Vec<String>,
    #[serde(default)]
    pub logo: Option<String>,
    pub updated_at: i64,
    #[serde(default)]
    pub is_shared: bool,
    #[serde(default)]
    pub shared_by: Option<String>,
    #[serde(default)]
    pub collection_ids: Vec<String>,
    #[serde(default)]
    pub revision: i64,
    #[serde(default)]
    pub client_reference: Option<String>,
    #[serde(default)]
    pub position: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerFolder {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub position: i32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerCollection {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct SyncPullResponse {
    #[serde(default)]
    pub credentials: Vec<ServerCredential>,
    #[serde(default)]
    pub folders: Vec<ServerFolder>,
    #[serde(default)]
    pub collections: Vec<ServerCollection>,
    #[serde(default)]
    pub organization_name: Option<String>,
    #[serde(default)]
    pub policy: Option<serde_json::Value>,
    #[serde(default)]
    pub org_access: Option<String>,
    #[serde(default)]
    pub organization_id: Option<String>,
    #[serde(default)]
    pub withheld_ids: Vec<String>,
    #[serde(default)]
    pub legacy_id_map: Option<crate::legacy_ids::LegacyIdMap>,
}

pub const WITHHELD_SUPPORT_HEADER: &str = "X-Sync-Withheld";

pub const ORG_ACCESS_REVOKED: &str = "revoked";

pub fn org_access_is_revoked(org_access: Option<&str>) -> bool {
    org_access == Some(ORG_ACCESS_REVOKED)
}

pub const DENIED_ACCOUNT_SUSPENDED: &str = "account_suspended";
pub const DENIED_ORG_SUSPENDED: &str = "organization_suspended";

pub fn account_suspension(status: Option<u16>, body: &str) -> Option<&'static str> {
    if status != Some(403) {
        return None;
    }
    let answer: serde_json::Value = serde_json::from_str(body).ok()?;
    [DENIED_ACCOUNT_SUSPENDED, DENIED_ORG_SUSPENDED]
        .into_iter()
        .find(|code| answer["detail"] == *code)
}

pub fn split_site_label(label: &str) -> Option<(String, String)> {
    let inner_end = label.len().checked_sub(1)?;
    if !label.ends_with(')') {
        return None;
    }
    let open = label.rfind('(')?;
    if open == 0 || open >= inner_end {
        return None;
    }
    let inner = &label[open + 1..inner_end];
    if inner.contains('(') || inner.contains(')') {
        return None;
    }

    let name = label[..open].trim();
    let account = inner.trim();
    if name.is_empty() || account.is_empty() {
        return None;
    }
    if compose_site_label(name, Some(account)) != label {
        return None;
    }
    Some((name.to_string(), account.to_string()))
}

pub fn compose_site_label(name: &str, account: Option<&str>) -> String {
    let name = name.trim();
    match account.map(str::trim).filter(|a| !a.is_empty()) {
        Some(account) => format!("{name} ({account})"),
        None => name.to_string(),
    }
}

fn server_identity(sc: &ServerCredential) -> (String, Option<String>) {
    if sc.account.as_deref().is_some_and(|a| !a.trim().is_empty()) {
        return (sc.label.clone(), sc.account.clone());
    }
    match split_site_label(&sc.label) {
        Some((name, account)) => (name, Some(account)),
        None => (sc.label.clone(), sc.account.clone()),
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PullStats {
    pub pulled: usize,
    pub deleted: usize,
}

pub fn merge_pull(
    data: &mut VaultData,
    resp: &SyncPullResponse,
    now: i64,
    last_sync_at: i64,
) -> PullStats {
    let mut stats = PullStats::default();

    let server_folder_ids: HashSet<&str> = resp.folders.iter().map(|f| f.id.as_str()).collect();

    for f in data.folders.iter_mut() {
        if !f.deleted && f.server_id.is_some() && f.updated_at > last_sync_at {
            f.pending_rename = true;
        }
    }

    for sf in &resp.folders {
        match data
            .folders
            .iter()
            .position(|f| f.server_id.as_deref() == Some(sf.id.as_str()))
        {
            Some(idx) => {
                if data.folders[idx].deleted {
                    continue;
                }
                let folder = &mut data.folders[idx];
                if folder.name == sf.name {
                    confirm_folder_rename(folder, &sf.name);
                } else if !folder.pending_rename {
                    folder.name = sf.name.clone();
                }
                folder.position = sf.position;
            }
            None => {
                let id = Uuid::new_v4();
                data.folders.push(Folder {
                    id,
                    name: sf.name.clone(),
                    server_id: Some(sf.id.clone()),
                    position: sf.position,
                    updated_at: 0,
                    deleted: false,
                    pending_rename: false,
                });
            }
        }
    }

    data.folders.retain(|f| {
        f.deleted
            || !matches!(f.server_id.as_deref(), Some(sid) if !server_folder_ids.contains(sid))
    });
    let live_folders: HashSet<Uuid> = data
        .folders
        .iter()
        .filter(|f| !f.deleted)
        .map(|f| f.id)
        .collect();
    for c in data.credentials.iter_mut() {
        c.folder_ids.retain(|fid| live_folders.contains(fid));
    }

    give_up_renames_onto_taken_names(data, &resp.folders);
    let unsent_links = merge_folder_name_clashes(data);
    let folder_map: HashMap<String, Uuid> = data
        .folders
        .iter()
        .filter(|f| !f.deleted)
        .filter_map(|f| f.server_id.clone().map(|sid| (sid, f.id)))
        .collect();

    data.org_collections = resp
        .collections
        .iter()
        .map(|c| OrgCollection {
            id: c.id.clone(),
            name: c.name.clone(),
        })
        .collect();
    data.meta.linked_org_name = resp.organization_name.clone();

    let server_cred_ids: HashSet<&str> = resp.credentials.iter().map(|c| c.id.as_str()).collect();
    let withheld: HashSet<&str> = resp.withheld_ids.iter().map(String::as_str).collect();

    for sc in &resp.credentials {
        let mapped_folders: Vec<Uuid> = sc
            .folder_ids
            .iter()
            .filter_map(|sid| folder_map.get(sid.as_str()).copied())
            .collect();

        let by_reference = sc.client_reference.as_deref().and_then(|reference| {
            data.credentials
                .iter()
                .position(|c| c.server_id.is_none() && c.client_reference() == Some(reference))
        });
        if let Some(idx) = by_reference {
            settle_create(
                &mut data.credentials[idx],
                &sc.id,
                ServerHolds::Copy(sc, &mapped_folders),
            );
        }

        match by_reference.or_else(|| {
            data.credentials
                .iter()
                .position(|c| c.server_id.as_deref() == Some(sc.id.as_str()))
        }) {
            Some(idx) if data.credentials[idx].deleted && sc.is_shared => {
                data.credentials[idx] = server_copy(sc, mapped_folders, now);
                stats.pulled += 1;
            }
            Some(idx) if data.credentials[idx].deleted => {}
            Some(idx) => {
                if merge_known_credential(&mut data.credentials[idx], sc, mapped_folders) {
                    stats.pulled += 1;
                }
            }
            None => {
                data.credentials.push(server_copy(sc, mapped_folders, now));
                stats.pulled += 1;
            }
        }
    }

    let before = data.credentials.len();
    data.credentials.retain(|c| {
        let server_deleted = !c.deleted
            && matches!(c.server_id.as_deref(), Some(sid) if !server_cred_ids.contains(sid) && !withheld.contains(sid));
        !server_deleted
    });
    stats.deleted += before - data.credentials.len();

    for (cred_id, folder_id) in unsent_links {
        let Some(c) = data.credentials.iter_mut().find(|c| c.id == cred_id) else {
            continue;
        };
        if !c.folder_ids.contains(&folder_id) {
            c.folder_ids.push(folder_id);
        }
        let on_server = resp.credentials.iter().any(|sc| {
            c.server_id.as_deref() == Some(sc.id.as_str())
                && sc
                    .folder_ids
                    .iter()
                    .any(|sid| folder_map.get(sid.as_str()) == Some(&folder_id))
        });
        if !on_server {
            c.pending.folders = true;
        }
    }

    follow_account_order(
        data,
        &account_order(
            resp.credentials
                .iter()
                .map(|sc| (sc.id.as_str(), sc.position)),
            &resp.withheld_ids,
        ),
    );

    stats
}

pub fn account_order<'a>(
    readable: impl Iterator<Item = (&'a str, Option<u32>)>,
    withheld_ids: &'a [String],
) -> Vec<(&'a str, Option<u32>)> {
    let mut order: Vec<(&str, Option<u32>)> = Vec::new();
    let mut withheld = withheld_ids.iter().map(String::as_str);
    let mut numbered = false;
    for (id, position) in readable {
        numbered |= position.is_some();
        while position.is_some_and(|number| order.len() + 1 < number as usize) {
            let Some(unreadable) = withheld.next() else {
                break;
            };
            order.push((unreadable, Some(order.len() as u32 + 1)));
        }
        order.push((id, position));
    }
    for unreadable in withheld {
        order.push((unreadable, numbered.then_some(order.len() as u32 + 1)));
    }
    order
}

fn follow_account_order(data: &mut VaultData, order: &[(&str, Option<u32>)]) {
    let places: HashMap<&str, (usize, Option<u32>)> = order
        .iter()
        .enumerate()
        .map(|(place, (id, number))| (*id, (place, *number)))
        .collect();
    let place_of = |c: &Credential| places.get(c.server_id.as_deref()?).copied();
    for c in data.credentials.iter_mut() {
        c.position = place_of(c).and_then(|(_, number)| number);
    }
    data.credentials
        .sort_by_key(|c| place_of(c).map_or(usize::MAX, |(place, _)| place));
}

fn merge_known_credential(
    local: &mut Credential,
    sc: &ServerCredential,
    mapped_folders: Vec<Uuid>,
) -> bool {
    let server_changed =
        (sc.is_shared && !local.is_shared) || local.server_revision.unwrap_or(0) != sc.revision;
    local.is_shared = sc.is_shared;
    local.shared_by = sc.shared_by.clone();
    local.collection_ids = sc.collection_ids.clone();
    if local.is_shared {
        local.pending.identity = false;
        local.pending.totp = false;
    }
    clear_pending_the_server_already_has(local, sc, &mapped_folders);
    if server_changed {
        if !local.pending.identity {
            if compose_site_label(&local.label, local.account.as_deref()) != sc.label {
                (local.label, local.account) = server_identity(sc);
            }
            local.logo = sc.logo.clone();
        }
        if !local.pending.folders {
            local.folder_ids = mapped_folders;
        }
        if !local.pending.totp {
            local.secret_base32 = sc.secret_base32.clone();
            local.algorithm = sc.algorithm.clone();
            local.digits = sc.digits;
            local.period = sc.period;
        }
    }
    local.server_revision = Some(sc.revision);
    server_changed
}

fn server_copy(sc: &ServerCredential, mapped_folders: Vec<Uuid>, now: i64) -> Credential {
    let (label, account) = server_identity(sc);
    Credential {
        id: Uuid::new_v4(),
        label,
        account,
        secret_base32: sc.secret_base32.clone(),
        algorithm: sc.algorithm.clone(),
        digits: sc.digits,
        period: sc.period,
        folder_ids: mapped_folders,
        logo: sc.logo.clone(),
        server_id: Some(sc.id.clone()),
        created_at: now,
        updated_at: 0,
        deleted: false,
        is_shared: sc.is_shared,
        shared_by: sc.shared_by.clone(),
        collection_ids: sc.collection_ids.clone(),
        server_revision: Some(sc.revision),
        pending: PendingEdits::default(),
        create_attempt: None,
        rejected: Default::default(),
        position: None,
    }
}

fn give_up_renames_onto_taken_names(data: &mut VaultData, server_folders: &[ServerFolder]) {
    let server_name = |folder: &Folder| {
        let sid = folder.server_id.as_deref()?;
        server_folders
            .iter()
            .find(|sf| sf.id == sid)
            .map(|sf| sf.name.as_str())
    };
    loop {
        let held: HashSet<&str> = data
            .folders
            .iter()
            .filter(|f| !f.deleted)
            .filter_map(|f| {
                let name = server_name(f)?;
                (!f.pending_rename || server_name_key(&f.name) == server_name_key(name))
                    .then(|| server_name_key(name))
            })
            .collect();
        let Some((folder, name)) = data.folders.iter_mut().find_map(|f| {
            let name = server_name(f)?;
            let wanted = server_name_key(&f.name);
            (!f.deleted
                && f.pending_rename
                && wanted != server_name_key(name)
                && held.contains(wanted))
            .then_some((f, name))
        }) else {
            return;
        };
        folder.name = name.to_string();
        confirm_folder_rename(folder, name);
    }
}

fn merge_folder_name_clashes(data: &mut VaultData) -> Vec<(Uuid, Uuid)> {
    let mut groups: Vec<Vec<usize>> = Vec::new();
    {
        let mut by_key: HashMap<&str, usize> = HashMap::new();
        for (idx, f) in data.folders.iter().enumerate() {
            if f.deleted {
                continue;
            }
            let group = *by_key.entry(server_name_key(&f.name)).or_insert_with(|| {
                groups.push(Vec::new());
                groups.len() - 1
            });
            groups[group].push(idx);
        }
    }

    let mut replaced_by: HashMap<Uuid, Uuid> = HashMap::new();
    let mut never_sent: HashSet<Uuid> = HashSet::new();
    let mut adoptions: Vec<(usize, usize)> = Vec::new();
    for group in groups {
        let (unsynced, synced): (Vec<usize>, Vec<usize>) = group
            .into_iter()
            .partition(|&idx| data.folders[idx].server_id.is_none());
        let Some(&keep) = unsynced.first() else {
            continue;
        };
        let server_named = synced
            .iter()
            .copied()
            .find(|&idx| !data.folders[idx].pending_rename);
        let source = match (server_named, synced.as_slice()) {
            (Some(idx), _) => Some(idx),
            (None, []) => None,
            (None, [only]) => Some(*only),
            (None, _) => continue,
        };
        if source.is_none() && unsynced.len() == 1 {
            continue;
        }
        let keep_id = data.folders[keep].id;
        never_sent.extend(unsynced.iter().map(|&idx| data.folders[idx].id));
        for &idx in &unsynced[1..] {
            replaced_by.insert(data.folders[idx].id, keep_id);
        }
        if let Some(source) = source {
            replaced_by.insert(data.folders[source].id, keep_id);
            adoptions.push((keep, source));
        }
    }
    if replaced_by.is_empty() {
        return Vec::new();
    }

    for (keep, source) in adoptions {
        let source = data.folders[source].clone();
        let keep = &mut data.folders[keep];
        keep.name = source.name;
        keep.server_id = source.server_id;
        keep.position = source.position;
        keep.updated_at = source.updated_at;
        keep.pending_rename = source.pending_rename;
    }
    data.folders.retain(|f| !replaced_by.contains_key(&f.id));

    let mut unsent_links = Vec::new();
    for c in data.credentials.iter_mut() {
        let mut merged: Vec<Uuid> = Vec::with_capacity(c.folder_ids.len());
        for fid in &c.folder_ids {
            let fid = replaced_by.get(fid).copied().unwrap_or(*fid);
            if !merged.contains(&fid) {
                merged.push(fid);
            }
        }
        if !c.deleted && c.server_id.is_some() {
            for fid in c.folder_ids.iter().filter(|fid| never_sent.contains(fid)) {
                let kept = replaced_by.get(fid).copied().unwrap_or(*fid);
                if !unsent_links.contains(&(c.id, kept)) {
                    unsent_links.push((c.id, kept));
                }
            }
        }
        c.folder_ids = merged;
    }
    unsent_links
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialPush {
    Create(Uuid),
    Update { local_id: Uuid, server_id: String },
    Delete { local_id: Uuid, server_id: String },
    PurgeTombstone(Uuid),
}

pub fn plan_credential_push(data: &VaultData, withheld: &HashSet<String>) -> Vec<CredentialPush> {
    let mut out = Vec::new();
    for c in &data.credentials {
        if c.deleted {
            match (&c.server_id, c.create_state()) {
                (Some(sid), _) => out.push(CredentialPush::Delete {
                    local_id: c.id,
                    server_id: sid.clone(),
                }),
                (None, CreateState::SentUnknown { .. }) => {}
                (None, _) => out.push(CredentialPush::PurgeTombstone(c.id)),
            }
        } else if let Some(sid) = &c.server_id {
            if c.pending.any() && !withheld.contains(sid) {
                out.push(CredentialPush::Update {
                    local_id: c.id,
                    server_id: sid.clone(),
                });
            }
        } else {
            out.push(CredentialPush::Create(c.id));
        }
    }
    out
}

pub struct UpdatePlan {
    pub put: Option<serde_json::Value>,
    pub put_groups: PendingEdits,
    pub rotate: Option<serde_json::Value>,
}

pub fn plan_credential_update(
    c: &Credential,
    folder_server_ids: &HashMap<Uuid, String>,
) -> UpdatePlan {
    let mapped: Vec<&str> = c
        .folder_ids
        .iter()
        .filter_map(|fid| folder_server_ids.get(fid).map(String::as_str))
        .collect();
    let rejected = c.rejected.groups();
    let put_groups = PendingEdits {
        identity: c.pending.identity && !rejected.identity && !rejected.totp,
        folders: c.pending.folders && !rejected.folders && mapped.len() == c.folder_ids.len(),
        totp: false,
    };
    let put = (put_groups.identity || put_groups.folders).then(|| {
        let mut body = serde_json::json!({});
        if put_groups.identity {
            body["label"] = serde_json::json!(compose_site_label(&c.label, c.account.as_deref()));
            body["logo"] = serde_json::json!(c.logo);
        }
        if put_groups.folders {
            body["folder_ids"] = serde_json::json!(mapped);
        }
        body
    });
    let rotate = (c.pending.totp && !rejected.totp).then(|| {
        serde_json::json!({
            "secret_base32": normalized_secret(&c.secret_base32),
            "algorithm": c.algorithm.to_ascii_uppercase(),
            "digits": c.digits,
            "period": c.period,
        })
    });
    UpdatePlan {
        put,
        put_groups,
        rotate,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditRequest {
    Put,
    Rotate,
}

pub const INVALID_VALUE_ERR: &str = "invalid_value";

const PUT_REFUSALS: [&str; 1] = ["vault_credential_label_read_only"];

const ROTATE_REFUSALS: [&str; 5] = [
    "vault_credential_read_only",
    "invalid_base32_secret",
    "invalid_totp_period",
    "not_allowed_to_share_vault_codes",
    "not_allowed_to_edit_collection",
];

impl EditRequest {
    fn refuses_with(self, code: &str) -> Option<PendingEdits> {
        let (codes, group) = match self {
            EditRequest::Put => (
                &PUT_REFUSALS[..],
                PendingEdits {
                    identity: true,
                    ..PendingEdits::default()
                },
            ),
            EditRequest::Rotate => (
                &ROTATE_REFUSALS[..],
                PendingEdits {
                    totp: true,
                    ..PendingEdits::default()
                },
            ),
        };
        codes.contains(&code).then_some(group)
    }

    fn mark_field(self, field: &str, groups: &mut PendingEdits) {
        match (self, field) {
            (EditRequest::Put, "label" | "logo") => groups.identity = true,
            (EditRequest::Put, "folder_ids") => groups.folders = true,
            (EditRequest::Rotate, "secret_base32" | "algorithm" | "digits" | "period") => {
                groups.totp = true
            }
            _ => {}
        }
    }
}

pub fn edit_refusal(request: EditRequest, body: &str) -> Option<(PendingEdits, String)> {
    let answer: serde_json::Value = serde_json::from_str(body).ok()?;
    match &answer["detail"] {
        serde_json::Value::String(code) => request
            .refuses_with(code)
            .map(|groups| (groups, code.clone())),
        serde_json::Value::Array(items) => {
            let mut groups = PendingEdits::default();
            for item in items {
                if item["loc"][0] == "body" {
                    if let Some(field) = item["loc"][1].as_str() {
                        request.mark_field(field, &mut groups);
                    }
                }
            }
            groups
                .any()
                .then(|| (groups, INVALID_VALUE_ERR.to_string()))
        }
        _ => None,
    }
}

pub enum ServerHolds<'a> {
    Copy(&'a ServerCredential, &'a [Uuid]),
    Sent {
        snapshot: &'a Credential,
        folders_sent: bool,
    },
    Unknown,
}

pub fn settle_create(c: &mut Credential, server_id: &str, holds: ServerHolds<'_>) {
    c.server_id = Some(server_id.to_string());
    c.create_attempt = None;
    c.pending = PendingEdits {
        identity: true,
        folders: true,
        totp: true,
    };
    match holds {
        ServerHolds::Copy(sc, server_folders) => {
            clear_pending_the_server_already_has(c, sc, server_folders);
            c.server_revision = Some(sc.revision);
        }
        ServerHolds::Sent {
            snapshot,
            folders_sent,
        } => {
            let sent_groups = PendingEdits {
                identity: true,
                folders: folders_sent,
                totp: true,
            };
            clear_sent_groups(c, snapshot, &sent_groups);
            c.server_revision = Some(0);
        }
        ServerHolds::Unknown => c.server_revision = Some(0),
    }
}

pub fn forget_unsettled_deletions(data: &mut VaultData) {
    data.credentials
        .retain(|c| !(c.deleted && c.server_id.is_none()));
}

pub fn unchanged_since_sent(
    c: &Credential,
    sent: &Credential,
    groups: &PendingEdits,
) -> PendingEdits {
    PendingEdits {
        identity: groups.identity
            && c.label == sent.label
            && c.account == sent.account
            && c.logo == sent.logo,
        folders: groups.folders && c.folder_ids == sent.folder_ids,
        totp: groups.totp
            && normalized_secret(&c.secret_base32) == normalized_secret(&sent.secret_base32)
            && c.algorithm == sent.algorithm
            && c.digits == sent.digits
            && c.period == sent.period,
    }
}

pub fn clear_sent_groups(c: &mut Credential, sent: &Credential, groups: &PendingEdits) {
    let unchanged = unchanged_since_sent(c, sent, groups);
    c.pending.identity &= !unchanged.identity;
    c.pending.folders &= !unchanged.folders;
    c.pending.totp &= !unchanged.totp;
    c.rejected.keep_only(&c.pending);
}

pub fn reject_sent_groups(
    c: &mut Credential,
    sent: &Credential,
    groups: &PendingEdits,
    code: &str,
) {
    let unchanged = unchanged_since_sent(c, sent, groups);
    c.rejected.reject(&unchanged, code);
}

fn clear_pending_the_server_already_has(
    local: &mut Credential,
    sc: &ServerCredential,
    server_folders: &[Uuid],
) {
    if compose_site_label(&local.label, local.account.as_deref()) == sc.label
        && local.logo == sc.logo
    {
        local.pending.identity = false;
    }
    let mut local_folders = local.folder_ids.clone();
    let mut server_folders = server_folders.to_vec();
    local_folders.sort();
    server_folders.sort();
    if local_folders == server_folders {
        local.pending.folders = false;
    }
    if totp_set_matches(local, sc) {
        local.pending.totp = false;
    }
    local.rejected.keep_only(&local.pending);
}

pub fn totp_set_matches(local: &Credential, sc: &ServerCredential) -> bool {
    normalized_secret(&local.secret_base32) == normalized_secret(&sc.secret_base32)
        && local.algorithm.eq_ignore_ascii_case(&sc.algorithm)
        && local.digits == sc.digits
        && local.period == sc.period
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FolderPush {
    Create(Uuid),
    Update {
        local_id: Uuid,
        server_id: String,
    },
    Delete {
        local_id: Uuid,
        server_id: String,
    },
    PurgeTombstone(Uuid),
    Park {
        local_id: Uuid,
        server_id: String,
        name: String,
    },
}

pub fn plan_folder_push(data: &VaultData) -> Vec<FolderPush> {
    let mut out = Vec::new();
    for f in &data.folders {
        if f.deleted {
            match &f.server_id {
                Some(sid) => out.push(FolderPush::Delete {
                    local_id: f.id,
                    server_id: sid.clone(),
                }),
                None => out.push(FolderPush::PurgeTombstone(f.id)),
            }
            continue;
        }
        match &f.server_id {
            None => out.push(FolderPush::Create(f.id)),
            Some(sid) => {
                if f.pending_rename {
                    out.push(FolderPush::Update {
                        local_id: f.id,
                        server_id: sid.clone(),
                    });
                }
            }
        }
    }
    out
}

pub fn order_folder_push(
    plan: Vec<FolderPush>,
    data: &VaultData,
    server_folders: &[ServerFolder],
) -> Vec<FolderPush> {
    struct Waiting {
        push: FolderPush,
        local_id: Uuid,
        server_id: Option<String>,
        target: String,
    }

    let mut taken: HashMap<String, Option<String>> = server_folders
        .iter()
        .map(|f| (server_name_key(&f.name).to_string(), Some(f.id.clone())))
        .collect();
    let target_of = |local_id: Uuid| {
        data.folders
            .iter()
            .find(|f| f.id == local_id)
            .map(|f| server_name_key(&f.name).to_string())
            .unwrap_or_default()
    };

    let mut out = Vec::new();
    let mut waiting: Vec<Waiting> = Vec::new();
    for push in plan {
        match &push {
            FolderPush::Create(local_id) => waiting.push(Waiting {
                local_id: *local_id,
                server_id: None,
                target: target_of(*local_id),
                push,
            }),
            FolderPush::Update {
                local_id,
                server_id,
            } => waiting.push(Waiting {
                local_id: *local_id,
                server_id: Some(server_id.clone()),
                target: target_of(*local_id),
                push,
            }),
            FolderPush::Delete { server_id, .. } => {
                taken.retain(|_, holder| holder.as_deref() != Some(server_id.as_str()));
                out.push(push);
            }
            FolderPush::PurgeTombstone(_) | FolderPush::Park { .. } => out.push(push),
        }
    }

    let is_free = |w: &Waiting, taken: &HashMap<String, Option<String>>| match taken.get(&w.target)
    {
        None => true,
        Some(holder) => w.server_id.is_some() && *holder == w.server_id,
    };
    let cycle_from =
        |start: usize, waiting: &[Waiting], taken: &HashMap<String, Option<String>>| {
            let mut members = vec![start];
            let mut current = start;
            for _ in 0..waiting.len() {
                let Some(Some(holder)) = taken.get(&waiting[current].target) else {
                    return None;
                };
                if waiting[start].server_id.as_ref() == Some(holder) {
                    return Some(members);
                }
                current = waiting
                    .iter()
                    .position(|w| w.server_id.as_ref() == Some(holder))?;
                members.push(current);
            }
            None
        };
    let contested = |members: &[usize], waiting: &[Waiting]| {
        waiting.iter().enumerate().any(|(idx, w)| {
            !members.contains(&idx) && members.iter().any(|&m| waiting[m].target == w.target)
        })
    };

    while !waiting.is_empty() {
        if let Some(idx) = waiting.iter().position(|w| is_free(w, &taken)) {
            let w = waiting.remove(idx);
            if let Some(sid) = &w.server_id {
                taken.retain(|_, holder| holder.as_ref() != Some(sid));
            }
            taken.insert(w.target, w.server_id);
            out.push(w.push);
            continue;
        }
        let Some(idx) = (0..waiting.len()).find(|&idx| {
            waiting[idx].server_id.is_some()
                && cycle_from(idx, &waiting, &taken)
                    .is_some_and(|members| !contested(&members, &waiting))
        }) else {
            out.extend(waiting.drain(..).map(|w| w.push));
            break;
        };
        let server_id = waiting[idx].server_id.clone().unwrap_or_default();
        let name = Uuid::new_v4().to_string();
        taken.retain(|_, holder| holder.as_deref() != Some(server_id.as_str()));
        taken.insert(name.clone(), Some(server_id.clone()));
        out.push(FolderPush::Park {
            local_id: waiting[idx].local_id,
            server_id,
            name,
        });
    }
    out
}

pub fn confirm_folder_rename(folder: &mut Folder, sent_name: &str) {
    if folder.name == sent_name {
        folder.pending_rename = false;
        folder.updated_at = 0;
    }
}

pub fn body_says_unlinked(client: ClientKind, body: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(body)
        .is_ok_and(|value| value["detail"] == client.unlinked_code())
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UnlinkWipe {
    pub credentials_removed: usize,
    pub folders_removed: usize,
    pub credentials_kept: usize,
}

pub fn kept_after_unlink(c: &Credential) -> bool {
    c.server_id.is_none() && !c.deleted
}

pub fn wipe_account_data(data: &mut VaultData, now: i64) -> UnlinkWipe {
    let mut stats = UnlinkWipe::default();

    let removed_folders: Vec<Uuid> = data
        .folders
        .iter()
        .filter(|f| f.server_id.is_some() || f.deleted)
        .map(|f| f.id)
        .collect();
    stats.folders_removed = data
        .folders
        .iter()
        .filter(|f| f.server_id.is_some())
        .count();
    data.folders.retain(|f| f.server_id.is_none() && !f.deleted);

    let before = data.credentials.len();
    data.credentials.retain(kept_after_unlink);
    stats.credentials_removed = before - data.credentials.len();
    stats.credentials_kept = data.credentials.len();

    data.org_collections.clear();
    for c in data.credentials.iter_mut() {
        c.collection_ids.clear();
    }

    if !removed_folders.is_empty() {
        for c in data.credentials.iter_mut() {
            c.folder_ids.retain(|fid| !removed_folders.contains(fid));
        }
    }

    data.meta.access_token = None;
    data.meta.linked_email = None;
    data.meta.linked_language = None;
    data.meta.linked_org_name = None;
    data.meta.last_sync_at = None;
    data.meta.plan_max_credentials = None;
    data.meta.credential_room = None;
    data.meta.linked_user_id = None;
    data.meta.client_policy = None;
    data.meta.last_server_check = None;
    data.meta.server_denied = false;
    data.meta.transport_private_key = None;
    data.meta.transport_public_key = None;
    data.meta.transport_server_public_key = None;
    data.meta.pending_link = None;
    data.meta.org_access = None;
    data.meta.organization_id = None;
    data.meta.policy_in_last_answer = false;
    data.meta.last_modified = now;

    stats
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct OrgWipe {
    pub credentials_removed: usize,
    pub collections_removed: usize,
}

pub fn wipe_org_material(data: &mut VaultData, now: i64, kept_ids: &[String]) -> OrgWipe {
    let mut stats = OrgWipe::default();

    let before = data.credentials.len();
    data.credentials.retain(|c| {
        !c.is_shared
            || matches!(c.server_id.as_deref(), Some(sid) if kept_ids.iter().any(|k| k == sid))
    });
    stats.credentials_removed = before - data.credentials.len();

    stats.collections_removed = data.org_collections.len();
    data.org_collections.clear();
    for c in data.credentials.iter_mut() {
        c.collection_ids.clear();
    }
    data.meta.linked_org_name = None;

    if stats.credentials_removed > 0 || stats.collections_removed > 0 {
        data.meta.last_modified = now;
    }
    stats
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct OrgWithdrawal {
    pub credentials: Vec<String>,
    pub collections: Vec<String>,
}

impl OrgWithdrawal {
    pub fn between(before: &VaultData, after: &VaultData) -> Option<OrgWithdrawal> {
        let kept_credentials: HashSet<&str> = after
            .credentials
            .iter()
            .filter_map(|c| c.server_id.as_deref())
            .collect();
        let kept_collections: HashSet<&str> = after
            .org_collections
            .iter()
            .map(|c| c.id.as_str())
            .collect();
        let withdrawal = OrgWithdrawal {
            credentials: before
                .credentials
                .iter()
                .filter(|c| c.is_shared)
                .filter_map(|c| c.server_id.clone())
                .filter(|sid| !kept_credentials.contains(sid.as_str()))
                .collect(),
            collections: before
                .org_collections
                .iter()
                .map(|c| c.id.clone())
                .filter(|id| !kept_collections.contains(id.as_str()))
                .collect(),
        };
        (!withdrawal.credentials.is_empty() || !withdrawal.collections.is_empty())
            .then_some(withdrawal)
    }
}

pub fn wipe_withdrawn_org_material(
    data: &mut VaultData,
    now: i64,
    withdrawal: &OrgWithdrawal,
) -> OrgWipe {
    let mut stats = OrgWipe::default();

    let before = data.credentials.len();
    data.credentials.retain(|c| {
        !c.is_shared
            || !matches!(c.server_id.as_deref(), Some(sid) if withdrawal.credentials.iter().any(|w| w == sid))
    });
    stats.credentials_removed = before - data.credentials.len();

    let before = data.org_collections.len();
    data.org_collections
        .retain(|c| !withdrawal.collections.contains(&c.id));
    stats.collections_removed = before - data.org_collections.len();
    for c in data.credentials.iter_mut() {
        c.collection_ids
            .retain(|id| !withdrawal.collections.contains(id));
    }

    if stats.credentials_removed > 0 || stats.collections_removed > 0 {
        data.meta.last_modified = now;
    }
    stats
}

pub fn revoked_org_grant(resp: &SyncPullResponse) -> Option<Vec<String>> {
    if !org_access_is_revoked(resp.org_access.as_deref()) {
        return None;
    }
    Some(
        resp.credentials
            .iter()
            .map(|c| c.id.clone())
            .chain(resp.withheld_ids.iter().cloned())
            .collect(),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkIdentity {
    server_url: Option<String>,
    transport_public_key: Option<String>,
}

pub fn link_identity(data: &VaultData) -> Option<LinkIdentity> {
    data.meta.access_token.as_ref()?;
    Some(LinkIdentity {
        server_url: data.meta.server_url.clone(),
        transport_public_key: data.meta.transport_public_key.clone(),
    })
}

pub fn same_link(link: &LinkIdentity, data: &VaultData) -> bool {
    link_identity(data).as_ref() == Some(link)
}

pub fn credential_quota_remaining(used: usize, max: Option<i64>) -> Option<usize> {
    let max = max?;
    if max <= 0 {
        return Some(0);
    }
    Some((max as usize).saturating_sub(used))
}

pub fn credential_quota_exhausted(used: usize, max: Option<i64>) -> bool {
    matches!(credential_quota_remaining(used, max), Some(0))
}

pub fn wipes_account_data(client: ClientKind, status: Option<u16>, body: &str) -> bool {
    match status {
        None => false,
        Some(401) => body_says_unlinked(client, body),
        Some(_) => false,
    }
}

pub const NET_BACKOFF_STEPS_SECS: [u64; 4] = [30, 60, 120, 300];

#[derive(Debug, Default, Clone)]
pub struct NetGate {
    in_flight: bool,
    failures: u32,
    next_allowed_at: u64,
}

impl NetGate {
    pub fn backoff_secs(failures: u32) -> u64 {
        if failures == 0 {
            return 0;
        }
        let idx = (failures as usize - 1).min(NET_BACKOFF_STEPS_SECS.len() - 1);
        NET_BACKOFF_STEPS_SECS[idx]
    }

    pub fn try_begin(&mut self, now: u64, forced: bool) -> bool {
        if self.in_flight {
            return false;
        }
        if !forced && now < self.next_allowed_at {
            return false;
        }
        self.in_flight = true;
        true
    }

    pub fn finish(&mut self, now: u64, ok: bool) {
        self.in_flight = false;
        if ok {
            self.failures = 0;
            self.next_allowed_at = 0;
        } else {
            self.failures = self.failures.saturating_add(1);
            self.next_allowed_at = now.saturating_add(Self::backoff_secs(self.failures));
        }
    }

    pub fn release(&mut self) {
        self.in_flight = false;
    }

    pub fn is_in_flight(&self) -> bool {
        self.in_flight
    }

    pub fn failures(&self) -> u32 {
        self.failures
    }

    pub fn next_allowed_at(&self) -> u64 {
        self.next_allowed_at
    }
}

#[derive(Debug, Default, Clone)]
pub struct NetHealth {
    pub offline: bool,
    pub consecutive_failures: u32,
    pub next_retry_at: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{Credential, Folder, Meta, VaultData};

    fn empty_data() -> VaultData {
        VaultData {
            credentials: Vec::new(),
            folders: Vec::new(),
            org_collections: Vec::new(),
            meta: Meta {
                created_at: 0,
                last_modified: 0,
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
        }
    }

    fn local_cred(label: &str, server_id: Option<i64>, updated_at: i64) -> Credential {
        Credential {
            id: Uuid::new_v4(),
            label: label.to_string(),
            account: None,
            secret_base32: "unused".to_string(),
            algorithm: "SHA1".to_string(),
            digits: 6,
            period: 30,
            folder_ids: Vec::new(),
            logo: None,
            server_id: server_id.map(sid),
            created_at: 0,
            updated_at,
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

    fn local_folder(name: &str, server_id: Option<i64>, updated_at: i64) -> Folder {
        Folder {
            id: Uuid::new_v4(),
            name: name.to_string(),
            server_id: server_id.map(sid),
            position: 0,
            updated_at,
            deleted: false,
            pending_rename: false,
        }
    }

    fn sid(n: i64) -> String {
        format!("00000000-0000-4000-8000-{n:012}")
    }

    fn server_cred(id: i64, label: &str, updated_at: i64) -> ServerCredential {
        ServerCredential {
            id: sid(id),
            label: label.to_string(),
            account: None,
            secret_base32: "unused".to_string(),
            algorithm: "SHA1".to_string(),
            digits: 6,
            period: 30,
            folder_ids: Vec::new(),
            logo: None,
            updated_at,
            is_shared: false,
            shared_by: None,
            collection_ids: Vec::new(),
            revision: 0,
            client_reference: None,
            position: None,
        }
    }

    #[test]
    fn pull_creates_new_credentials_and_folders() {
        let mut data = empty_data();
        let resp = SyncPullResponse {
            policy: None,
            folders: vec![ServerFolder {
                id: sid(10),
                name: "Work".to_string(),
                position: 0,
            }],
            credentials: vec![ServerCredential {
                folder_ids: vec![sid(10)],
                ..server_cred(1, "GitHub", 100)
            }],
            ..Default::default()
        };
        let stats = merge_pull(&mut data, &resp, 500, 400);
        assert_eq!(stats.pulled, 1);
        assert_eq!(data.folders.len(), 1);
        assert_eq!(data.folders[0].server_id, Some(sid(10)));
        assert_eq!(data.credentials.len(), 1);
        let c = &data.credentials[0];
        assert_eq!(c.server_id, Some(sid(1)));
        assert_eq!(c.server_revision, Some(0));
        assert!(!c.pending.any());
        assert_eq!(c.folder_ids, vec![data.folders[0].id]);
    }

    #[test]
    fn pull_applies_a_server_change_to_a_clean_row() {
        let mut data = empty_data();
        let mut local = local_cred("Old Label", Some(1), 100);
        local.server_revision = Some(3);
        data.credentials.push(local);
        let resp = SyncPullResponse {
            policy: None,
            folders: vec![],
            credentials: vec![ServerCredential {
                revision: 4,
                ..server_cred(1, "New Label", 200)
            }],
            ..Default::default()
        };
        let stats = merge_pull(&mut data, &resp, 500, 400);
        assert_eq!(stats.pulled, 1);
        assert_eq!(data.credentials[0].label, "New Label");
        assert_eq!(data.credentials[0].updated_at, 100);
        assert_eq!(data.credentials[0].server_revision, Some(4));
        assert!(plan_credential_push(&data, &HashSet::new()).is_empty());
    }

    #[test]
    fn pull_keeps_a_pending_local_edit_over_a_server_change() {
        let mut data = empty_data();
        let mut local = local_cred("Local Label", Some(1), 300);
        local.server_revision = Some(3);
        local.pending.identity = true;
        data.credentials.push(local);
        let resp = SyncPullResponse {
            policy: None,
            folders: vec![],
            credentials: vec![ServerCredential {
                revision: 4,
                ..server_cred(1, "Server Label", 200)
            }],
            ..Default::default()
        };
        let stats = merge_pull(&mut data, &resp, 500, 400);
        assert_eq!(stats.pulled, 1);
        assert_eq!(data.credentials[0].label, "Local Label");
        assert!(data.credentials[0].pending.identity);
        assert_eq!(data.credentials[0].updated_at, 300);
    }

    #[test]
    fn pull_removes_server_deleted_credential() {
        let mut data = empty_data();
        data.credentials.push(local_cred("Gone", Some(9), 100));
        data.credentials.push(local_cred("LocalNew", None, 100));
        let resp = SyncPullResponse {
            policy: None,
            folders: vec![],
            credentials: vec![],
            ..Default::default()
        };
        let stats = merge_pull(&mut data, &resp, 500, 400);
        assert_eq!(stats.deleted, 1);
        assert_eq!(data.credentials.len(), 1);
        assert_eq!(data.credentials[0].label, "LocalNew");
    }

    #[test]
    fn pull_does_not_resurrect_local_tombstone() {
        let mut data = empty_data();
        let mut tomb = local_cred("Deleted", Some(5), 400);
        tomb.deleted = true;
        tomb.secret_base32.clear();
        data.credentials.push(tomb);
        let resp = SyncPullResponse {
            policy: None,
            folders: vec![],
            credentials: vec![server_cred(5, "Deleted", 100)],
            ..Default::default()
        };
        let stats = merge_pull(&mut data, &resp, 500, 400);
        assert_eq!(stats.pulled, 0);
        assert!(data.credentials[0].deleted);
        assert_eq!(data.credentials[0].secret_base32, "");
    }

    #[test]
    fn a_shared_credential_parses_off_the_wire() {
        let raw = r#"{
            "id": "6f1c2a9e-3b4d-4c5e-8f70-1a2b3c4d5e6f",
            "label": "Acme Admin",
            "secret_base32": "unused",
            "folder_ids": [],
            "updated_at": 100,
            "is_shared": true,
            "shared_by": "Acme Ltd"
        }"#;
        let sc: ServerCredential = serde_json::from_str(raw).unwrap();
        assert!(sc.is_shared);
        assert_eq!(sc.shared_by.as_deref(), Some("Acme Ltd"));
    }

    #[test]
    fn a_payload_without_the_fields_still_parses_as_personal() {
        let raw = r#"{
            "id": "6f1c2a9e-3b4d-4c5e-8f70-1a2b3c4d5e6f",
            "label": "GitHub",
            "secret_base32": "unused",
            "updated_at": 100
        }"#;
        let sc: ServerCredential = serde_json::from_str(raw).unwrap();
        assert!(!sc.is_shared);
        assert!(sc.shared_by.is_none());
    }

    #[test]
    fn pull_marks_a_new_organization_code() {
        let mut data = empty_data();
        let resp = SyncPullResponse {
            policy: None,
            folders: vec![],
            credentials: vec![ServerCredential {
                is_shared: true,
                shared_by: Some("Acme Ltd".to_string()),
                ..server_cred(1, "Acme Admin", 100)
            }],
            ..Default::default()
        };
        merge_pull(&mut data, &resp, 500, 400);
        assert!(data.credentials[0].is_shared);
        assert_eq!(data.credentials[0].shared_by.as_deref(), Some("Acme Ltd"));
    }

    #[test]
    fn pull_refreshes_ownership_even_when_the_server_row_is_not_newer() {
        let mut data = empty_data();
        data.credentials
            .push(local_cred("Acme Admin", Some(1), 300));
        let resp = SyncPullResponse {
            policy: None,
            folders: vec![],
            credentials: vec![ServerCredential {
                is_shared: true,
                shared_by: Some("Acme Ltd".to_string()),
                ..server_cred(1, "Acme Admin", 100)
            }],
            ..Default::default()
        };
        let stats = merge_pull(&mut data, &resp, 500, 400);
        assert_eq!(
            stats.pulled, 1,
            "a code that became the organization's takes its copy"
        );
        assert!(data.credentials[0].is_shared);
        assert_eq!(data.credentials[0].shared_by.as_deref(), Some("Acme Ltd"));

        let resp = SyncPullResponse {
            policy: None,
            folders: vec![],
            credentials: vec![server_cred(1, "Acme Admin", 100)],
            ..Default::default()
        };
        merge_pull(&mut data, &resp, 600, 500);
        assert!(!data.credentials[0].is_shared);
        assert!(data.credentials[0].shared_by.is_none());
    }

    #[test]
    fn marking_a_code_shared_does_not_make_it_pushable() {
        let mut data = empty_data();
        let resp = SyncPullResponse {
            policy: None,
            folders: vec![],
            credentials: vec![ServerCredential {
                is_shared: true,
                shared_by: Some("Acme Ltd".to_string()),
                ..server_cred(1, "Acme Admin", 100)
            }],
            ..Default::default()
        };
        merge_pull(&mut data, &resp, 500, 0);
        assert!(plan_credential_push(&data, &HashSet::new()).is_empty());
    }

    const MARKETING: &str = "d3f1a7c2-5b84-4e19-9a6d-2c7e0b5f8a41";
    const SERVERS: &str = "e8b2c4d6-1f3a-4c5e-8b7d-9a0c2e4f6b13";
    const INFRASTRUCTURE: &str = "f0a1b2c3-d4e5-4f60-9a7b-8c9d0e1f2a3b";

    #[test]
    fn a_credentials_collections_parse_off_the_wire() {
        let raw = r#"{
            "id": "6f1c2a9e-3b4d-4c5e-8f70-1a2b3c4d5e6f",
            "label": "AWS Production",
            "secret_base32": "unused",
            "folder_ids": [],
            "updated_at": 100,
            "is_shared": true,
            "shared_by": "Acme Ltd",
            "collections": ["Marketing"],
            "collection_ids": ["d3f1a7c2-5b84-4e19-9a6d-2c7e0b5f8a41"],
            "vault_entry_id": "2b3c4d5e-6f7a-4b8c-9d0e-1f2a3b4c5d6e"
        }"#;
        let sc: ServerCredential = serde_json::from_str(raw).unwrap();
        assert_eq!(sc.collection_ids, vec![MARKETING.to_string()]);

        let numeric_collection = raw.replace(r#"["d3f1a7c2-5b84-4e19-9a6d-2c7e0b5f8a41"]"#, "[4]");
        assert!(serde_json::from_str::<ServerCredential>(&numeric_collection).is_err());
    }

    #[test]
    fn a_credential_is_named_by_its_public_id() {
        let raw = r#"{
            "id": "6f1c2a9e-3b4d-4c5e-8f70-1a2b3c4d5e6f",
            "label": "GitHub",
            "secret_base32": "unused",
            "updated_at": 100
        }"#;
        let sc: ServerCredential = serde_json::from_str(raw).unwrap();
        assert_eq!(sc.id, "6f1c2a9e-3b4d-4c5e-8f70-1a2b3c4d5e6f");

        let numeric = raw.replace(r#""6f1c2a9e-3b4d-4c5e-8f70-1a2b3c4d5e6f""#, "7");
        assert!(serde_json::from_str::<ServerCredential>(&numeric).is_err());
    }

    #[test]
    fn a_payload_without_collections_still_parses() {
        let raw = r#"{
            "id": "6f1c2a9e-3b4d-4c5e-8f70-1a2b3c4d5e6f",
            "label": "GitHub",
            "secret_base32": "unused",
            "updated_at": 100
        }"#;
        let sc: ServerCredential = serde_json::from_str(raw).unwrap();
        assert!(sc.collection_ids.is_empty());

        let raw = r#"{"credentials": [], "folders": []}"#;
        let resp: SyncPullResponse = serde_json::from_str(raw).unwrap();
        assert!(resp.collections.is_empty());
        assert!(resp.organization_name.is_none());
    }

    #[test]
    fn the_response_collection_list_parses_and_ignores_extra_fields() {
        let raw = r#"{
            "credentials": [],
            "folders": [],
            "organization_name": "Acme Ltd",
            "collections": [
                {"id": "d3f1a7c2-5b84-4e19-9a6d-2c7e0b5f8a41", "name": "Marketing",
                 "permission": "view", "entry_count": 3, "can_add": false}
            ]
        }"#;
        let resp: SyncPullResponse = serde_json::from_str(raw).unwrap();
        assert_eq!(resp.organization_name.as_deref(), Some("Acme Ltd"));
        assert_eq!(resp.collections.len(), 1);
        assert_eq!(resp.collections[0].id, MARKETING);
        assert_eq!(resp.collections[0].name, "Marketing");

        let numeric = raw.replace(r#""d3f1a7c2-5b84-4e19-9a6d-2c7e0b5f8a41""#, "4");
        assert!(serde_json::from_str::<SyncPullResponse>(&numeric).is_err());
    }

    #[test]
    fn pull_stores_the_organization_collections_beside_the_users_folders() {
        let mut data = empty_data();
        let resp = SyncPullResponse {
            policy: None,
            org_access: None,
            folders: vec![ServerFolder {
                id: sid(10),
                name: "Work".to_string(),
                position: 0,
            }],
            collections: vec![ServerCollection {
                id: MARKETING.to_string(),
                name: "Marketing".to_string(),
            }],
            organization_name: Some("Acme Ltd".to_string()),
            withheld_ids: vec![],
            credentials: vec![ServerCredential {
                is_shared: true,
                shared_by: Some("Acme Ltd".to_string()),
                collection_ids: vec![MARKETING.to_string()],
                ..server_cred(1, "AWS Production", 100)
            }],
            ..Default::default()
        };
        merge_pull(&mut data, &resp, 500, 400);

        assert_eq!(data.folders.len(), 1);
        assert_eq!(data.folders[0].name, "Work");
        assert_eq!(data.org_collections.len(), 1);
        assert_eq!(data.org_collections[0].id, MARKETING);
        assert_eq!(data.org_collections[0].name, "Marketing");
        assert_eq!(
            data.credentials[0].collection_ids,
            vec![MARKETING.to_string()]
        );
        assert_eq!(data.meta.linked_org_name.as_deref(), Some("Acme Ltd"));
    }

    #[test]
    fn pull_replaces_the_collection_list_so_a_lost_grant_disappears() {
        let mut data = empty_data();
        let first = SyncPullResponse {
            collections: vec![
                ServerCollection {
                    id: MARKETING.to_string(),
                    name: "Marketing".to_string(),
                },
                ServerCollection {
                    id: SERVERS.to_string(),
                    name: "Servers".to_string(),
                },
            ],
            ..Default::default()
        };
        merge_pull(&mut data, &first, 500, 400);
        assert_eq!(data.org_collections.len(), 2);

        let second = SyncPullResponse {
            collections: vec![ServerCollection {
                id: MARKETING.to_string(),
                name: "Marketing EU".to_string(),
            }],
            ..Default::default()
        };
        merge_pull(&mut data, &second, 600, 500);
        assert_eq!(data.org_collections.len(), 1);
        assert_eq!(data.org_collections[0].id, MARKETING);
        assert_eq!(data.org_collections[0].name, "Marketing EU");
    }

    #[test]
    fn pull_refreshes_collection_membership_even_when_the_row_is_not_newer() {
        let mut data = empty_data();
        let mut local = local_cred("AWS Production", Some(1), 300);
        local.is_shared = true;
        local.collection_ids = vec![SERVERS.to_string()];
        data.credentials.push(local);

        let resp = SyncPullResponse {
            collections: vec![ServerCollection {
                id: MARKETING.to_string(),
                name: "Marketing".to_string(),
            }],
            credentials: vec![ServerCredential {
                is_shared: true,
                collection_ids: vec![MARKETING.to_string()],
                ..server_cred(1, "AWS Production", 100)
            }],
            ..Default::default()
        };
        let stats = merge_pull(&mut data, &resp, 500, 400);
        assert_eq!(stats.pulled, 0, "the local row is still the newer one");
        assert_eq!(
            data.credentials[0].collection_ids,
            vec![MARKETING.to_string()]
        );

        assert!(plan_credential_push(&data, &HashSet::new()).is_empty());
    }

    #[test]
    fn wipe_clears_the_organization_collections() {
        let mut data = empty_data();
        data.org_collections = vec![OrgCollection {
            id: MARKETING.to_string(),
            name: "Marketing".to_string(),
        }];
        data.meta.linked_org_name = Some("Acme Ltd".to_string());
        let mut local_only = local_cred("LocalOnly", None, 100);
        local_only.collection_ids = vec![MARKETING.to_string()];
        data.credentials.push(local_only);

        wipe_account_data(&mut data, 900);

        assert!(data.org_collections.is_empty());
        assert!(data.meta.linked_org_name.is_none());
        assert!(data.credentials[0].collection_ids.is_empty());
    }

    #[test]
    fn pull_removes_server_deleted_folder_and_strips_refs() {
        let mut data = empty_data();
        let folder = local_folder("Old", Some(7), 100);
        let fid = folder.id;
        data.folders.push(folder);
        let mut c = local_cred("Card", Some(1), 100);
        c.folder_ids = vec![fid];
        data.credentials.push(c);
        let resp = SyncPullResponse {
            policy: None,
            folders: vec![],
            credentials: vec![ServerCredential {
                folder_ids: vec![],
                ..server_cred(1, "Card", 50)
            }],
            ..Default::default()
        };
        merge_pull(&mut data, &resp, 500, 400);
        assert_eq!(data.folders.len(), 0);
        assert!(data.credentials[0].folder_ids.is_empty());
    }

    #[test]
    fn plan_push_classifies_create_update_delete_purge() {
        let mut data = empty_data();
        let c_create = local_cred("New", None, 100);
        let mut c_update = local_cred("Edited", Some(2), 300);
        c_update.pending.identity = true;
        let c_stable = local_cred("Stable", Some(3), 50);
        let mut c_delete = local_cred("Bye", Some(4), 400);
        c_delete.deleted = true;
        let mut c_purge = local_cred("NeverSynced", None, 400);
        c_purge.deleted = true;

        let create_id = c_create.id;
        let update_id = c_update.id;
        let delete_id = c_delete.id;
        let purge_id = c_purge.id;
        data.credentials = vec![c_create, c_update, c_stable, c_delete, c_purge];

        let plan = plan_credential_push(&data, &HashSet::new());

        assert!(plan.contains(&CredentialPush::Create(create_id)));
        assert!(plan.contains(&CredentialPush::Update {
            local_id: update_id,
            server_id: sid(2)
        }));
        assert!(plan.contains(&CredentialPush::Delete {
            local_id: delete_id,
            server_id: sid(4)
        }));
        assert!(plan.contains(&CredentialPush::PurgeTombstone(purge_id)));
        assert_eq!(plan.len(), 4);
    }

    #[test]
    fn plan_push_skips_freshly_pulled_rows() {
        let mut data = empty_data();
        data.credentials.push(local_cred("Pulled", Some(50), 200));
        let plan = plan_credential_push(&data, &HashSet::new());
        assert!(plan.is_empty());
    }

    #[test]
    fn detects_the_unlink_code_the_server_sends() {
        assert!(body_says_unlinked(
            ClientKind::Desktop,
            r#"{"detail":"desktop_unlinked"}"#
        ));
        assert!(body_says_unlinked(
            ClientKind::Desktop,
            "  {\"detail\": \"desktop_unlinked\"}  "
        ));
    }

    #[test]
    fn each_client_detects_only_its_own_unlink_code() {
        let android = r#"{"detail":"android_unlinked"}"#;
        let desktop = r#"{"detail":"desktop_unlinked"}"#;
        assert!(body_says_unlinked(ClientKind::Android, android));
        assert!(!body_says_unlinked(ClientKind::Android, desktop));
        assert!(!body_says_unlinked(ClientKind::Desktop, android));
        assert!(wipes_account_data(ClientKind::Android, Some(401), android));
        assert!(!wipes_account_data(ClientKind::Android, Some(401), desktop));
    }

    #[test]
    fn other_401_bodies_are_not_an_unlink() {
        assert!(!body_says_unlinked(
            ClientKind::Desktop,
            r#"{"detail":"session_expired"}"#
        ));
        assert!(!body_says_unlinked(
            ClientKind::Desktop,
            r#"{"detail":"invalid_token"}"#
        ));
        assert!(!body_says_unlinked(ClientKind::Desktop, ""));
        assert!(!body_says_unlinked(ClientKind::Desktop, "   "));
        assert!(!body_says_unlinked(
            ClientKind::Desktop,
            "<html>502 Bad Gateway</html>"
        ));
        assert!(!body_says_unlinked(
            ClientKind::Desktop,
            r#"{"detail":{"code":"desktop_unlinked"}}"#
        ));
        assert!(!body_says_unlinked(
            ClientKind::Desktop,
            r#"{"code":"desktop_unlinked"}"#
        ));
        assert!(!body_says_unlinked(
            ClientKind::Desktop,
            r#"[{"detail":"desktop_unlinked"}]"#
        ));
        assert!(!body_says_unlinked(
            ClientKind::Desktop,
            "\"desktop_unlinked\""
        ));
        assert!(!body_says_unlinked(ClientKind::Desktop, "desktop_unlinked"));
        assert!(!body_says_unlinked(
            ClientKind::Desktop,
            r#"{"hint":"desktop_unlinked happens when…"}"#
        ));
    }

    #[test]
    fn wipe_removes_account_items_and_keeps_local_only_ones() {
        let mut data = empty_data();
        let server_folder = Uuid::new_v4();
        let local_folder = Uuid::new_v4();
        data.folders.push(Folder {
            id: server_folder,
            name: "Work".to_string(),
            server_id: Some(sid(10)),
            position: 0,
            updated_at: 100,
            deleted: false,
            pending_rename: false,
        });
        data.folders.push(Folder {
            id: local_folder,
            name: "Scratch".to_string(),
            server_id: None,
            position: 1,
            updated_at: 100,
            deleted: false,
            pending_rename: false,
        });

        let mut synced = local_cred("Synced", Some(1), 100);
        synced.folder_ids = vec![server_folder, local_folder];
        let mut tombstone = local_cred("DeletedOnServer", Some(2), 100);
        tombstone.deleted = true;
        let mut local_only = local_cred("LocalOnly", None, 100);
        local_only.folder_ids = vec![server_folder, local_folder];
        data.credentials = vec![synced, tombstone, local_only];

        data.meta.server_url = Some("https://shesh.net".to_string());
        data.meta.access_token = Some("tok".to_string());
        data.meta.linked_email = Some("a@b.c".to_string());
        data.meta.linked_language = Some("he".to_string());
        data.meta.last_sync_at = Some(500);

        let stats = wipe_account_data(&mut data, 900);

        assert_eq!(stats.credentials_removed, 2);
        assert_eq!(stats.folders_removed, 1);
        assert_eq!(stats.credentials_kept, 1);
        assert_eq!(data.credentials.len(), 1);
        assert_eq!(data.credentials[0].label, "LocalOnly");
        assert_eq!(data.credentials[0].folder_ids, vec![local_folder]);
        assert_eq!(data.folders.len(), 1);
        assert_eq!(data.folders[0].name, "Scratch");

        assert_eq!(data.meta.server_url.as_deref(), Some("https://shesh.net"));
        assert!(data.meta.access_token.is_none());
        assert!(data.meta.linked_email.is_none());
        assert!(data.meta.linked_language.is_none());
        assert!(data.meta.last_sync_at.is_none());
        assert_eq!(data.meta.last_modified, 900);
    }

    #[test]
    fn wipe_on_a_local_only_vault_keeps_everything() {
        let mut data = empty_data();
        data.credentials.push(local_cred("A", None, 100));
        data.credentials.push(local_cred("B", None, 100));
        let stats = wipe_account_data(&mut data, 900);
        assert_eq!(stats.credentials_removed, 0);
        assert_eq!(stats.credentials_kept, 2);
        assert_eq!(data.credentials.len(), 2);
    }

    #[test]
    fn wipe_leaves_no_pushable_leftovers() {
        let mut data = empty_data();
        let mut tomb = local_cred("Gone", Some(7), 100);
        tomb.deleted = true;
        data.credentials = vec![local_cred("Synced", Some(8), 100), tomb];
        wipe_account_data(&mut data, 900);
        let plan = plan_credential_push(&data, &HashSet::new());
        assert!(plan.is_empty(), "unexpected push plan: {plan:?}");
        assert!(data.credentials.iter().all(|c| !c.deleted));
        assert!(data.credentials.iter().all(|c| c.server_id.is_none()));
    }

    #[test]
    fn wipe_drops_the_tombstone_of_an_unsettled_create_and_keeps_the_live_one() {
        let mut data = empty_data();
        let mut tombstone = local_cred("Gone", None, 100);
        tombstone.mark_create_sent();
        tombstone.deleted = true;
        let mut live = local_cred("Kept", None, 100);
        let reference = live.mark_create_sent().to_string();
        data.credentials = vec![tombstone, live];

        wipe_account_data(&mut data, 900);

        assert_eq!(data.credentials.len(), 1);
        assert_eq!(
            data.credentials[0].create_state(),
            CreateState::SentUnknown {
                client_reference: &reference
            }
        );
    }

    #[test]
    fn plan_folder_push_classifies_create_and_update() {
        let mut data = empty_data();
        let f_create = local_folder("New", None, 100);
        let mut f_update = local_folder("Renamed", Some(8), 300);
        f_update.pending_rename = true;
        let create_id = f_create.id;
        let update_id = f_update.id;
        data.folders = vec![f_create, f_update];

        let plan = plan_folder_push(&data);
        assert!(plan.contains(&FolderPush::Create(create_id)));
        assert!(plan.contains(&FolderPush::Update {
            local_id: update_id,
            server_id: sid(8)
        }));
        assert_eq!(plan.len(), 2);
    }

    #[test]
    fn pull_keeps_a_local_folder_rename_made_since_the_last_sync() {
        let mut data = empty_data();
        data.folders.push(local_folder("New Name", Some(7), 450));
        let resp = SyncPullResponse {
            policy: None,
            folders: vec![ServerFolder {
                id: sid(7),
                name: "Old Name".to_string(),
                position: 0,
            }],
            credentials: vec![],
            ..Default::default()
        };
        merge_pull(&mut data, &resp, 500, 400);
        assert_eq!(data.folders[0].name, "New Name");
        let plan = plan_folder_push(&data);
        assert!(plan.contains(&FolderPush::Update {
            local_id: data.folders[0].id,
            server_id: sid(7)
        }));
    }

    #[test]
    fn pull_takes_the_server_folder_name_when_nothing_changed_locally() {
        let mut data = empty_data();
        data.folders.push(local_folder("Old Name", Some(7), 100));
        let resp = SyncPullResponse {
            policy: None,
            folders: vec![ServerFolder {
                id: sid(7),
                name: "Renamed On Web".to_string(),
                position: 3,
            }],
            credentials: vec![],
            ..Default::default()
        };
        merge_pull(&mut data, &resp, 500, 400);
        assert_eq!(data.folders[0].name, "Renamed On Web");
        assert_eq!(data.folders[0].position, 3);
    }

    #[test]
    fn pull_does_not_resurrect_a_local_folder_tombstone() {
        let mut data = empty_data();
        let mut tomb = local_folder("Gone", Some(7), 450);
        tomb.deleted = true;
        data.folders.push(tomb);
        let resp = SyncPullResponse {
            policy: None,
            folders: vec![ServerFolder {
                id: sid(7),
                name: "Gone".to_string(),
                position: 0,
            }],
            credentials: vec![],
            ..Default::default()
        };
        merge_pull(&mut data, &resp, 500, 400);
        assert_eq!(data.folders.len(), 1);
        assert!(data.folders[0].deleted);
        let plan = plan_folder_push(&data);
        assert_eq!(
            plan,
            vec![FolderPush::Delete {
                local_id: data.folders[0].id,
                server_id: sid(7)
            }]
        );
    }

    #[test]
    fn plan_folder_push_purges_a_never_synced_tombstone() {
        let mut data = empty_data();
        let mut tomb = local_folder("LocalOnly", None, 450);
        tomb.deleted = true;
        let id = tomb.id;
        data.folders.push(tomb);
        let plan = plan_folder_push(&data);
        assert_eq!(plan, vec![FolderPush::PurgeTombstone(id)]);
    }

    #[test]
    fn folder_delete_keeps_codes_and_strips_the_reference() {
        let password = Uuid::new_v4().to_string();
        use crate::vault::Vault;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.json");
        let mut vault = Vault::create(&path, &password).unwrap();
        let fid = vault.add_folder("Work");
        let cid = vault.add_credential(Credential {
            id: Uuid::nil(),
            label: "GitHub".to_string(),
            account: None,
            secret_base32: "unused".to_string(),
            algorithm: "SHA1".to_string(),
            digits: 6,
            period: 30,
            folder_ids: vec![fid],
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
        });
        vault.remove_folder(fid).unwrap();
        assert_eq!(vault.list_credentials().len(), 1);
        assert!(vault.get_credential(cid).unwrap().folder_ids.is_empty());
        assert!(vault.list_folders().is_empty());
        assert_eq!(vault.data().folders.len(), 1);
        assert!(vault.data().folders[0].deleted);
        assert!(vault.remove_folder(fid).is_err());
    }

    #[test]
    fn split_site_label_matches_the_website_regex() {
        assert_eq!(
            split_site_label("Amazon (dana@example.test)"),
            Some(("Amazon".to_string(), "dana@example.test".to_string()))
        );
        assert_eq!(
            split_site_label("בנק הפועלים (0012345)"),
            Some(("בנק הפועלים".to_string(), "0012345".to_string()))
        );
        assert_eq!(
            split_site_label("A (b)"),
            Some(("A".to_string(), "b".to_string()))
        );
    }

    #[test]
    fn split_site_label_takes_the_last_group_so_names_may_contain_parens() {
        assert_eq!(
            split_site_label("Bitwarden (Globex) (dana@0123456789.example.test)"),
            Some((
                "Bitwarden (Globex)".to_string(),
                "dana@0123456789.example.test".to_string()
            ))
        );
        assert_eq!(
            split_site_label("Amazon (a) (b)"),
            Some(("Amazon (a)".to_string(), "b".to_string()))
        );
        assert_eq!(
            split_site_label("Oracle () (dana@example.test) (danap)"),
            Some((
                "Oracle () (dana@example.test)".to_string(),
                "danap".to_string()
            ))
        );
        assert_eq!(
            split_site_label("Oracle () (dana@example.test)"),
            Some(("Oracle ()".to_string(), "dana@example.test".to_string()))
        );
    }

    #[test]
    fn split_site_label_rejects_everything_the_site_regex_rejects() {
        for label in [
            "GitHub",
            "Amazon (x) extra",
            "Amazon ()",
            "Slack ()",
            "(no name)",
            "Amazon (a(b))",
            "()",
            ")",
            "",
            "Amazon (   )",
            "   (x)",
            "Amazon (x",
            "Vendor (acct(1)",
        ] {
            assert_eq!(split_site_label(label), None, "should not split: {label:?}");
        }
    }

    #[test]
    fn split_site_label_round_trip_is_lossless() {
        for label in [
            "Amazon (dana@example.test)",
            "בנק הפועלים (0012345)",
            "A (b)",
            "Bitwarden (Globex) (dana@0123456789.example.test)",
            "Amazon (a) (b)",
            "Oracle () (dana@example.test) (danap)",
            "Amazon  (x)",
            "Amazon( x )",
            "Amazon (x) ",
            "Vendor (acct(1)",
            "GitHub",
            "Slack ()",
            "Amazon (a(b))",
        ] {
            match split_site_label(label) {
                Some((name, account)) => assert_eq!(
                    compose_site_label(&name, Some(&account)),
                    label,
                    "round-trip changed {label:?}"
                ),
                None => assert_eq!(
                    compose_site_label(label, None),
                    label.trim(),
                    "unsplit label changed: {label:?}"
                ),
            }
        }
    }

    #[test]
    fn compose_site_label_joins_only_when_there_is_an_account() {
        assert_eq!(
            compose_site_label("Amazon", Some("me@example.com")),
            "Amazon (me@example.com)"
        );
        assert_eq!(compose_site_label("Amazon", None), "Amazon");
        assert_eq!(compose_site_label("Amazon", Some("")), "Amazon");
        assert_eq!(compose_site_label("Amazon", Some("   ")), "Amazon");
        assert_eq!(
            compose_site_label("  Amazon  ", Some("  me@example.com  ")),
            "Amazon (me@example.com)"
        );
    }

    #[test]
    fn pull_splits_the_website_combined_label() {
        let mut data = empty_data();
        let resp = SyncPullResponse {
            policy: None,
            folders: vec![],
            credentials: vec![server_cred(1, "Amazon (dana@example.test)", 100)],
            ..Default::default()
        };
        merge_pull(&mut data, &resp, 500, 400);
        assert_eq!(data.credentials[0].label, "Amazon");
        assert_eq!(
            data.credentials[0].account.as_deref(),
            Some("dana@example.test")
        );
        assert!(!data.credentials[0].pending.any());
    }

    fn aws_prod_pull(revision: i64) -> SyncPullResponse {
        SyncPullResponse {
            credentials: vec![ServerCredential {
                revision,
                ..server_cred(1, "AWS (prod)", 100)
            }],
            ..Default::default()
        }
    }

    fn known_code(label: &str, revision: i64) -> VaultData {
        let mut data = empty_data();
        let mut known = local_cred(label, Some(1), 100);
        known.server_revision = Some(revision);
        data.credentials.push(known);
        data
    }

    fn identity_of(data: &VaultData) -> (&str, Option<&str>) {
        let c = &data.credentials[0];
        (c.label.as_str(), c.account.as_deref())
    }

    #[test]
    fn a_known_code_named_like_a_site_label_keeps_its_fields_through_a_pull() {
        for revision in [1, 2] {
            let mut data = known_code("AWS (prod)", 1);

            merge_pull(&mut data, &aws_prod_pull(revision), 500, 400);

            assert_eq!(identity_of(&data), ("AWS (prod)", None), "{revision}");
            assert!(!data.credentials[0].pending.any());
        }
    }

    #[test]
    fn a_new_code_with_a_site_label_is_split() {
        let mut data = empty_data();

        merge_pull(&mut data, &aws_prod_pull(1), 500, 400);

        assert_eq!(identity_of(&data), ("AWS", Some("prod")));
        assert!(!data.credentials[0].pending.any());
    }

    #[test]
    fn a_changed_server_label_is_split_only_without_a_pending_local_identity_edit() {
        let mut data = known_code("AWS", 1);
        merge_pull(&mut data, &aws_prod_pull(2), 500, 400);
        assert_eq!(identity_of(&data), ("AWS", Some("prod")));

        let mut data = known_code("Billing (ops)", 1);
        data.credentials[0].pending.identity = true;
        merge_pull(&mut data, &aws_prod_pull(2), 500, 400);
        assert_eq!(identity_of(&data), ("Billing (ops)", None));
        assert!(data.credentials[0].pending.identity);
    }

    #[test]
    fn pull_never_splits_over_an_existing_account() {
        let mut data = empty_data();
        let resp = SyncPullResponse {
            policy: None,
            folders: vec![],
            credentials: vec![ServerCredential {
                account: Some("real@example.com".to_string()),
                ..server_cred(1, "Amazon (something else)", 100)
            }],
            ..Default::default()
        };
        merge_pull(&mut data, &resp, 500, 400);
        assert_eq!(data.credentials[0].label, "Amazon (something else)");
        assert_eq!(
            data.credentials[0].account.as_deref(),
            Some("real@example.com")
        );

        let mut data = empty_data();
        let mut local = local_cred("Amazon (old)", Some(1), 300);
        local.account = Some("typed@example.com".to_string());
        data.credentials.push(local);
        let resp = SyncPullResponse {
            policy: None,
            folders: vec![],
            credentials: vec![server_cred(1, "Amazon (old)", 200)],
            ..Default::default()
        };
        merge_pull(&mut data, &resp, 500, 400);
        assert_eq!(
            data.credentials[0].account.as_deref(),
            Some("typed@example.com")
        );
    }

    #[test]
    fn pull_does_not_touch_local_only_credentials() {
        let mut data = empty_data();
        data.credentials
            .push(local_cred("My Bank (branch 12)", None, 100));
        merge_pull(&mut data, &SyncPullResponse::default(), 500, 400);
        assert_eq!(data.credentials[0].label, "My Bank (branch 12)");
        assert!(data.credentials[0].account.is_none());
    }

    #[test]
    fn two_consecutive_syncs_with_no_edits_push_nothing() {
        let mut data = empty_data();
        let resp = SyncPullResponse {
            policy: None,
            folders: vec![],
            credentials: vec![
                server_cred(1, "Amazon (dana@example.test)", 100),
                server_cred(2, "GitHub", 100),
                server_cred(3, "Bitwarden (Globex) (dana@0123456789.example.test)", 100),
                server_cred(4, "Slack ()", 100),
            ],
            ..Default::default()
        };

        merge_pull(&mut data, &resp, 500, 0);
        assert!(plan_credential_push(&data, &HashSet::new()).is_empty());
        let last_sync = 500;

        let stats = merge_pull(&mut data, &resp, 600, last_sync);
        assert_eq!(stats.pulled, 0);
        assert!(
            plan_credential_push(&data, &HashSet::new()).is_empty(),
            "the split must not mark synced codes dirty"
        );
        assert_eq!(data.credentials[0].label, "Amazon");
        assert_eq!(
            data.credentials[0].account.as_deref(),
            Some("dana@example.test")
        );
        assert_eq!(data.credentials[1].label, "GitHub");
        assert_eq!(data.credentials[2].label, "Bitwarden (Globex)");
        assert_eq!(
            data.credentials[2].account.as_deref(),
            Some("dana@0123456789.example.test")
        );
        assert_eq!(data.credentials[3].label, "Slack ()");
        assert!(data.credentials[3].account.is_none());
        for c in &data.credentials {
            assert_eq!(
                compose_site_label(&c.label, c.account.as_deref()),
                resp.credentials
                    .iter()
                    .find(|s| c.server_id.as_deref() == Some(s.id.as_str()))
                    .unwrap()
                    .label,
                "recompose changed the server label for {:?}",
                c.label
            );
        }
    }

    #[test]
    fn a_desktop_account_edit_round_trips_through_the_server() {
        let mut data = empty_data();
        let resp = SyncPullResponse {
            policy: None,
            folders: vec![],
            credentials: vec![server_cred(1, "Amazon (old@example.com)", 100)],
            ..Default::default()
        };
        merge_pull(&mut data, &resp, 500, 0);
        assert_eq!(
            data.credentials[0].account.as_deref(),
            Some("old@example.com")
        );

        data.credentials[0].account = Some("new@example.com".to_string());
        data.credentials[0].updated_at = 600;
        data.credentials[0].pending.identity = true;

        let plan = plan_credential_push(&data, &HashSet::new());
        assert_eq!(
            plan,
            vec![CredentialPush::Update {
                local_id: data.credentials[0].id,
                server_id: sid(1)
            }]
        );
        let c = &data.credentials[0];
        let pushed = compose_site_label(&c.label, c.account.as_deref());
        assert_eq!(pushed, "Amazon (new@example.com)");

        let resp = SyncPullResponse {
            policy: None,
            folders: vec![],
            credentials: vec![server_cred(1, &pushed, 650)],
            ..Default::default()
        };
        merge_pull(&mut data, &resp, 700, 660);
        assert_eq!(data.credentials[0].label, "Amazon");
        assert_eq!(
            data.credentials[0].account.as_deref(),
            Some("new@example.com")
        );
        assert!(plan_credential_push(&data, &HashSet::new()).is_empty());
    }

    #[test]
    fn a_paren_named_code_round_trips_an_account_edit() {
        let mut data = empty_data();
        let resp = SyncPullResponse {
            policy: None,
            folders: vec![],
            credentials: vec![server_cred(
                1,
                "Bitwarden (Globex) (dana@0123456789.example.test)",
                100,
            )],
            ..Default::default()
        };
        merge_pull(&mut data, &resp, 500, 0);
        assert_eq!(data.credentials[0].label, "Bitwarden (Globex)");
        assert_eq!(
            data.credentials[0].account.as_deref(),
            Some("dana@0123456789.example.test")
        );

        data.credentials[0].account = Some("globex@example.com".to_string());
        data.credentials[0].updated_at = 600;
        data.credentials[0].pending.identity = true;

        assert_eq!(
            plan_credential_push(&data, &HashSet::new()),
            vec![CredentialPush::Update {
                local_id: data.credentials[0].id,
                server_id: sid(1)
            }]
        );
        let c = &data.credentials[0];
        let pushed = compose_site_label(&c.label, c.account.as_deref());
        assert_eq!(pushed, "Bitwarden (Globex) (globex@example.com)");

        let resp = SyncPullResponse {
            policy: None,
            folders: vec![],
            credentials: vec![server_cred(1, &pushed, 650)],
            ..Default::default()
        };
        merge_pull(&mut data, &resp, 700, 660);
        assert_eq!(data.credentials[0].label, "Bitwarden (Globex)");
        assert_eq!(
            data.credentials[0].account.as_deref(),
            Some("globex@example.com")
        );
        assert!(plan_credential_push(&data, &HashSet::new()).is_empty());
    }

    #[test]
    fn a_desktop_created_code_is_pushed_combined_and_pulled_split() {
        let mut data = empty_data();
        let mut c = local_cred("Netflix", None, 100);
        c.account = Some("family@example.com".to_string());
        data.credentials.push(c);

        let plan = plan_credential_push(&data, &HashSet::new());
        assert_eq!(plan, vec![CredentialPush::Create(data.credentials[0].id)]);
        let c = &data.credentials[0];
        let pushed = compose_site_label(&c.label, c.account.as_deref());
        assert_eq!(pushed, "Netflix (family@example.com)");

        data.credentials[0].server_id = Some(sid(9));
        let resp = SyncPullResponse {
            policy: None,
            folders: vec![],
            credentials: vec![server_cred(9, &pushed, 200)],
            ..Default::default()
        };
        merge_pull(&mut data, &resp, 300, 250);
        assert_eq!(data.credentials[0].label, "Netflix");
        assert_eq!(
            data.credentials[0].account.as_deref(),
            Some("family@example.com")
        );
    }

    #[test]
    fn an_unknown_or_unlimited_limit_never_blocks() {
        assert_eq!(credential_quota_remaining(0, None), None);
        assert_eq!(credential_quota_remaining(9999, None), None);
        assert!(!credential_quota_exhausted(9999, None));
    }

    #[test]
    fn remaining_counts_down_to_the_plan_limit() {
        assert_eq!(credential_quota_remaining(0, Some(5)), Some(5));
        assert_eq!(credential_quota_remaining(4, Some(5)), Some(1));
        assert_eq!(credential_quota_remaining(5, Some(5)), Some(0));
        assert!(!credential_quota_exhausted(4, Some(5)));
        assert!(credential_quota_exhausted(5, Some(5)));
    }

    #[test]
    fn an_over_limit_account_has_zero_remaining_not_a_negative() {
        assert_eq!(credential_quota_remaining(7, Some(5)), Some(0));
        assert!(credential_quota_exhausted(7, Some(5)));
    }

    #[test]
    fn a_zero_or_negative_limit_blocks_everything() {
        assert_eq!(credential_quota_remaining(0, Some(0)), Some(0));
        assert_eq!(credential_quota_remaining(0, Some(-3)), Some(0));
    }

    #[test]
    fn the_unlink_wipe_forgets_the_plan_limit() {
        let mut data = empty_data();
        data.meta.plan_max_credentials = Some(5);
        data.meta.access_token = Some("t".to_string());
        wipe_account_data(&mut data, 1000);
        assert_eq!(data.meta.plan_max_credentials, None);
    }

    #[test]
    fn the_unlink_wipe_forgets_the_organization_policy() {
        let mut data = empty_data();
        data.meta.access_token = Some("t".to_string());
        data.meta.linked_user_id = Some("8c4d2b1a-7e6f-4a3b-9c2d-1e0f5a6b7c8d".into());
        data.meta.autolock_minutes = Some(15);
        data.meta.client_policy = Some(crate::policy::StoredClientPolicy {
            fail_closed: true,
            ..Default::default()
        });
        assert!(crate::policy::forbids_export(
            data.meta.client_policy.as_ref()
        ));

        wipe_account_data(&mut data, 1000);

        assert!(data.meta.client_policy.is_none());
        assert_eq!(data.meta.linked_user_id, None);
        assert!(crate::policy::effective_policies(data.meta.client_policy.as_ref()).is_none());
        assert_eq!(data.meta.autolock_minutes, Some(15));
    }

    #[test]
    fn an_update_required_response_never_wipes_account_data() {
        assert!(!wipes_account_data(ClientKind::Desktop, Some(426), ""));
        assert!(!wipes_account_data(
            ClientKind::Desktop,
            Some(426),
            r#"{"detail":"app_update_required"}"#
        ));
        assert!(!wipes_account_data(
            ClientKind::Desktop,
            Some(426),
            r#"{"detail":"desktop_unlinked"}"#
        ));
        assert!(!body_says_unlinked(
            ClientKind::Desktop,
            r#"{"detail":"app_update_required"}"#
        ));
    }

    #[test]
    fn a_transport_failure_never_wipes_account_data() {
        assert!(!wipes_account_data(ClientKind::Desktop, None, ""));
        assert!(!wipes_account_data(
            ClientKind::Desktop,
            None,
            r#"{"detail":"desktop_unlinked"}"#
        ));
        assert!(!wipes_account_data(
            ClientKind::Desktop,
            None,
            "desktop_unlinked"
        ));
    }

    #[test]
    fn only_an_explicit_unlinked_401_wipes_account_data() {
        assert!(wipes_account_data(
            ClientKind::Desktop,
            Some(401),
            r#"{"detail":"desktop_unlinked"}"#
        ));
        assert!(!wipes_account_data(
            ClientKind::Desktop,
            Some(401),
            r#"{"detail":{"code":"desktop_unlinked"}}"#
        ));

        assert!(!wipes_account_data(
            ClientKind::Desktop,
            Some(401),
            r#"{"detail":"session_expired"}"#
        ));
        assert!(!wipes_account_data(ClientKind::Desktop, Some(401), ""));
        for status in [200u16, 204, 400, 403, 404, 429, 500, 502, 503, 504] {
            assert!(
                !wipes_account_data(
                    ClientKind::Desktop,
                    Some(status),
                    r#"{"detail":"desktop_unlinked"}"#
                ),
                "status {status} must never wipe, even with an unlinked body"
            );
        }
    }

    #[test]
    fn only_the_word_revoked_revokes() {
        assert!(org_access_is_revoked(Some("revoked")));
        assert!(!org_access_is_revoked(Some("active")));
        assert!(!org_access_is_revoked(Some("")));
        assert!(!org_access_is_revoked(Some("REVOKED")));
        assert!(!org_access_is_revoked(Some("something_new")));
        assert!(!org_access_is_revoked(None));
    }

    #[test]
    fn only_a_suspension_403_is_the_server_refusing_the_account() {
        assert_eq!(
            account_suspension(Some(403), r#"{"detail":"account_suspended"}"#),
            Some("account_suspended")
        );
        assert_eq!(
            account_suspension(Some(403), r#"{"detail":"organization_suspended"}"#),
            Some("organization_suspended")
        );

        for body in [
            r#"{"detail":"credential_limit_reached"}"#,
            r#"{"detail":"marketing_account_suspended"}"#,
            r#"{"detail":["account_suspended"]}"#,
            "account_suspended",
            "",
        ] {
            assert_eq!(account_suspension(Some(403), body), None, "{body}");
        }
        assert_eq!(
            account_suspension(None, r#"{"detail":"account_suspended"}"#),
            None
        );
        for status in [200u16, 401, 404, 426, 429, 500, 502, 503] {
            assert_eq!(
                account_suspension(Some(status), r#"{"detail":"account_suspended"}"#),
                None,
                "status {status} must never read as a refusal, whatever the body says"
            );
        }
    }

    #[test]
    fn revoking_takes_the_organization_projections_and_nothing_else() {
        let mut data = empty_data();
        data.credentials
            .push(local_cred("Mine, synced", Some(1), 10));
        data.credentials
            .push(local_cred("Mine, local only", None, 10));
        let mut org_one = local_cred("Acme AWS", Some(2), 10);
        org_one.is_shared = true;
        org_one.collection_ids = vec![INFRASTRUCTURE.to_string()];
        let mut org_two = local_cred("Acme GitHub", Some(3), 10);
        org_two.is_shared = true;
        data.credentials.push(org_one);
        data.credentials.push(org_two);
        data.org_collections.push(OrgCollection {
            id: INFRASTRUCTURE.to_string(),
            name: "Infrastructure".into(),
        });
        data.meta.linked_org_name = Some("Acme Ltd".into());
        data.credentials[0].collection_ids = vec![INFRASTRUCTURE.to_string()];

        let stats = wipe_org_material(&mut data, 500, &[]);

        assert_eq!(stats.credentials_removed, 2);
        assert_eq!(stats.collections_removed, 1);
        let left: Vec<&str> = data.credentials.iter().map(|c| c.label.as_str()).collect();
        assert_eq!(left, vec!["Mine, synced", "Mine, local only"]);
        assert!(data.org_collections.is_empty());
        assert!(data.credentials.iter().all(|c| c.collection_ids.is_empty()));
        assert_eq!(data.meta.linked_org_name, None);
        assert_eq!(data.meta.last_modified, 500);
    }

    #[test]
    fn revoking_keeps_the_account_link_that_unlinking_would_clear() {
        let mut data = empty_data();
        data.meta.access_token = Some("tok".into());
        data.meta.linked_email = Some("someone@example.com".into());
        data.meta.linked_user_id = Some("8c4d2b1a-7e6f-4a3b-9c2d-1e0f5a6b7c8d".into());
        data.meta.last_server_check = Some(400);
        let mut org = local_cred("Acme AWS", Some(2), 10);
        org.is_shared = true;
        data.credentials.push(org);

        wipe_org_material(&mut data, 500, &[]);

        assert_eq!(data.meta.access_token.as_deref(), Some("tok"));
        assert_eq!(
            data.meta.linked_email.as_deref(),
            Some("someone@example.com")
        );
        assert_eq!(
            data.meta.linked_user_id.as_deref(),
            Some("8c4d2b1a-7e6f-4a3b-9c2d-1e0f5a6b7c8d")
        );
        assert_eq!(data.meta.last_server_check, Some(400));
    }

    #[test]
    fn revoking_a_vault_with_no_organization_material_changes_nothing() {
        let mut data = empty_data();
        data.credentials.push(local_cred("Mine", Some(1), 10));
        data.meta.last_modified = 1;

        let stats = wipe_org_material(&mut data, 500, &[]);

        assert_eq!(stats.credentials_removed, 0);
        assert_eq!(stats.collections_removed, 0);
        assert_eq!(data.credentials.len(), 1);
        assert_eq!(data.meta.last_modified, 1);
    }

    #[test]
    fn the_unlink_wipe_forgets_the_check_in_state() {
        let mut data = empty_data();
        data.meta.last_server_check = Some(400);
        data.meta.server_denied = true;

        wipe_account_data(&mut data, 500);

        assert_eq!(data.meta.last_server_check, None);
        assert!(!data.meta.server_denied);
    }

    #[test]
    fn a_response_without_the_org_access_field_says_nothing() {
        let resp: SyncPullResponse =
            serde_json::from_str(r#"{"credentials":[],"folders":[]}"#).expect("parse");
        assert_eq!(resp.org_access, None);
        assert!(!org_access_is_revoked(resp.org_access.as_deref()));
    }

    #[test]
    fn a_tick_cannot_start_while_the_previous_attempt_is_still_in_flight() {
        let mut g = NetGate::default();
        assert!(g.try_begin(1_000, false));
        assert!(!g.try_begin(1_030, false), "second tick must be refused");
        assert!(!g.try_begin(1_060, false));
        assert!(
            !g.try_begin(1_090, true),
            "not even a forced sync may double up"
        );
        g.finish(1_100, true);
        assert!(
            g.try_begin(1_100, false),
            "slot is free again after finishing"
        );
    }

    #[test]
    fn a_failing_server_is_retried_ever_more_slowly() {
        let mut g = NetGate::default();
        let mut now = 1_000;

        assert!(g.try_begin(now, false));
        g.finish(now, false);
        assert!(!g.try_begin(now + 29, false));
        assert!(g.try_begin(now + 30, false));

        now += 30;
        g.finish(now, false);
        assert!(!g.try_begin(now + 59, false));
        assert!(g.try_begin(now + 60, false));

        now += 60;
        g.finish(now, false);
        assert!(!g.try_begin(now + 119, false));
        assert!(g.try_begin(now + 120, false));

        now += 120;
        g.finish(now, false);
        assert_eq!(g.failures(), 4);
        assert!(!g.try_begin(now + 299, false));
        assert!(g.try_begin(now + 300, false));
        assert_eq!(g.next_allowed_at(), now + 300);

        assert_eq!(NetGate::backoff_secs(u32::MAX), 300);
    }

    #[test]
    fn a_user_initiated_retry_ignores_the_backoff_delay() {
        let mut g = NetGate::default();
        assert!(g.try_begin(1_000, false));
        g.finish(1_000, false);
        assert!(!g.try_begin(1_001, false), "the periodic tick waits");
        assert!(g.try_begin(1_001, true), "the button does not");
    }

    #[test]
    fn a_single_success_clears_the_backoff() {
        let mut g = NetGate::default();
        for _ in 0..5 {
            assert!(g.try_begin(1_000, true));
            g.finish(1_000, false);
        }
        assert_eq!(g.failures(), 5);
        assert!(g.try_begin(2_000, true));
        g.finish(2_000, true);
        assert_eq!(g.failures(), 0);
        assert_eq!(g.next_allowed_at(), 0);
        assert!(g.try_begin(2_000, false), "back to normal immediately");
    }

    fn random_secret() -> String {
        data_encoding::BASE32_NOPAD.encode(Uuid::new_v4().as_bytes())
    }

    fn shared_secret() -> &'static str {
        static SECRET: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        SECRET.get_or_init(random_secret)
    }

    fn synced(label: &str, id: i64, revision: i64) -> Credential {
        let mut c = local_cred(label, Some(id), 100);
        c.secret_base32 = shared_secret().to_string();
        c.server_revision = Some(revision);
        c
    }

    fn server_row(id: i64, label: &str, revision: i64) -> ServerCredential {
        ServerCredential {
            secret_base32: shared_secret().to_string(),
            revision,
            ..server_cred(id, label, 100)
        }
    }

    fn pull_of(credentials: Vec<ServerCredential>) -> SyncPullResponse {
        SyncPullResponse {
            credentials,
            ..Default::default()
        }
    }

    #[test]
    fn a_website_rename_and_a_desktop_secret_edit_both_survive() {
        let mut data = empty_data();
        let mut local = synced("GitHub", 1, 1);
        let new_secret = random_secret();
        local.secret_base32 = new_secret.clone();
        local.pending.totp = true;
        data.credentials.push(local);

        merge_pull(
            &mut data,
            &pull_of(vec![server_row(1, "GitHub work", 2)]),
            500,
            400,
        );

        let c = &data.credentials[0];
        assert_eq!(c.label, "GitHub work");
        assert_eq!(c.secret_base32, new_secret);
        let plan = plan_credential_update(c, &HashMap::new());
        assert!(plan.put.is_none(), "a secret edit must not push the name");
        assert_eq!(plan.rotate.unwrap()["secret_base32"], new_secret.as_str());
    }

    #[test]
    fn a_website_secret_replacement_and_a_desktop_rename_both_survive() {
        let mut data = empty_data();
        let mut local = synced("Desk name", 1, 1);
        local.pending.identity = true;
        data.credentials.push(local);
        let rotated = random_secret();
        let server = ServerCredential {
            secret_base32: rotated.clone(),
            digits: 8,
            ..server_row(1, "GitHub", 2)
        };

        merge_pull(&mut data, &pull_of(vec![server]), 500, 400);

        let c = &data.credentials[0];
        assert_eq!(c.label, "Desk name");
        assert_eq!((c.secret_base32.as_str(), c.digits), (rotated.as_str(), 8));
        let plan = plan_credential_update(c, &HashMap::new());
        assert_eq!(plan.put.unwrap()["label"], "Desk name");
        assert!(plan.rotate.is_none());
    }

    #[test]
    fn a_desktop_totp_edit_is_kept_whole_and_pushed_as_one_set() {
        let mut data = empty_data();
        let mut local = synced("GitHub", 1, 1);
        let typed = random_secret();
        local.secret_base32 = format!(" {} ", typed.to_ascii_lowercase());
        local.algorithm = "sha256".to_string();
        local.period = 60;
        local.pending.totp = true;
        data.credentials.push(local);
        let server = ServerCredential {
            secret_base32: random_secret(),
            digits: 8,
            ..server_row(1, "GitHub", 2)
        };

        merge_pull(&mut data, &pull_of(vec![server]), 500, 400);

        let c = &data.credentials[0];
        assert_eq!((c.digits, c.period), (6, 60));
        assert_eq!(
            plan_credential_push(&data, &HashSet::new()),
            vec![CredentialPush::Update {
                local_id: c.id,
                server_id: sid(1)
            }]
        );
        let rotate = plan_credential_update(c, &HashMap::new()).rotate.unwrap();
        assert_eq!(
            rotate,
            serde_json::json!({
                "secret_base32": typed,
                "algorithm": "SHA256",
                "digits": 6,
                "period": 60,
            })
        );
    }

    #[test]
    fn a_code_that_became_the_organizations_takes_its_copy_without_a_new_revision() {
        let mut data = empty_data();
        let mut local = synced("My name", 1, 2);
        local.secret_base32 = random_secret();
        local.pending.identity = true;
        local.pending.totp = true;
        data.credentials.push(local);
        let server = ServerCredential {
            is_shared: true,
            ..server_row(1, "Org name", 2)
        };

        merge_pull(&mut data, &pull_of(vec![server]), 500, 400);

        let c = &data.credentials[0];
        assert_eq!(c.label, "Org name");
        assert_eq!(c.secret_base32, shared_secret());
        assert!(!c.pending.identity && !c.pending.totp);
    }

    #[test]
    fn a_pending_edit_the_server_already_has_is_dropped_without_a_push() {
        let mut data = empty_data();
        let mut local = synced("GitHub", 1, 1);
        local.pending.identity = true;
        local.pending.totp = true;
        data.credentials.push(local);

        merge_pull(
            &mut data,
            &pull_of(vec![server_row(1, "GitHub", 2)]),
            500,
            400,
        );

        assert!(!data.credentials[0].pending.any());
        assert!(plan_credential_push(&data, &HashSet::new()).is_empty());
    }

    #[test]
    fn a_sent_group_is_cleared_only_when_the_value_did_not_change_since() {
        let mut local = synced("Sent name", 1, 1);
        local.pending.identity = true;
        local.pending.totp = true;
        let sent = local.clone();
        local.secret_base32 = random_secret();
        let all = PendingEdits {
            identity: true,
            folders: true,
            totp: true,
        };

        clear_sent_groups(&mut local, &sent, &all);

        assert!(!local.pending.identity);
        assert!(
            local.pending.totp,
            "the edit made during the push is still pending"
        );
    }

    #[test]
    fn an_unsent_group_is_not_cleared() {
        let mut local = synced("Name", 1, 1);
        local.pending.identity = true;
        let sent = local.clone();

        clear_sent_groups(&mut local, &sent, &PendingEdits::default());

        assert!(local.pending.identity);
    }

    #[test]
    fn a_deleted_code_the_server_now_shares_is_kept_as_shared_and_not_deleted() {
        let mut data = empty_data();
        let mut tombstone = synced("Personal", 1, 1);
        tombstone.deleted = true;
        tombstone.secret_base32.clear();
        data.credentials.push(tombstone);
        let resp = SyncPullResponse {
            credentials: vec![ServerCredential {
                is_shared: true,
                collection_ids: vec!["team".to_string()],
                ..server_row(1, "Personal", 2)
            }],
            ..Default::default()
        };

        merge_pull(&mut data, &resp, 500, 400);

        let kept = &data.credentials[0];
        assert!(kept.is_shared && !kept.deleted);
        assert_eq!(kept.server_id.as_deref(), Some(sid(1).as_str()));
        assert_eq!(kept.secret_base32, shared_secret());
        assert!(plan_credential_push(&data, &HashSet::new()).is_empty());
    }

    #[test]
    fn a_pull_that_changes_only_the_order_moves_the_known_codes() {
        let mut data = empty_data();
        data.credentials = vec![
            synced("First", 1, 1),
            local_cred("Not uploaded", None, 100),
            synced("Second", 2, 1),
            synced("Third", 3, 1),
        ];
        let resp = pull_of(vec![
            server_row(3, "Third", 1),
            server_row(1, "First", 1),
            server_row(2, "Second", 1),
        ]);

        let stats = merge_pull(&mut data, &resp, 500, 400);

        assert_eq!(
            labels_of(&data),
            ["Third", "First", "Second", "Not uploaded"]
        );
        assert_eq!(stats, PullStats::default());
    }

    fn numbered_row(id: i64, position: Option<u32>) -> ServerCredential {
        ServerCredential {
            position,
            ..server_row(id, &format!("Code {id}"), 1)
        }
    }

    fn numbers_of(data: &VaultData) -> Vec<(&str, Option<u32>)> {
        data.credentials
            .iter()
            .map(|c| (c.label.as_str(), c.position))
            .collect()
    }

    #[test]
    fn a_withheld_code_keeps_the_place_and_the_number_the_answer_leaves_free() {
        let mut data = empty_data();
        data.credentials = (1..=5)
            .map(|id| synced(&format!("Code {id}"), id, 1))
            .collect();
        let resp = SyncPullResponse {
            withheld_ids: vec![sid(5), sid(99), sid(1), sid(4)],
            ..pull_of(vec![numbered_row(3, Some(2)), numbered_row(2, Some(5))])
        };

        merge_pull(&mut data, &resp, 500, 400);

        assert_eq!(
            numbers_of(&data),
            [
                ("Code 5", Some(1)),
                ("Code 3", Some(2)),
                ("Code 1", Some(4)),
                ("Code 2", Some(5)),
                ("Code 4", Some(6)),
            ]
        );
    }

    #[test]
    fn an_answer_without_numbers_sets_the_order_and_clears_the_stored_numbers() {
        let mut data = empty_data();
        data.credentials = (1..=3)
            .map(|id| Credential {
                position: Some(id as u32),
                ..synced(&format!("Code {id}"), id, 1)
            })
            .collect();
        data.credentials
            .insert(0, local_cred("Not uploaded", None, 100));
        let resp = SyncPullResponse {
            withheld_ids: vec![sid(1)],
            ..pull_of(vec![numbered_row(3, None), numbered_row(2, None)])
        };

        merge_pull(&mut data, &resp, 500, 400);

        assert_eq!(
            numbers_of(&data),
            [
                ("Code 3", None),
                ("Code 2", None),
                ("Code 1", None),
                ("Not uploaded", None),
            ]
        );
    }

    fn labels_of(data: &VaultData) -> Vec<&str> {
        data.credentials.iter().map(|c| c.label.as_str()).collect()
    }

    #[test]
    fn a_withheld_code_survives_the_sweep_and_is_not_pushed() {
        let mut data = empty_data();
        let mut withheld_row = synced("Unreadable", 1, 1);
        withheld_row.pending.identity = true;
        data.credentials.push(withheld_row);
        data.credentials
            .push(synced("Deleted on the website", 2, 1));
        let resp = SyncPullResponse {
            withheld_ids: vec![sid(1)],
            ..Default::default()
        };

        let stats = merge_pull(&mut data, &resp, 500, 400);

        assert_eq!(stats.deleted, 1);
        assert_eq!(data.credentials.len(), 1);
        assert_eq!(data.credentials[0].label, "Unreadable");
        let withheld: HashSet<String> = [sid(1)].into_iter().collect();
        assert!(plan_credential_push(&data, &withheld).is_empty());
        assert!(
            data.credentials[0].pending.identity,
            "kept for when it reads again"
        );
    }

    #[test]
    fn a_withheld_organization_code_survives_the_revoked_wipe() {
        let mut data = empty_data();
        let mut kept = synced("Org unreadable", 1, 1);
        kept.is_shared = true;
        let mut gone = synced("Org revoked", 2, 1);
        gone.is_shared = true;
        data.credentials = vec![kept, gone];

        let stats = wipe_org_material(&mut data, 500, &[sid(1)]);

        assert_eq!(stats.credentials_removed, 1);
        assert_eq!(data.credentials[0].label, "Org unreadable");
    }

    #[test]
    fn folders_are_not_sent_while_one_of_them_has_no_server_id() {
        let mut local = synced("GitHub", 1, 1);
        let synced_folder = Uuid::new_v4();
        local.folder_ids = vec![synced_folder, Uuid::new_v4()];
        local.pending.folders = true;
        let map: HashMap<Uuid, String> = [(synced_folder, sid(10))].into_iter().collect();

        let plan = plan_credential_update(&local, &map);

        assert!(plan.put.is_none());
        assert!(!plan.put_groups.folders);
    }

    #[test]
    fn folders_are_sent_once_every_one_has_a_server_id() {
        let mut local = synced("GitHub", 1, 1);
        let folder = Uuid::new_v4();
        local.folder_ids = vec![folder];
        local.pending.folders = true;
        let map: HashMap<Uuid, String> = [(folder, sid(10))].into_iter().collect();

        let plan = plan_credential_update(&local, &map);

        assert_eq!(
            plan.put.unwrap()["folder_ids"],
            serde_json::json!([sid(10)])
        );
        assert!(plan.put_groups.folders);
    }

    #[test]
    fn a_folder_change_does_not_send_the_name_and_logo_back() {
        let mut local = synced("GitHub", 1, 1);
        let folder = Uuid::new_v4();
        local.folder_ids = vec![folder];
        local.logo = Some("github".to_string());
        local.pending.folders = true;
        let map: HashMap<Uuid, String> = [(folder, sid(10))].into_iter().collect();

        let folders_only = plan_credential_update(&local, &map).put.unwrap();
        local.pending.identity = true;
        let both = plan_credential_update(&local, &map).put.unwrap();

        assert_eq!(folders_only, serde_json::json!({ "folder_ids": [sid(10)] }));
        assert_eq!(
            both,
            serde_json::json!({ "label": "GitHub", "logo": "github", "folder_ids": [sid(10)] })
        );
    }

    #[test]
    fn a_code_put_back_after_the_revoked_wipe_is_not_pushed() {
        let mut data = empty_data();
        let mut org = synced("Org code", 1, 1);
        org.is_shared = true;
        data.credentials.push(org);
        let resp = pull_of(vec![ServerCredential {
            is_shared: true,
            ..server_row(1, "Org code", 1)
        }]);

        wipe_org_material(&mut data, 500, &resp.withheld_ids);
        merge_pull(&mut data, &resp, 500, 400);

        assert_eq!(data.credentials.len(), 1);
        assert!(plan_credential_push(&data, &HashSet::new()).is_empty());
    }

    #[test]
    fn an_old_row_is_left_alone_until_the_server_edits_it() {
        let mut data = empty_data();
        let mut local = local_cred("Desktop only name", Some(1), 100);
        let old_local = random_secret();
        local.secret_base32 = old_local.clone();
        data.credentials.push(local);

        merge_pull(
            &mut data,
            &pull_of(vec![server_row(1, "Website name", 0)]),
            500,
            400,
        );
        assert_eq!(data.credentials[0].label, "Desktop only name");
        assert_eq!(data.credentials[0].secret_base32, old_local);
        assert_eq!(data.credentials[0].server_revision, Some(0));

        merge_pull(
            &mut data,
            &pull_of(vec![server_row(1, "Website name", 1)]),
            600,
            500,
        );
        assert_eq!(data.credentials[0].label, "Website name");
        assert_eq!(data.credentials[0].secret_base32, shared_secret());
    }

    #[test]
    fn an_old_row_edited_before_the_upgrade_keeps_and_pushes_its_name() {
        let mut data = empty_data();
        data.meta.last_sync_at = Some(400);
        data.credentials
            .push(local_cred("Renamed before upgrade", Some(1), 450));
        crate::vault::adopt_pre_revision_sync_state(&mut data);

        merge_pull(
            &mut data,
            &pull_of(vec![server_row(1, "Website name", 3)]),
            500,
            400,
        );

        let c = &data.credentials[0];
        assert_eq!(c.label, "Renamed before upgrade");
        assert!(c.pending.identity && !c.pending.totp);
        assert_eq!(
            plan_credential_update(c, &HashMap::new()).put.unwrap()["label"],
            "Renamed before upgrade"
        );
    }

    #[test]
    fn a_new_secret_edit_on_an_adopted_old_row_does_not_push_its_name() {
        let mut data = empty_data();
        data.meta.last_sync_at = Some(400);
        data.credentials.push(local_cred("GitHub", Some(1), 100));
        crate::vault::adopt_pre_revision_sync_state(&mut data);
        data.credentials[0].secret_base32 = random_secret();
        data.credentials[0].pending.totp = true;
        data.credentials[0].updated_at = 900;

        merge_pull(
            &mut data,
            &pull_of(vec![server_row(1, "GitHub work", 1)]),
            1000,
            400,
        );

        let c = &data.credentials[0];
        assert_eq!(c.label, "GitHub work");
        assert!(!c.pending.identity && c.pending.totp);
    }

    #[test]
    fn a_new_edit_after_the_first_merge_does_not_revive_the_old_rule() {
        let mut data = empty_data();
        data.credentials.push(synced("GitHub", 1, 1));
        data.credentials[0].updated_at = 900;

        merge_pull(
            &mut data,
            &pull_of(vec![server_row(1, "GitHub work", 2)]),
            1000,
            400,
        );

        assert_eq!(data.credentials[0].label, "GitHub work");
        assert!(!data.credentials[0].pending.any());
    }

    #[test]
    fn the_pull_fields_parse_and_default_off_the_wire() {
        let with: SyncPullResponse = serde_json::from_str(
            r#"{"credentials":[{"id":"a","label":"x","secret_base32":"s","updated_at":1,"revision":7}],"withheld_ids":["b"]}"#,
        )
        .unwrap();
        assert_eq!(with.credentials[0].revision, 7);
        assert_eq!(with.withheld_ids, vec!["b".to_string()]);

        let without: SyncPullResponse = serde_json::from_str(
            r#"{"credentials":[{"id":"a","label":"x","secret_base32":"s","updated_at":1}]}"#,
        )
        .unwrap();
        assert_eq!(without.credentials[0].revision, 0);
        assert!(without.withheld_ids.is_empty());
    }

    fn folder_pull(id: i64, name: &str) -> SyncPullResponse {
        SyncPullResponse {
            folders: vec![ServerFolder {
                id: sid(id),
                name: name.to_string(),
                position: 0,
            }],
            ..Default::default()
        }
    }

    fn update_of(folder: &Folder) -> FolderPush {
        FolderPush::Update {
            local_id: folder.id,
            server_id: folder.server_id.clone().unwrap(),
        }
    }

    #[test]
    fn a_folder_rename_whose_push_failed_is_pushed_on_the_next_sync() {
        let mut data = empty_data();
        let mut folder = local_folder("New name", Some(7), 450);
        folder.pending_rename = true;
        data.folders.push(folder);
        let pull = folder_pull(7, "Old name");

        merge_pull(&mut data, &pull, 500, 400);
        assert_eq!(plan_folder_push(&data), vec![update_of(&data.folders[0])]);

        merge_pull(&mut data, &pull, 600, 500);

        assert_eq!(data.folders[0].name, "New name");
        assert_eq!(plan_folder_push(&data), vec![update_of(&data.folders[0])]);
    }

    #[test]
    fn a_rename_from_an_older_build_survives_a_failed_first_push() {
        let mut data = empty_data();
        data.folders.push(local_folder("New name", Some(7), 450));
        let pull = folder_pull(7, "Old name");

        merge_pull(&mut data, &pull, 500, 400);
        assert_eq!(plan_folder_push(&data), vec![update_of(&data.folders[0])]);

        merge_pull(&mut data, &pull, 600, 500);

        assert_eq!(data.folders[0].name, "New name");
        assert_eq!(plan_folder_push(&data), vec![update_of(&data.folders[0])]);
    }

    #[test]
    fn a_folder_renamed_in_the_same_second_as_the_sync_is_still_sent() {
        let mut data = empty_data();
        let mut folder = local_folder("New name", Some(7), 500);
        folder.pending_rename = true;
        data.folders.push(folder);

        merge_pull(&mut data, &folder_pull(7, "Old name"), 600, 500);

        assert_eq!(data.folders[0].name, "New name");
        assert_eq!(plan_folder_push(&data), vec![update_of(&data.folders[0])]);
    }

    #[test]
    fn a_confirmed_rename_is_not_flagged_again_after_an_interrupted_sync() {
        let mut data = empty_data();
        let mut folder = local_folder("New name", Some(7), 450);
        folder.pending_rename = true;
        data.folders.push(folder);

        confirm_folder_rename(&mut data.folders[0], "New name");
        merge_pull(
            &mut data,
            &folder_pull(7, "Renamed on the website"),
            600,
            400,
        );

        assert_eq!(data.folders[0].name, "Renamed on the website");
        assert!(plan_folder_push(&data).is_empty());
    }

    #[test]
    fn a_rename_changed_during_its_push_stays_pending() {
        let mut folder = local_folder("Newer name", Some(7), 450);
        folder.pending_rename = true;

        confirm_folder_rename(&mut folder, "New name");

        assert!(folder.pending_rename);
        assert_eq!(folder.updated_at, 450);
    }

    #[test]
    fn the_server_already_holding_the_local_name_clears_the_flag() {
        let mut data = empty_data();
        let mut folder = local_folder("Same", Some(7), 450);
        folder.pending_rename = true;
        data.folders.push(folder);

        merge_pull(&mut data, &folder_pull(7, "Same"), 500, 400);

        assert!(!data.folders[0].pending_rename);
        assert!(plan_folder_push(&data).is_empty());
    }

    #[test]
    fn a_folder_created_by_a_pull_is_not_taken_for_a_local_rename() {
        let mut data = empty_data();

        merge_pull(&mut data, &folder_pull(7, "Work"), 500, 400);
        merge_pull(&mut data, &folder_pull(7, "Work renamed"), 600, 400);

        assert_eq!(data.folders[0].name, "Work renamed");
        assert!(plan_folder_push(&data).is_empty());
    }

    #[test]
    fn the_revoked_wipe_keeps_a_shared_code_the_response_still_lists() {
        let mut data = empty_data();
        data.folders.push(local_folder("Work", Some(10), 100));
        let folder_id = data.folders[0].id;
        let mut org = synced("Org code", 1, 1);
        org.is_shared = true;
        org.folder_ids = vec![folder_id];
        org.pending.folders = true;
        let local_id = org.id;
        data.credentials.push(org);
        let mut gone = synced("Org code taken away", 2, 1);
        gone.is_shared = true;
        data.credentials.push(gone);
        let pull = SyncPullResponse {
            credentials: vec![ServerCredential {
                is_shared: true,
                ..server_row(1, "Org code", 1)
            }],
            folders: vec![ServerFolder {
                id: sid(10),
                name: "Work".to_string(),
                position: 0,
            }],
            org_access: Some(ORG_ACCESS_REVOKED.to_string()),
            ..Default::default()
        };

        let kept = revoked_org_grant(&pull).unwrap();
        let removed = wipe_org_material(&mut data, 500, &kept).credentials_removed;
        merge_pull(&mut data, &pull, 500, 400);

        assert_eq!(removed, 1);
        assert_eq!(data.credentials.len(), 1);
        assert_eq!(data.credentials[0].id, local_id);
        assert_eq!(data.credentials[0].folder_ids, vec![folder_id]);
        assert!(data.credentials[0].pending.folders);
    }

    #[test]
    fn the_revoked_wipe_keeps_a_withheld_shared_code() {
        let mut data = empty_data();
        let mut org = synced("Org unreadable", 1, 1);
        org.is_shared = true;
        data.credentials.push(org);
        let pull = SyncPullResponse {
            withheld_ids: vec![sid(1)],
            org_access: Some(ORG_ACCESS_REVOKED.to_string()),
            ..Default::default()
        };

        let kept = revoked_org_grant(&pull).unwrap();
        assert_eq!(
            wipe_org_material(&mut data, 500, &kept).credentials_removed,
            0
        );
        assert_eq!(data.credentials.len(), 1);
    }

    #[test]
    fn an_answer_without_a_revocation_wipes_nothing() {
        let active = SyncPullResponse {
            org_access: Some("active".to_string()),
            ..Default::default()
        };

        assert_eq!(revoked_org_grant(&SyncPullResponse::default()), None);
        assert_eq!(revoked_org_grant(&active), None);
    }

    fn linked_data(server: &str, key: Option<&str>) -> VaultData {
        let mut data = empty_data();
        data.meta.server_url = Some(server.to_string());
        data.meta.access_token = Some("first".to_string());
        data.meta.transport_public_key = key.map(String::from);
        data
    }

    #[test]
    fn an_unlinked_vault_has_no_link_identity() {
        assert_eq!(link_identity(&empty_data()), None);
    }

    #[test]
    fn a_token_refresh_keeps_the_link() {
        let mut data = linked_data("https://example.test", Some("key-a"));
        let link = link_identity(&data).unwrap();

        data.meta.access_token = Some("refreshed".to_string());

        assert!(same_link(&link, &data));
    }

    #[test]
    fn an_unlink_ends_the_link() {
        let mut data = linked_data("https://example.test", Some("key-a"));
        let link = link_identity(&data).unwrap();

        wipe_account_data(&mut data, 900);

        assert!(!same_link(&link, &data));
    }

    #[test]
    fn a_new_link_is_not_the_old_one() {
        let data = linked_data("https://example.test", Some("key-a"));
        let link = link_identity(&data).unwrap();

        assert!(!same_link(
            &link,
            &linked_data("https://example.test", Some("key-b"))
        ));
        assert!(!same_link(
            &link,
            &linked_data("https://other.test", Some("key-a"))
        ));
    }

    #[test]
    fn a_link_without_a_key_does_not_match_one_with_a_key() {
        let link = link_identity(&linked_data("https://example.test", None)).unwrap();

        assert!(!same_link(
            &link,
            &linked_data("https://example.test", Some("key-b"))
        ));
        assert!(same_link(&link, &linked_data("https://example.test", None)));
    }

    fn server_folder(id: i64, name: &str) -> ServerFolder {
        ServerFolder {
            id: sid(id),
            name: name.to_string(),
            position: 0,
        }
    }

    fn renamed(name: &str, server_id: i64) -> Folder {
        let mut folder = local_folder(name, Some(server_id), 450);
        folder.pending_rename = true;
        folder
    }

    fn in_folders(label: &str, server_id: Option<i64>, folders: &[Uuid]) -> Credential {
        let mut c = local_cred(label, server_id, 450);
        c.folder_ids = folders.to_vec();
        c.server_revision = server_id.map(|_| 0);
        c
    }

    fn server_in(id: i64, folders: &[i64]) -> ServerCredential {
        let mut sc = server_cred(id, &format!("code {id}"), 0);
        sc.folder_ids = folders.iter().map(|f| sid(*f)).collect();
        sc
    }

    fn live_folders(data: &VaultData) -> Vec<&Folder> {
        data.folders.iter().filter(|f| !f.deleted).collect()
    }

    fn cred<'a>(data: &'a VaultData, label: &str) -> &'a Credential {
        data.credentials.iter().find(|c| c.label == label).unwrap()
    }

    fn sync_plan(data: &VaultData, server: &[ServerFolder]) -> Vec<FolderPush> {
        order_folder_push(plan_folder_push(data), data, server)
    }

    fn replay(
        server: &[ServerFolder],
        data: &VaultData,
        plan: &[FolderPush],
    ) -> Vec<(Option<String>, String)> {
        let mut names: Vec<(Option<String>, String)> = server
            .iter()
            .map(|f| (Some(f.id.clone()), f.name.clone()))
            .collect();
        let name_of = |id: Uuid| {
            data.folders
                .iter()
                .find(|f| f.id == id)
                .map(|f| f.name.clone())
                .unwrap()
        };
        for push in plan {
            let (owner, name) = match push {
                FolderPush::Create(id) => (None, name_of(*id)),
                FolderPush::Update {
                    local_id,
                    server_id,
                } => (Some(server_id.clone()), name_of(*local_id)),
                FolderPush::Park {
                    server_id, name, ..
                } => (Some(server_id.clone()), name.clone()),
                FolderPush::Delete { server_id, .. } => {
                    names.retain(|(o, _)| o.as_ref() != Some(server_id));
                    continue;
                }
                FolderPush::PurgeTombstone(_) => continue,
            };
            let name = server_name_key(&name).to_string();
            assert!(
                !names
                    .iter()
                    .any(|(o, n)| *n == name && (owner.is_none() || *o != owner)),
                "the server refuses {name:?} as a duplicate"
            );
            match owner {
                Some(owner) => {
                    names
                        .iter_mut()
                        .find(|(o, _)| o.as_ref() == Some(&owner))
                        .unwrap()
                        .1 = name
                }
                None => names.push((None, name)),
            }
        }
        names
    }

    fn server_name(names: &[(Option<String>, String)], id: i64) -> &str {
        &names
            .iter()
            .find(|(o, _)| o.as_deref() == Some(sid(id).as_str()))
            .unwrap()
            .1
    }

    #[test]
    fn a_local_folder_takes_over_the_website_folder_with_the_same_name() {
        let mut data = empty_data();
        let local = local_folder("Work", None, 450);
        let local_id = local.id;
        data.folders.push(local);
        let mut synced = in_folders("synced", Some(1), &[local_id]);
        synced.pending.folders = true;
        data.credentials.push(synced);
        data.credentials.push(in_folders("new", None, &[local_id]));
        let mut website = server_in(2, &[9]);
        website.label = "website".to_string();
        let resp = SyncPullResponse {
            folders: vec![server_folder(9, "Work")],
            credentials: vec![server_in(1, &[]), website],
            ..Default::default()
        };

        merge_pull(&mut data, &resp, 500, 400);

        let folders = live_folders(&data);
        assert_eq!(folders.len(), 1);
        assert_eq!(folders[0].id, local_id);
        assert_eq!(folders[0].server_id, Some(sid(9)));
        assert!(!folders[0].pending_rename);
        for label in ["synced", "new", "website"] {
            assert_eq!(cred(&data, label).folder_ids, vec![local_id]);
        }
        assert!(cred(&data, "synced").pending.folders);
        assert!(plan_folder_push(&data).is_empty());
        let map: HashMap<Uuid, String> = [(local_id, sid(9))].into_iter().collect();
        assert_eq!(
            plan_credential_update(cred(&data, "synced"), &map)
                .put
                .unwrap()["folder_ids"],
            serde_json::json!([sid(9)])
        );

        let before = data.clone();
        merge_pull(&mut data, &resp, 600, 500);
        assert_eq!(data.folders, before.folders);
        assert_eq!(data.credentials, before.credentials);
    }

    #[test]
    fn a_vault_stuck_on_an_older_build_ends_with_one_folder_and_sends_what_the_server_lacks() {
        let mut data = empty_data();
        let pulled = local_folder("Work", Some(9), 0);
        let local = local_folder("Work", None, 300);
        let (pulled_id, local_id) = (pulled.id, local.id);
        data.folders = vec![pulled, local];
        data.credentials
            .push(in_folders("both", Some(1), &[pulled_id, local_id]));
        data.credentials
            .push(in_folders("local only", Some(4), &[local_id]));
        let mut tombstone = in_folders("tombstone", Some(5), &[local_id]);
        tombstone.deleted = true;
        data.credentials.push(tombstone);
        let resp = SyncPullResponse {
            folders: vec![server_folder(9, "Work")],
            credentials: vec![server_in(1, &[9]), server_in(4, &[]), server_in(5, &[])],
            ..Default::default()
        };

        merge_pull(&mut data, &resp, 500, 400);

        let folders = live_folders(&data);
        assert_eq!(folders.len(), 1);
        assert_eq!(folders[0].id, local_id);
        assert_eq!(folders[0].server_id, Some(sid(9)));
        assert_eq!(cred(&data, "both").folder_ids, vec![local_id]);
        assert!(!cred(&data, "both").pending.folders);
        assert_eq!(cred(&data, "local only").folder_ids, vec![local_id]);
        assert!(cred(&data, "local only").pending.folders);
        assert!(!cred(&data, "tombstone").pending.folders);
        let live: HashSet<Uuid> = folders.iter().map(|f| f.id).collect();
        assert!(data
            .credentials
            .iter()
            .flat_map(|c| &c.folder_ids)
            .all(|fid| live.contains(fid)));
        assert!(plan_folder_push(&data).is_empty());
    }

    #[test]
    fn a_merged_folder_is_added_to_the_folders_the_website_gave_the_code_since() {
        let mut data = empty_data();
        let local = local_folder("Work", None, 300);
        let local_id = local.id;
        data.folders.push(local);
        data.credentials
            .push(in_folders("old", Some(1), &[local_id]));
        let mut website = server_in(1, &[3]);
        website.label = "old".to_string();
        website.revision = 1;
        let resp = SyncPullResponse {
            folders: vec![server_folder(3, "Personal"), server_folder(9, "Work")],
            credentials: vec![website],
            ..Default::default()
        };

        merge_pull(&mut data, &resp, 500, 400);

        let personal = data
            .folders
            .iter()
            .find(|f| f.server_id == Some(sid(3)))
            .unwrap()
            .id;
        let code = cred(&data, "old");
        assert_eq!(code.folder_ids, vec![personal, local_id]);
        assert!(code.pending.folders);
        let map: HashMap<Uuid, String> = [(personal, sid(3)), (local_id, sid(9))]
            .into_iter()
            .collect();
        assert_eq!(
            plan_credential_update(code, &map).put.unwrap()["folder_ids"],
            serde_json::json!([sid(3), sid(9)])
        );
    }

    #[test]
    fn a_code_saved_into_a_folder_deleted_meanwhile_still_sends_its_other_folders() {
        let mut data = empty_data();
        let personal = local_folder("Personal", Some(3), 0);
        let personal_id = personal.id;
        data.folders.push(personal);
        let mut code = in_folders("code", Some(1), &[personal_id, Uuid::new_v4()]);
        code.pending.folders = true;
        data.credentials.push(code);
        let resp = SyncPullResponse {
            folders: vec![server_folder(3, "Personal")],
            credentials: vec![server_in(1, &[])],
            ..Default::default()
        };

        merge_pull(&mut data, &resp, 500, 400);

        let code = cred(&data, "code");
        assert_eq!(code.folder_ids, vec![personal_id]);
        let map: HashMap<Uuid, String> = [(personal_id, sid(3))].into_iter().collect();
        assert_eq!(
            plan_credential_update(code, &map).put.unwrap()["folder_ids"],
            serde_json::json!([sid(3)])
        );
    }

    #[test]
    fn a_folder_deleted_meanwhile_does_not_keep_a_code_waiting_to_sync() {
        let mut data = empty_data();
        let personal = local_folder("Personal", Some(3), 0);
        let personal_id = personal.id;
        data.folders.push(personal);
        let mut code = in_folders("code", Some(1), &[personal_id, Uuid::new_v4()]);
        code.pending.folders = true;
        data.credentials.push(code);
        let resp = SyncPullResponse {
            folders: vec![server_folder(3, "Personal")],
            credentials: vec![server_in(1, &[3])],
            ..Default::default()
        };

        merge_pull(&mut data, &resp, 500, 400);

        let code = cred(&data, "code");
        assert_eq!(code.folder_ids, vec![personal_id]);
        assert!(!code.pending.folders);
    }

    #[test]
    fn a_name_the_server_strips_to_the_same_name_is_merged() {
        let mut data = empty_data();
        data.folders.push(local_folder("\u{1c}Work", None, 450));

        merge_pull(&mut data, &folder_pull(9, "Work"), 500, 400);

        assert_eq!(live_folders(&data).len(), 1);
        assert_eq!(data.folders[0].name, "Work");
        assert_eq!(data.folders[0].server_id, Some(sid(9)));
    }

    #[test]
    fn a_name_that_differs_only_in_case_is_not_merged() {
        let mut data = empty_data();
        let local = local_folder("work", None, 450);
        let local_id = local.id;
        data.folders.push(local);

        merge_pull(&mut data, &folder_pull(9, "Work"), 500, 400);

        assert_eq!(live_folders(&data).len(), 2);
        assert_eq!(plan_folder_push(&data), vec![FolderPush::Create(local_id)]);
    }

    #[test]
    fn a_folder_renamed_offline_to_a_name_the_website_took_gets_its_server_name_back() {
        let mut data = empty_data();
        let office = renamed("Work", 5);
        let office_id = office.id;
        data.folders.push(office);
        data.credentials
            .push(in_folders("mine", Some(1), &[office_id]));
        let server = vec![server_folder(5, "Office"), server_folder(9, "Work")];
        let resp = SyncPullResponse {
            folders: server.clone(),
            credentials: vec![server_in(1, &[5]), server_in(2, &[9])],
            ..Default::default()
        };

        merge_pull(&mut data, &resp, 500, 400);

        let folders = live_folders(&data);
        assert_eq!(folders.len(), 2);
        let office = folders.iter().find(|f| f.id == office_id).unwrap();
        assert_eq!(office.name, "Office");
        assert_eq!(office.server_id, Some(sid(5)));
        assert!(!office.pending_rename);
        assert!(data.folders.iter().all(|f| f.server_id.is_some()));
        assert_eq!(cred(&data, "mine").folder_ids, vec![office_id]);
        assert!(!cred(&data, "mine").pending.folders);
        assert!(sync_plan(&data, &server).is_empty());

        let before = data.clone();
        merge_pull(&mut data, &resp, 600, 500);
        assert_eq!(data.folders, before.folders);
        assert!(sync_plan(&data, &server).is_empty());
    }

    #[test]
    fn a_rename_is_given_up_by_the_servers_duplicate_rule() {
        let mut data = empty_data();
        data.folders = vec![renamed("\u{1c}Work", 5), renamed("work", 6)];
        let server = vec![
            server_folder(5, "Office"),
            server_folder(6, "Home"),
            server_folder(9, "Work"),
        ];
        let resp = SyncPullResponse {
            folders: server.clone(),
            ..Default::default()
        };

        merge_pull(&mut data, &resp, 500, 400);
        let plan = sync_plan(&data, &server);

        let names = replay(&server, &data, &plan);
        assert_eq!(server_name(&names, 5), "Office");
        assert_eq!(server_name(&names, 6), "work");
        assert_eq!(server_name(&names, 9), "Work");
    }

    #[test]
    fn a_new_local_folder_joins_the_folder_the_server_holds_under_that_name() {
        let mut data = empty_data();
        data.folders.push(renamed("Work", 5));
        let local = local_folder("Work", None, 450);
        let local_id = local.id;
        data.folders.push(local);
        let resp = SyncPullResponse {
            folders: vec![server_folder(5, "Office"), server_folder(9, "Work")],
            ..Default::default()
        };

        merge_pull(&mut data, &resp, 500, 400);

        assert_eq!(live_folders(&data).len(), 2);
        let adopted = data.folders.iter().find(|f| f.id == local_id).unwrap();
        assert_eq!(adopted.server_id, Some(sid(9)));
        assert!(data
            .folders
            .iter()
            .any(|f| f.server_id == Some(sid(5)) && f.name == "Office" && !f.pending_rename));
        assert!(plan_folder_push(&data).is_empty());
    }

    #[test]
    fn a_deleted_folders_name_can_go_to_a_new_folder() {
        let mut data = empty_data();
        let new = local_folder("Work", None, 450);
        let new_id = new.id;
        let mut gone = local_folder("Work", Some(7), 450);
        gone.deleted = true;
        data.folders = vec![new, gone];
        let server = vec![server_folder(7, "Work")];
        let resp = SyncPullResponse {
            folders: server.clone(),
            ..Default::default()
        };

        merge_pull(&mut data, &resp, 500, 400);
        let plan = sync_plan(&data, &server);

        assert!(data
            .folders
            .iter()
            .any(|f| f.id == new_id && f.server_id.is_none()));
        let names = replay(&server, &data, &plan);
        assert_eq!(names, vec![(None, "Work".to_string())]);
    }

    #[test]
    fn a_deletion_is_sent_before_a_rename_that_reuses_its_name() {
        let mut data = empty_data();
        let mut gone = local_folder("Work", Some(7), 450);
        gone.deleted = true;
        data.folders = vec![renamed("Work", 8), gone];
        let server = vec![server_folder(7, "Work"), server_folder(8, "Other")];
        let resp = SyncPullResponse {
            folders: server.clone(),
            ..Default::default()
        };

        merge_pull(&mut data, &resp, 500, 400);
        let plan = sync_plan(&data, &server);

        let names = replay(&server, &data, &plan);
        assert_eq!(names, vec![(Some(sid(8)), "Work".to_string())]);
    }

    #[test]
    fn two_folders_that_swapped_names_offline_are_sent_through_a_temporary_name() {
        let mut data = empty_data();
        data.folders = vec![renamed("Y", 1), renamed("X", 2)];
        let server = vec![server_folder(1, "X"), server_folder(2, "Y")];
        let resp = SyncPullResponse {
            folders: server.clone(),
            ..Default::default()
        };

        merge_pull(&mut data, &resp, 500, 400);
        let plan = sync_plan(&data, &server);

        let names = replay(&server, &data, &plan);
        assert_eq!(server_name(&names, 1), "Y");
        assert_eq!(server_name(&names, 2), "X");
        assert_eq!(
            plan.iter()
                .filter(|p| matches!(p, FolderPush::Park { .. }))
                .count(),
            1
        );
        assert!(data.folders.iter().all(|f| f.pending_rename));
    }

    #[test]
    fn a_chain_of_renames_is_sent_in_the_order_that_frees_each_name() {
        let mut data = empty_data();
        data.folders = vec![renamed("Home", 2), renamed("Work", 1)];
        let server = vec![server_folder(1, "Home"), server_folder(2, "Other")];
        let resp = SyncPullResponse {
            folders: server.clone(),
            ..Default::default()
        };

        merge_pull(&mut data, &resp, 500, 400);
        let plan = sync_plan(&data, &server);

        let names = replay(&server, &data, &plan);
        assert_eq!(server_name(&names, 1), "Work");
        assert_eq!(server_name(&names, 2), "Home");
        assert!(!plan.iter().any(|p| matches!(p, FolderPush::Park { .. })));
    }

    #[test]
    fn a_chain_blocked_by_a_folder_that_keeps_its_name_is_given_up_whole() {
        let mut data = empty_data();
        data.folders = vec![
            renamed("Home", 2),
            renamed("Work", 1),
            local_folder("Work", Some(3), 0),
        ];
        let server = vec![
            server_folder(1, "Home"),
            server_folder(2, "Other"),
            server_folder(3, "Work"),
        ];
        let resp = SyncPullResponse {
            folders: server.clone(),
            ..Default::default()
        };

        merge_pull(&mut data, &resp, 500, 400);

        assert!(sync_plan(&data, &server).is_empty());
        let names: Vec<&str> = data.folders.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, vec!["Other", "Home", "Work"]);
        assert!(data.folders.iter().all(|f| !f.pending_rename));
    }

    #[test]
    fn a_swap_is_not_parked_while_another_rename_wants_one_of_its_names() {
        let mut data = empty_data();
        data.folders = vec![renamed("X", 3), renamed("Y", 1), renamed("X", 2)];
        let server = vec![
            server_folder(1, "X"),
            server_folder(2, "Y"),
            server_folder(3, "Z"),
        ];
        let resp = SyncPullResponse {
            folders: server.clone(),
            ..Default::default()
        };

        merge_pull(&mut data, &resp, 500, 400);
        let plan = sync_plan(&data, &server);

        assert_eq!(plan.len(), 3);
        assert!(!plan.iter().any(|p| matches!(p, FolderPush::Park { .. })));
    }

    #[test]
    fn a_rename_the_server_reads_as_the_same_name_goes_straight_through() {
        let mut data = empty_data();
        data.folders = vec![renamed("Work\u{1f}", 1)];
        let server = vec![server_folder(1, "Work")];

        let plan = sync_plan(&data, &server);

        assert_eq!(plan, vec![update_of(&data.folders[0])]);
    }

    fn pending_edit(pending: PendingEdits, rejected: crate::vault::RejectedEdits) -> Credential {
        let mut c = local_cred("Mine", Some(1), 100);
        c.pending = pending;
        c.rejected = rejected;
        c
    }

    fn every_group() -> PendingEdits {
        PendingEdits {
            identity: true,
            folders: true,
            totp: true,
        }
    }

    #[test]
    fn a_rejected_secret_change_holds_back_the_name_only_and_a_rejected_group_is_not_sent() {
        let pending = plan_credential_update(
            &pending_edit(every_group(), Default::default()),
            &HashMap::new(),
        );
        assert!(pending.rotate.is_some() && pending.put.is_some());

        let mut moved = pending_edit(
            every_group(),
            crate::vault::RejectedEdits {
                totp: Some("invalid_base32_secret".into()),
                ..Default::default()
            },
        );
        let folder = Uuid::new_v4();
        moved.folder_ids = vec![folder];
        let secret_rejected =
            plan_credential_update(&moved, &HashMap::from([(folder, "srv-folder".to_string())]));
        assert!(secret_rejected.rotate.is_none());
        assert_eq!(
            secret_rejected.put,
            Some(serde_json::json!({ "folder_ids": ["srv-folder"] }))
        );
        assert_eq!(
            secret_rejected.put_groups,
            PendingEdits {
                folders: true,
                ..PendingEdits::default()
            }
        );

        let name_rejected = plan_credential_update(
            &pending_edit(
                every_group(),
                crate::vault::RejectedEdits {
                    identity: Some("vault_credential_label_read_only".into()),
                    ..Default::default()
                },
            ),
            &HashMap::new(),
        );
        assert!(name_rejected.rotate.is_some());
        assert_eq!(
            name_rejected.put,
            Some(serde_json::json!({ "folder_ids": [] }))
        );
    }

    #[test]
    fn only_the_known_codes_of_each_route_are_permanent() {
        let identity = PendingEdits {
            identity: true,
            ..PendingEdits::default()
        };
        let totp = PendingEdits {
            totp: true,
            ..PendingEdits::default()
        };
        let detail = |code: &str| serde_json::json!({ "detail": code }).to_string();
        assert_eq!(
            edit_refusal(
                EditRequest::Put,
                &detail("vault_credential_label_read_only")
            ),
            Some((identity, "vault_credential_label_read_only".to_string()))
        );
        for code in ROTATE_REFUSALS {
            assert_eq!(
                edit_refusal(EditRequest::Rotate, &detail(code)),
                Some((totp.clone(), code.to_string()))
            );
            assert_eq!(edit_refusal(EditRequest::Put, &detail(code)), None);
        }
        for code in ["Not found", "credential_not_found", "org_vault_locked", "x"] {
            assert_eq!(edit_refusal(EditRequest::Rotate, &detail(code)), None);
            assert_eq!(edit_refusal(EditRequest::Put, &detail(code)), None);
        }
        assert_eq!(edit_refusal(EditRequest::Put, "not json"), None);
    }

    #[test]
    fn a_validation_list_is_assigned_to_the_groups_of_the_fields_it_names() {
        let invalid = |locs: serde_json::Value| {
            let items: Vec<serde_json::Value> = locs
                .as_array()
                .unwrap()
                .iter()
                .map(|loc| serde_json::json!({ "loc": loc, "msg": "m", "type": "t" }))
                .collect();
            serde_json::json!({ "detail": items }).to_string()
        };
        let groups = |request, locs| edit_refusal(request, &invalid(locs)).map(|(g, _)| g);

        assert_eq!(
            groups(EditRequest::Put, serde_json::json!([["body", "logo"]])),
            Some(PendingEdits {
                identity: true,
                ..PendingEdits::default()
            })
        );
        assert_eq!(
            groups(
                EditRequest::Put,
                serde_json::json!([["body", "folder_ids", 0], ["path", "credential_id"]])
            ),
            Some(PendingEdits {
                folders: true,
                ..PendingEdits::default()
            })
        );
        assert_eq!(
            groups(
                EditRequest::Put,
                serde_json::json!([["body", "label"], ["body", "folder_ids"]])
            ),
            Some(PendingEdits {
                identity: true,
                folders: true,
                totp: false,
            })
        );
        assert_eq!(
            groups(EditRequest::Rotate, serde_json::json!([["body", "period"]])),
            Some(PendingEdits {
                totp: true,
                ..PendingEdits::default()
            })
        );
        for unassignable in [
            serde_json::json!([["body"]]),
            serde_json::json!([["path", "credential_id"]]),
            serde_json::json!([["body", "secret_base32"]]),
        ] {
            assert_eq!(groups(EditRequest::Put, unassignable), None);
        }
        assert_eq!(
            edit_refusal(
                EditRequest::Put,
                &invalid(serde_json::json!([["body", "label"]]))
            )
            .map(|(_, code)| code),
            Some(INVALID_VALUE_ERR.to_string())
        );
    }

    #[test]
    fn a_rejection_lasts_only_while_its_group_is_pending() {
        let mut data = empty_data();
        let mut c = pending_edit(
            PendingEdits {
                identity: true,
                totp: true,
                ..PendingEdits::default()
            },
            crate::vault::RejectedEdits {
                identity: Some("vault_credential_label_read_only".into()),
                totp: Some("invalid_base32_secret".into()),
                ..Default::default()
            },
        );
        c.server_revision = Some(0);
        data.credentials.push(c);
        let resp = SyncPullResponse {
            credentials: vec![ServerCredential {
                secret_base32: "other".into(),
                ..server_cred(1, "Mine", 100)
            }],
            ..Default::default()
        };

        merge_pull(&mut data, &resp, 500, 400);

        let c = &data.credentials[0];
        assert!(!c.pending.identity && c.pending.totp);
        assert_eq!(c.rejected.identity, None);
        assert_eq!(c.rejected.totp.as_deref(), Some("invalid_base32_secret"));
    }
}
