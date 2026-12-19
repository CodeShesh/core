use std::collections::HashMap;

use serde::{Deserialize, Deserializer};

use crate::policy::PolicyPayload;
use crate::vault::{OrgCollection, VaultData};

pub const MAP_HEADER: &str = "X-Legacy-Id-Map";

#[derive(Debug, Clone, Deserialize)]
pub struct LegacyIdMap {
    pub codes: HashMap<String, String>,
    pub folders: HashMap<String, String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StoredId {
    Number(i64),
    Text(String),
}

impl StoredId {
    fn into_text(self) -> Option<String> {
        match self {
            StoredId::Number(_) => None,
            StoredId::Text(s) => Some(s),
        }
    }
}

impl From<StoredId> for String {
    fn from(id: StoredId) -> Self {
        match id {
            StoredId::Number(n) => n.to_string(),
            StoredId::Text(s) => s,
        }
    }
}

pub fn stored_id<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Ok(Option::<StoredId>::deserialize(d)?.map(String::from))
}

pub fn stored_collection_ids<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    Ok(Vec::<StoredId>::deserialize(d)?
        .into_iter()
        .filter_map(StoredId::into_text)
        .collect())
}

pub fn stored_org_collections<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Vec<OrgCollection>, D::Error> {
    #[derive(Deserialize)]
    struct StoredCollection {
        id: StoredId,
        name: String,
    }
    Ok(Vec::<StoredCollection>::deserialize(d)?
        .into_iter()
        .filter_map(|c| {
            c.id.into_text()
                .map(|id| OrgCollection { id, name: c.name })
        })
        .collect())
}

pub fn stored_policy_payload<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<PolicyPayload>, D::Error> {
    let Some(mut value) = Option::<serde_json::Value>::deserialize(d)? else {
        return Ok(None);
    };
    for key in ["org_id", "subject_user_id"] {
        if let Some(n) = value.get(key).and_then(serde_json::Value::as_i64) {
            value[key] = serde_json::Value::String(n.to_string());
        }
    }
    serde_json::from_value(value)
        .map(Some)
        .map_err(serde::de::Error::custom)
}

pub(crate) fn is_integer_id(id: &str) -> bool {
    !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit())
}

pub fn holds_integer_ids(data: &VaultData) -> bool {
    data.credentials
        .iter()
        .any(|c| c.server_id.as_deref().is_some_and(is_integer_id))
        || data
            .folders
            .iter()
            .any(|f| f.server_id.as_deref().is_some_and(is_integer_id))
}

pub fn convert(data: &mut VaultData, map: Option<&LegacyIdMap>) -> bool {
    if !holds_integer_ids(data) {
        return true;
    }
    let Some(map) = map else {
        return false;
    };
    for c in &mut data.credentials {
        convert_one(&mut c.server_id, c.deleted, &map.codes);
    }
    for f in &mut data.folders {
        convert_one(&mut f.server_id, f.deleted, &map.folders);
    }
    true
}

fn convert_one(server_id: &mut Option<String>, deleted: bool, map: &HashMap<String, String>) {
    let Some(sid) = server_id.as_deref().filter(|sid| is_integer_id(sid)) else {
        return;
    };
    match map.get(sid) {
        Some(public) => *server_id = Some(public.clone()),
        None if deleted => *server_id = None,
        None => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::{
        merge_pull, plan_credential_push, plan_credential_update, plan_folder_push, CredentialPush,
        FolderPush, SyncPullResponse,
    };
    use serde_json::json;
    use std::collections::HashSet;
    use uuid::Uuid;

    const PUBLIC_SYNCED: &str = "6f1c2a9e-3b4d-4c5e-8f70-1a2b3c4d5e6f";
    const PUBLIC_EDITED: &str = "2e9a7c5b-3d1f-4b8e-a6c4-9f0d1e2b3a4c";
    const MARKETING: &str = "d3f1a7c2-5b84-4e19-9a6d-2c7e0b5f8a41";
    const PUBLIC_WORK: &str = "3c7e9a1b-2d4f-4a6c-8e0b-1f3a5c7e9b2d";
    const PUBLIC_RENAMED: &str = "8b0d2f4a-6c8e-4b1d-9f3a-5c7e9b1d3f5a";
    const PUBLIC_DELETED_HERE: &str = "5e7a9c1d-3f5b-4d7f-a1c3-e5f7b9d1f3a5";
    const WORK: &str = "0f1e2d3c-4b5a-4968-8776-655443322110";
    const RENAMED: &str = "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d";
    const DELETED_HERE: &str = "2b3c4d5e-6f7a-4b8c-9d0e-1f2a3b4c5d6e";
    const DELETED_ON_BOTH: &str = "3c4d5e6f-7a8b-4c9d-8e1f-2a3b4c5d6e7f";
    const GONE: &str = "4d5e6f7a-8b9c-4d0e-9f2a-3b4c5d6e7f80";
    const OFFLINE: &str = "5e6f7a8b-9c0d-4e1f-8a3b-4c5d6e7f8091";
    const LAST_SYNC: i64 = 1_000;

    fn code(
        label: &str,
        server_id: Option<i64>,
        updated_at: i64,
        deleted: bool,
    ) -> serde_json::Value {
        json!({
            "id": uuid::Uuid::new_v4(),
            "label": label,
            "account": null,
            "secret_base32": "unused",
            "algorithm": "SHA1",
            "digits": 6,
            "period": 30,
            "folder_ids": [],
            "logo": null,
            "server_id": server_id,
            "created_at": 10,
            "updated_at": updated_at,
            "deleted": deleted,
            "is_shared": false,
            "shared_by": null,
            "collection_ids": []
        })
    }

    fn in_collection(mut code: serde_json::Value, collection_id: i64) -> serde_json::Value {
        code["collection_ids"] = json!([collection_id]);
        code
    }

    fn raw_0_1_32() -> serde_json::Value {
        json!({
            "credentials": [
                in_collection(code("Synced", Some(12), 500, false), 4),
                code("Deleted here", Some(13), 1_500, true),
                in_collection(code("Edited here", Some(14), 1_500, false), 4),
                code("Gone on the server", Some(15), 500, false),
                code("Only here", None, 1_500, false)
            ],
            "folders": [],
            "org_collections": [{"id": 4, "name": "Marketing"}],
            "meta": {
                "created_at": 1,
                "last_modified": 2,
                "server_url": "https://server.example",
                "access_token": null,
                "last_sync_at": LAST_SYNC,
                "linked_user_id": 42,
                "client_policy": {
                    "payload": {
                        "client": "desktop",
                        "org_id": 7,
                        "org_name": "Acme",
                        "policy_version": 3,
                        "subject_user_id": 42,
                        "issued_at": 100,
                        "expires_at": 200,
                        "key_id": "k1",
                        "policies": {
                            "require_account_link": true,
                            "require_server_check": true,
                            "offline_grace_hours": 48
                        }
                    },
                    "envelope": "{}",
                    "accepted_at": 100,
                    "fail_closed": false
                },
                "server_denied": false
            }
        })
    }

    fn open(raw: serde_json::Value) -> VaultData {
        let mut data: VaultData = serde_json::from_value(raw).expect("a 0.1.32 vault opens");
        crate::vault::adopt_pre_revision_sync_state(&mut data);
        data
    }

    fn vault_from_0_1_32() -> VaultData {
        open(raw_0_1_32())
    }

    fn folder(
        id: &str,
        name: &str,
        server_id: Option<i64>,
        updated_at: i64,
        deleted: bool,
    ) -> serde_json::Value {
        json!({
            "id": id,
            "name": name,
            "server_id": server_id,
            "position": 0,
            "updated_at": updated_at,
            "deleted": deleted
        })
    }

    fn local(id: &str) -> Uuid {
        Uuid::parse_str(id).unwrap()
    }

    fn vault_from_0_1_32_with_folders() -> VaultData {
        let mut raw = raw_0_1_32();
        raw["folders"] = json!([
            folder(WORK, "Work", Some(3), 500, false),
            folder(RENAMED, "Renamed here", Some(4), 1_500, false),
            folder(DELETED_HERE, "Deleted here", Some(5), 1_500, true),
            folder(DELETED_ON_BOTH, "Deleted on both", Some(6), 1_500, true),
            folder(GONE, "Gone on the server", Some(8), 500, false),
            folder(OFFLINE, "Made offline", None, 1_500, false)
        ]);
        raw["credentials"][0]["folder_ids"] = json!([WORK, RENAMED]);
        raw["credentials"][2]["folder_ids"] = json!([WORK, RENAMED]);
        raw["credentials"][3]["folder_ids"] = json!([GONE]);
        raw["credentials"][4]["folder_ids"] = json!([RENAMED, GONE]);
        open(raw)
    }

    fn pull_after_the_upgrade() -> SyncPullResponse {
        serde_json::from_value(json!({
            "credentials": [
                {"id": PUBLIC_SYNCED, "label": "Synced", "secret_base32": "unused", "updated_at": 500,
                 "revision": 1, "folder_ids": [PUBLIC_WORK, PUBLIC_RENAMED]},
                {"id": PUBLIC_EDITED, "label": "Edited here", "secret_base32": "unused", "updated_at": 500,
                 "revision": 1, "folder_ids": [PUBLIC_WORK]}
            ],
            "folders": [
                {"id": PUBLIC_WORK, "name": "Work", "position": 0},
                {"id": PUBLIC_RENAMED, "name": "Before the rename", "position": 1},
                {"id": PUBLIC_DELETED_HERE, "name": "Deleted here", "position": 2}
            ],
            "legacy_id_map": {
                "codes": {"12": PUBLIC_SYNCED, "14": PUBLIC_EDITED},
                "folders": {"3": PUBLIC_WORK, "4": PUBLIC_RENAMED, "5": PUBLIC_DELETED_HERE}
            }
        }))
        .unwrap()
    }

    fn folder_server_id<'a>(data: &'a VaultData, id: &str) -> Option<&'a str> {
        data.folders
            .iter()
            .find(|f| f.id == local(id))
            .and_then(|f| f.server_id.as_deref())
    }

    fn by_label<'a>(data: &'a VaultData, label: &str) -> Option<&'a crate::vault::Credential> {
        data.credentials.iter().find(|c| c.label == label)
    }

    fn keeps_the_active_restrictions(data: &VaultData) {
        let stored = data.meta.client_policy.as_ref();
        assert!(crate::policy::requires_server_check(stored));
        assert_eq!(crate::policy::offline_grace_hours(stored), Some(48));
    }

    fn map() -> LegacyIdMap {
        LegacyIdMap {
            codes: HashMap::from([
                ("12".to_string(), PUBLIC_SYNCED.to_string()),
                ("14".to_string(), PUBLIC_EDITED.to_string()),
            ]),
            folders: HashMap::new(),
        }
    }

    #[test]
    fn a_vault_from_0_1_32_opens_with_its_integers_as_text() {
        let data = vault_from_0_1_32();

        assert_eq!(
            by_label(&data, "Synced").unwrap().server_id.as_deref(),
            Some("12")
        );
        assert_eq!(by_label(&data, "Only here").unwrap().server_id, None);
        assert_eq!(data.meta.linked_user_id.as_deref(), Some("42"));
        let policy = data
            .meta
            .client_policy
            .as_ref()
            .unwrap()
            .payload
            .as_ref()
            .unwrap();
        assert_eq!(
            (policy.org_id.as_str(), policy.subject_user_id.as_str()),
            ("7", "42")
        );
        keeps_the_active_restrictions(&data);
        assert!(holds_integer_ids(&data));
    }

    #[test]
    fn a_converted_vault_round_trips() {
        let mut data = vault_from_0_1_32();
        assert!(convert(&mut data, Some(&map())));

        let reopened: VaultData =
            serde_json::from_str(&serde_json::to_string(&data).unwrap()).unwrap();

        assert_eq!(reopened, data);
        keeps_the_active_restrictions(&reopened);
    }

    #[test]
    fn without_a_map_nothing_is_converted_and_the_sync_stops() {
        let mut data = vault_from_0_1_32();
        let before = data.clone();

        assert!(!convert(&mut data, None));
        assert_eq!(data, before);
    }

    #[test]
    fn a_vault_without_integers_needs_no_map() {
        let mut data = vault_from_0_1_32();
        data.credentials.retain(|c| c.server_id.is_none());

        assert!(convert(&mut data, None));
    }

    #[test]
    fn the_first_sync_after_the_upgrade_keeps_every_code_once_and_pushes_the_edit() {
        let mut data = vault_from_0_1_32();
        let pull: SyncPullResponse = serde_json::from_value(json!({
            "credentials": [
                {"id": PUBLIC_SYNCED, "label": "Synced", "secret_base32": "unused", "updated_at": 500},
                {"id": PUBLIC_EDITED, "label": "Before the edit", "secret_base32": "unused", "updated_at": 500}
            ],
            "legacy_id_map": {"codes": {"12": PUBLIC_SYNCED, "14": PUBLIC_EDITED}, "folders": {}}
        }))
        .unwrap();

        assert!(convert(&mut data, pull.legacy_id_map.as_ref()));
        merge_pull(&mut data, &pull, 2_000, LAST_SYNC);

        let mut labels: Vec<&str> = data.credentials.iter().map(|c| c.label.as_str()).collect();
        labels.sort_unstable();
        assert_eq!(
            labels,
            ["Deleted here", "Edited here", "Only here", "Synced"]
        );
        assert_eq!(by_label(&data, "Deleted here").unwrap().server_id, None);

        let edited = by_label(&data, "Edited here").unwrap().id;
        let pushes = plan_credential_push(&data, &HashSet::new());
        assert!(pushes.contains(&CredentialPush::Update {
            local_id: edited,
            server_id: PUBLIC_EDITED.to_string(),
        }));
        assert!(!pushes
            .iter()
            .any(|p| matches!(p, CredentialPush::Delete { .. })));
    }

    #[test]
    fn a_vault_from_0_1_32_drops_its_integer_collections_until_the_next_pull_names_them() {
        let mut data = vault_from_0_1_32();
        assert!(data.org_collections.is_empty());
        assert!(data.credentials.iter().all(|c| c.collection_ids.is_empty()));

        let pull: SyncPullResponse = serde_json::from_value(json!({
            "credentials": [
                {"id": PUBLIC_SYNCED, "label": "Synced", "secret_base32": "unused", "updated_at": 500,
                 "is_shared": true, "collection_ids": [MARKETING]}
            ],
            "collections": [{"id": MARKETING, "name": "Marketing"}],
            "withheld_ids": [PUBLIC_EDITED],
            "legacy_id_map": {"codes": {"12": PUBLIC_SYNCED, "14": PUBLIC_EDITED}, "folders": {}}
        }))
        .unwrap();

        assert!(convert(&mut data, pull.legacy_id_map.as_ref()));
        merge_pull(&mut data, &pull, 2_000, LAST_SYNC);

        assert_eq!(
            data.org_collections,
            vec![OrgCollection {
                id: MARKETING.to_string(),
                name: "Marketing".to_string(),
            }]
        );
        assert_eq!(
            by_label(&data, "Synced").unwrap().collection_ids,
            vec![MARKETING.to_string()]
        );
        assert!(by_label(&data, "Edited here")
            .unwrap()
            .collection_ids
            .is_empty());
    }

    #[test]
    fn a_vault_from_0_1_32_with_synced_folders_and_no_synced_code_asks_for_the_map() {
        let mut raw = raw_0_1_32();
        raw["credentials"] = json!([code("Only here", None, 1_500, false)]);
        raw["folders"] = json!([folder(WORK, "Work", Some(3), 500, false)]);
        let mut data = open(raw);

        assert_eq!(folder_server_id(&data, WORK), Some("3"));
        assert!(holds_integer_ids(&data));

        let before = data.clone();
        assert!(!convert(&mut data, None));
        assert_eq!(data, before);
    }

    #[test]
    fn the_first_sync_converts_every_folder_and_keeps_codes_and_pending_changes() {
        let mut data = vault_from_0_1_32_with_folders();
        let pull = pull_after_the_upgrade();

        assert!(convert(&mut data, pull.legacy_id_map.as_ref()));
        merge_pull(&mut data, &pull, 2_000, LAST_SYNC);

        let mut folders: Vec<(&str, bool)> = data
            .folders
            .iter()
            .map(|f| (f.name.as_str(), f.deleted))
            .collect();
        folders.sort_unstable();
        assert_eq!(
            folders,
            [
                ("Deleted here", true),
                ("Deleted on both", true),
                ("Made offline", false),
                ("Renamed here", false),
                ("Work", false)
            ]
        );
        assert_eq!(folder_server_id(&data, WORK), Some(PUBLIC_WORK));
        assert_eq!(folder_server_id(&data, RENAMED), Some(PUBLIC_RENAMED));
        assert_eq!(
            folder_server_id(&data, DELETED_HERE),
            Some(PUBLIC_DELETED_HERE)
        );
        assert_eq!(folder_server_id(&data, DELETED_ON_BOTH), None);
        assert_eq!(folder_server_id(&data, OFFLINE), None);

        assert_eq!(
            by_label(&data, "Synced").unwrap().folder_ids,
            vec![local(WORK), local(RENAMED)]
        );
        assert_eq!(
            by_label(&data, "Edited here").unwrap().folder_ids,
            vec![local(WORK), local(RENAMED)]
        );
        assert_eq!(
            by_label(&data, "Only here").unwrap().folder_ids,
            vec![local(RENAMED)]
        );

        let pushes = plan_folder_push(&data);
        assert_eq!(pushes.len(), 4);
        assert!(pushes.contains(&FolderPush::Update {
            local_id: local(RENAMED),
            server_id: PUBLIC_RENAMED.to_string(),
        }));
        assert!(pushes.contains(&FolderPush::Delete {
            local_id: local(DELETED_HERE),
            server_id: PUBLIC_DELETED_HERE.to_string(),
        }));
        assert!(pushes.contains(&FolderPush::PurgeTombstone(local(DELETED_ON_BOTH))));
        assert!(pushes.contains(&FolderPush::Create(local(OFFLINE))));

        let folder_server_ids: HashMap<Uuid, String> = data
            .folders
            .iter()
            .filter(|f| !f.deleted)
            .filter_map(|f| f.server_id.clone().map(|sid| (f.id, sid)))
            .collect();
        let edited = by_label(&data, "Edited here").unwrap();
        assert!(edited.pending.folders);
        let plan = plan_credential_update(edited, &folder_server_ids);
        assert_eq!(
            plan.put.unwrap()["folder_ids"],
            json!([PUBLIC_WORK, PUBLIC_RENAMED])
        );
        assert!(!holds_integer_ids(&data));
    }

    #[test]
    fn a_vault_already_on_public_ids_is_left_alone() {
        let mut data = vault_from_0_1_32_with_folders();
        let pull = pull_after_the_upgrade();
        assert!(convert(&mut data, pull.legacy_id_map.as_ref()));
        merge_pull(&mut data, &pull, 2_000, LAST_SYNC);

        let reopened: VaultData =
            serde_json::from_str(&serde_json::to_string(&data).unwrap()).unwrap();
        assert_eq!(reopened, data);

        let before = data.clone();
        assert!(convert(&mut data, None));
        assert!(convert(&mut data, pull.legacy_id_map.as_ref()));
        assert_eq!(data, before);
    }

    #[test]
    fn the_wire_refuses_integer_folder_ids_and_a_map_without_folders() {
        for answer in [
            json!({"folders": [{"id": 3, "name": "Work"}]}),
            json!({"credentials": [{"id": PUBLIC_SYNCED, "label": "Synced", "secret_base32": "unused",
                                    "updated_at": 500, "folder_ids": [3]}]}),
            json!({"legacy_id_map": {"12": PUBLIC_SYNCED}}),
            json!({"legacy_id_map": {"codes": {"12": PUBLIC_SYNCED}}}),
        ] {
            assert!(
                serde_json::from_value::<SyncPullResponse>(answer.clone()).is_err(),
                "{answer}"
            );
        }
    }

    #[test]
    fn the_wire_still_refuses_an_integer_policy() {
        let numeric = json!({
            "client": "desktop",
            "org_id": 7,
            "policy_version": 3,
            "subject_user_id": 42,
            "expires_at": 200,
            "key_id": "k1"
        });

        assert!(serde_json::from_value::<PolicyPayload>(numeric).is_err());
    }
}
