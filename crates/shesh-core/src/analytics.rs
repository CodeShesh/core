use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, TryLockError};

use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::api::{join, normalize_server};
use crate::client::ClientKind;
use crate::error::{map_vault_err, CoreError};
use crate::http::{Http, HttpError, HttpHeader, HttpRequest};
use crate::vault::{reached_disk, SavedFile, VaultError};

pub(crate) const STATE_FILE: &str = "analytics.json";

const QUEUE_CAP: usize = 200;

const SEND_ROUTE: &str = "/api/send";

const SEND_FAILED_ERR: &str = "analytics_send_failed";

const REJECTED_ERR: &str = "analytics_rejected";

const SCREENS: [&str; 9] = [
    "firstrun", "connect", "create", "unlock", "main", "edit", "settings", "phones", "account",
];

const EVENTS: [(&str, &[&str]); 13] = [
    ("app_opened", &[]),
    ("app_locked", &[]),
    ("vault_created", &[]),
    ("account_linked", &[]),
    ("code_added", &[]),
    ("code_copied", &[]),
    ("codes_imported", &["count"]),
    ("qr_scanned", &[]),
    ("sync_completed", &["pulled", "pushed", "deleted"]),
    ("add_chooser_opened", &[]),
    ("tray_opened", &[]),
    ("autotype_used", &[]),
    ("hotkey_used", &[]),
];

fn allowed_fields(name: &str) -> Option<&'static [&'static str]> {
    EVENTS
        .iter()
        .find(|(event, _)| *event == name)
        .map(|(_, fields)| *fields)
}

fn page_url(screen: &str) -> String {
    if SCREENS.contains(&screen) {
        format!("/{screen}")
    } else {
        "/".to_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct QueuedEvent {
    id: String,
    name: String,
    data: BTreeMap<String, u64>,
    url: String,
}

fn checked(event: QueuedEvent) -> Option<QueuedEvent> {
    let fields = allowed_fields(&event.name)?;
    Some(QueuedEvent {
        data: event
            .data
            .into_iter()
            .filter(|(field, _)| fields.contains(&field.as_str()))
            .collect(),
        url: page_url(event.url.strip_prefix('/').unwrap_or_default()),
        ..event
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Stored {
    enabled: bool,
    #[serde(default)]
    umami_url: String,
    #[serde(default)]
    umami_website_id: String,
    #[serde(default)]
    queue: VecDeque<QueuedEvent>,
}

impl Default for Stored {
    fn default() -> Self {
        Stored {
            enabled: true,
            umami_url: String::new(),
            umami_website_id: String::new(),
            queue: VecDeque::new(),
        }
    }
}

impl Stored {
    fn sends(&self) -> bool {
        self.enabled && !self.umami_url.is_empty() && !self.umami_website_id.is_empty()
    }
}

struct Inner {
    stored: Stored,
    file_unreadable: bool,
}

pub(crate) struct Sender<'a> {
    pub(crate) client: ClientKind,
    pub(crate) app_version: &'a str,
    pub(crate) os_version: &'a str,
    pub(crate) install_id: String,
}

pub(crate) struct Analytics {
    path: PathBuf,
    inner: Mutex<Option<Inner>>,
    sender: Mutex<()>,
}

fn load(path: &Path) -> Inner {
    let read = match std::fs::read(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(Stored::default()),
        Err(_) => None,
        Ok(raw) => serde_json::from_slice::<Stored>(&raw).ok(),
    };
    match read {
        Some(stored) => Inner {
            stored: Stored {
                queue: stored.queue.into_iter().filter_map(checked).collect(),
                ..stored
            },
            file_unreadable: false,
        },
        None => Inner {
            stored: Stored {
                enabled: false,
                ..Stored::default()
            },
            file_unreadable: true,
        },
    }
}

fn persist(path: &Path, stored: &Stored) -> Result<(), VaultError> {
    let bytes = serde_json::to_vec_pretty(stored).map_err(|_| VaultError::Serialization)?;
    crate::vault::write_copy(SavedFile::Analytics, path, &bytes)
}

fn event_request(
    sender: &Sender<'_>,
    base: &str,
    website: &str,
    event: &QueuedEvent,
) -> HttpRequest {
    let mut data: serde_json::Map<String, serde_json::Value> = event
        .data
        .iter()
        .map(|(field, value)| (field.clone(), json!(value)))
        .collect();
    data.insert("install_id".to_string(), json!(sender.install_id));
    let mut payload = json!({
        "website": website,
        "name": event.name,
        "data": data,
        "hostname": sender.client.analytics_hostname(),
        "url": event.url,
    });
    if let Some(device) = sender.client.analytics_device() {
        payload["device"] = json!(device);
    }
    let body = json!({ "type": "event", "payload": payload });
    HttpRequest {
        method: "POST".to_string(),
        url: join(&normalize_server(Some(base.to_string())), SEND_ROUTE),
        headers: vec![
            HttpHeader::new(
                "User-Agent",
                sender
                    .client
                    .analytics_user_agent(sender.os_version, sender.app_version),
            ),
            HttpHeader::new("Content-Type", "application/json"),
        ],
        body: Some(body.to_string().into_bytes()),
    }
}

fn rejected_as_a_bot(body: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(body)
        .is_ok_and(|answer| answer == json!({ "beep": "boop" }))
}

impl Analytics {
    pub(crate) fn new(data_dir: &Path) -> Analytics {
        Analytics {
            path: data_dir.join(STATE_FILE),
            inner: Mutex::new(None),
            sender: Mutex::new(()),
        }
    }

    fn save(&self, inner: &mut Inner, next: Stored) -> Result<(), CoreError> {
        let saved = persist(&self.path, &next);
        if reached_disk(&saved) {
            inner.stored = next;
            inner.file_unreadable = false;
        }
        saved.map_err(map_vault_err)
    }

    fn with<T>(&self, change: impl FnOnce(&mut Inner) -> T) -> Result<T, CoreError> {
        let mut guard = self.inner.lock().map_err(|_| "lock_error")?;
        let inner = guard.get_or_insert_with(|| load(&self.path));
        Ok(change(inner))
    }

    pub(crate) fn enabled(&self) -> Result<bool, CoreError> {
        self.with(|inner| inner.stored.enabled)
    }

    pub(crate) fn set_enabled(&self, enabled: bool) -> Result<(), CoreError> {
        self.with(|inner| {
            if !enabled {
                inner.stored.enabled = false;
                inner.stored.queue.clear();
            }
            let next = Stored {
                enabled,
                ..inner.stored.clone()
            };
            self.save(inner, next)
        })?
    }

    pub(crate) fn set_config(&self, umami_url: &str, website_id: &str) -> Result<(), CoreError> {
        self.with(|inner| {
            let next = Stored {
                umami_url: umami_url.trim().to_string(),
                umami_website_id: website_id.trim().to_string(),
                ..inner.stored.clone()
            };
            inner.stored = next.clone();
            if inner.file_unreadable {
                return Ok(());
            }
            self.save(inner, next)
        })?
    }

    pub(crate) fn track(
        &self,
        name: String,
        data: HashMap<String, u64>,
        screen: &str,
    ) -> Result<(), CoreError> {
        let Some(event) = checked(QueuedEvent {
            id: Uuid::new_v4().to_string(),
            name,
            data: data.into_iter().collect(),
            url: format!("/{screen}"),
        }) else {
            return Ok(());
        };
        self.with(|inner| {
            if !inner.stored.sends() {
                return Ok(());
            }
            let mut next = inner.stored.clone();
            next.queue.push_back(event);
            while next.queue.len() > QUEUE_CAP {
                next.queue.pop_front();
            }
            self.save(inner, next)
        })?
    }

    pub(crate) fn flush(&self, http: &dyn Http, sender: &Sender<'_>) -> Result<(), CoreError> {
        let _sending = match self.sender.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => return Ok(()),
        };
        let mut rejected = false;
        loop {
            let next = self.with(|inner| {
                let stored = &inner.stored;
                if !stored.sends() {
                    return None;
                }
                let event = stored.queue.front()?;
                let request =
                    event_request(sender, &stored.umami_url, &stored.umami_website_id, event);
                Some((event.id.clone(), request))
            })?;
            let Some((sent_id, request)) = next else {
                return if rejected {
                    Err(REJECTED_ERR.into())
                } else {
                    Ok(())
                };
            };
            match http.send(request) {
                Err(HttpError::Cancelled) => return Err("cancelled".into()),
                Err(HttpError::Unreachable) => return Err(SEND_FAILED_ERR.into()),
                Ok(response) if !(200..300).contains(&response.status) => {
                    return Err(SEND_FAILED_ERR.into())
                }
                Ok(response) if rejected_as_a_bot(&response.body) => rejected = true,
                Ok(_) => {}
            }
            self.with(|inner| {
                let before = inner.stored.queue.len();
                inner.stored.queue.retain(|event| event.id != sent_id);
                if inner.stored.queue.len() == before {
                    return Ok(());
                }
                let next = inner.stored.clone();
                self.save(inner, next)
            })??;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use serde_json::Value;

    use super::*;
    use crate::core::Core;
    use crate::host::{DeviceInfo, HostConfig};
    use crate::http::fake::{plain, FakeHttp};
    use crate::http::HttpResponse;
    use crate::vault::{save_faults, SaveStep};

    const UMAMI: &str = "https://stats.example.test";

    fn host_in(dir: &Path, client: ClientKind) -> HostConfig {
        host_with(dir, client, "3.4.5", "Test OS 1")
    }

    fn host_with(
        dir: &Path,
        client: ClientKind,
        app_version: &str,
        os_version: &str,
    ) -> HostConfig {
        HostConfig {
            client,
            data_dir: dir.to_path_buf(),
            app_version: app_version.to_string(),
            device: DeviceInfo {
                hostname: "host.example.test".to_string(),
                os_version: os_version.to_string(),
                arch: "x86_64".to_string(),
            },
        }
    }

    struct Setup {
        dir: tempfile::TempDir,
        core: Arc<Core>,
        website: String,
    }

    impl Setup {
        fn stored(&self) -> Value {
            serde_json::from_slice(&std::fs::read(self.dir.path().join(STATE_FILE)).unwrap())
                .unwrap()
        }

        fn reopened(&self) -> Core {
            Core::new(host_in(self.dir.path(), ClientKind::Desktop))
        }
    }

    fn config_answer(url: &str, website: &str) -> FakeHttp {
        let body = json!({ "umami_url": url, "umami_website_id": website }).to_string();
        FakeHttp::answering(move |_| Ok(plain(200, &body)))
    }

    fn unconfigured(client: ClientKind) -> Setup {
        unconfigured_on(|dir| host_in(dir, client))
    }

    fn unconfigured_on(host: impl FnOnce(&Path) -> HostConfig) -> Setup {
        let dir = tempfile::tempdir().unwrap();
        let core = Arc::new(Core::new(host(dir.path())));
        Setup {
            dir,
            core,
            website: Uuid::new_v4().to_string(),
        }
    }

    fn configured(client: ClientKind) -> Setup {
        configured_on(|dir| host_in(dir, client))
    }

    fn configured_on(host: impl FnOnce(&Path) -> HostConfig) -> Setup {
        let setup = unconfigured_on(host);
        setup
            .core
            .fetch_config(&config_answer(&format!("{UMAMI}/"), &setup.website))
            .unwrap();
        setup
    }

    fn ok() -> Result<HttpResponse, HttpError> {
        Ok(plain(200, "{}"))
    }

    fn recorder() -> FakeHttp {
        FakeHttp::answering(|_| ok())
    }

    fn track_on(core: &Core, name: &str, data: &[(&str, u64)], screen: &str) {
        let data = data.iter().map(|(f, v)| (f.to_string(), *v)).collect();
        core.analytics_track(name.to_string(), data, screen.to_string())
            .unwrap();
    }

    fn track(core: &Core, name: &str, data: &[(&str, u64)]) {
        track_on(core, name, data, "main");
    }

    fn track_sync(core: &Core, pulled: u64) {
        track(core, "sync_completed", &[("pulled", pulled)]);
    }

    fn bodies(http: &FakeHttp) -> Vec<Value> {
        http.sent()
            .iter()
            .map(|r| serde_json::from_slice(r.body.as_deref().unwrap()).unwrap())
            .collect()
    }

    fn pulled(http: &FakeHttp) -> Vec<u64> {
        bodies(http)
            .iter()
            .map(|b| b["payload"]["data"]["pulled"].as_u64().unwrap())
            .collect()
    }

    fn pulled_on_disk(s: &Setup) -> Vec<u64> {
        s.stored()["queue"]
            .as_array()
            .unwrap()
            .iter()
            .map(|event| event["data"]["pulled"].as_u64().unwrap())
            .collect()
    }

    fn pulled_in(request: &HttpRequest) -> u64 {
        let body: Value = serde_json::from_slice(request.body.as_deref().unwrap()).unwrap();
        body["payload"]["data"]["pulled"].as_u64().unwrap()
    }

    const BEEP_BOOP: &str = r#"{"beep":"boop"}"#;

    fn keys(value: &Value) -> BTreeSet<String> {
        value.as_object().unwrap().keys().cloned().collect()
    }

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    fn after_first_send(
        then: impl Fn() + Send + Sync + 'static,
    ) -> impl Fn(&HttpRequest) -> Result<HttpResponse, HttpError> + Send + Sync + 'static {
        let first = AtomicBool::new(true);
        move |_| {
            if first.swap(false, Ordering::SeqCst) {
                then();
            }
            ok()
        }
    }

    #[test]
    fn each_event_keeps_only_its_allowed_fields() {
        let s = configured(ClientKind::Desktop);
        let offered = [
            ("pulled", 1),
            ("pushed", 2),
            ("deleted", 3),
            ("count", 4),
            ("install_id", 5),
            ("label", 6),
        ];
        for (name, _) in EVENTS {
            track(&s.core, name, &offered);
        }
        let http = recorder();
        s.core.analytics_flush(&http).unwrap();

        let install_id = json!(s.core.install_state().unwrap().install_id);
        let sent = bodies(&http);
        assert_eq!(sent.len(), EVENTS.len());
        for (body, (name, fields)) in sent.iter().zip(EVENTS) {
            let payload = &body["payload"];
            assert_eq!(payload["name"], name);
            let mut expected = serde_json::Map::new();
            for (field, value) in offered {
                if fields.contains(&field) {
                    expected.insert(field.to_string(), json!(value));
                }
            }
            expected.insert("install_id".to_string(), install_id.clone());
            assert_eq!(payload["data"], Value::Object(expected), "{name}");
        }
    }

    #[test]
    fn an_unknown_event_is_dropped() {
        let s = configured(ClientKind::Desktop);
        track(&s.core, "secret_revealed", &[]);
        track(&s.core, "App_Opened", &[]);
        let http = recorder();
        s.core.analytics_flush(&http).unwrap();
        assert!(http.sent().is_empty());
    }

    #[test]
    fn the_queue_keeps_the_newest_200_events() {
        let s = configured(ClientKind::Desktop);
        for n in 0..205 {
            track_sync(&s.core, n);
        }
        assert_eq!(s.stored()["queue"].as_array().unwrap().len(), 200);

        let http = recorder();
        s.core.analytics_flush(&http).unwrap();
        assert_eq!(pulled(&http), (5..205).collect::<Vec<_>>());
    }

    #[test]
    fn an_event_tracked_during_a_send_is_not_lost() {
        let s = configured(ClientKind::Desktop);
        track_sync(&s.core, 0);
        let core = Arc::clone(&s.core);
        let http = FakeHttp::answering(after_first_send(move || track_sync(&core, 1)));

        s.core.analytics_flush(&http).unwrap();

        assert_eq!(pulled(&http), vec![0, 1]);
        assert!(s.stored()["queue"].as_array().unwrap().is_empty());
    }

    #[test]
    fn a_finished_send_removes_only_the_event_it_sent() {
        let s = configured(ClientKind::Desktop);
        track_sync(&s.core, 0);
        let core = Arc::clone(&s.core);
        let http = FakeHttp::answering(after_first_send(move || {
            for n in 1..=200 {
                track_sync(&core, n);
            }
        }));

        s.core.analytics_flush(&http).unwrap();

        assert_eq!(pulled(&http), (0..=200).collect::<Vec<_>>());
    }

    #[test]
    fn only_one_sender_drains_the_queue() {
        let s = configured(ClientKind::Desktop);
        track_sync(&s.core, 0);
        track_sync(&s.core, 1);
        let core = Arc::clone(&s.core);
        let second = Arc::new(recorder());
        let third = Arc::new(recorder());
        let (second_sender, third_sender) = (Arc::clone(&second), Arc::clone(&third));
        let http = FakeHttp::answering(after_first_send(move || {
            core.analytics_flush(second_sender.as_ref()).unwrap();
            core.analytics_flush(third_sender.as_ref()).unwrap();
        }));

        s.core.analytics_flush(&http).unwrap();

        assert!(second.sent().is_empty());
        assert!(third.sent().is_empty());
        assert_eq!(pulled(&http), vec![0, 1]);
    }

    #[test]
    fn a_new_sender_may_start_after_the_last_one_finished() {
        let s = configured(ClientKind::Desktop);
        track_sync(&s.core, 0);
        let down = FakeHttp::answering(|_| Err(HttpError::Unreachable));
        assert_eq!(
            s.core.analytics_flush(&down).unwrap_err().code(),
            "analytics_send_failed"
        );

        let http = recorder();
        s.core.analytics_flush(&http).unwrap();
        assert_eq!(pulled(&http), vec![0]);
    }

    #[test]
    fn a_failed_send_keeps_the_event_and_stops_the_flush() {
        for (answer, expected) in [
            (Err(HttpError::Cancelled), "cancelled"),
            (Err(HttpError::Unreachable), "analytics_send_failed"),
            (Ok(plain(503, "{}")), "analytics_send_failed"),
        ] {
            let s = configured(ClientKind::Desktop);
            track_sync(&s.core, 0);
            track_sync(&s.core, 1);
            let failing = FakeHttp::answering(move |_| answer.clone());
            assert_eq!(
                s.core.analytics_flush(&failing).unwrap_err().code(),
                expected
            );
            assert_eq!(failing.sent().len(), 1);

            let http = recorder();
            s.core.analytics_flush(&http).unwrap();
            assert_eq!(pulled(&http), vec![0, 1]);
        }
    }

    #[test]
    fn analytics_is_on_by_default_only_when_there_is_no_file() {
        let s = unconfigured(ClientKind::Desktop);
        assert!(s.core.analytics_enabled().unwrap());

        let path = s.dir.path().join(STATE_FILE);
        let saved = json!({ "umami_url": UMAMI, "umami_website_id": s.website, "queue": [] })
            .to_string()
            .into_bytes();
        std::fs::write(&path, &saved).unwrap();
        let reopened = s.reopened();
        reopened
            .fetch_config(&config_answer(UMAMI, &s.website))
            .unwrap();
        track(&reopened, "app_opened", &[]);
        let http = recorder();
        reopened.analytics_flush(&http).unwrap();

        assert!(!reopened.analytics_enabled().unwrap());
        assert!(http.sent().is_empty());
        assert_eq!(std::fs::read(&path).unwrap(), saved);
    }

    #[test]
    fn turning_analytics_off_drops_the_queue_and_is_kept() {
        let s = configured(ClientKind::Desktop);
        track_sync(&s.core, 0);

        s.core.analytics_set_enabled(false).unwrap();
        track_sync(&s.core, 1);

        assert!(!s.core.analytics_enabled().unwrap());
        assert_eq!(s.stored()["enabled"], false);
        assert!(s.stored()["queue"].as_array().unwrap().is_empty());
        assert!(!s.reopened().analytics_enabled().unwrap());
        let http = recorder();
        s.core.analytics_flush(&http).unwrap();
        assert!(http.sent().is_empty());

        s.core.analytics_set_enabled(true).unwrap();
        track_sync(&s.core, 2);
        s.core.analytics_flush(&http).unwrap();
        assert_eq!(pulled(&http), vec![2]);
    }

    #[test]
    fn turning_analytics_off_stops_sending_even_when_the_file_write_fails() {
        let s = configured(ClientKind::Desktop);
        track_sync(&s.core, 0);

        save_faults::fail_once_at(SavedFile::Analytics, SaveStep::Write);
        assert_eq!(
            s.core.analytics_set_enabled(false).unwrap_err().code(),
            "io_error"
        );

        assert!(!s.core.analytics_enabled().unwrap());
        track_sync(&s.core, 1);
        let http = recorder();
        s.core.analytics_flush(&http).unwrap();
        assert!(http.sent().is_empty());
    }

    #[test]
    fn a_send_that_finishes_after_the_opt_out_restores_nothing() {
        let s = configured(ClientKind::Desktop);
        track_sync(&s.core, 0);
        track_sync(&s.core, 1);
        let core = Arc::clone(&s.core);
        let http = FakeHttp::answering(after_first_send(move || {
            core.analytics_set_enabled(false).unwrap();
        }));

        s.core.analytics_flush(&http).unwrap();

        assert_eq!(pulled(&http), vec![0]);
        assert!(!s.core.analytics_enabled().unwrap());
        assert_eq!(s.stored()["enabled"], false);
        assert!(s.stored()["queue"].as_array().unwrap().is_empty());
        let reopened = s.reopened();
        assert!(!reopened.analytics_enabled().unwrap());
    }

    #[test]
    fn the_state_file_holds_only_the_flag_the_config_and_the_queue() {
        let s = configured(ClientKind::Desktop);
        s.core.vault_create(Uuid::new_v4().to_string()).unwrap();
        track(&s.core, "codes_imported", &[("count", 3), ("label", 1)]);
        track(&s.core, "code_copied", &[]);

        let stored = s.stored();
        assert_eq!(
            keys(&stored),
            set(&["enabled", "umami_url", "umami_website_id", "queue"])
        );
        assert_eq!(stored["enabled"], true);
        assert_eq!(stored["umami_url"], format!("{UMAMI}/"));
        assert_eq!(stored["umami_website_id"], s.website.as_str());
        let queue = stored["queue"].as_array().unwrap();
        assert_eq!(queue.len(), 2);
        for event in queue {
            assert_eq!(keys(event), set(&["id", "name", "data", "url"]));
            Uuid::parse_str(event["id"].as_str().unwrap()).unwrap();
            assert_eq!(event["url"], "/main");
        }
        assert_eq!(queue[0]["name"], "codes_imported");
        assert_eq!(queue[0]["data"], json!({ "count": 3 }));
        assert_eq!(queue[1]["data"], json!({}));
        assert_ne!(queue[0]["id"], queue[1]["id"]);
    }

    #[test]
    fn the_payload_and_user_agent_are_the_clients() {
        for (client, hostname, agent, device) in [
            (
                ClientKind::Desktop,
                "desktop",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) CodeSheshDesktop/3.4.5",
                None,
            ),
            (
                ClientKind::Android,
                "android",
                "Mozilla/5.0 (Linux; Android 1) CodeSheshAndroid/3.4.5",
                Some("mobile"),
            ),
        ] {
            let s = configured(client);
            track_on(
                &s.core,
                "sync_completed",
                &[("pulled", 1), ("pushed", 2), ("deleted", 3)],
                "settings",
            );
            let http = recorder();
            s.core.analytics_flush(&http).unwrap();

            let sent = http.sent();
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0].method, "POST");
            assert_eq!(sent[0].url, format!("{UMAMI}/api/send"));
            assert_eq!(
                sent[0].headers,
                vec![
                    HttpHeader::new("User-Agent", agent),
                    HttpHeader::new("Content-Type", "application/json"),
                ]
            );
            let mut payload = json!({
                "website": s.website,
                "name": "sync_completed",
                "data": {
                    "pulled": 1,
                    "pushed": 2,
                    "deleted": 3,
                    "install_id": s.core.install_state().unwrap().install_id,
                },
                "hostname": hostname,
                "url": "/settings",
            });
            if let Some(device) = device {
                payload["device"] = json!(device);
            }
            assert_eq!(
                bodies(&http)[0],
                json!({ "type": "event", "payload": payload }),
                "{client:?}"
            );
        }
    }

    #[test]
    fn only_the_android_payload_names_a_mobile_device() {
        for (client, device) in [
            (ClientKind::Desktop, Value::Null),
            (ClientKind::Android, json!("mobile")),
        ] {
            let s = configured(client);
            track(&s.core, "app_opened", &[]);
            let http = recorder();
            s.core.analytics_flush(&http).unwrap();

            let payload = &bodies(&http)[0]["payload"];
            assert_eq!(payload["device"], device, "{client:?}");
            assert_eq!(
                payload.as_object().unwrap().contains_key("device"),
                !device.is_null(),
                "{client:?}"
            );
        }
    }

    #[test]
    fn the_server_api_requests_still_carry_no_user_agent_from_the_core() {
        for (client, product) in [
            (ClientKind::Desktop, "CodeSheshDesktop/3.4.5"),
            (ClientKind::Android, "CodeSheshAndroid/3.4.5"),
        ] {
            let s = unconfigured(client);
            let config = config_answer(UMAMI, &s.website);
            s.core.fetch_config(&config).unwrap();
            track(&s.core, "app_opened", &[]);
            let http = recorder();
            s.core.analytics_flush(&http).unwrap();

            assert_eq!(config.sent()[0].header("User-Agent"), None, "{client:?}");
            assert_eq!(client.user_agent("3.4.5"), product);
            let umami_agent = http.sent()[0].header("User-Agent").unwrap().to_string();
            assert!(umami_agent.starts_with("Mozilla/5.0 ("), "{umami_agent}");
            assert!(
                umami_agent.ends_with(&format!(") {product}")),
                "{umami_agent}"
            );
        }
    }

    const UMAMI_USER_AGENTS: &str =
        include_str!("../../../tests-js/fixtures/umami-user-agents.json");

    #[test]
    fn the_umami_user_agents_are_the_ones_tests_js_checks_against_isbot() {
        let cases = [
            (ClientKind::Desktop, "desktop", "1.0.0", ""),
            (ClientKind::Android, "android", "0.1.0", "15"),
            (ClientKind::Android, "android", "0.1.0", "Android 15"),
            (ClientKind::Android, "android", "0.1.0", "14.0.1"),
            (ClientKind::Android, "android", "0.2.0-preview.3", "15"),
            (ClientKind::Android, "android", "0.1.0", ""),
        ];
        let produced: Vec<Value> = cases
            .iter()
            .map(|(client, name, app_version, os_version)| {
                let s = configured_on(|dir| host_with(dir, *client, app_version, os_version));
                track(&s.core, "app_opened", &[]);
                let http = recorder();
                s.core.analytics_flush(&http).unwrap();
                json!({
                    "client": name,
                    "app_version": app_version,
                    "os_version": os_version,
                    "user_agent": http.sent()[0].header("User-Agent").unwrap(),
                })
            })
            .collect();

        let pinned: Value = serde_json::from_str(UMAMI_USER_AGENTS).unwrap();
        assert_eq!(pinned, Value::Array(produced));
    }

    #[test]
    fn an_event_rejected_as_a_bot_is_dropped_and_the_others_are_sent() {
        let s = configured(ClientKind::Android);
        for n in 0..3 {
            track_sync(&s.core, n);
        }
        let http = FakeHttp::answering(|request| match pulled_in(request) {
            1 => Ok(plain(200, BEEP_BOOP)),
            _ => ok(),
        });

        assert_eq!(
            s.core.analytics_flush(&http).unwrap_err().code(),
            "analytics_rejected"
        );

        assert_eq!(pulled(&http), vec![0, 1, 2]);
        assert!(pulled_on_disk(&s).is_empty());
        let again = recorder();
        s.core.analytics_flush(&again).unwrap();
        assert!(again.sent().is_empty());
    }

    #[test]
    fn a_rejected_event_is_not_retried_when_a_later_send_fails() {
        let s = configured(ClientKind::Android);
        for n in 0..4 {
            track_sync(&s.core, n);
        }
        let http = FakeHttp::answering(|request| match pulled_in(request) {
            0 => Ok(plain(200, BEEP_BOOP)),
            1 => ok(),
            _ => Err(HttpError::Unreachable),
        });

        assert_eq!(
            s.core.analytics_flush(&http).unwrap_err().code(),
            "analytics_send_failed"
        );

        assert_eq!(pulled(&http), vec![0, 1, 2]);
        assert_eq!(pulled_on_disk(&s), vec![2, 3]);
        let again = recorder();
        s.core.analytics_flush(&again).unwrap();
        assert_eq!(pulled(&again), vec![2, 3]);
    }

    #[test]
    fn only_a_beep_boop_answer_is_a_rejection() {
        for (status, body, expected) in [
            (200, BEEP_BOOP, Err("analytics_rejected")),
            (202, " { \"beep\" : \"boop\" }\n", Err("analytics_rejected")),
            (503, BEEP_BOOP, Err("analytics_send_failed")),
            (200, "{}", Ok(())),
            (200, "", Ok(())),
            (200, "beep boop", Ok(())),
            (200, r#"{"beep":"boop","cache":"x"}"#, Ok(())),
            (200, r#"{"beep":"bop"}"#, Ok(())),
            (200, r#"["beep","boop"]"#, Ok(())),
            (201, r#""beep:boop""#, Ok(())),
        ] {
            let s = configured(ClientKind::Desktop);
            track_sync(&s.core, 0);
            let http = FakeHttp::answering(move |_| Ok(plain(status, body)));

            let outcome = s
                .core
                .analytics_flush(&http)
                .map_err(|e| e.code().to_string());

            assert_eq!(outcome, expected.map_err(str::to_string), "{status} {body}");
            assert_eq!(http.sent().len(), 1, "{status} {body}");
            let kept = expected == Err("analytics_send_failed");
            assert_eq!(
                pulled_on_disk(&s),
                if kept { vec![0] } else { vec![] },
                "{status} {body}"
            );
        }
    }

    #[test]
    fn a_screen_that_is_not_a_screen_name_is_sent_as_the_root() {
        let s = configured(ClientKind::Desktop);
        let others = [
            "",
            "work-account",
            "github",
            "Main",
            "main page",
            "main/edit",
            "main?x=1",
        ];
        for screen in others.iter().chain(SCREENS.iter()) {
            track_on(&s.core, "app_opened", &[], screen);
        }
        let http = recorder();
        s.core.analytics_flush(&http).unwrap();

        let urls: Vec<String> = bodies(&http)
            .iter()
            .map(|b| b["payload"]["url"].as_str().unwrap().to_string())
            .collect();
        let expected: Vec<String> = others
            .iter()
            .map(|_| "/".to_string())
            .chain(SCREENS.iter().map(|screen| format!("/{screen}")))
            .collect();
        assert_eq!(urls, expected);
        assert_eq!(
            SCREENS,
            [
                "firstrun", "connect", "create", "unlock", "main", "edit", "settings", "phones",
                "account"
            ]
        );
    }

    #[test]
    fn the_umami_address_and_website_come_from_the_config_route() {
        let s = unconfigured(ClientKind::Android);
        track(&s.core, "app_opened", &[]);
        let http = recorder();
        s.core.analytics_flush(&http).unwrap();
        assert!(http.sent().is_empty());

        let config = config_answer(&format!(" {UMAMI}/ "), &format!(" {} ", s.website));
        s.core.fetch_config(&config).unwrap();
        assert!(config.sent()[0].url.ends_with("/api/v1/android/config"));
        track(&s.core, "app_opened", &[]);
        s.core.analytics_flush(&http).unwrap();
        let sent = http.sent();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].url, format!("{UMAMI}/api/send"));
        assert_eq!(bodies(&http)[0]["payload"]["website"], s.website.as_str());

        let reopened = s.reopened();
        track(&reopened, "app_opened", &[]);
        reopened.analytics_flush(&http).unwrap();
        assert_eq!(http.sent().len(), 2);
    }

    #[test]
    fn an_empty_config_stops_sending() {
        let s = configured(ClientKind::Desktop);
        track_sync(&s.core, 0);
        s.core.fetch_config(&config_answer("", "")).unwrap();
        track_sync(&s.core, 1);

        let http = recorder();
        s.core.analytics_flush(&http).unwrap();
        assert!(http.sent().is_empty());
        assert_eq!(s.stored()["umami_url"], "");
    }

    #[test]
    fn the_install_id_is_the_cores_install_state() {
        let s = configured(ClientKind::Desktop);
        track(&s.core, "app_opened", &[]);
        let http = recorder();
        s.core.analytics_flush(&http).unwrap();
        let before_vault = bodies(&http)[0]["payload"]["data"]["install_id"].clone();

        s.core.vault_create(Uuid::new_v4().to_string()).unwrap();
        let header = crate::vault::read_install_header(&s.dir.path().join("shesh.vault"))
            .unwrap()
            .unwrap();
        assert_eq!(before_vault, header.install_id.as_str());

        let reopened = s.reopened();
        track(&reopened, "app_opened", &[]);
        reopened.analytics_flush(&http).unwrap();
        assert_eq!(
            bodies(&http)[1]["payload"]["data"]["install_id"],
            header.install_id.as_str()
        );
    }

    #[test]
    fn turning_analytics_on_waits_for_the_file_write() {
        let s = configured(ClientKind::Desktop);
        s.core.analytics_set_enabled(false).unwrap();

        save_faults::fail_once_at(SavedFile::Analytics, SaveStep::Write);
        assert_eq!(
            s.core.analytics_set_enabled(true).unwrap_err().code(),
            "io_error"
        );

        assert!(!s.core.analytics_enabled().unwrap());
        assert_eq!(s.stored()["enabled"], false);
        track_sync(&s.core, 0);
        let http = recorder();
        s.core.analytics_flush(&http).unwrap();
        assert!(http.sent().is_empty());
    }

    #[test]
    fn a_config_that_failed_to_save_is_saved_by_the_next_fetch() {
        let s = unconfigured(ClientKind::Desktop);
        let answer = config_answer(UMAMI, &s.website);

        save_faults::fail_once_at(SavedFile::Analytics, SaveStep::Write);
        s.core.fetch_config(&answer).unwrap();
        assert!(!s.dir.path().join(STATE_FILE).exists());

        s.core.fetch_config(&answer).unwrap();
        assert_eq!(s.stored()["umami_url"], UMAMI);
        assert_eq!(s.stored()["umami_website_id"], s.website.as_str());
        let reopened = s.reopened();
        track(&reopened, "app_opened", &[]);
        let http = recorder();
        reopened.analytics_flush(&http).unwrap();
        assert_eq!(http.sent()[0].url, format!("{UMAMI}/api/send"));
    }

    #[test]
    fn a_withdrawn_config_stops_sending_even_when_its_save_fails() {
        let s = configured(ClientKind::Desktop);

        save_faults::fail_once_at(SavedFile::Analytics, SaveStep::Write);
        s.core.fetch_config(&config_answer("", "")).unwrap();
        track(&s.core, "app_opened", &[]);
        let http = recorder();
        s.core.analytics_flush(&http).unwrap();

        assert!(http.sent().is_empty());
    }

    fn opted_out_file(website: &str) -> Vec<u8> {
        let mut saved = json!({
            "enabled": false,
            "umami_url": UMAMI,
            "umami_website_id": website,
            "queue": [],
        })
        .to_string()
        .into_bytes();
        saved.truncate(saved.len() - 1);
        saved
    }

    fn assert_nothing_is_sent_or_saved(s: &Setup) {
        s.core
            .fetch_config(&config_answer(UMAMI, &s.website))
            .unwrap();
        track(&s.core, "app_opened", &[]);
        let http = recorder();
        s.core.analytics_flush(&http).unwrap();

        assert!(!s.core.analytics_enabled().unwrap());
        assert!(http.sent().is_empty());
    }

    #[test]
    fn a_corrupt_state_file_turns_sending_off_until_the_user_chooses() {
        let s = unconfigured(ClientKind::Desktop);
        let path = s.dir.path().join(STATE_FILE);
        let saved = opted_out_file(&s.website);
        std::fs::write(&path, &saved).unwrap();

        assert_nothing_is_sent_or_saved(&s);
        assert_eq!(std::fs::read(&path).unwrap(), saved);

        s.core.analytics_set_enabled(true).unwrap();
        assert_eq!(s.stored()["enabled"], true);
        assert_eq!(s.stored()["umami_url"], UMAMI);
        track(&s.core, "app_opened", &[]);
        let http = recorder();
        s.core.analytics_flush(&http).unwrap();
        assert_eq!(http.sent().len(), 1);
    }

    #[test]
    fn an_unreadable_state_file_turns_sending_off_and_is_left_alone() {
        let s = unconfigured(ClientKind::Desktop);
        let path = s.dir.path().join(STATE_FILE);
        std::fs::create_dir(&path).unwrap();

        assert_nothing_is_sent_or_saved(&s);
        assert!(path.is_dir());
        assert!(!s.dir.path().join(format!("{STATE_FILE}.tmp")).exists());
    }

    const SAVE_STEPS: [SaveStep; 4] = [
        SaveStep::Write,
        SaveStep::SyncFile,
        SaveStep::Rename,
        SaveStep::SyncDir,
    ];

    fn renamed(step: SaveStep) -> bool {
        step == SaveStep::SyncDir
    }

    fn queued_on_disk(s: &Setup) -> usize {
        s.stored()["queue"].as_array().unwrap().len()
    }

    #[test]
    fn turning_analytics_on_is_applied_once_the_file_was_replaced() {
        for step in SAVE_STEPS {
            let s = configured(ClientKind::Desktop);
            s.core.analytics_set_enabled(false).unwrap();

            save_faults::fail_once_at(SavedFile::Analytics, step);
            assert_eq!(
                s.core.analytics_set_enabled(true).unwrap_err().code(),
                "io_error"
            );

            assert_eq!(
                s.core.analytics_enabled().unwrap(),
                renamed(step),
                "{step:?}"
            );
            assert_eq!(s.stored()["enabled"], renamed(step), "{step:?}");
        }
    }

    #[test]
    fn turning_analytics_off_is_applied_whatever_the_file_write_did() {
        for step in SAVE_STEPS {
            let s = configured(ClientKind::Desktop);
            track_sync(&s.core, 0);

            save_faults::fail_once_at(SavedFile::Analytics, step);
            assert_eq!(
                s.core.analytics_set_enabled(false).unwrap_err().code(),
                "io_error"
            );

            assert!(!s.core.analytics_enabled().unwrap(), "{step:?}");
            assert_eq!(s.stored()["enabled"], !renamed(step), "{step:?}");
            assert_eq!(queued_on_disk(&s), usize::from(!renamed(step)), "{step:?}");
        }
    }

    #[test]
    fn a_tracked_event_is_queued_once_the_file_was_replaced() {
        for step in SAVE_STEPS {
            let s = configured(ClientKind::Desktop);

            save_faults::fail_once_at(SavedFile::Analytics, step);
            let tracked = s.core.analytics_track(
                "app_opened".to_string(),
                HashMap::new(),
                "main".to_string(),
            );
            assert_eq!(tracked.unwrap_err().code(), "io_error");

            assert_eq!(queued_on_disk(&s), usize::from(renamed(step)), "{step:?}");
            let http = recorder();
            s.core.analytics_flush(&http).unwrap();
            assert_eq!(http.sent().len(), usize::from(renamed(step)), "{step:?}");
        }
    }

    #[test]
    fn queued_events_loaded_from_the_file_pass_the_same_checks() {
        let s = unconfigured(ClientKind::Desktop);
        let id = || Uuid::new_v4().to_string();
        let saved = json!({
            "enabled": true,
            "umami_url": UMAMI,
            "umami_website_id": s.website,
            "queue": [
                { "id": id(), "name": "secret_revealed", "data": {}, "url": "/main" },
                {
                    "id": id(),
                    "name": "codes_imported",
                    "data": { "count": 2, "label": 5 },
                    "url": "/work-account",
                },
                { "id": id(), "name": "sync_completed", "data": { "pulled": 1 }, "url": "/settings" },
            ],
        });
        std::fs::write(s.dir.path().join(STATE_FILE), saved.to_string()).unwrap();

        let http = recorder();
        s.core.analytics_flush(&http).unwrap();

        let install_id = s.core.install_state().unwrap().install_id;
        let sent: Vec<Value> = bodies(&http)
            .iter()
            .map(|b| {
                let p = &b["payload"];
                json!([p["name"], p["data"], p["url"]])
            })
            .collect();
        assert_eq!(
            sent,
            vec![
                json!(["codes_imported", { "count": 2, "install_id": install_id }, "/"]),
                json!(["sync_completed", { "pulled": 1, "install_id": install_id }, "/settings"]),
            ]
        );
    }

    #[test]
    fn a_flush_that_panicked_does_not_block_later_flushes() {
        let s = configured(ClientKind::Desktop);
        track_sync(&s.core, 0);
        let panicking = FakeHttp::answering(|_| panic!("http_panicked"));

        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            s.core.analytics_flush(&panicking)
        }));
        assert!(outcome.is_err());

        let http = recorder();
        s.core.analytics_flush(&http).unwrap();
        assert_eq!(pulled(&http), vec![0]);
    }
}
