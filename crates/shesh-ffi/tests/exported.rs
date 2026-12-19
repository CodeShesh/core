use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use rand::distributions::{Alphanumeric, DistString};
use shesh_core::dto::DisconnectPreviewDto;
use shesh_core::{ClientKind, DeviceInfo, HostConfig, Http, HttpError, HttpRequest, HttpResponse};
use shesh_ffi::Core;

struct FakeHttp {
    answer: Result<HttpResponse, HttpError>,
    sent: Mutex<Vec<HttpRequest>>,
}

impl FakeHttp {
    fn answering(answer: Result<HttpResponse, HttpError>) -> Arc<Self> {
        Arc::new(FakeHttp {
            answer,
            sent: Mutex::new(Vec::new()),
        })
    }

    fn sent(&self) -> Vec<HttpRequest> {
        self.sent.lock().unwrap().clone()
    }
}

impl Http for FakeHttp {
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        self.sent.lock().unwrap().push(request);
        self.answer.clone()
    }
}

fn random_password() -> String {
    Alphanumeric.sample_string(&mut rand::thread_rng(), 24)
}

fn core_in(dir: &tempfile::TempDir) -> Core {
    Core::new(HostConfig {
        client: ClientKind::Android,
        data_dir: dir.path().to_path_buf(),
        app_version: "3.4.5".to_string(),
        device: DeviceInfo {
            hostname: "phone.example.test".to_string(),
            os_version: "Test OS 1".to_string(),
            arch: "aarch64".to_string(),
        },
    })
}

#[test]
fn a_vault_is_created_locked_and_unlocked_with_the_password_or_its_key() {
    let dir = tempfile::tempdir().unwrap();
    let core = core_in(&dir);
    let password = random_password();

    core.vault_create(password.clone()).unwrap();
    let status = core.vault_status().unwrap();
    assert!(status.exists && status.unlocked);

    let key = core.vault_key().unwrap();
    assert!(!key.is_empty());

    core.vault_lock().unwrap();
    assert!(!core.vault_status().unwrap().unlocked);
    assert_eq!(core.vault_key().unwrap_err().code(), "locked");

    core.vault_unlock(password).unwrap();
    assert!(core.vault_status().unwrap().unlocked);
    assert_eq!(core.vault_key().unwrap(), key);

    core.vault_lock().unwrap();
    core.vault_unlock_with_key(key).unwrap();
    assert!(core.vault_status().unwrap().unlocked);
}

#[test]
fn a_wrong_password_returns_its_error_code() {
    let dir = tempfile::tempdir().unwrap();
    let core = core_in(&dir);
    core.vault_create(random_password()).unwrap();
    core.vault_lock().unwrap();

    let error = core.vault_unlock(random_password()).unwrap_err();

    assert_eq!(error.code(), "wrong_password");
    assert!(!core.vault_status().unwrap().unlocked);
}

#[test]
fn the_config_is_fetched_through_the_apps_http_client() {
    let dir = tempfile::tempdir().unwrap();
    let core = core_in(&dir);
    let http = FakeHttp::answering(Ok(HttpResponse {
        status: 200,
        headers: Vec::new(),
        body: br#"{"umami_url":"https://stats.example.test","umami_website_id":"site"}"#.to_vec(),
    }));

    let config = core.fetch_config(http.clone()).unwrap();

    assert_eq!(config.umami_url, "https://stats.example.test");
    assert_eq!(config.umami_website_id, "site");
    assert_eq!(config.from_server, core.update_base());
    let sent = http.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].method, "GET");
    assert!(sent[0].url.ends_with("/api/v1/android/config"));
}

#[test]
fn a_link_starts_and_polls_through_the_apps_http_client() {
    let dir = tempfile::tempdir().unwrap();
    let core = core_in(&dir);
    core.vault_create(random_password()).unwrap();
    let token = random_password();
    let http = FakeHttp::answering(Ok(HttpResponse {
        status: 200,
        headers: Vec::new(),
        body: format!(r#"{{"token":"{token}"}}"#).into_bytes(),
    }));

    let started = core
        .link_start(http.clone(), Some("https://shesh.example.test".to_string()))
        .unwrap();
    let polled = core.link_poll(http.clone()).unwrap();

    assert_eq!(
        started.connect_url,
        format!("https://shesh.example.test/connect/android?token={token}")
    );
    assert!(!polled.connected);
    assert_eq!(
        core.link_finalize(http.clone()).unwrap_err().code(),
        "no_pending_link"
    );
    let pending = core.pending_link().unwrap().unwrap();
    assert_eq!(pending.connect_url, started.connect_url);
    assert_eq!(pending.server_url, "https://shesh.example.test");
    assert_eq!(
        core.account_info(http.clone()).unwrap_err().code(),
        "link_in_progress"
    );
    core.link_cancel().unwrap();
    assert_eq!(core.pending_link().unwrap(), None);
    assert_eq!(
        core.account_info(http.clone()).unwrap_err().code(),
        "not_linked"
    );
    let sent = http.sent();
    assert_eq!(sent.len(), 2);
    assert_eq!(
        sent[0].url,
        "https://shesh.example.test/api/auth/android/init"
    );
    assert_eq!(
        sent[1].url,
        "https://shesh.example.test/api/auth/android/check"
    );
}

#[test]
fn account_calls_without_a_link_send_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let core = core_in(&dir);
    core.vault_create(random_password()).unwrap();
    let http = FakeHttp::answering(Err(HttpError::Unreachable));

    assert_eq!(
        core.sync_now(http.clone(), true).unwrap_err().code(),
        "not_linked"
    );
    assert_eq!(
        core.account_info(http.clone()).unwrap_err().code(),
        "not_linked"
    );
    assert!(!core.heartbeat_tick(http.clone()));
    assert!(!core.link_status().unwrap().linked);
    assert_eq!(core.take_account_unlinked().unwrap(), None);
    assert_eq!(core.disconnect_preview().unwrap_err().code(), "not_linked");
    let accepted = DisconnectPreviewDto {
        pending_changes: 0,
        deleted: Vec::new(),
        kept: Vec::new(),
        deleted_count: 0,
        kept_count: 0,
        server_url: None,
        transport_public_key: None,
        local_changes: 0,
    };
    assert_eq!(
        core.disconnect(http.clone(), accepted).unwrap_err().code(),
        "not_linked"
    );
    assert_eq!(
        core.devices_list(http.clone()).unwrap_err().code(),
        "not_linked"
    );
    assert_eq!(
        core.device_revoke(http.clone(), core.install_state().unwrap().install_id)
            .unwrap_err()
            .code(),
        "not_linked"
    );
    assert_eq!(
        core.phone_assign(
            http.clone(),
            core.install_state().unwrap().install_id,
            Vec::new(),
            Vec::new()
        )
        .unwrap_err()
        .code(),
        "not_linked"
    );
    assert!(http.sent().is_empty());
}

#[test]
fn a_cancelled_request_returns_the_cancelled_code() {
    let dir = tempfile::tempdir().unwrap();
    let core = core_in(&dir);
    let http = FakeHttp::answering(Err(HttpError::Cancelled));

    let error = core.fetch_config(http).unwrap_err();

    assert_eq!(error.code(), "cancelled");
}

#[test]
fn analytics_events_are_tracked_and_sent_through_the_apps_http_client() {
    let dir = tempfile::tempdir().unwrap();
    let core = core_in(&dir);
    let website = random_password();
    let http = FakeHttp::answering(Ok(HttpResponse {
        status: 200,
        headers: Vec::new(),
        body: format!(
            r#"{{"umami_url":"https://stats.example.test","umami_website_id":"{website}"}}"#
        )
        .into_bytes(),
    }));
    core.fetch_config(http.clone()).unwrap();
    assert!(core.analytics_enabled().unwrap());

    core.analytics_track(
        "codes_imported".to_string(),
        HashMap::from([("count".to_string(), 2), ("label".to_string(), 7)]),
        "main".to_string(),
    )
    .unwrap();
    core.analytics_flush(http.clone()).unwrap();

    let sent = http.sent();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0].header("User-Agent"), None);
    assert_eq!(sent[1].url, "https://stats.example.test/api/send");
    assert_eq!(
        sent[1].header("User-Agent"),
        Some("Mozilla/5.0 (Linux; Android 1) CodeSheshAndroid/3.4.5")
    );
    let body = String::from_utf8(sent[1].body.clone().unwrap()).unwrap();
    assert!(body.contains(&format!(r#""website":"{website}""#)));
    assert!(body.contains(r#""name":"codes_imported""#));
    assert!(body.contains(r#""count":2"#));
    assert!(body.contains(r#""device":"mobile""#));
    assert!(!body.contains("label"));
    assert!(body.contains(&core.install_state().unwrap().install_id));

    core.analytics_set_enabled(false).unwrap();
    assert!(!core.analytics_enabled().unwrap());
    core.analytics_track("app_opened".to_string(), HashMap::new(), "main".to_string())
        .unwrap();
    core.analytics_flush(http.clone()).unwrap();
    assert_eq!(http.sent().len(), 2);
}
