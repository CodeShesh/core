use std::sync::{Arc, Mutex};

use rand::distributions::{Alphanumeric, DistString};
use shesh_core::{ClientKind, DeviceInfo, HostConfig, Http, HttpError, HttpRequest, HttpResponse};
use shesh_ffi::Core;

type Answer = Box<dyn Fn() -> Result<HttpResponse, HttpError> + Send + Sync>;

struct FakeHttp {
    answer: Answer,
    sent: Mutex<Vec<HttpRequest>>,
}

impl FakeHttp {
    fn answering(
        answer: impl Fn() -> Result<HttpResponse, HttpError> + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(FakeHttp {
            answer: Box::new(answer),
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
        (self.answer)()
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
    let http = FakeHttp::answering(|| {
        Ok(HttpResponse {
            status: 200,
            headers: Vec::new(),
            body: br#"{"umami_url":"https://stats.example.test","umami_website_id":"site"}"#
                .to_vec(),
        })
    });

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
fn a_cancelled_request_returns_the_cancelled_code() {
    let dir = tempfile::tempdir().unwrap();
    let core = core_in(&dir);
    let http = FakeHttp::answering(|| Err(HttpError::Cancelled));

    let error = core.fetch_config(http).unwrap_err();

    assert_eq!(error.code(), "cancelled");
}
