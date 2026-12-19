use crate::client::ClientKind;
use crate::host::HostConfig;
use crate::http::{Http, HttpError, HttpHeader, HttpRequest};

pub(crate) const DEFAULT_SERVER_URL: &str = "https://shesh.net";

pub(crate) const LIMIT_ERR: &str = "credential_limit_reached";

pub(crate) const IN_TRASH_ERR: &str = "credential_in_trash";

pub(crate) const TRANSPORT_ERR: &str = "sync_transport_failed";

pub(crate) enum HttpErr {
    Unauthorized,
    Unlinked,
    NotFound,
    LimitReached,
    InTrash,
    UpdateRequired,
    Suspended(&'static str),
    Transport,
    TransportKeyRequired,
    TransportDowngraded,
    Cancelled,
    Other,
}

impl From<HttpError> for HttpErr {
    fn from(e: HttpError) -> Self {
        match e {
            HttpError::Cancelled => HttpErr::Cancelled,
            HttpError::Unreachable => HttpErr::Transport,
        }
    }
}

pub(crate) enum ApiErr {
    Unauthorized,
    Unlinked,
    Detail(String),
    Suspended(&'static str),
    Network,
    RelinkRequired,
    Cancelled,
}

pub(crate) struct ApiClient<'a> {
    pub(crate) http: &'a dyn Http,
    pub(crate) host: &'a HostConfig,
    pub(crate) legacy_id_map: bool,
}

impl ApiClient<'_> {
    pub(crate) fn kind(&self) -> ClientKind {
        self.host.client
    }

    pub(crate) fn request(&self, method: &str, url: String) -> HttpRequest {
        let mut headers = vec![
            HttpHeader::new("X-App-Version", self.host.app_version.as_str()),
            HttpHeader::new(
                crate::policy::POLICY_KEY_IDS_HEADER,
                crate::policy::trusted_policy_key_ids(),
            ),
        ];
        if self.legacy_id_map {
            headers.push(HttpHeader::new(crate::legacy_ids::MAP_HEADER, "1"));
        }
        HttpRequest {
            method: method.to_string(),
            url,
            headers,
            body: None,
        }
    }
}

fn says_key_replaced(client: ClientKind, body: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(body)
        .is_ok_and(|value| value["detail"] == client.replaced_key_code())
}

pub(crate) fn asks_for_relink(client: ClientKind, status: u16, body: &str) -> bool {
    match status {
        401 => says_key_replaced(client, body),
        409 => body.contains(client.relink_code()),
        _ => false,
    }
}

pub(crate) fn classify_plain(client: ClientKind, status: u16, body: &str) -> HttpErr {
    match status {
        _ if asks_for_relink(client, status, body) => HttpErr::TransportKeyRequired,
        401 => {
            if crate::sync::wipes_account_data(client, Some(status), body) {
                HttpErr::Unlinked
            } else {
                HttpErr::Unauthorized
            }
        }
        403 => {
            if body.contains(LIMIT_ERR) {
                HttpErr::LimitReached
            } else if let Some(code) = crate::sync::account_suspension(Some(status), body) {
                HttpErr::Suspended(code)
            } else {
                HttpErr::Other
            }
        }
        404 => HttpErr::NotFound,
        409 if serde_json::from_str::<serde_json::Value>(body)
            .is_ok_and(|value| value["detail"] == IN_TRASH_ERR) =>
        {
            HttpErr::InTrash
        }
        426 => HttpErr::UpdateRequired,
        _ => HttpErr::Other,
    }
}

pub(crate) fn trim_origin_slashes(value: &str) -> String {
    let keep = value.find("://").map(|i| i + 3).unwrap_or(0);
    format!("{}{}", &value[..keep], value[keep..].trim_end_matches('/'))
}

pub(crate) fn normalize_server(server_url: Option<String>) -> String {
    match server_url {
        Some(s) if !s.trim().is_empty() => trim_origin_slashes(s.trim()),
        _ => DEFAULT_SERVER_URL.to_string(),
    }
}

pub(crate) fn join(server: &str, path: &str) -> String {
    format!("{}{}", trim_origin_slashes(server), path)
}

pub(crate) struct TransportCtx {
    pub(crate) device_private_key: String,
    pub(crate) server_public_key: String,
    pub(crate) device_id: String,
}

pub(crate) fn api_exchange(
    client: &ApiClient<'_>,
    server: &str,
    method: &str,
    path: &str,
    token: &str,
    body: Option<&serde_json::Value>,
    tp: &TransportCtx,
) -> Result<(u16, String), HttpErr> {
    let url = join(server, path);
    if !matches!(method, "GET" | "POST" | "PUT" | "PATCH" | "DELETE") {
        return Err(HttpErr::Other);
    }
    let mut req = client.request(method, url);
    req.headers
        .push(HttpHeader::new("Authorization", format!("Bearer {token}")));
    req.headers
        .push(HttpHeader::new(crate::sync::WITHHELD_SUPPORT_HEADER, "1"));

    let nonce = crate::transport::new_request_nonce();
    req.headers.push(HttpHeader::new(
        crate::transport::TRANSPORT_HEADER,
        crate::transport::SEALED_V1,
    ));
    req.headers
        .push(HttpHeader::new(crate::transport::NONCE_HEADER, &nonce));
    if let Some(value) = body {
        let plain = serde_json::to_vec(value).map_err(|_| HttpErr::Other)?;
        let aad = crate::transport::request_aad(client.kind(), method, path, &tp.device_id, &nonce);
        let envelope = crate::transport::seal_request(
            client.kind(),
            &tp.server_public_key,
            "application/json",
            &plain,
            &aad,
        )
        .map_err(|_| HttpErr::Other)?;
        req.headers.push(HttpHeader::new(
            crate::transport::CONTENT_HEADER,
            crate::transport::SEALED_V1,
        ));
        req.headers
            .push(HttpHeader::new("Content-Type", "application/json"));
        req.body = Some(serde_json::to_vec(&envelope).map_err(|_| HttpErr::Other)?);
    } else if !matches!(method, "GET" | "DELETE") {
        req.body = Some(Vec::new());
    }

    let resp = client.http.send(req)?;
    let status = resp.status;
    let sealed =
        resp.header(crate::transport::TRANSPORT_HEADER) == Some(crate::transport::SEALED_V1);
    let raw = String::from_utf8_lossy(&resp.body).into_owned();

    if sealed {
        let envelope: serde_json::Value =
            serde_json::from_str(&raw).map_err(|_| HttpErr::TransportDowngraded)?;
        let aad = crate::transport::response_aad(
            client.kind(),
            method,
            path,
            status,
            &tp.device_id,
            &nonce,
        );
        let (_media, plain) =
            crate::transport::open_response(client.kind(), &tp.device_private_key, &envelope, &aad)
                .map_err(|_| HttpErr::TransportDowngraded)?;
        let text = String::from_utf8(plain).map_err(|_| HttpErr::TransportDowngraded)?;
        return Ok((status, text));
    }
    if (200..300).contains(&status) && !raw.is_empty() {
        return Err(HttpErr::TransportDowngraded);
    }
    Ok((status, raw))
}

pub(crate) fn send_api_once(
    client: &ApiClient<'_>,
    server: &str,
    method: &str,
    path: &str,
    token: &str,
    body: Option<&serde_json::Value>,
    tp: &TransportCtx,
) -> Result<serde_json::Value, ApiErr> {
    let (status, text) = match api_exchange(client, server, method, path, token, body, tp) {
        Ok(answer) => answer,
        Err(HttpErr::Transport) => return Err(ApiErr::Network),
        Err(HttpErr::Cancelled) => return Err(ApiErr::Cancelled),
        Err(HttpErr::TransportDowngraded) => return Err(ApiErr::Detail(TRANSPORT_ERR.to_string())),
        Err(_) => return Err(ApiErr::Detail("request_failed".to_string())),
    };
    api_answer(client.kind(), status, &text)
}

pub(crate) fn api_answer(
    client: ClientKind,
    status: u16,
    text: &str,
) -> Result<serde_json::Value, ApiErr> {
    match status {
        200..=299 => Ok(serde_json::from_str(text).unwrap_or(serde_json::Value::Null)),
        _ if asks_for_relink(client, status, text) => Err(ApiErr::RelinkRequired),
        401 => {
            if crate::sync::wipes_account_data(client, Some(401), text) {
                Err(ApiErr::Unlinked)
            } else {
                Err(ApiErr::Unauthorized)
            }
        }
        _ => {
            if let Some(code) = crate::sync::account_suspension(Some(status), text) {
                return Err(ApiErr::Suspended(code));
            }
            let body: serde_json::Value =
                serde_json::from_str(text).unwrap_or(serde_json::Value::Null);
            let code = body
                .get("detail")
                .and_then(|d| d.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| "request_failed".to_string());
            Err(ApiErr::Detail(code))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::DeviceInfo;
    use crate::http::fake::{plain, FakeHttp};
    use crate::http::HttpResponse;
    use crate::transport::{
        generate_keypair, response_aad, server_open_request, server_seal_response,
    };
    use serde_json::json;

    fn host(client: ClientKind) -> HostConfig {
        HostConfig {
            client,
            data_dir: std::path::PathBuf::from("unused"),
            app_version: "9.8.7".to_string(),
            device: DeviceInfo {
                hostname: "host.example.test".to_string(),
                os_version: "Test OS 1".to_string(),
                arch: "x86_64".to_string(),
            },
        }
    }

    struct Link {
        server: crate::transport::DeviceKeyPair,
        tp: TransportCtx,
        token: String,
        device_public_key: String,
    }

    fn link() -> Link {
        let server = generate_keypair();
        let device = generate_keypair();
        Link {
            tp: TransportCtx {
                device_private_key: device.private_key,
                server_public_key: server.public_key.clone(),
                device_id: uuid::Uuid::new_v4().to_string(),
            },
            server,
            token: uuid::Uuid::new_v4().to_string(),
            device_public_key: device.public_key,
        }
    }

    fn sealed_answer(
        client: ClientKind,
        link_device_public_key: &str,
        device_id: &str,
        request: &HttpRequest,
        path: &str,
        status: u16,
        body: &serde_json::Value,
    ) -> HttpResponse {
        let nonce = request
            .header(crate::transport::NONCE_HEADER)
            .unwrap()
            .to_string();
        let aad = response_aad(client, &request.method, path, status, device_id, &nonce);
        let envelope = server_seal_response(
            client,
            link_device_public_key,
            "application/json",
            &serde_json::to_vec(body).unwrap(),
            &aad,
        )
        .unwrap();
        HttpResponse {
            status,
            headers: vec![HttpHeader::new("x-shesh-transport", "sealed-v1")],
            body: serde_json::to_vec(&envelope).unwrap(),
        }
    }

    #[test]
    fn every_request_carries_the_headers_the_core_owns() {
        let link = link();
        let host = host(ClientKind::Desktop);
        let http = FakeHttp::answering(|_| Ok(plain(204, "")));
        let client = ApiClient {
            http: &http,
            host: &host,
            legacy_id_map: false,
        };

        let answer = api_exchange(
            &client,
            "https://shesh.example.com/",
            "GET",
            "/api/users/me",
            &link.token,
            None,
            &link.tp,
        );
        assert!(matches!(answer, Ok((204, ref body)) if body.is_empty()));

        let sent = http.sent();
        assert_eq!(sent.len(), 1);
        let req = &sent[0];
        assert_eq!(req.method, "GET");
        assert_eq!(req.url, "https://shesh.example.com/api/users/me");
        assert_eq!(req.header("x-app-version"), Some("9.8.7"));
        assert_eq!(
            req.header("X-Policy-Key-Ids"),
            Some(crate::policy::trusted_policy_key_ids().as_str())
        );
        assert_eq!(
            req.header("Authorization"),
            Some(format!("Bearer {}", link.token).as_str())
        );
        assert_eq!(req.header("X-Sync-Withheld"), Some("1"));
        assert_eq!(req.header("X-Shesh-Transport"), Some("sealed-v1"));
        assert!(req.header("X-Shesh-Request-Nonce").is_some());
        assert_eq!(req.header("X-Shesh-Content"), None);
        assert_eq!(req.header("Content-Type"), None);
        assert_eq!(req.body, None);
    }

    #[test]
    fn every_request_names_this_build() {
        let host = host(ClientKind::Desktop);
        let http = FakeHttp::answering(|_| Ok(plain(204, "")));
        let client = ApiClient {
            http: &http,
            host: &host,
            legacy_id_map: false,
        };

        let req = client.request("GET", "https://shesh.example.com/x".to_string());

        assert_eq!(req.header("x-app-version"), Some("9.8.7"));
        assert_eq!(req.header("x-legacy-id-map"), None);
    }

    #[test]
    fn a_vault_with_number_ids_asks_for_the_map_and_still_names_this_build() {
        let host = host(ClientKind::Desktop);
        let http = FakeHttp::answering(|_| Ok(plain(204, "")));
        let client = ApiClient {
            http: &http,
            host: &host,
            legacy_id_map: true,
        };

        let req = client.request("GET", "https://shesh.example.com/x".to_string());

        assert_eq!(req.header("x-app-version"), Some("9.8.7"));
        assert_eq!(req.header("x-legacy-id-map"), Some("1"));
    }

    #[test]
    fn a_post_without_a_payload_sends_an_empty_unsealed_body() {
        let link = link();
        let host = host(ClientKind::Desktop);
        let http = FakeHttp::answering(|_| Ok(plain(401, r#"{"detail":"invalid_token"}"#)));
        let client = ApiClient {
            http: &http,
            host: &host,
            legacy_id_map: false,
        };

        let answer = api_exchange(
            &client,
            "https://shesh.example.com",
            "POST",
            ClientKind::Desktop.link_refresh_route(),
            &link.token,
            None,
            &link.tp,
        );
        assert!(matches!(answer, Ok((401, _))));

        let req = &http.sent()[0];
        assert_eq!(req.method, "POST");
        assert_eq!(
            req.url,
            "https://shesh.example.com/api/auth/desktop/refresh"
        );
        assert_eq!(req.body, Some(Vec::new()));
        assert_eq!(req.header("X-Shesh-Content"), None);
        assert_eq!(req.header("Content-Type"), None);
    }

    #[test]
    fn a_sealed_exchange_round_trips_for_each_client() {
        for kind in [ClientKind::Desktop, ClientKind::Android] {
            let link = link();
            let host = host(kind);
            let server_private = link.server.private_key.clone();
            let device_public = link.device_public_key.clone();
            let device_id = link.tp.device_id.clone();
            let secret = data_encoding::BASE32_NOPAD.encode(uuid::Uuid::new_v4().as_bytes());
            let pushed = json!({"label": "Example", "secret_base32": secret});
            let expected = pushed.clone();
            let http = FakeHttp::answering(move |req| {
                assert_eq!(req.header("X-Shesh-Content"), Some("sealed-v1"));
                assert_eq!(req.header("content-type"), Some("application/json"));
                let nonce = req.header(crate::transport::NONCE_HEADER).unwrap();
                let aad = crate::transport::request_aad(
                    kind,
                    "POST",
                    "/api/totp/credentials",
                    &device_id,
                    nonce,
                );
                let envelope: serde_json::Value =
                    serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
                let (media, plain) =
                    server_open_request(kind, &server_private, &envelope, &aad).unwrap();
                assert_eq!(media, "application/json");
                assert_eq!(
                    serde_json::from_slice::<serde_json::Value>(&plain).unwrap(),
                    expected
                );
                Ok(sealed_answer(
                    kind,
                    &device_public,
                    &device_id,
                    req,
                    "/api/totp/credentials",
                    201,
                    &json!({"id": "c-1"}),
                ))
            });
            let client = ApiClient {
                http: &http,
                host: &host,
                legacy_id_map: false,
            };

            let answer = send_api_once(
                &client,
                "https://shesh.example.com",
                "POST",
                "/api/totp/credentials",
                &link.token,
                Some(&pushed),
                &link.tp,
            );
            assert!(matches!(answer, Ok(ref v) if v == &json!({"id": "c-1"})));
            let wire = String::from_utf8(http.sent()[0].body.clone().unwrap()).unwrap();
            assert!(!wire.contains(&secret));
        }
    }

    #[test]
    fn an_answer_sealed_for_the_other_client_counts_as_a_downgrade() {
        let link = link();
        let host = host(ClientKind::Desktop);
        let device_public = link.device_public_key.clone();
        let device_id = link.tp.device_id.clone();
        let http = FakeHttp::answering(move |req| {
            Ok(sealed_answer(
                ClientKind::Android,
                &device_public,
                &device_id,
                req,
                "/api/users/me",
                200,
                &json!({}),
            ))
        });
        let client = ApiClient {
            http: &http,
            host: &host,
            legacy_id_map: false,
        };
        assert!(matches!(
            api_exchange(
                &client,
                "https://shesh.example.com",
                "GET",
                "/api/users/me",
                &link.token,
                None,
                &link.tp
            ),
            Err(HttpErr::TransportDowngraded)
        ));
    }

    #[test]
    fn an_unsealed_success_with_a_body_counts_as_a_downgrade() {
        let link = link();
        let host = host(ClientKind::Desktop);
        let http = FakeHttp::answering(|_| Ok(plain(200, r#"{"credentials":[]}"#)));
        let client = ApiClient {
            http: &http,
            host: &host,
            legacy_id_map: false,
        };
        assert!(matches!(
            api_exchange(
                &client,
                "https://shesh.example.com",
                "GET",
                "/api/v1/desktop/sync",
                &link.token,
                None,
                &link.tp
            ),
            Err(HttpErr::TransportDowngraded)
        ));
        assert!(matches!(
            send_api_once(&client, "https://shesh.example.com", "GET", "/api/v1/desktop/sync", &link.token, None, &link.tp),
            Err(ApiErr::Detail(code)) if code == TRANSPORT_ERR
        ));
    }

    #[test]
    fn a_cancelled_or_unreachable_call_keeps_its_own_error() {
        let link = link();
        let host = host(ClientKind::Desktop);
        for (error, expect_cancelled) in [
            (HttpError::Cancelled, true),
            (HttpError::Unreachable, false),
        ] {
            let http = FakeHttp::answering(move |_| Err(error));
            let client = ApiClient {
                http: &http,
                host: &host,
                legacy_id_map: false,
            };
            let exchanged = api_exchange(
                &client,
                "https://shesh.example.com",
                "GET",
                "/api/users/me",
                &link.token,
                None,
                &link.tp,
            );
            let sent = send_api_once(
                &client,
                "https://shesh.example.com",
                "GET",
                "/api/users/me",
                &link.token,
                None,
                &link.tp,
            );
            if expect_cancelled {
                assert!(matches!(exchanged, Err(HttpErr::Cancelled)));
                assert!(matches!(sent, Err(ApiErr::Cancelled)));
            } else {
                assert!(matches!(exchanged, Err(HttpErr::Transport)));
                assert!(matches!(sent, Err(ApiErr::Network)));
            }
        }
    }

    #[test]
    fn an_unknown_method_is_refused_before_anything_is_sent() {
        let link = link();
        let host = host(ClientKind::Desktop);
        let http = FakeHttp::answering(|_| Ok(plain(204, "")));
        let client = ApiClient {
            http: &http,
            host: &host,
            legacy_id_map: false,
        };
        assert!(matches!(
            api_exchange(
                &client,
                "https://shesh.example.com",
                "TRACE",
                "/api/users/me",
                &link.token,
                None,
                &link.tp
            ),
            Err(HttpErr::Other)
        ));
        assert!(http.sent().is_empty());
    }

    #[test]
    fn plain_errors_are_classified_per_client() {
        let desktop = ClientKind::Desktop;
        let android = ClientKind::Android;
        assert!(matches!(
            classify_plain(desktop, 401, r#"{"detail":"desktop_unlinked"}"#),
            HttpErr::Unlinked
        ));
        assert!(matches!(
            classify_plain(android, 401, r#"{"detail":"desktop_unlinked"}"#),
            HttpErr::Unauthorized
        ));
        assert!(matches!(
            classify_plain(
                android,
                409,
                r#"{"detail":"android_transport_key_required"}"#
            ),
            HttpErr::TransportKeyRequired
        ));
        assert!(matches!(
            classify_plain(desktop, 403, r#"{"detail":"credential_limit_reached"}"#),
            HttpErr::LimitReached
        ));
        assert!(matches!(
            classify_plain(desktop, 403, r#"{"detail":"account_suspended"}"#),
            HttpErr::Suspended("account_suspended")
        ));
        assert!(matches!(
            classify_plain(desktop, 403, r#"{"detail":"organization_suspended"}"#),
            HttpErr::Suspended("organization_suspended")
        ));
        assert!(matches!(
            classify_plain(desktop, 404, ""),
            HttpErr::NotFound
        ));
        assert!(matches!(
            classify_plain(desktop, 426, ""),
            HttpErr::UpdateRequired
        ));
        assert!(matches!(classify_plain(desktop, 500, ""), HttpErr::Other));
    }

    const KEY_REQUIRED: &str = r#"{"detail":"desktop_transport_key_required"}"#;

    #[test]
    fn a_transport_key_required_answer_asks_for_a_relink_on_every_request() {
        assert!(matches!(
            api_answer(ClientKind::Desktop, 409, KEY_REQUIRED),
            Err(ApiErr::RelinkRequired)
        ));
        assert!(matches!(
            classify_plain(ClientKind::Desktop, 409, KEY_REQUIRED),
            HttpErr::TransportKeyRequired
        ));
    }

    #[test]
    fn a_replaced_key_answer_asks_for_a_relink_only_for_its_own_client() {
        let stale = r#"{"detail":"desktop_transport_token_stale"}"#;
        assert!(matches!(
            api_answer(ClientKind::Desktop, 401, stale),
            Err(ApiErr::RelinkRequired)
        ));
        assert!(matches!(
            classify_plain(ClientKind::Desktop, 401, stale),
            HttpErr::TransportKeyRequired
        ));
        assert!(matches!(
            classify_plain(ClientKind::Android, 401, stale),
            HttpErr::Unauthorized
        ));
        assert!(matches!(
            api_answer(ClientKind::Desktop, 409, stale),
            Err(ApiErr::Detail(_))
        ));
    }

    #[test]
    fn other_answers_keep_their_own_error() {
        assert!(matches!(
            api_answer(ClientKind::Desktop, 409, r#"{"detail":"folder_name_taken"}"#),
            Err(ApiErr::Detail(code)) if code == "folder_name_taken"
        ));
        assert!(matches!(
            api_answer(ClientKind::Desktop, 400, KEY_REQUIRED),
            Err(ApiErr::Detail(_))
        ));
        assert!(matches!(
            api_answer(ClientKind::Android, 409, KEY_REQUIRED),
            Err(ApiErr::Detail(_))
        ));
        assert!(matches!(
            api_answer(ClientKind::Desktop, 401, r#"{"detail":"desktop_unlinked"}"#),
            Err(ApiErr::Unlinked)
        ));
        assert!(matches!(
            api_answer(ClientKind::Desktop, 401, ""),
            Err(ApiErr::Unauthorized)
        ));
        assert!(matches!(
            api_answer(ClientKind::Desktop, 500, "<html>"),
            Err(ApiErr::Detail(code)) if code == "request_failed"
        ));
    }

    #[test]
    fn a_suspension_answer_is_told_apart_from_other_details() {
        for code in ["account_suspended", "organization_suspended"] {
            let body = json!({ "detail": code }).to_string();
            assert!(matches!(
                api_answer(ClientKind::Desktop, 403, &body),
                Err(ApiErr::Suspended(found)) if found == code
            ));
            assert!(matches!(
                api_answer(ClientKind::Desktop, 400, &body),
                Err(ApiErr::Detail(found)) if found == code
            ));
        }
    }

    #[test]
    fn normalize_server_is_untouched_for_stored_origins() {
        assert_eq!(
            normalize_server(Some("http://legacy.example.test/".into())),
            "http://legacy.example.test"
        );
        assert_eq!(normalize_server(None), DEFAULT_SERVER_URL);
    }

    #[test]
    fn normalize_server_keeps_the_scheme_separator() {
        assert_eq!(normalize_server(Some("https://".into())), "https://");
        assert_eq!(
            normalize_server(Some("https://host/".into())),
            "https://host"
        );
        assert_eq!(
            normalize_server(Some("https://host///".into())),
            "https://host"
        );
        assert_eq!(normalize_server(Some("  host//  ".into())), "host");
    }

    #[test]
    fn join_uses_the_same_non_greedy_trim() {
        assert_eq!(join("https://host/", "/api/x"), "https://host/api/x");
        assert_eq!(join("https://host", "/api/x"), "https://host/api/x");
        assert_eq!(join("https://", "/api/x"), "https:///api/x");
    }
}
