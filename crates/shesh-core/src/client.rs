#[cfg_attr(feature = "ffi", derive(uniffi::Enum))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClientKind {
    Desktop,
    Android,
}

struct Wire {
    link_init_route: &'static str,
    link_check_route: &'static str,
    link_refresh_route: &'static str,
    sync_route: &'static str,
    config_route: &'static str,
    crash_route: &'static str,
    devices_route: &'static str,
    approval_page: &'static str,
    request_label: &'static str,
    response_label: &'static str,
    request_magic: &'static [u8; 4],
    response_magic: &'static [u8; 4],
    policy_client: &'static str,
    unlinked_code: &'static str,
    relink_code: &'static str,
    replaced_key_code: &'static str,
    device_not_found_code: &'static str,
    export_app: &'static str,
    analytics_hostname: &'static str,
    user_agent_product: &'static str,
    analytics_platform: fn(&str) -> String,
    analytics_device: Option<&'static str>,
}

const RELEASE_MAX_LEN: usize = 8;

fn desktop_platform(_os_version: &str) -> String {
    "Windows NT 10.0; Win64; x64".to_string()
}

fn release_number(version: &str) -> &str {
    let end = version
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(version.len());
    version[..end].trim_end_matches('.')
}

fn android_release(os_version: &str) -> &str {
    let Some(start) = os_version.find(|c: char| c.is_ascii_digit()) else {
        return "";
    };
    let run = &os_version[start..];
    let end = run
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(run.len())
        .min(RELEASE_MAX_LEN);
    run[..end].trim_end_matches('.')
}

fn android_platform(os_version: &str) -> String {
    match android_release(os_version) {
        "" => "Linux; Android".to_string(),
        release => format!("Linux; Android {release}"),
    }
}

const DESKTOP: Wire = Wire {
    link_init_route: "/api/auth/desktop/init",
    link_check_route: "/api/auth/desktop/check",
    link_refresh_route: "/api/auth/desktop/refresh",
    sync_route: "/api/v1/desktop/sync",
    config_route: "/api/v1/desktop/config",
    crash_route: "/api/v1/desktop/crash",
    devices_route: "/api/users/me/desktop-devices",
    approval_page: "/connect/desktop",
    request_label: "shesh-desktop-request-v1",
    response_label: "shesh-desktop-response-v1",
    request_magic: b"SDQ1",
    response_magic: b"SDR1",
    policy_client: "desktop",
    unlinked_code: "desktop_unlinked",
    relink_code: "desktop_transport_key_required",
    replaced_key_code: "desktop_transport_token_stale",
    device_not_found_code: "desktop_device_not_found",
    export_app: "code-shesh-desktop",
    analytics_hostname: "desktop",
    user_agent_product: "CodeSheshDesktop",
    analytics_platform: desktop_platform,
    analytics_device: None,
};

const ANDROID: Wire = Wire {
    link_init_route: "/api/auth/android/init",
    link_check_route: "/api/auth/android/check",
    link_refresh_route: "/api/auth/android/refresh",
    sync_route: "/api/v1/android/sync",
    config_route: "/api/v1/android/config",
    crash_route: "/api/v1/android/crash",
    devices_route: "/api/users/me/android-devices",
    approval_page: "/connect/android",
    request_label: "shesh-android-request-v1",
    response_label: "shesh-android-response-v1",
    request_magic: b"SAQ1",
    response_magic: b"SAR1",
    policy_client: "android",
    unlinked_code: "android_unlinked",
    relink_code: "android_transport_key_required",
    replaced_key_code: "android_transport_token_stale",
    device_not_found_code: "android_device_not_found",
    export_app: "code-shesh-android",
    analytics_hostname: "android",
    user_agent_product: "CodeSheshAndroid",
    analytics_platform: android_platform,
    analytics_device: Some("mobile"),
};

impl ClientKind {
    fn wire(self) -> &'static Wire {
        match self {
            ClientKind::Desktop => &DESKTOP,
            ClientKind::Android => &ANDROID,
        }
    }

    pub fn link_init_route(self) -> &'static str {
        self.wire().link_init_route
    }

    pub fn link_check_route(self) -> &'static str {
        self.wire().link_check_route
    }

    pub fn link_refresh_route(self) -> &'static str {
        self.wire().link_refresh_route
    }

    pub fn sync_route(self) -> &'static str {
        self.wire().sync_route
    }

    pub fn config_route(self) -> &'static str {
        self.wire().config_route
    }

    pub fn crash_route(self) -> &'static str {
        self.wire().crash_route
    }

    pub fn devices_route(self) -> &'static str {
        self.wire().devices_route
    }

    pub fn device_route(self, id: &str) -> String {
        format!("{}/{id}", self.wire().devices_route)
    }

    pub fn approval_url(self, server: &str, token: &str) -> String {
        format!("{}{}?token={}", server, self.wire().approval_page, token)
    }

    pub fn request_label(self) -> &'static str {
        self.wire().request_label
    }

    pub fn response_label(self) -> &'static str {
        self.wire().response_label
    }

    pub fn request_magic(self) -> &'static [u8; 4] {
        self.wire().request_magic
    }

    pub fn response_magic(self) -> &'static [u8; 4] {
        self.wire().response_magic
    }

    pub fn policy_client(self) -> &'static str {
        self.wire().policy_client
    }

    pub fn unlinked_code(self) -> &'static str {
        self.wire().unlinked_code
    }

    pub fn relink_code(self) -> &'static str {
        self.wire().relink_code
    }

    pub fn replaced_key_code(self) -> &'static str {
        self.wire().replaced_key_code
    }

    pub fn device_not_found_code(self) -> &'static str {
        self.wire().device_not_found_code
    }

    pub fn export_app(self) -> &'static str {
        self.wire().export_app
    }

    pub fn analytics_hostname(self) -> &'static str {
        self.wire().analytics_hostname
    }

    pub fn user_agent(self, version: &str) -> String {
        format!("{}/{version}", self.wire().user_agent_product)
    }

    pub(crate) fn analytics_user_agent(self, os_version: &str, version: &str) -> String {
        format!(
            "Mozilla/5.0 ({}) {}",
            (self.wire().analytics_platform)(os_version),
            self.user_agent(release_number(version))
        )
    }

    pub(crate) fn analytics_device(self) -> Option<&'static str> {
        self.wire().analytics_device
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_wire_values_are_the_ones_the_desktop_app_sends() {
        let c = ClientKind::Desktop;
        assert_eq!(c.link_init_route(), "/api/auth/desktop/init");
        assert_eq!(c.link_check_route(), "/api/auth/desktop/check");
        assert_eq!(c.link_refresh_route(), "/api/auth/desktop/refresh");
        assert_eq!(c.sync_route(), "/api/v1/desktop/sync");
        assert_eq!(c.config_route(), "/api/v1/desktop/config");
        assert_eq!(c.crash_route(), "/api/v1/desktop/crash");
        assert_eq!(c.devices_route(), "/api/users/me/desktop-devices");
        assert_eq!(
            c.device_route("row-1"),
            "/api/users/me/desktop-devices/row-1"
        );
        let token = uuid::Uuid::new_v4().to_string();
        assert_eq!(
            c.approval_url("https://shesh.net", &token),
            format!("https://shesh.net/connect/desktop?token={token}")
        );
        assert_eq!(c.request_label(), "shesh-desktop-request-v1");
        assert_eq!(c.response_label(), "shesh-desktop-response-v1");
        assert_eq!(c.request_magic(), b"SDQ1");
        assert_eq!(c.response_magic(), b"SDR1");
        assert_eq!(c.policy_client(), "desktop");
        assert_eq!(c.unlinked_code(), "desktop_unlinked");
        assert_eq!(c.relink_code(), "desktop_transport_key_required");
        assert_eq!(c.replaced_key_code(), "desktop_transport_token_stale");
        assert_eq!(c.device_not_found_code(), "desktop_device_not_found");
        assert_eq!(c.export_app(), "code-shesh-desktop");
        assert_eq!(c.analytics_hostname(), "desktop");
        assert_eq!(c.user_agent("1.2.3"), "CodeSheshDesktop/1.2.3");
        assert_eq!(c.analytics_device(), None);
    }

    #[test]
    fn android_wire_values_are_the_proposed_server_contract() {
        let c = ClientKind::Android;
        assert_eq!(c.link_init_route(), "/api/auth/android/init");
        assert_eq!(c.link_check_route(), "/api/auth/android/check");
        assert_eq!(c.link_refresh_route(), "/api/auth/android/refresh");
        assert_eq!(c.sync_route(), "/api/v1/android/sync");
        assert_eq!(c.config_route(), "/api/v1/android/config");
        assert_eq!(c.crash_route(), "/api/v1/android/crash");
        assert_eq!(c.devices_route(), "/api/users/me/android-devices");
        assert_eq!(
            c.device_route("row-1"),
            "/api/users/me/android-devices/row-1"
        );
        let token = uuid::Uuid::new_v4().to_string();
        assert_eq!(
            c.approval_url("https://shesh.net", &token),
            format!("https://shesh.net/connect/android?token={token}")
        );
        assert_eq!(c.request_label(), "shesh-android-request-v1");
        assert_eq!(c.response_label(), "shesh-android-response-v1");
        assert_eq!(c.request_magic(), b"SAQ1");
        assert_eq!(c.response_magic(), b"SAR1");
        assert_eq!(c.policy_client(), "android");
        assert_eq!(c.unlinked_code(), "android_unlinked");
        assert_eq!(c.relink_code(), "android_transport_key_required");
        assert_eq!(c.replaced_key_code(), "android_transport_token_stale");
        assert_eq!(c.device_not_found_code(), "android_device_not_found");
        assert_eq!(c.export_app(), "code-shesh-android");
        assert_eq!(c.analytics_hostname(), "android");
        assert_eq!(c.user_agent("1.2.3"), "CodeSheshAndroid/1.2.3");
        assert_eq!(c.analytics_device(), Some("mobile"));
    }

    #[test]
    fn the_desktop_analytics_user_agent_names_windows_whatever_the_os_version() {
        for os_version in ["", "Windows 11 Pro 10.0.26300", "15"] {
            assert_eq!(
                ClientKind::Desktop.analytics_user_agent(os_version, "1.2.3"),
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) CodeSheshDesktop/1.2.3"
            );
        }
    }

    #[test]
    fn the_android_analytics_user_agent_carries_the_release_from_the_os_version() {
        for (os_version, platform) in [
            ("15", "Linux; Android 15"),
            ("Android 15", "Linux; Android 15"),
            ("14.0.1", "Linux; Android 14.0.1"),
            ("Android 16 (API 36)", "Linux; Android 16"),
            ("v.15", "Linux; Android 15"),
            ("15.", "Linux; Android 15"),
            ("123456789", "Linux; Android 12345678"),
            ("1234567.89", "Linux; Android 1234567"),
            ("12.4.5.6.7", "Linux; Android 12.4.5.6"),
            ("12.4.56.7", "Linux; Android 12.4.56"),
            ("", "Linux; Android"),
            ("Android", "Linux; Android"),
            ("Android .", "Linux; Android"),
            ("\u{0661}\u{0665}", "Linux; Android"),
        ] {
            assert_eq!(
                ClientKind::Android.analytics_user_agent(os_version, "1.2.3"),
                format!("Mozilla/5.0 ({platform}) CodeSheshAndroid/1.2.3"),
                "{os_version:?}"
            );
        }
    }
}
