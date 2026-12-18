use data_encoding::{BASE64, BASE64URL_NOPAD};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::client::ClientKind;

pub const TRUSTED_POLICY_KEYS: &[(&str, &str)] = &[(
    "cb021d9321ea7e3e",
    "xMa/O6G4G6xcWQDlU80TC+rq2taXu1A1UqlkUmi8b50=",
)];

pub const POLICY_KEY_IDS_HEADER: &str = "X-Policy-Key-Ids";

pub const ORG_ACCESS_ACTIVE: &str = "active";

pub const ENVELOPE_FORMAT: u32 = 1;

pub const EXPIRY_SKEW_SECS: i64 = 300;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyEnvelope {
    pub format: u32,
    pub alg: String,
    pub key_id: String,
    pub payload: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Policies {
    #[serde(default)]
    pub require_account_link: bool,
    #[serde(default)]
    pub require_server_check: bool,
    #[serde(default)]
    pub offline_grace_hours: Option<u32>,
    #[serde(default)]
    pub require_passcode: bool,
    #[serde(default)]
    pub forbid_export: bool,
    #[serde(default)]
    pub max_autolock_minutes: Option<i64>,
    #[serde(default)]
    pub min_app_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyPayload {
    pub client: String,
    pub org_id: String,
    #[serde(default)]
    pub org_name: String,
    pub policy_version: i64,
    pub subject_user_id: String,
    #[serde(default)]
    pub issued_at: i64,
    pub expires_at: i64,
    pub key_id: String,
    #[serde(default)]
    pub policies: Policies,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct StoredClientPolicy {
    #[serde(default, deserialize_with = "crate::legacy_ids::stored_policy_payload")]
    pub payload: Option<PolicyPayload>,
    #[serde(default)]
    pub fail_closed: bool,
}

pub fn most_restrictive() -> Policies {
    Policies {
        require_account_link: true,
        require_server_check: true,
        offline_grace_hours: Some(1),
        require_passcode: true,
        forbid_export: true,
        max_autolock_minutes: Some(1),
        min_app_version: None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidReason {
    Envelope,
    Algorithm,
    KeyId,
    Encoding,
    Signature,
    Payload,
    KeyIdBinding,
    Client,
    Subject,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Valid(PolicyPayload),
    Expired(PolicyPayload),
    Invalid(InvalidReason),
}

fn decode_pubkey(pubkey_b64: &str) -> Option<VerifyingKey> {
    let raw = BASE64.decode(pubkey_b64.trim().as_bytes()).ok()?;
    let bytes: [u8; 32] = raw.try_into().ok()?;
    VerifyingKey::from_bytes(&bytes).ok()
}

pub fn key_id_for_pubkey(pubkey_b64: &str) -> Option<String> {
    let raw = BASE64.decode(pubkey_b64.trim().as_bytes()).ok()?;
    if raw.len() != 32 {
        return None;
    }
    let digest = Sha256::digest(&raw);
    Some(digest[..8].iter().map(|b| format!("{b:02x}")).collect())
}

fn b64url_decode(value: &str) -> Option<Vec<u8>> {
    BASE64URL_NOPAD
        .decode(value.trim().trim_end_matches('=').as_bytes())
        .ok()
}

#[cfg(not(test))]
fn trusted_keys() -> &'static [(&'static str, &'static str)] {
    TRUSTED_POLICY_KEYS
}

#[cfg(test)]
fn trusted_keys() -> &'static [(&'static str, &'static str)] {
    test_trust::keys().unwrap_or(TRUSTED_POLICY_KEYS)
}

pub fn trusted_policy_key_ids() -> String {
    TRUSTED_POLICY_KEYS
        .iter()
        .map(|(key_id, _)| *key_id)
        .collect::<Vec<_>>()
        .join(",")
}

fn carried_pubkey<'a>(keys: &[(&str, &'a str)], key_id: &str) -> Option<&'a str> {
    keys.iter()
        .find(|(carried_id, _)| *carried_id == key_id)
        .map(|(_, pubkey)| *pubkey)
}

pub fn verify_blob_with_keys(
    client: ClientKind,
    envelope_json: &str,
    keys: &[(&str, &str)],
    known_user_id: Option<&str>,
    now: i64,
) -> Verdict {
    let env: PolicyEnvelope = match serde_json::from_str(envelope_json) {
        Ok(v) => v,
        Err(_) => return Verdict::Invalid(InvalidReason::Envelope),
    };

    if env.format != ENVELOPE_FORMAT || env.alg != "ed25519" {
        return Verdict::Invalid(InvalidReason::Algorithm);
    }
    let pubkey_b64 = match carried_pubkey(keys, &env.key_id) {
        Some(pubkey) => pubkey,
        None => return Verdict::Invalid(InvalidReason::KeyId),
    };

    let payload_bytes = match b64url_decode(&env.payload) {
        Some(b) => b,
        None => return Verdict::Invalid(InvalidReason::Encoding),
    };
    let sig_bytes = match b64url_decode(&env.signature) {
        Some(b) => b,
        None => return Verdict::Invalid(InvalidReason::Encoding),
    };
    let sig_array: [u8; 64] = match sig_bytes.try_into() {
        Ok(a) => a,
        Err(_) => return Verdict::Invalid(InvalidReason::Encoding),
    };

    let key = match decode_pubkey(pubkey_b64) {
        Some(k) => k,
        None => return Verdict::Invalid(InvalidReason::KeyId),
    };
    if key
        .verify(&payload_bytes, &Signature::from_bytes(&sig_array))
        .is_err()
    {
        return Verdict::Invalid(InvalidReason::Signature);
    }

    let payload: PolicyPayload = match serde_json::from_slice(&payload_bytes) {
        Ok(p) => p,
        Err(_) => return Verdict::Invalid(InvalidReason::Payload),
    };

    if payload.key_id != env.key_id {
        return Verdict::Invalid(InvalidReason::KeyIdBinding);
    }
    if payload.client != client.policy_client() {
        return Verdict::Invalid(InvalidReason::Client);
    }
    if let Some(uid) = known_user_id {
        if payload.subject_user_id != uid {
            return Verdict::Invalid(InvalidReason::Subject);
        }
    }

    if payload.expires_at <= now - EXPIRY_SKEW_SECS {
        return Verdict::Expired(payload);
    }
    Verdict::Valid(payload)
}

pub fn verify_blob(
    client: ClientKind,
    envelope_json: &str,
    known_user_id: Option<&str>,
    now: i64,
) -> Verdict {
    verify_blob_with_keys(client, envelope_json, trusted_keys(), known_user_id, now)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyOutcome {
    Unmanaged,
    Cleared,
    Accepted,
    RejectedDowngrade,
    KeptExpired,
    KeptUnverifiable,
    FailedClosed(InvalidReason),
}

pub fn apply_response(
    client: ClientKind,
    stored: Option<StoredClientPolicy>,
    blob: Option<&str>,
    org_access: Option<&str>,
    known_user_id: Option<&str>,
    now: i64,
) -> (Option<StoredClientPolicy>, ApplyOutcome) {
    apply_response_trusting(
        client,
        trusted_keys(),
        stored,
        blob,
        org_access,
        known_user_id,
        now,
    )
}

pub fn usable_stored_policy(
    stored: Option<StoredClientPolicy>,
    known_user_id: Option<&str>,
) -> Option<StoredClientPolicy> {
    usable_stored(trusted_keys(), stored, known_user_id)
}

fn usable_stored(
    keys: &[(&str, &str)],
    stored: Option<StoredClientPolicy>,
    known_user_id: Option<&str>,
) -> Option<StoredClientPolicy> {
    let stored = stored?;
    let Some(payload) = stored.payload.as_ref() else {
        return Some(stored);
    };
    if known_user_id.is_some_and(|uid| payload.subject_user_id != uid) {
        return None;
    }
    if carried_pubkey(keys, &payload.key_id).is_none() {
        return Some(StoredClientPolicy {
            payload: None,
            fail_closed: stored.fail_closed,
        });
    }
    Some(stored)
}

pub fn apply_response_trusting(
    client: ClientKind,
    keys: &[(&str, &str)],
    stored: Option<StoredClientPolicy>,
    blob: Option<&str>,
    org_access: Option<&str>,
    known_user_id: Option<&str>,
    now: i64,
) -> (Option<StoredClientPolicy>, ApplyOutcome) {
    let stored = usable_stored(keys, stored, known_user_id);
    let blob = match blob {
        Some(b) if !b.trim().is_empty() && b.trim() != "null" => b,
        _ if org_access == Some(ORG_ACCESS_ACTIVE) => {
            return (stored, ApplyOutcome::KeptUnverifiable);
        }
        _ => {
            return match stored {
                Some(_) => (None, ApplyOutcome::Cleared),
                None => (None, ApplyOutcome::Unmanaged),
            }
        }
    };
    apply_verdict(
        stored,
        verify_blob_with_keys(client, blob, keys, known_user_id, now),
    )
}

pub fn apply_verdict(
    stored: Option<StoredClientPolicy>,
    verdict: Verdict,
) -> (Option<StoredClientPolicy>, ApplyOutcome) {
    match verdict {
        Verdict::Invalid(InvalidReason::KeyId) => (stored, ApplyOutcome::KeptUnverifiable),
        Verdict::Invalid(reason) => {
            let mut next = stored.unwrap_or_default();
            next.fail_closed = true;
            (Some(next), ApplyOutcome::FailedClosed(reason))
        }
        Verdict::Expired(_) => match stored {
            Some(s) => (Some(s), ApplyOutcome::KeptExpired),
            None => (None, ApplyOutcome::KeptExpired),
        },
        Verdict::Valid(payload) => {
            if let Some(prev) = stored.as_ref().and_then(|s| s.payload.as_ref()) {
                if prev.org_id == payload.org_id && payload.policy_version < prev.policy_version {
                    return (stored, ApplyOutcome::RejectedDowngrade);
                }
            }
            (
                Some(StoredClientPolicy {
                    payload: Some(payload),
                    fail_closed: false,
                }),
                ApplyOutcome::Accepted,
            )
        }
    }
}

pub fn effective_policies(stored: Option<&StoredClientPolicy>) -> Option<Policies> {
    let stored = stored?;
    if stored.fail_closed {
        return Some(most_restrictive());
    }
    stored.payload.as_ref().map(|p| p.policies.clone())
}

pub fn valid_payload(stored: Option<&StoredClientPolicy>) -> Option<&PolicyPayload> {
    stored
        .filter(|s| !s.fail_closed)
        .and_then(|s| s.payload.as_ref())
}

pub fn forbids_export(stored: Option<&StoredClientPolicy>) -> bool {
    effective_policies(stored)
        .map(|p| p.forbid_export)
        .unwrap_or(false)
}

pub fn requires_account_link(stored: Option<&StoredClientPolicy>) -> bool {
    effective_policies(stored)
        .map(|p| p.require_account_link)
        .unwrap_or(false)
}

pub fn requires_server_check(stored: Option<&StoredClientPolicy>) -> bool {
    effective_policies(stored)
        .map(|p| p.require_server_check)
        .unwrap_or(false)
}

pub fn offline_grace_hours(stored: Option<&StoredClientPolicy>) -> Option<u32> {
    effective_policies(stored).and_then(|p| p.offline_grace_hours)
}

pub fn codes_locked_offline(
    stored: Option<&StoredClientPolicy>,
    last_server_check: Option<i64>,
    server_denied: bool,
    now: i64,
) -> bool {
    if !requires_server_check(stored) {
        return false;
    }
    if server_denied {
        return true;
    }
    let grace = match offline_grace_hours(stored) {
        Some(hours) => hours,
        None => return false,
    };
    let last = match last_server_check {
        Some(value) => value,
        None => return true,
    };
    now.saturating_sub(last) > i64::from(grace).saturating_mul(3600)
}

pub fn autolock_ceiling(stored: Option<&StoredClientPolicy>) -> Option<i64> {
    effective_policies(stored).and_then(|p| p.max_autolock_minutes)
}

pub fn version_floor(stored: Option<&StoredClientPolicy>) -> Option<String> {
    effective_policies(stored).and_then(|p| p.min_app_version)
}

fn version_parts(value: &str) -> Option<Vec<u64>> {
    let text = value.trim();
    if text.is_empty() {
        return None;
    }
    text.split('.')
        .map(|part| part.parse::<u64>().ok())
        .collect()
}

pub fn version_below_floor(current: &str, floor: Option<&str>) -> bool {
    let floor = match floor {
        Some(f) if !f.trim().is_empty() => f,
        _ => return false,
    };
    let (cur, min) = match (version_parts(current), version_parts(floor)) {
        (Some(a), Some(b)) => (a, b),
        _ => return false,
    };
    let len = cur.len().max(min.len());
    for i in 0..len {
        let a = cur.get(i).copied().unwrap_or(0);
        let b = min.get(i).copied().unwrap_or(0);
        if a != b {
            return a < b;
        }
    }
    false
}

pub fn update_required(stored: Option<&StoredClientPolicy>, current_version: &str) -> bool {
    version_below_floor(current_version, version_floor(stored).as_deref())
}

pub const DEFAULT_AUTOLOCK_MINUTES: i64 = 5;

pub fn clamp_autolock(minutes: i64, ceiling: Option<i64>) -> i64 {
    let minutes = if minutes < 0 { 0 } else { minutes };
    match ceiling {
        None => minutes,
        Some(c) => {
            let c = c.max(1);
            if minutes == 0 {
                c
            } else {
                minutes.min(c)
            }
        }
    }
}

pub fn effective_autolock(stored: Option<&StoredClientPolicy>, minutes: Option<i64>) -> i64 {
    clamp_autolock(
        minutes.unwrap_or(DEFAULT_AUTOLOCK_MINUTES),
        autolock_ceiling(stored),
    )
}

#[cfg(test)]
pub(crate) mod test_trust {
    use std::cell::Cell;

    use data_encoding::{BASE64, BASE64URL_NOPAD};
    use ed25519_dalek::{Signer, SigningKey};

    use crate::client::ClientKind;

    type Keys = &'static [(&'static str, &'static str)];

    thread_local! {
        static TRUSTED: Cell<Option<Keys>> = const { Cell::new(None) };
    }

    pub(crate) fn keys() -> Option<Keys> {
        TRUSTED.with(Cell::get)
    }

    pub(crate) struct PolicySigner {
        key: SigningKey,
        key_id: String,
    }

    impl PolicySigner {
        pub(crate) fn trusted() -> PolicySigner {
            let key = SigningKey::from_bytes(&rand::random());
            let public = BASE64.encode(key.verifying_key().as_bytes());
            let key_id = super::key_id_for_pubkey(&public).unwrap();
            let pair: (&'static str, &'static str) = (
                Box::leak(key_id.clone().into_boxed_str()),
                Box::leak(public.into_boxed_str()),
            );
            let keys: Keys = Box::leak(Box::new([pair]));
            TRUSTED.with(|trusted| trusted.set(Some(keys)));
            PolicySigner { key, key_id }
        }

        pub(crate) fn envelope(
            &self,
            client: ClientKind,
            org_id: &str,
            subject_user_id: &str,
            policies: serde_json::Value,
            now: i64,
        ) -> serde_json::Value {
            let payload = serde_json::to_vec(&serde_json::json!({
                "client": client.policy_client(),
                "org_id": org_id,
                "org_name": "Acme Ltd",
                "policy_version": 1,
                "subject_user_id": subject_user_id,
                "issued_at": now,
                "expires_at": now + 7 * 86_400,
                "key_id": self.key_id,
                "policies": policies,
            }))
            .unwrap();
            serde_json::json!({
                "format": 1,
                "alg": "ed25519",
                "key_id": self.key_id,
                "payload": BASE64URL_NOPAD.encode(&payload),
                "signature": BASE64URL_NOPAD.encode(&self.key.sign(&payload).to_bytes()),
            })
        }
    }

    impl Drop for PolicySigner {
        fn drop(&mut self) {
            TRUSTED.with(|trusted| trusted.set(None));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    static TEST_SEED: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();

    const NOW: i64 = 1_770_000_000;
    const ACME: &str = "3f2b8c1e-6a4d-4e0b-9c7a-2d5e8f1a4b6c";
    const OTHER_ORG: &str = "5d0c7a2e-1b3f-4c8d-9e6a-7f2b4c1d8e90";
    const ACCOUNT: &str = "8c4d2b1a-7e6f-4a3b-9c2d-1e0f5a6b7c8d";
    const OTHER_ACCOUNT: &str = "2e9a7c5b-3d1f-4b8e-a6c4-9f0d1e2b3a4c";

    const BACKEND_FIXTURE_PUBKEY_B64: &str = "UvcPGLL/TKa68N/7LkLZpZj5KqrFnl1gUnt/TbPyna0=";
    const BACKEND_FIXTURE_KEY_ID: &str = "1475406b8ed71233";
    const BACKEND_FIXTURE_ENVELOPE: &str = concat!(
        r#"{"alg":"ed25519","format":1,"key_id":"1475406b8ed71233","payload":""#,
        "eyJjbGllbnQiOiJkZXNrdG9wIiwiZXhwaXJlc19hdCI6MTc3MDYwNDgwMCwiaXNzdWVkX2F0Ijox",
        "NzcwMDAwMDAwLCJrZXlfaWQiOiIxNDc1NDA2YjhlZDcxMjMzIiwib3JnX2lkIjoiM2YyYjhjMWUt",
        "NmE0ZC00ZTBiLTljN2EtMmQ1ZThmMWE0YjZjIiwib3JnX25hbWUiOiJCYWNrZW5kIGZpeHR1cmUi",
        "LCJwb2xpY2llcyI6eyJmb3JiaWRfZXhwb3J0Ijp0cnVlLCJtYXhfYXV0b2xvY2tfbWludXRlcyI6",
        "MTUsIm1pbl9hcHBfdmVyc2lvbiI6IjAuMS4yOCIsInJlcXVpcmVfYWNjb3VudF9saW5rIjp0cnVl",
        "LCJyZXF1aXJlX3Bhc3Njb2RlIjp0cnVlfSwicG9saWN5X3ZlcnNpb24iOjcsInN1YmplY3RfdXNl",
        "cl9pZCI6IjhjNGQyYjFhLTdlNmYtNGEzYi05YzJkLTFlMGY1YTZiN2M4ZCJ9",
        r#"","signature":"NJuz_TquyHPBky3J-183dJqvkf4W1oU6SjlM1bKEaomIQp_YT3N--3_f9nWUy6S6CelBmzl-x6J2eFpU95zYCg"}"#,
    );

    fn signing_key() -> SigningKey {
        SigningKey::from_bytes(TEST_SEED.get_or_init(rand::random))
    }

    fn test_pubkey_b64() -> String {
        BASE64.encode(signing_key().verifying_key().as_bytes())
    }

    fn test_key_id() -> String {
        key_id_for_pubkey(&test_pubkey_b64()).unwrap()
    }

    fn canonical(value: &serde_json::Value) -> Vec<u8> {
        serde_json::to_vec(value).unwrap()
    }

    fn payload_json(
        client: &str,
        org_id: &str,
        policy_version: i64,
        subject_user_id: &str,
        expires_at: i64,
        key_id: &str,
        policies: serde_json::Value,
    ) -> serde_json::Value {
        serde_json::json!({
            "client": client,
            "expires_at": expires_at,
            "issued_at": expires_at - 7 * 86_400,
            "key_id": key_id,
            "org_id": org_id,
            "org_name": "Acme Ltd",
            "policies": policies,
            "policy_version": policy_version,
            "subject_user_id": subject_user_id,
        })
    }

    fn all_policies() -> serde_json::Value {
        serde_json::json!({
            "forbid_export": true,
            "max_autolock_minutes": 15,
            "min_app_version": "0.1.28",
            "require_account_link": true,
            "require_passcode": true,
        })
    }

    fn envelope_for(payload: &serde_json::Value) -> String {
        envelope_signed_by(payload, &signing_key(), &test_key_id())
    }

    fn envelope_signed_by(payload: &serde_json::Value, key: &SigningKey, key_id: &str) -> String {
        let bytes = canonical(payload);
        let sig = key.sign(&bytes);
        serde_json::to_string(&serde_json::json!({
            "format": 1,
            "alg": "ed25519",
            "key_id": key_id,
            "payload": BASE64URL_NOPAD.encode(&bytes),
            "signature": BASE64URL_NOPAD.encode(&sig.to_bytes()),
        }))
        .unwrap()
    }

    fn verify(envelope: &str, known_user_id: Option<&str>) -> Verdict {
        let (key_id, pubkey) = (test_key_id(), test_pubkey_b64());
        verify_blob_with_keys(
            ClientKind::Desktop,
            envelope,
            &[(&key_id, &pubkey)],
            known_user_id,
            NOW,
        )
    }

    fn apply(
        stored: Option<StoredClientPolicy>,
        blob: Option<&str>,
        org_access: Option<&str>,
    ) -> (Option<StoredClientPolicy>, ApplyOutcome) {
        let (key_id, pubkey) = (test_key_id(), test_pubkey_b64());
        apply_response_trusting(
            ClientKind::Desktop,
            &[(&key_id, &pubkey)],
            stored,
            blob,
            org_access,
            Some(ACCOUNT),
            NOW,
        )
    }

    fn envelope_with_a_forged_signature() -> String {
        envelope_signed_by(
            &payload_json(
                "desktop",
                ACME,
                7,
                ACCOUNT,
                NOW + 86_400,
                &test_key_id(),
                all_policies(),
            ),
            &SigningKey::from_bytes(&rand::random()),
            &test_key_id(),
        )
    }

    fn envelope_under_a_key_we_do_not_carry() -> String {
        let other = SigningKey::from_bytes(&rand::random());
        let other_id = key_id_for_pubkey(&BASE64.encode(other.verifying_key().as_bytes())).unwrap();
        envelope_signed_by(
            &payload_json(
                "desktop",
                ACME,
                9,
                ACCOUNT,
                NOW + 86_400,
                &other_id,
                all_policies(),
            ),
            &other,
            &other_id,
        )
    }

    fn good_envelope() -> String {
        envelope_for(&payload_json(
            "desktop",
            ACME,
            7,
            ACCOUNT,
            NOW + 7 * 86_400,
            &test_key_id(),
            all_policies(),
        ))
    }

    #[test]
    fn every_trusted_key_matches_its_key_id() {
        for (key_id, pubkey) in TRUSTED_POLICY_KEYS {
            let raw = BASE64.decode(pubkey.as_bytes()).unwrap();
            assert_eq!(raw.len(), 32, "a trusted key must be a raw Ed25519 key");
            assert!(decode_pubkey(pubkey).is_some());
            assert_eq!(key_id_for_pubkey(pubkey).as_deref(), Some(*key_id));
        }
    }

    #[test]
    fn the_development_key_is_not_trusted() {
        assert!(TRUSTED_POLICY_KEYS
            .iter()
            .all(|(key_id, _)| *key_id != "d3cef4c1c5a5417a"));
    }

    #[test]
    fn the_server_is_told_every_trusted_key_id() {
        let told = trusted_policy_key_ids();
        let told: Vec<&str> = told.split(',').filter(|id| !id.is_empty()).collect();
        let trusted: Vec<&str> = TRUSTED_POLICY_KEYS.iter().map(|(id, _)| *id).collect();
        assert_eq!(told, trusted);
    }

    #[test]
    fn a_policy_stored_under_the_development_key_is_not_applied_after_an_upgrade() {
        let mut stored = stored_with(
            ACME,
            7,
            Policies {
                forbid_export: true,
                ..Default::default()
            },
        );
        stored.fail_closed = true;
        if let Some(payload) = stored.payload.as_mut() {
            payload.key_id = "d3cef4c1c5a5417a".into();
        }
        let usable = usable_stored_policy(Some(stored), Some(ACCOUNT)).unwrap();
        assert!(usable.payload.is_none());
        assert!(usable.fail_closed);
    }

    #[test]
    fn a_policy_stored_for_another_account_is_dropped() {
        let stored = stored_with(ACME, 7, Policies::default());
        assert!(usable_stored_policy(Some(stored), Some("another-account")).is_none());
    }

    #[test]
    fn a_valid_blob_is_accepted() {
        match verify(&good_envelope(), Some(ACCOUNT)) {
            Verdict::Valid(p) => {
                assert_eq!(p.org_id, ACME);
                assert_eq!(p.org_name, "Acme Ltd");
                assert_eq!(p.policy_version, 7);
                assert_eq!(p.subject_user_id, ACCOUNT);
                assert!(p.policies.forbid_export);
                assert!(p.policies.require_account_link);
                assert!(p.policies.require_passcode);
                assert_eq!(p.policies.max_autolock_minutes, Some(15));
                assert_eq!(p.policies.min_app_version.as_deref(), Some("0.1.28"));
            }
            other => panic!("expected Valid, got {other:?}"),
        }
    }

    #[test]
    fn backend_signed_fixture_is_accepted() {
        assert_eq!(
            key_id_for_pubkey(BACKEND_FIXTURE_PUBKEY_B64).as_deref(),
            Some(BACKEND_FIXTURE_KEY_ID)
        );

        match verify_blob_with_keys(
            ClientKind::Desktop,
            BACKEND_FIXTURE_ENVELOPE,
            &[(BACKEND_FIXTURE_KEY_ID, BACKEND_FIXTURE_PUBKEY_B64)],
            Some(ACCOUNT),
            NOW,
        ) {
            Verdict::Valid(payload) => {
                assert_eq!(payload.org_id, ACME);
                assert_eq!(payload.org_name, "Backend fixture");
                assert_eq!(payload.policy_version, 7);
                assert_eq!(payload.subject_user_id, ACCOUNT);
            }
            other => panic!("expected backend fixture to be valid, got {other:?}"),
        }
    }

    #[test]
    fn subject_check_is_skipped_when_the_user_id_is_unknown() {
        assert!(matches!(verify(&good_envelope(), None), Verdict::Valid(_)));
    }

    #[test]
    fn a_tampered_payload_is_rejected() {
        let env = good_envelope();
        let mut value: serde_json::Value = serde_json::from_str(&env).unwrap();
        let payload = value["payload"].as_str().unwrap().to_string();
        let mut bytes = BASE64URL_NOPAD.decode(payload.as_bytes()).unwrap();
        let text = String::from_utf8(bytes.clone()).unwrap();
        let edited = text.replace("\"policy_version\":7", "\"policy_version\":9");
        assert_ne!(edited, text);
        bytes = edited.into_bytes();
        value["payload"] = serde_json::Value::String(BASE64URL_NOPAD.encode(&bytes));
        assert_eq!(
            verify(&serde_json::to_string(&value).unwrap(), Some(ACCOUNT)),
            Verdict::Invalid(InvalidReason::Signature)
        );
    }

    #[test]
    fn a_signature_from_another_key_is_rejected() {
        let other = SigningKey::from_bytes(&rand::random());
        let env = envelope_signed_by(
            &payload_json(
                "desktop",
                ACME,
                7,
                ACCOUNT,
                NOW + 86_400,
                &test_key_id(),
                all_policies(),
            ),
            &other,
            &test_key_id(),
        );
        assert_eq!(
            verify(&env, Some(ACCOUNT)),
            Verdict::Invalid(InvalidReason::Signature)
        );
    }

    #[test]
    fn a_blob_signed_by_a_key_we_do_not_carry_is_rejected() {
        let other = SigningKey::from_bytes(&rand::random());
        let other_id = key_id_for_pubkey(&BASE64.encode(other.verifying_key().as_bytes())).unwrap();
        let env = envelope_signed_by(
            &payload_json(
                "desktop",
                ACME,
                7,
                ACCOUNT,
                NOW + 86_400,
                &other_id,
                all_policies(),
            ),
            &other,
            &other_id,
        );
        assert_eq!(
            verify(&env, Some(ACCOUNT)),
            Verdict::Invalid(InvalidReason::KeyId)
        );
        assert_eq!(
            verify_blob(ClientKind::Desktop, &env, Some(ACCOUNT), NOW),
            Verdict::Invalid(InvalidReason::KeyId)
        );
    }

    #[test]
    fn a_payload_key_id_that_disagrees_with_the_envelope_is_rejected() {
        let env = envelope_for(&payload_json(
            "desktop",
            ACME,
            7,
            ACCOUNT,
            NOW + 86_400,
            "0000000000000000",
            all_policies(),
        ));
        assert_eq!(
            verify(&env, Some(ACCOUNT)),
            Verdict::Invalid(InvalidReason::KeyIdBinding)
        );
    }

    #[test]
    fn a_blob_minted_for_the_extension_is_rejected() {
        let env = envelope_for(&payload_json(
            "extension",
            ACME,
            7,
            ACCOUNT,
            NOW + 86_400,
            &test_key_id(),
            all_policies(),
        ));
        assert_eq!(
            verify(&env, Some(ACCOUNT)),
            Verdict::Invalid(InvalidReason::Client)
        );
    }

    #[test]
    fn each_client_accepts_only_the_blobs_minted_for_it() {
        let (key_id, pubkey) = (test_key_id(), test_pubkey_b64());
        let keys = [(key_id.as_str(), pubkey.as_str())];
        let android = envelope_for(&payload_json(
            "android",
            ACME,
            7,
            ACCOUNT,
            NOW + 86_400,
            &test_key_id(),
            all_policies(),
        ));
        assert!(matches!(
            verify_blob_with_keys(ClientKind::Android, &android, &keys, Some(ACCOUNT), NOW),
            Verdict::Valid(_)
        ));
        assert_eq!(
            verify(&android, Some(ACCOUNT)),
            Verdict::Invalid(InvalidReason::Client)
        );
        assert_eq!(
            verify_blob_with_keys(
                ClientKind::Android,
                &good_envelope(),
                &keys,
                Some(ACCOUNT),
                NOW
            ),
            Verdict::Invalid(InvalidReason::Client)
        );
    }

    #[test]
    fn a_blob_for_another_account_is_rejected() {
        assert_eq!(
            verify(&good_envelope(), Some(OTHER_ACCOUNT)),
            Verdict::Invalid(InvalidReason::Subject)
        );
    }

    #[test]
    fn a_wrong_format_or_algorithm_is_rejected() {
        for (field, value) in [
            ("format", serde_json::json!(2)),
            ("alg", serde_json::json!("rsa")),
        ] {
            let mut env: serde_json::Value = serde_json::from_str(&good_envelope()).unwrap();
            env[field] = value;
            assert_eq!(
                verify(&serde_json::to_string(&env).unwrap(), Some(ACCOUNT)),
                Verdict::Invalid(InvalidReason::Algorithm)
            );
        }
    }

    #[test]
    fn garbage_is_rejected_without_panicking() {
        assert_eq!(
            verify("", Some(ACCOUNT)),
            Verdict::Invalid(InvalidReason::Envelope)
        );
        assert_eq!(
            verify("{", Some(ACCOUNT)),
            Verdict::Invalid(InvalidReason::Envelope)
        );
        assert_eq!(
            verify("{\"format\":1}", Some(ACCOUNT)),
            Verdict::Invalid(InvalidReason::Envelope)
        );
        let mut env: serde_json::Value = serde_json::from_str(&good_envelope()).unwrap();
        env["signature"] = serde_json::json!("not base64!!!");
        assert_eq!(
            verify(&serde_json::to_string(&env).unwrap(), Some(ACCOUNT)),
            Verdict::Invalid(InvalidReason::Encoding)
        );
        let mut env: serde_json::Value = serde_json::from_str(&good_envelope()).unwrap();
        env["signature"] = serde_json::json!(BASE64URL_NOPAD.encode(&[0u8; 32]));
        assert_eq!(
            verify(&serde_json::to_string(&env).unwrap(), Some(ACCOUNT)),
            Verdict::Invalid(InvalidReason::Encoding)
        );
    }

    #[test]
    fn signed_but_unparseable_payload_is_rejected() {
        let bytes = b"this is signed, and it is not a policy".to_vec();
        let sig = signing_key().sign(&bytes);
        let env = serde_json::to_string(&serde_json::json!({
            "format": 1,
            "alg": "ed25519",
            "key_id": test_key_id(),
            "payload": BASE64URL_NOPAD.encode(&bytes),
            "signature": BASE64URL_NOPAD.encode(&sig.to_bytes()),
        }))
        .unwrap();
        assert_eq!(
            verify(&env, Some(ACCOUNT)),
            Verdict::Invalid(InvalidReason::Payload)
        );
    }

    #[test]
    fn expiry_is_checked_with_five_minutes_of_slack() {
        let expired = envelope_for(&payload_json(
            "desktop",
            ACME,
            7,
            ACCOUNT,
            NOW - 600,
            &test_key_id(),
            all_policies(),
        ));
        assert!(matches!(
            verify(&expired, Some(ACCOUNT)),
            Verdict::Expired(_)
        ));

        let borderline = envelope_for(&payload_json(
            "desktop",
            ACME,
            7,
            ACCOUNT,
            NOW - 60,
            &test_key_id(),
            all_policies(),
        ));
        assert!(matches!(
            verify(&borderline, Some(ACCOUNT)),
            Verdict::Valid(_)
        ));
    }

    #[test]
    fn padded_base64url_still_verifies() {
        let payload = payload_json(
            "desktop",
            ACME,
            7,
            ACCOUNT,
            NOW + 86_400,
            &test_key_id(),
            all_policies(),
        );
        let bytes = canonical(&payload);
        let sig = signing_key().sign(&bytes);
        let env = serde_json::to_string(&serde_json::json!({
            "format": 1,
            "alg": "ed25519",
            "key_id": test_key_id(),
            "payload": data_encoding::BASE64URL.encode(&bytes),
            "signature": data_encoding::BASE64URL.encode(&sig.to_bytes()),
        }))
        .unwrap();
        assert!(matches!(verify(&env, Some(ACCOUNT)), Verdict::Valid(_)));
    }

    fn stored_with(org_id: &str, version: i64, policies: Policies) -> StoredClientPolicy {
        StoredClientPolicy {
            payload: Some(PolicyPayload {
                client: "desktop".into(),
                org_id: org_id.into(),
                org_name: "Acme Ltd".into(),
                policy_version: version,
                subject_user_id: ACCOUNT.to_string(),
                issued_at: NOW,
                expires_at: NOW + 7 * 86_400,
                key_id: test_key_id(),
                policies,
            }),
            fail_closed: false,
        }
    }

    fn valid_verdict(org_id: &str, version: i64) -> Verdict {
        match verify(
            &envelope_for(&payload_json(
                "desktop",
                org_id,
                version,
                ACCOUNT,
                NOW + 86_400,
                &test_key_id(),
                all_policies(),
            )),
            Some(ACCOUNT),
        ) {
            Verdict::Valid(p) => Verdict::Valid(p),
            other => panic!("fixture is not valid: {other:?}"),
        }
    }

    #[test]
    fn no_policy_field_and_nothing_stored_is_unmanaged() {
        let (next, outcome) = apply(None, None, None);
        assert!(next.is_none());
        assert_eq!(outcome, ApplyOutcome::Unmanaged);
        assert!(effective_policies(next.as_ref()).is_none());
    }

    #[test]
    fn no_policy_field_clears_a_stored_policy() {
        let stored = stored_with(ACME, 7, most_restrictive());
        let (next, outcome) = apply(Some(stored), None, None);
        assert!(next.is_none());
        assert_eq!(outcome, ApplyOutcome::Cleared);
        assert!(effective_policies(next.as_ref()).is_none());
    }

    #[test]
    fn a_null_policy_field_is_the_same_as_no_field() {
        let stored = stored_with(ACME, 7, Policies::default());
        let (next, outcome) = apply(Some(stored), Some("null"), None);
        assert!(next.is_none());
        assert_eq!(outcome, ApplyOutcome::Cleared);
    }

    #[test]
    fn an_invalid_blob_fails_closed_to_most_restrictive() {
        let (next, outcome) = apply(None, Some(&envelope_with_a_forged_signature()), None);
        assert!(matches!(outcome, ApplyOutcome::FailedClosed(_)));
        let effective = effective_policies(next.as_ref()).unwrap();
        assert_eq!(effective, most_restrictive());
        assert!(effective.forbid_export);
        assert!(effective.require_account_link);
        assert_eq!(effective.max_autolock_minutes, Some(1));
        assert!(effective.min_app_version.is_none());
        assert!(!update_required(next.as_ref(), "0.0.1"));
    }

    #[test]
    fn fail_closed_overrides_a_previously_accepted_policy() {
        let permissive = stored_with(ACME, 7, Policies::default());
        assert_eq!(
            effective_policies(Some(&permissive)).unwrap(),
            Policies::default()
        );

        let (next, _) = apply(
            Some(permissive),
            Some(&envelope_with_a_forged_signature()),
            None,
        );
        assert_eq!(
            effective_policies(next.as_ref()).unwrap(),
            most_restrictive()
        );
        assert_eq!(
            next.as_ref()
                .unwrap()
                .payload
                .as_ref()
                .unwrap()
                .policy_version,
            7
        );
    }

    #[test]
    fn a_blob_under_a_key_we_do_not_carry_keeps_the_stored_policy() {
        let stored = stored_with(ACME, 7, Policies::default());
        let (next, outcome) = apply(
            Some(stored.clone()),
            Some(&envelope_under_a_key_we_do_not_carry()),
            Some(ORG_ACCESS_ACTIVE),
        );
        assert_eq!(outcome, ApplyOutcome::KeptUnverifiable);
        assert_eq!(next, Some(stored));
    }

    #[test]
    fn a_blob_under_a_key_we_do_not_carry_never_locks_an_unmanaged_install() {
        let (next, outcome) = apply(
            None,
            Some(&envelope_under_a_key_we_do_not_carry()),
            Some(ORG_ACCESS_ACTIVE),
        );
        assert_eq!(outcome, ApplyOutcome::KeptUnverifiable);
        assert!(effective_policies(next.as_ref()).is_none());
    }

    #[test]
    fn no_policy_for_a_managed_member_keeps_the_stored_policy() {
        let stored = stored_with(ACME, 7, most_restrictive());
        let (next, outcome) = apply(Some(stored.clone()), None, Some(ORG_ACCESS_ACTIVE));
        assert_eq!(outcome, ApplyOutcome::KeptUnverifiable);
        assert_eq!(next, Some(stored));
    }

    #[test]
    fn no_policy_for_a_revoked_member_clears_the_stored_policy() {
        let stored = stored_with(ACME, 7, most_restrictive());
        let (next, outcome) = apply(Some(stored), None, Some("revoked"));
        assert_eq!(outcome, ApplyOutcome::Cleared);
        assert!(next.is_none());
    }

    #[test]
    fn a_policy_of_another_account_is_never_kept() {
        let mut stored = stored_with(ACME, 7, most_restrictive());
        stored.payload.as_mut().unwrap().subject_user_id = OTHER_ACCOUNT.into();
        let (next, _) = apply(Some(stored.clone()), None, Some(ORG_ACCESS_ACTIVE));
        assert!(next.is_none());
        let (next, _) = apply(
            Some(stored),
            Some(&envelope_under_a_key_we_do_not_carry()),
            Some(ORG_ACCESS_ACTIVE),
        );
        assert!(effective_policies(next.as_ref()).is_none());
    }

    #[test]
    fn a_stored_policy_under_a_key_we_do_not_carry_does_not_block_a_lower_version() {
        let mut stored = stored_with(ACME, 9, most_restrictive());
        stored.payload.as_mut().unwrap().key_id = "d3cef4c1c5a5417a".into();
        let fresh = envelope_for(&payload_json(
            "desktop",
            ACME,
            2,
            ACCOUNT,
            NOW + 86_400,
            &test_key_id(),
            serde_json::json!({}),
        ));
        let (next, outcome) = apply(Some(stored), Some(&fresh), Some(ORG_ACCESS_ACTIVE));
        assert_eq!(outcome, ApplyOutcome::Accepted);
        assert_eq!(next.unwrap().payload.unwrap().policy_version, 2);
    }

    #[test]
    fn a_stored_policy_under_a_key_we_do_not_carry_is_dropped_on_the_next_answer() {
        let mut stored = stored_with(ACME, 9, most_restrictive());
        stored.payload.as_mut().unwrap().key_id = "d3cef4c1c5a5417a".into();
        let (next, _) = apply(Some(stored), None, Some(ORG_ACCESS_ACTIVE));
        assert!(effective_policies(next.as_ref()).is_none());
    }

    #[test]
    fn a_valid_blob_is_stored_and_clears_fail_closed() {
        let mut stored = stored_with(ACME, 7, Policies::default());
        stored.fail_closed = true;
        let (next, outcome) = apply_verdict(Some(stored), valid_verdict(ACME, 8));
        assert_eq!(outcome, ApplyOutcome::Accepted);
        let next = next.unwrap();
        assert!(!next.fail_closed);
        assert_eq!(next.payload.as_ref().unwrap().policy_version, 8);
    }

    #[test]
    fn an_older_policy_version_for_the_same_org_is_a_downgrade() {
        let stored = stored_with(ACME, 7, Policies::default());
        let (next, outcome) = apply_verdict(Some(stored), valid_verdict(ACME, 6));
        assert_eq!(outcome, ApplyOutcome::RejectedDowngrade);
        assert_eq!(next.unwrap().payload.unwrap().policy_version, 7);
    }

    #[test]
    fn an_equal_policy_version_is_accepted_as_a_refresh() {
        let stored = stored_with(ACME, 7, Policies::default());
        let (next, outcome) = apply_verdict(Some(stored), valid_verdict(ACME, 7));
        assert_eq!(outcome, ApplyOutcome::Accepted);
        assert_eq!(next.unwrap().payload.unwrap().policy_version, 7);
    }

    #[test]
    fn a_different_org_is_accepted_even_with_a_lower_version() {
        let stored = stored_with(ACME, 7, Policies::default());
        let (next, outcome) = apply_verdict(Some(stored), valid_verdict(OTHER_ORG, 1));
        assert_eq!(outcome, ApplyOutcome::Accepted);
        let payload = next.unwrap().payload.unwrap();
        assert_eq!(payload.org_id, OTHER_ORG);
        assert_eq!(payload.policy_version, 1);
    }

    #[test]
    fn an_expired_blob_never_replaces_the_stored_one() {
        let stored = stored_with(ACME, 7, Policies::default());
        let expired = match verify(
            &envelope_for(&payload_json(
                "desktop",
                ACME,
                9,
                ACCOUNT,
                NOW - 86_400,
                &test_key_id(),
                all_policies(),
            )),
            Some(ACCOUNT),
        ) {
            Verdict::Expired(p) => Verdict::Expired(p),
            other => panic!("fixture is not expired: {other:?}"),
        };
        let (next, outcome) = apply_verdict(Some(stored), expired);
        assert_eq!(outcome, ApplyOutcome::KeptExpired);
        assert_eq!(next.unwrap().payload.unwrap().policy_version, 7);
    }

    #[test]
    fn an_unmanaged_install_enforces_nothing() {
        assert!(effective_policies(None).is_none());
        assert!(!forbids_export(None));
        assert!(!requires_account_link(None));
        assert!(autolock_ceiling(None).is_none());
        assert!(version_floor(None).is_none());
        assert!(!update_required(None, "0.0.1"));
        assert_eq!(effective_autolock(None, Some(30)), 30);
        assert_eq!(effective_autolock(None, None), DEFAULT_AUTOLOCK_MINUTES);
        assert_eq!(effective_autolock(None, Some(0)), 0);
    }

    #[test]
    fn an_empty_stored_record_enforces_nothing() {
        let empty = StoredClientPolicy::default();
        assert!(effective_policies(Some(&empty)).is_none());
        assert!(!forbids_export(Some(&empty)));
    }

    #[test]
    fn each_switch_reaches_its_own_accessor() {
        let stored = stored_with(
            ACME,
            7,
            Policies {
                require_account_link: true,
                require_server_check: true,
                offline_grace_hours: Some(72),
                require_passcode: true,
                forbid_export: true,
                max_autolock_minutes: Some(15),
                min_app_version: Some("0.1.30".into()),
            },
        );
        assert!(forbids_export(Some(&stored)));
        assert!(requires_account_link(Some(&stored)));
        assert!(requires_server_check(Some(&stored)));
        assert_eq!(offline_grace_hours(Some(&stored)), Some(72));
        assert_eq!(autolock_ceiling(Some(&stored)), Some(15));
        assert_eq!(version_floor(Some(&stored)).as_deref(), Some("0.1.30"));
        assert!(update_required(Some(&stored), "0.1.28"));
        assert!(!update_required(Some(&stored), "0.1.30"));
        assert!(!update_required(Some(&stored), "0.2.0"));
    }

    const HOUR: i64 = 3_600;

    fn managed_with_check() -> StoredClientPolicy {
        stored_with(
            ACME,
            3,
            Policies {
                require_server_check: true,
                offline_grace_hours: Some(72),
                ..Default::default()
            },
        )
    }

    fn managed_without_check() -> StoredClientPolicy {
        stored_with(ACME, 3, Policies::default())
    }

    #[test]
    fn a_managed_member_offline_inside_the_window_keeps_working() {
        let policy = managed_with_check();
        assert!(!codes_locked_offline(
            Some(&policy),
            Some(NOW - HOUR),
            false,
            NOW
        ));
        assert!(!codes_locked_offline(
            Some(&policy),
            Some(NOW - 71 * HOUR),
            false,
            NOW
        ));
        assert!(!codes_locked_offline(
            Some(&policy),
            Some(NOW - 72 * HOUR),
            false,
            NOW
        ));
    }

    #[test]
    fn a_managed_member_offline_past_the_window_is_locked_completely() {
        let policy = managed_with_check();
        assert!(codes_locked_offline(
            Some(&policy),
            Some(NOW - 72 * HOUR - 1),
            false,
            NOW
        ));
        assert!(codes_locked_offline(
            Some(&policy),
            Some(NOW - 30 * 24 * HOUR),
            false,
            NOW
        ));
    }

    #[test]
    fn a_refused_account_is_locked_at_once_whatever_the_window_says() {
        let policy = managed_with_check();
        assert!(codes_locked_offline(
            Some(&policy),
            Some(NOW - 1),
            true,
            NOW
        ));
        assert!(codes_locked_offline(Some(&policy), Some(NOW), true, NOW));
    }

    #[test]
    fn reconnecting_after_a_lock_restores_everything() {
        let policy = managed_with_check();
        assert!(codes_locked_offline(
            Some(&policy),
            Some(NOW - 7 * 24 * HOUR),
            false,
            NOW
        ));
        assert!(!codes_locked_offline(Some(&policy), Some(NOW), false, NOW));
    }

    #[test]
    fn never_having_checked_is_locked_rather_than_trusted() {
        assert!(codes_locked_offline(
            Some(&managed_with_check()),
            None,
            false,
            NOW
        ));
    }

    #[test]
    fn a_clock_that_ran_backwards_does_not_unlock_or_lock() {
        let policy = managed_with_check();
        assert!(!codes_locked_offline(
            Some(&policy),
            Some(NOW + 10 * HOUR),
            false,
            NOW
        ));
    }

    #[test]
    fn an_affiliated_member_and_a_personal_user_are_never_locked() {
        for stamp in [
            None,
            Some(NOW),
            Some(NOW - HOUR),
            Some(NOW - 72 * HOUR - 1),
            Some(NOW - 365 * 24 * HOUR),
        ] {
            for denied in [false, true] {
                assert!(
                    !codes_locked_offline(None, stamp, denied, NOW),
                    "an unmanaged install was locked: stamp={stamp:?} denied={denied}"
                );
            }
        }
    }

    #[test]
    fn a_managed_member_without_the_switch_is_never_locked() {
        let policy = managed_without_check();
        for stamp in [None, Some(NOW), Some(NOW - 365 * 24 * HOUR)] {
            for denied in [false, true] {
                assert!(
                    !codes_locked_offline(Some(&policy), stamp, denied, NOW),
                    "a member of an organization that never asked for this was locked"
                );
            }
        }
    }

    #[test]
    fn the_switch_without_a_window_enforces_nothing() {
        let policy = stored_with(
            ACME,
            3,
            Policies {
                require_server_check: true,
                offline_grace_hours: None,
                ..Default::default()
            },
        );
        assert!(!codes_locked_offline(
            Some(&policy),
            Some(NOW - 365 * 24 * HOUR),
            false,
            NOW
        ));
        assert!(codes_locked_offline(Some(&policy), Some(NOW), true, NOW));
    }

    #[test]
    fn the_fail_closed_fallback_requires_checking_in_hourly() {
        let fallback = most_restrictive();
        assert!(fallback.require_server_check);
        assert_eq!(fallback.offline_grace_hours, Some(1));

        let mut stored = managed_without_check();
        stored.fail_closed = true;
        assert!(requires_server_check(Some(&stored)));
        assert!(!codes_locked_offline(
            Some(&stored),
            Some(NOW - 30 * 60),
            false,
            NOW
        ));
        assert!(codes_locked_offline(
            Some(&stored),
            Some(NOW - 2 * HOUR),
            false,
            NOW
        ));
    }

    #[test]
    fn the_old_and_new_switch_names_are_read_independently() {
        let parsed: Policies = serde_json::from_str(
            r#"{"require_account_link":true,"require_server_check":true,"offline_grace_hours":48}"#,
        )
        .expect("policies parse");
        assert!(parsed.require_account_link);
        assert!(parsed.require_server_check);
        assert_eq!(parsed.offline_grace_hours, Some(48));

        let old: Policies =
            serde_json::from_str(r#"{"require_account_link":true}"#).expect("policies parse");
        assert!(old.require_account_link);
        assert!(!old.require_server_check);
        assert_eq!(old.offline_grace_hours, None);
    }

    #[test]
    fn version_floor_compares_component_by_component() {
        assert!(version_below_floor("0.1.27", Some("0.1.28")));
        assert!(version_below_floor("0.1.9", Some("0.1.28")));
        assert!(version_below_floor("0.9.99", Some("1.0.0")));
        assert!(!version_below_floor("0.1.28", Some("0.1.28")));
        assert!(!version_below_floor("0.1.29", Some("0.1.28")));
        assert!(!version_below_floor("1.0.0", Some("0.99.99")));
    }

    #[test]
    fn missing_version_components_count_as_zero() {
        assert!(!version_below_floor("0.2", Some("0.2.0")));
        assert!(!version_below_floor("0.2.0", Some("0.2")));
        assert!(version_below_floor("0.2", Some("0.2.1")));
        assert!(!version_below_floor("2", Some("1.9.9")));
        assert!(version_below_floor("1", Some("2")));
    }

    #[test]
    fn an_unparseable_version_is_never_below_the_floor() {
        assert!(!version_below_floor("0.1.28-beta.1", Some("0.2.0")));
        assert!(!version_below_floor("dev", Some("0.2.0")));
        assert!(!version_below_floor("", Some("0.2.0")));
        assert!(!version_below_floor("0.1.28", Some("latest")));
        assert!(!version_below_floor("0.1.28", Some("")));
        assert!(!version_below_floor("0.1.28", Some("   ")));
        assert!(!version_below_floor("0.1.28", None));
        assert!(!version_below_floor("0.1.-3", Some("0.2.0")));
    }

    #[test]
    fn autolock_is_clamped_to_the_ceiling() {
        assert_eq!(clamp_autolock(30, Some(15)), 15);
        assert_eq!(clamp_autolock(15, Some(15)), 15);
        assert_eq!(clamp_autolock(5, Some(15)), 5);
        assert_eq!(clamp_autolock(1, Some(15)), 1);
    }

    #[test]
    fn never_lock_becomes_the_ceiling() {
        assert_eq!(clamp_autolock(0, Some(15)), 15);
        assert_eq!(clamp_autolock(0, Some(1)), 1);
        assert_eq!(clamp_autolock(0, None), 0);
    }

    #[test]
    fn autolock_without_a_ceiling_is_left_alone() {
        assert_eq!(clamp_autolock(30, None), 30);
        assert_eq!(clamp_autolock(5, None), 5);
        assert_eq!(clamp_autolock(-7, None), 0);
        assert_eq!(clamp_autolock(-7, Some(15)), 15);
    }

    #[test]
    fn a_nonsensical_ceiling_is_treated_as_one_minute() {
        assert_eq!(clamp_autolock(30, Some(0)), 1);
        assert_eq!(clamp_autolock(30, Some(-5)), 1);
    }

    #[test]
    fn effective_autolock_reads_the_ceiling_from_the_policy() {
        let stored = stored_with(
            ACME,
            7,
            Policies {
                max_autolock_minutes: Some(15),
                ..Policies::default()
            },
        );
        assert_eq!(effective_autolock(Some(&stored), Some(30)), 15);
        assert_eq!(effective_autolock(Some(&stored), Some(5)), 5);
        assert_eq!(
            effective_autolock(Some(&stored), None),
            DEFAULT_AUTOLOCK_MINUTES
        );
        assert_eq!(effective_autolock(Some(&stored), Some(0)), 15);

        let mut failed = stored.clone();
        failed.fail_closed = true;
        assert_eq!(effective_autolock(Some(&failed), Some(30)), 1);
    }

    #[test]
    fn stored_policy_round_trips_and_tolerates_missing_fields() {
        let stored = stored_with(ACME, 7, most_restrictive());
        let text = serde_json::to_string(&stored).unwrap();
        assert_eq!(
            serde_json::from_str::<StoredClientPolicy>(&text).unwrap(),
            stored
        );

        let sparse: StoredClientPolicy = serde_json::from_str("{}").unwrap();
        assert!(sparse.payload.is_none());
        assert!(!sparse.fail_closed);

        let forward: PolicyPayload = serde_json::from_str(
            r#"{"client":"desktop","org_id":"5d0c7a2e-1b3f-4c8d-9e6a-7f2b4c1d8e90","policy_version":1,"subject_user_id":"2e9a7c5b-3d1f-4b8e-a6c4-9f0d1e2b3a4c",
                "expires_at":9,"key_id":"aa","policies":{"forbid_export":true,"brand_new":7}}"#,
        )
        .unwrap();
        assert!(forward.policies.forbid_export);
        assert!(forward.policies.min_app_version.is_none());
    }
}
