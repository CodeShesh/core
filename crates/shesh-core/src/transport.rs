use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use data_encoding::BASE64URL_NOPAD;
use hkdf::Hkdf;
use p256::ecdh;
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::elliptic_curve::Generate;
use p256::{NonZeroScalar, PublicKey, SecretKey};
use rand::RngCore;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::client::ClientKind;

pub const TRANSPORT_HEADER: &str = "X-Shesh-Transport";
pub const CONTENT_HEADER: &str = "X-Shesh-Content";
pub const NONCE_HEADER: &str = "X-Shesh-Request-Nonce";
pub const SEALED_V1: &str = "sealed-v1";

const TRANSPORT_VERSION: u64 = 1;
const TRANSPORT_ALGORITHM: &str = "p256-hkdf-sha256-aes256gcm";
const PADDING_BLOCK: usize = 4096;
const REQUEST_NONCE_BYTES: usize = 16;
const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportError {
    BadKey,
    BadEnvelope,
    Crypto,
}

pub struct DeviceKeyPair {
    pub private_key: String,
    pub public_key: String,
}

pub fn generate_keypair() -> DeviceKeyPair {
    let secret = SecretKey::from(NonZeroScalar::generate());
    let public = secret.public_key().to_sec1_point(false);
    DeviceKeyPair {
        private_key: BASE64URL_NOPAD.encode(&secret.to_bytes()),
        public_key: BASE64URL_NOPAD.encode(public.as_bytes()),
    }
}

pub fn new_request_nonce() -> String {
    let mut raw = [0u8; REQUEST_NONCE_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    BASE64URL_NOPAD.encode(&raw)
}

pub fn request_aad(
    client: ClientKind,
    method: &str,
    path: &str,
    device_id: &str,
    nonce: &str,
) -> Vec<u8> {
    format!(
        "{}\n{}\n{}\n{}\n{}",
        client.request_label(),
        method.to_uppercase(),
        path,
        device_id,
        nonce
    )
    .into_bytes()
}

pub fn response_aad(
    client: ClientKind,
    method: &str,
    path: &str,
    status: u16,
    device_id: &str,
    nonce: &str,
) -> Vec<u8> {
    format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        client.response_label(),
        method.to_uppercase(),
        path,
        status,
        device_id,
        nonce
    )
    .into_bytes()
}

pub fn seal_request(
    client: ClientKind,
    server_public_key: &str,
    media_type: &str,
    body: &[u8],
    aad: &[u8],
) -> Result<serde_json::Value, TransportError> {
    seal(
        server_public_key,
        media_type,
        body,
        aad,
        client.request_label().as_bytes(),
        client.request_magic(),
    )
}

pub fn open_response(
    client: ClientKind,
    device_private_key: &str,
    envelope: &serde_json::Value,
    aad: &[u8],
) -> Result<(String, Vec<u8>), TransportError> {
    open(
        device_private_key,
        envelope,
        aad,
        client.response_label().as_bytes(),
        client.response_magic(),
    )
}

pub fn looks_sealed(envelope: &serde_json::Value) -> bool {
    envelope.get("v").and_then(|v| v.as_u64()) == Some(TRANSPORT_VERSION)
        && envelope.get("alg").and_then(|a| a.as_str()) == Some(TRANSPORT_ALGORITHM)
        && envelope.get("ciphertext").is_some()
}

fn seal(
    recipient_public_key: &str,
    media_type: &str,
    body: &[u8],
    aad: &[u8],
    info: &[u8],
    magic: &[u8; 4],
) -> Result<serde_json::Value, TransportError> {
    let recipient_raw = BASE64URL_NOPAD
        .decode(recipient_public_key.as_bytes())
        .map_err(|_| TransportError::BadKey)?;
    let recipient =
        PublicKey::from_sec1_bytes(&recipient_raw).map_err(|_| TransportError::BadKey)?;

    let ephemeral = SecretKey::from(NonZeroScalar::generate());
    let ephemeral_public = ephemeral.public_key().to_sec1_point(false);
    let shared = ecdh::diffie_hellman(ephemeral.to_nonzero_scalar(), recipient.as_affine());

    let mut salt = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    let key = derive_key(shared.raw_secret_bytes(), &salt, info);

    let mut nonce = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce);

    let key_bytes: &Key<Aes256Gcm> = (&*key).into();
    let cipher = Aes256Gcm::new(key_bytes);
    let framed = frame(body, media_type, magic)?;
    let ciphertext = cipher
        .encrypt(&Nonce::from(nonce), Payload { msg: &framed, aad })
        .map_err(|_| TransportError::Crypto)?;

    Ok(serde_json::json!({
        "v": TRANSPORT_VERSION,
        "alg": TRANSPORT_ALGORITHM,
        "ephemeral_public_key": BASE64URL_NOPAD.encode(ephemeral_public.as_bytes()),
        "salt": BASE64URL_NOPAD.encode(&salt),
        "nonce": BASE64URL_NOPAD.encode(&nonce),
        "ciphertext": BASE64URL_NOPAD.encode(&ciphertext),
    }))
}

fn open(
    private_key: &str,
    envelope: &serde_json::Value,
    aad: &[u8],
    info: &[u8],
    magic: &[u8; 4],
) -> Result<(String, Vec<u8>), TransportError> {
    if !looks_sealed(envelope) {
        return Err(TransportError::BadEnvelope);
    }
    let field = |name: &str| -> Result<Vec<u8>, TransportError> {
        let value = envelope
            .get(name)
            .and_then(|v| v.as_str())
            .ok_or(TransportError::BadEnvelope)?;
        BASE64URL_NOPAD
            .decode(value.as_bytes())
            .map_err(|_| TransportError::BadEnvelope)
    };
    let ephemeral_raw = field("ephemeral_public_key")?;
    let salt = field("salt")?;
    let nonce = field("nonce")?;
    let ciphertext = field("ciphertext")?;
    if salt.len() != 32
        || nonce.len() != 12
        || ciphertext.len() > MAX_BODY_BYTES + 2 * PADDING_BLOCK
    {
        return Err(TransportError::BadEnvelope);
    }

    let private_raw = Zeroizing::new(
        BASE64URL_NOPAD
            .decode(private_key.as_bytes())
            .map_err(|_| TransportError::BadKey)?,
    );
    let secret = SecretKey::from_slice(&private_raw).map_err(|_| TransportError::BadKey)?;
    let ephemeral =
        PublicKey::from_sec1_bytes(&ephemeral_raw).map_err(|_| TransportError::BadEnvelope)?;

    let shared = ecdh::diffie_hellman(secret.to_nonzero_scalar(), ephemeral.as_affine());
    let key = derive_key(shared.raw_secret_bytes(), &salt, info);

    let key_bytes: &Key<Aes256Gcm> = (&*key).into();
    let cipher = Aes256Gcm::new(key_bytes);
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes.copy_from_slice(&nonce);
    let plaintext = cipher
        .decrypt(
            &Nonce::from(nonce_bytes),
            Payload {
                msg: &ciphertext,
                aad,
            },
        )
        .map_err(|_| TransportError::Crypto)?;

    unframe(&plaintext, magic)
}

fn derive_key(shared_secret: &[u8], salt: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let hkdf = Hkdf::<Sha256>::new(Some(salt), shared_secret);
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf.expand(info, key.as_mut())
        .expect("HKDF-SHA256 expands 32 bytes");
    key
}

fn frame(body: &[u8], media_type: &str, magic: &[u8; 4]) -> Result<Vec<u8>, TransportError> {
    if body.len() > MAX_BODY_BYTES || media_type.len() > 65535 {
        return Err(TransportError::BadEnvelope);
    }
    let media = media_type.as_bytes();
    let mut framed = Vec::with_capacity(PADDING_BLOCK);
    framed.extend_from_slice(magic);
    framed.extend_from_slice(&(media.len() as u16).to_be_bytes());
    framed.extend_from_slice(&(body.len() as u32).to_be_bytes());
    framed.extend_from_slice(media);
    framed.extend_from_slice(body);
    let padded = framed.len().div_ceil(PADDING_BLOCK).max(1) * PADDING_BLOCK;
    let mut padding = vec![0u8; padded - framed.len()];
    rand::rngs::OsRng.fill_bytes(&mut padding);
    framed.extend_from_slice(&padding);
    Ok(framed)
}

fn unframe(plaintext: &[u8], magic: &[u8; 4]) -> Result<(String, Vec<u8>), TransportError> {
    const HEADER: usize = 4 + 2 + 4;
    if plaintext.len() < HEADER || &plaintext[..4] != magic {
        return Err(TransportError::BadEnvelope);
    }
    let media_len = u16::from_be_bytes([plaintext[4], plaintext[5]]) as usize;
    let body_len =
        u32::from_be_bytes([plaintext[6], plaintext[7], plaintext[8], plaintext[9]]) as usize;
    let media_end = HEADER + media_len;
    let body_end = media_end
        .checked_add(body_len)
        .ok_or(TransportError::BadEnvelope)?;
    if body_end > plaintext.len() {
        return Err(TransportError::BadEnvelope);
    }
    let media = std::str::from_utf8(&plaintext[HEADER..media_end])
        .map_err(|_| TransportError::BadEnvelope)?
        .to_string();
    Ok((media, plaintext[media_end..body_end].to_vec()))
}

#[cfg(test)]
pub(crate) fn server_seal_response(
    client: ClientKind,
    device_public_key: &str,
    media_type: &str,
    body: &[u8],
    aad: &[u8],
) -> Result<serde_json::Value, TransportError> {
    seal(
        device_public_key,
        media_type,
        body,
        aad,
        client.response_label().as_bytes(),
        client.response_magic(),
    )
}

#[cfg(test)]
pub(crate) fn server_open_request(
    client: ClientKind,
    private_key: &str,
    envelope: &serde_json::Value,
    aad: &[u8],
) -> Result<(String, Vec<u8>), TransportError> {
    open(
        private_key,
        envelope,
        aad,
        client.request_label().as_bytes(),
        client.request_magic(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const DESKTOP: ClientKind = ClientKind::Desktop;

    #[test]
    fn keypair_public_half_is_a_raw_uncompressed_point() {
        let pair = generate_keypair();
        let raw = BASE64URL_NOPAD.decode(pair.public_key.as_bytes()).unwrap();
        assert_eq!(raw.len(), 65);
        assert_eq!(raw[0], 0x04);
        assert_eq!(
            BASE64URL_NOPAD
                .decode(pair.private_key.as_bytes())
                .unwrap()
                .len(),
            32
        );
    }

    #[test]
    fn a_stored_device_key_reloads_and_still_works() {
        let pair = generate_keypair();
        let raw = BASE64URL_NOPAD.decode(pair.private_key.as_bytes()).unwrap();
        let secret = SecretKey::from_slice(&raw).unwrap();
        assert_eq!(BASE64URL_NOPAD.encode(&secret.to_bytes()), pair.private_key);
        assert_eq!(
            BASE64URL_NOPAD.encode(secret.public_key().to_sec1_point(false).as_bytes()),
            pair.public_key
        );

        let aad = response_aad(
            DESKTOP,
            "GET",
            "/api/v1/desktop/sync",
            200,
            "install-1",
            &new_request_nonce(),
        );
        let envelope = server_seal_response(
            DESKTOP,
            &pair.public_key,
            "application/json",
            b"{\"ok\":true}",
            &aad,
        )
        .unwrap();
        let (media, body) = open_response(DESKTOP, &pair.private_key, &envelope, &aad).unwrap();
        assert_eq!(media, "application/json");
        assert_eq!(body, b"{\"ok\":true}");
    }

    #[test]
    fn aad_strings_are_pinned_to_the_server_contract() {
        let nonce = "AAAAAAAAAAAAAAAAAAAAAA";
        assert_eq!(
            request_aad(DESKTOP, "post", "/api/totp/credentials", "install-1", nonce),
            format!("shesh-desktop-request-v1\nPOST\n/api/totp/credentials\ninstall-1\n{nonce}")
                .into_bytes()
        );
        assert_eq!(
            response_aad(
                DESKTOP,
                "get",
                "/api/v1/desktop/sync",
                200,
                "install-1",
                nonce
            ),
            format!(
                "shesh-desktop-response-v1\nGET\n/api/v1/desktop/sync\n200\ninstall-1\n{nonce}"
            )
            .into_bytes()
        );
        assert_eq!(DESKTOP.response_magic(), b"SDR1");
        assert_eq!(DESKTOP.request_magic(), b"SDQ1");
        assert_eq!(DESKTOP.response_label(), "shesh-desktop-response-v1");
        assert_eq!(DESKTOP.request_label(), "shesh-desktop-request-v1");
    }

    fn assert_wire_header(envelope: &serde_json::Value) {
        assert_eq!(envelope["v"], serde_json::json!(1));
        assert_eq!(
            envelope["alg"],
            serde_json::json!("p256-hkdf-sha256-aes256gcm")
        );
    }

    #[test]
    fn a_sealed_push_round_trips_and_hides_the_secret() {
        let server = generate_keypair();
        let body = br#"{"label":"Bank","secret_base32":"JBSWY3DPEHPK3PXP"}"#;
        let nonce = new_request_nonce();
        let aad = request_aad(
            DESKTOP,
            "POST",
            "/api/totp/credentials",
            "install-1",
            &nonce,
        );

        let envelope =
            seal_request(DESKTOP, &server.public_key, "application/json", body, &aad).unwrap();
        assert_wire_header(&envelope);
        let wire = serde_json::to_string(&envelope).unwrap();
        assert!(!wire.contains("JBSWY3DPEHPK3PXP"));
        assert!(!wire.contains("Bank"));

        let (media, plain) =
            server_open_request(DESKTOP, &server.private_key, &envelope, &aad).unwrap();
        assert_eq!(media, "application/json");
        assert_eq!(plain, body);
    }

    #[test]
    fn a_sealed_response_round_trips() {
        let device = generate_keypair();
        let body = br#"{"credentials":[{"secret_base32":"JBSWY3DPEHPK3PXP"}]}"#;
        let nonce = new_request_nonce();
        let aad = response_aad(
            DESKTOP,
            "GET",
            "/api/v1/desktop/sync",
            200,
            "install-1",
            &nonce,
        );

        let envelope =
            server_seal_response(DESKTOP, &device.public_key, "application/json", body, &aad)
                .unwrap();
        assert_wire_header(&envelope);
        let (media, plain) = open_response(DESKTOP, &device.private_key, &envelope, &aad).unwrap();
        assert_eq!(media, "application/json");
        assert_eq!(plain, body);
    }

    #[test]
    fn a_tampered_ciphertext_is_refused() {
        let device = generate_keypair();
        let nonce = new_request_nonce();
        let aad = response_aad(
            DESKTOP,
            "GET",
            "/api/v1/desktop/sync",
            200,
            "install-1",
            &nonce,
        );
        let mut envelope =
            server_seal_response(DESKTOP, &device.public_key, "application/json", b"{}", &aad)
                .unwrap();

        let mut raw = BASE64URL_NOPAD
            .decode(envelope["ciphertext"].as_str().unwrap().as_bytes())
            .unwrap();
        raw[0] ^= 0x01;
        envelope["ciphertext"] = serde_json::json!(BASE64URL_NOPAD.encode(&raw));

        assert_eq!(
            open_response(DESKTOP, &device.private_key, &envelope, &aad),
            Err(TransportError::Crypto)
        );
    }

    #[test]
    fn a_response_for_another_exchange_is_refused() {
        let device = generate_keypair();
        let nonce = new_request_nonce();
        let aad = response_aad(
            DESKTOP,
            "GET",
            "/api/v1/desktop/sync",
            200,
            "install-1",
            &nonce,
        );
        let envelope =
            server_seal_response(DESKTOP, &device.public_key, "application/json", b"{}", &aad)
                .unwrap();

        for wrong in [
            response_aad(
                DESKTOP,
                "POST",
                "/api/v1/desktop/sync",
                200,
                "install-1",
                &nonce,
            ),
            response_aad(DESKTOP, "GET", "/api/users/me", 200, "install-1", &nonce),
            response_aad(
                DESKTOP,
                "GET",
                "/api/v1/desktop/sync",
                401,
                "install-1",
                &nonce,
            ),
            response_aad(
                DESKTOP,
                "GET",
                "/api/v1/desktop/sync",
                200,
                "install-2",
                &nonce,
            ),
            response_aad(
                DESKTOP,
                "GET",
                "/api/v1/desktop/sync",
                200,
                "install-1",
                &new_request_nonce(),
            ),
        ] {
            assert_eq!(
                open_response(DESKTOP, &device.private_key, &envelope, &wrong),
                Err(TransportError::Crypto)
            );
        }
    }

    #[test]
    fn a_request_opened_under_the_wrong_direction_is_refused() {
        let pair = generate_keypair();
        let nonce = new_request_nonce();
        let aad = request_aad(
            DESKTOP,
            "POST",
            "/api/totp/credentials",
            "install-1",
            &nonce,
        );
        let envelope =
            seal_request(DESKTOP, &pair.public_key, "application/json", b"{}", &aad).unwrap();
        assert_eq!(
            open_response(DESKTOP, &pair.private_key, &envelope, &aad),
            Err(TransportError::Crypto)
        );
    }

    #[test]
    fn plaintext_and_malformed_envelopes_are_bad_envelopes_not_crypto_errors() {
        let device = generate_keypair();
        let aad = b"whatever";
        for body in [
            serde_json::json!({"credentials": []}),
            serde_json::json!({"v": 2, "alg": TRANSPORT_ALGORITHM, "ciphertext": "AA"}),
            serde_json::json!({"v": 1, "alg": "rot13", "ciphertext": "AA"}),
            serde_json::json!(null),
        ] {
            assert_eq!(
                open_response(DESKTOP, &device.private_key, &body, aad),
                Err(TransportError::BadEnvelope)
            );
            assert!(!looks_sealed(&body));
        }
    }

    #[test]
    fn frames_pad_to_4096_blocks_and_carry_the_media_type() {
        let framed = frame(b"12345", "application/json", DESKTOP.request_magic()).unwrap();
        assert_eq!(framed.len(), 4096);
        let (media, body) = unframe(&framed, DESKTOP.request_magic()).unwrap();
        assert_eq!(media, "application/json");
        assert_eq!(body, b"12345");

        let big = frame(
            &vec![7u8; 5000],
            "application/json",
            DESKTOP.request_magic(),
        )
        .unwrap();
        assert_eq!(big.len(), 8192);
    }

    #[test]
    fn a_truncated_frame_is_refused() {
        let framed = frame(b"12345", "application/json", DESKTOP.request_magic()).unwrap();
        assert_eq!(
            unframe(&framed[..8], DESKTOP.request_magic()),
            Err(TransportError::BadEnvelope)
        );
        let mut lying = framed.clone();
        lying[6..10].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(
            unframe(&lying, DESKTOP.request_magic()),
            Err(TransportError::BadEnvelope)
        );
    }

    #[test]
    fn one_clients_envelopes_are_refused_by_the_other() {
        let device = generate_keypair();
        let nonce = new_request_nonce();
        let android = ClientKind::Android;
        let aad = response_aad(
            android,
            "GET",
            android.sync_route(),
            200,
            "install-1",
            &nonce,
        );
        let envelope =
            server_seal_response(android, &device.public_key, "application/json", b"{}", &aad)
                .unwrap();
        assert_eq!(
            open_response(android, &device.private_key, &envelope, &aad)
                .unwrap()
                .1,
            b"{}"
        );
        assert_eq!(
            open_response(DESKTOP, &device.private_key, &envelope, &aad),
            Err(TransportError::Crypto)
        );

        let server = generate_keypair();
        let aad = request_aad(
            DESKTOP,
            "POST",
            "/api/totp/credentials",
            "install-1",
            &nonce,
        );
        let envelope =
            seal_request(DESKTOP, &server.public_key, "application/json", b"{}", &aad).unwrap();
        assert_eq!(
            server_open_request(android, &server.private_key, &envelope, &aad),
            Err(TransportError::Crypto)
        );
    }
}
