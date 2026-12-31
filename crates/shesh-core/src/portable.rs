use crate::client::ClientKind;
use crate::vault::Credential;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use data_encoding::{BASE32_NOPAD, BASE64, HEXLOWER};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImportItem {
    pub label: String,
    #[serde(default)]
    pub account: Option<String>,
    pub secret_base32: String,
    #[serde(default)]
    pub logo: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub algorithm: Option<String>,
    #[serde(default)]
    pub digits: Option<u32>,
    #[serde(default)]
    pub period: Option<u64>,
}

pub const DEFAULT_ALGORITHM: &str = "SHA1";
pub const DEFAULT_DIGITS: u32 = 6;
pub const DEFAULT_PERIOD: u64 = 30;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OtpParams {
    pub algorithm: Option<String>,
    pub digits: Option<u32>,
    pub period: Option<u64>,
}

impl OtpParams {
    fn from_text(algorithm: Option<&str>, digits: Option<&str>, period: Option<&str>) -> Self {
        OtpParams {
            algorithm: algorithm.and_then(normalize_algorithm),
            digits: digits.and_then(normalize_digits),
            period: period.and_then(normalize_period),
        }
    }

    fn from_json(
        v: Option<&serde_json::Value>,
        algorithm_keys: &[&str],
        digits_keys: &[&str],
        period_keys: &[&str],
    ) -> Self {
        let algorithm = json_raw(v, algorithm_keys);
        let digits = json_raw(v, digits_keys);
        let period = json_raw(v, period_keys);
        OtpParams::from_text(algorithm.as_deref(), digits.as_deref(), period.as_deref())
    }
}

pub fn normalize_algorithm(raw: &str) -> Option<String> {
    let value = raw.trim().to_ascii_uppercase();
    if !matches!(value.as_str(), "SHA1" | "SHA256" | "SHA512") || value == DEFAULT_ALGORITHM {
        return None;
    }
    Some(value)
}

pub fn normalize_digits(raw: &str) -> Option<u32> {
    let value = u32::try_from(parse_integer(raw)?).ok()?;
    if !(6..=8).contains(&value) || value == DEFAULT_DIGITS {
        return None;
    }
    Some(value)
}

pub fn normalize_period(raw: &str) -> Option<u64> {
    let value = u64::try_from(parse_integer(raw)?).ok()?;
    if value < 1 || value == DEFAULT_PERIOD {
        return None;
    }
    Some(value)
}

fn parse_integer(raw: &str) -> Option<i64> {
    raw.trim().parse::<i64>().ok()
}

fn json_raw(v: Option<&serde_json::Value>, keys: &[&str]) -> Option<String> {
    let v = v?;
    for key in keys {
        match v.get(key) {
            Some(serde_json::Value::String(s)) if !s.trim().is_empty() => return Some(s.clone()),
            Some(serde_json::Value::Number(n)) => return Some(number_token(n)),
            _ => {}
        }
    }
    None
}

fn number_token(n: &serde_json::Number) -> String {
    if let Some(i) = n.as_i64() {
        return i.to_string();
    }
    match n.as_f64() {
        Some(f) if f.is_finite() && f.fract() == 0.0 => format!("{f:.0}"),
        _ => n.to_string(),
    }
}

pub fn to_otpauth_uri(c: &Credential) -> String {
    let issuer = c.label.trim();
    let account = c.account.as_deref().map(str::trim).unwrap_or("");
    let label_component = if account.is_empty() {
        pct_encode(issuer)
    } else {
        format!("{}:{}", pct_encode(issuer), pct_encode(account))
    };
    let mut uri = format!(
        "otpauth://totp/{}?secret={}",
        label_component,
        pct_encode(&c.secret_base32.replace(' ', "").to_uppercase())
    );
    if !issuer.is_empty() {
        uri.push_str(&format!("&issuer={}", pct_encode(issuer)));
    }
    uri.push_str(&format!("&algorithm={}", c.algorithm.to_uppercase()));
    uri.push_str(&format!("&digits={}", c.digits));
    uri.push_str(&format!("&period={}", c.period));
    uri
}

pub fn export_uris(creds: &[&Credential]) -> String {
    creds
        .iter()
        .map(|c| to_otpauth_uri(c))
        .collect::<Vec<_>>()
        .join("\n")
}

#[derive(Serialize)]
struct JsonCredential {
    label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    account: Option<String>,
    secret_base32: String,
    algorithm: String,
    digits: u32,
    period: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    logo: Option<String>,
}

#[derive(Serialize)]
struct JsonExport {
    version: u32,
    app: &'static str,
    credentials: Vec<JsonCredential>,
}

pub fn export_json(client: ClientKind, creds: &[&Credential]) -> String {
    let export = JsonExport {
        version: 1,
        app: client.export_app(),
        credentials: creds
            .iter()
            .map(|c| JsonCredential {
                label: c.label.clone(),
                account: c.account.clone(),
                secret_base32: c.secret_base32.replace(' ', "").to_uppercase(),
                algorithm: c.algorithm.to_uppercase(),
                digits: c.digits,
                period: c.period,
                logo: c.logo.clone(),
            })
            .collect(),
    };
    serde_json::to_string_pretty(&export).unwrap_or_else(|_| "{}".to_string())
}

pub fn export_csv(creds: &[&Credential]) -> String {
    let mut out = String::from("label,account,secret_base32,algorithm,digits,period,logo\n");
    for c in creds {
        let row = [
            c.label.clone(),
            c.account.clone().unwrap_or_default(),
            c.secret_base32.replace(' ', "").to_uppercase(),
            c.algorithm.to_uppercase(),
            c.digits.to_string(),
            c.period.to_string(),
            c.logo.clone().unwrap_or_default(),
        ];
        let line = row
            .iter()
            .map(|s| csv_escape(s))
            .collect::<Vec<_>>()
            .join(",");
        out.push_str(&line);
        out.push('\n');
    }
    out
}

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn pct_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = hex_val(bytes[i + 1]);
            let lo = hex_val(bytes[i + 2]);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push(hi << 4 | lo);
                i += 3;
                continue;
            }
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedImport {
    pub items: Vec<ImportItem>,
    pub skipped: u32,
}

enum Entry {
    Totp(ImportItem),
    OtherType,
}

impl Extend<Entry> for ParsedImport {
    fn extend<I: IntoIterator<Item = Entry>>(&mut self, entries: I) {
        for entry in entries {
            match entry {
                Entry::Totp(item) => self.items.push(item),
                Entry::OtherType => self.skipped += 1,
            }
        }
    }
}

impl FromIterator<Entry> for ParsedImport {
    fn from_iter<I: IntoIterator<Item = Entry>>(entries: I) -> Self {
        let mut parsed = ParsedImport::default();
        parsed.extend(entries);
        parsed
    }
}

fn is_totp_type(otp_type: Option<&str>) -> bool {
    otp_type
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .is_none_or(|t| t.eq_ignore_ascii_case("totp"))
}

fn names_another_otp_type(value: Option<&str>) -> bool {
    value
        .map(str::trim)
        .is_some_and(|t| t.eq_ignore_ascii_case("hotp") || t.eq_ignore_ascii_case("steam"))
}

fn link_entry(uri: &str) -> Option<Entry> {
    match parse_otpauth_uri(uri) {
        Ok(item) => Some(Entry::Totp(item)),
        Err(LinkError::OtherType) => Some(Entry::OtherType),
        Err(LinkError::Unreadable) => None,
    }
}

fn is_otp_link(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.starts_with("otpauth://") || lower.starts_with("steam://")
}

pub fn parse_import(text: &str) -> ParsedImport {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let trimmed = text.trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        if let Some(parsed) = parse_json(text) {
            return parsed;
        }
    }
    if let Some(parsed) = parse_csv(text) {
        return parsed;
    }
    parse_uri_text(text)
}

pub fn parse_uri_text(text: &str) -> ParsedImport {
    let mut parsed = ParsedImport::default();
    for line in text.lines() {
        let line = line.trim();
        if line
            .to_ascii_lowercase()
            .starts_with("otpauth-migration://")
        {
            let migrated = parse_google_migration(line);
            parsed.items.extend(migrated.items);
            parsed.skipped += migrated.skipped;
        } else if is_otp_link(line) {
            parsed.extend(link_entry(line));
        }
    }
    parsed
}

fn split_uri(uri: &str) -> (String, Vec<(String, String)>) {
    let after_scheme = match uri.find("://") {
        Some(i) => &uri[i + 3..],
        None => uri,
    };
    let (path_and_query, _) = (after_scheme, ());
    let (before_q, query) = match path_and_query.find('?') {
        Some(i) => (&path_and_query[..i], &path_and_query[i + 1..]),
        None => (path_and_query, ""),
    };
    let path = match before_q.find('/') {
        Some(i) => before_q[i + 1..].to_string(),
        None => before_q.to_string(),
    };
    let mut pairs = Vec::new();
    for kv in query.split('&') {
        if kv.is_empty() {
            continue;
        }
        let (k, v) = match kv.find('=') {
            Some(i) => (&kv[..i], &kv[i + 1..]),
            None => (kv, ""),
        };
        pairs.push((k.to_string(), v.to_string()));
    }
    (pct_decode(&path), pairs)
}

pub struct OtpauthLink {
    pub label: String,
    pub account: String,
    pub secret: String,
    pub tags: Vec<String>,
    pub algorithm: Option<String>,
    pub digits: Option<String>,
    pub period: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkError {
    OtherType,
    Unreadable,
}

pub fn parse_otpauth_uri(uri: &str) -> Result<ImportItem, LinkError> {
    let link = read_otpauth_uri(uri)?;
    Ok(import_item(
        &link.label,
        &link.account,
        &link.secret,
        None,
        link.tags,
        OtpParams::from_text(
            link.algorithm.as_deref(),
            link.digits.as_deref(),
            link.period.as_deref(),
        ),
    ))
}

pub fn read_otpauth_uri(uri: &str) -> Result<OtpauthLink, LinkError> {
    let uri = uri.trim();
    let (scheme, rest) = uri.split_once("://").ok_or(LinkError::Unreadable)?;
    if scheme.eq_ignore_ascii_case("steam") {
        return Err(LinkError::OtherType);
    }
    if !scheme.eq_ignore_ascii_case("otpauth") {
        return Err(LinkError::Unreadable);
    }
    let otp_type = rest.split(['/', '?']).next();
    let (path, pairs) = split_uri(uri);
    let mut secret = String::new();
    let mut issuer = String::new();
    let mut code_display = String::new();
    for (k, v) in &pairs {
        match k.as_str() {
            "secret" => secret = pct_decode(v),
            "issuer" => issuer = pct_decode(v),
            "codeDisplay" => code_display = pct_decode(v),
            _ => {}
        }
    }
    let param = |name: &str| {
        pairs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| pct_decode(v))
    };
    let steam_encoded = param("encoder").is_some_and(|e| e.trim().eq_ignore_ascii_case("steam"));
    if steam_encoded || !is_totp_type(otp_type) {
        return Err(LinkError::OtherType);
    }
    let secret = normalize_secret(&secret);
    if secret.is_empty() {
        return Err(LinkError::Unreadable);
    }
    let (label, account) = split_label_component(&issuer, &path, true);
    Ok(OtpauthLink {
        label,
        account,
        secret,
        tags: parse_code_display_tags(&code_display),
        algorithm: param("algorithm"),
        digits: param("digits"),
        period: param("period"),
    })
}

fn split_label_component(
    issuer: &str,
    component: &str,
    email_is_an_account: bool,
) -> (String, String) {
    let name = component.trim();
    let marker = is_shesh_marker(issuer);
    let real_issuer = if marker { "" } else { issuer.trim() };

    if !real_issuer.is_empty() {
        let account = match name.find(':') {
            Some(i) => name[i + 1..].trim().to_string(),
            None => name.to_string(),
        };
        return (real_issuer.to_string(), account);
    }
    if let Some(i) = name.find(':') {
        return (
            name[..i].trim().to_string(),
            name[i + 1..].trim().to_string(),
        );
    }
    if email_is_an_account && !marker && name.contains('@') {
        return (
            name.split('@').next().unwrap_or("").trim().to_string(),
            name.to_string(),
        );
    }
    (name.to_string(), String::new())
}

fn import_item(
    label: &str,
    account: &str,
    secret: &str,
    logo: Option<String>,
    tags: Vec<String>,
    params: OtpParams,
) -> ImportItem {
    let label = first_nonempty(&[label.to_string()], "Imported Code");
    let account = account.trim();
    let distinct = !account.is_empty() && account.to_lowercase() != label.to_lowercase();
    ImportItem {
        label,
        account: if distinct {
            Some(account.to_string())
        } else {
            None
        },
        secret_base32: normalize_secret(secret),
        logo: logo.and_then(opt),
        tags,
        algorithm: params.algorithm,
        digits: params.digits,
        period: params.period,
    }
}

fn normalize_secret(secret: &str) -> String {
    secret.replace(' ', "").to_uppercase()
}

fn is_shesh_marker(issuer: &str) -> bool {
    issuer.trim().eq_ignore_ascii_case("shesh")
}

fn parse_code_display_tags(code_display: &str) -> Vec<String> {
    if code_display.trim().is_empty() {
        return Vec::new();
    }
    let value: serde_json::Value = match serde_json::from_str(code_display) {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };
    let arr = match value.get("tags").and_then(|t| t.as_array()) {
        Some(a) => a,
        None => return Vec::new(),
    };
    arr.iter()
        .filter_map(|t| t.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

pub fn parse_google_migration(uri: &str) -> ParsedImport {
    let (_, pairs) = split_uri(uri);
    let data_param = match pairs.iter().find(|(k, _)| k == "data") {
        Some((_, v)) => pct_decode(v),
        None => return ParsedImport::default(),
    };
    let bytes = match BASE64.decode(data_param.as_bytes()) {
        Ok(b) => b,
        Err(_) => match data_encoding::BASE64URL.decode(data_param.as_bytes()) {
            Ok(b) => b,
            Err(_) => return ParsedImport::default(),
        },
    };
    decode_migration_payload(&bytes)
}

fn read_varint(data: &[u8], pos: &mut usize) -> u64 {
    let mut value: u64 = 0;
    let mut shift = 0;
    while *pos < data.len() {
        let byte = data[*pos];
        *pos += 1;
        value |= ((byte & 0x7f) as u64) << shift;
        if byte & 0x80 == 0 {
            break;
        }
        shift += 7;
    }
    value
}

fn decode_migration_payload(data: &[u8]) -> ParsedImport {
    let mut parsed = ParsedImport::default();
    let mut pos = 0;
    while pos < data.len() {
        let tag = read_varint(data, &mut pos);
        let field = tag >> 3;
        let wire = tag & 0x7;
        if wire == 2 {
            let len = read_varint(data, &mut pos) as usize;
            if pos + len > data.len() {
                break;
            }
            let field_data = &data[pos..pos + len];
            pos += len;
            if field == 1 {
                parsed.extend(decode_otp_parameters(field_data));
            }
        } else if wire == 0 {
            let _ = read_varint(data, &mut pos);
        } else {
            break;
        }
    }
    parsed
}

fn google_algorithm(value: u64) -> Option<&'static str> {
    match value {
        1 => Some("SHA1"),
        2 => Some("SHA256"),
        3 => Some("SHA512"),
        _ => None,
    }
}

fn google_digits(value: u64) -> Option<u32> {
    match value {
        1 => Some(6),
        2 => Some(8),
        _ => None,
    }
}

fn google_otp_type(value: u64) -> Option<&'static str> {
    match value {
        1 => Some("HOTP"),
        2 => Some("TOTP"),
        _ => None,
    }
}

fn decode_otp_parameters(data: &[u8]) -> Option<Entry> {
    let mut secret_bytes: Vec<u8> = Vec::new();
    let mut name = String::new();
    let mut issuer = String::new();
    let mut algorithm: Option<&'static str> = None;
    let mut digits: Option<u32> = None;
    let mut otp_type: Option<&'static str> = None;
    let mut pos = 0;
    while pos < data.len() {
        let tag = read_varint(data, &mut pos);
        let field = tag >> 3;
        let wire = tag & 0x7;
        if wire == 2 {
            let len = read_varint(data, &mut pos) as usize;
            if pos + len > data.len() {
                break;
            }
            let field_data = &data[pos..pos + len];
            pos += len;
            match field {
                1 => secret_bytes = field_data.to_vec(),
                2 => name = String::from_utf8_lossy(field_data).into_owned(),
                3 => issuer = String::from_utf8_lossy(field_data).into_owned(),
                _ => {}
            }
        } else if wire == 0 {
            let value = read_varint(data, &mut pos);
            match field {
                4 => algorithm = google_algorithm(value),
                5 => digits = google_digits(value),
                6 => otp_type = google_otp_type(value),
                _ => {}
            }
        } else {
            break;
        }
    }
    if !is_totp_type(otp_type) {
        return Some(Entry::OtherType);
    }
    if secret_bytes.is_empty() {
        return None;
    }
    let secret = BASE32_NOPAD.encode(&secret_bytes);
    let (label, account) = split_label_component(&issuer, &name, true);
    let params = OtpParams {
        algorithm: algorithm.and_then(normalize_algorithm),
        digits: digits.and_then(|d| normalize_digits(&d.to_string())),
        period: None,
    };
    Some(Entry::Totp(import_item(
        &label,
        &account,
        &secret,
        None,
        Vec::new(),
        params,
    )))
}

fn json_otp_type<'a>(v: Option<&'a serde_json::Value>, key: &str) -> Option<&'a str> {
    v?.get(key).and_then(|t| t.as_str())
}

pub fn parse_json(text: &str) -> Option<ParsedImport> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;

    if let Some(entries) = value
        .get("db")
        .and_then(|d| d.get("entries"))
        .or_else(|| value.get("entries"))
        .and_then(|e| e.as_array())
    {
        return Some(
            entries
                .iter()
                .filter_map(|e| {
                    if !is_totp_type(json_otp_type(Some(e), "type")) {
                        return Some(Entry::OtherType);
                    }
                    let secret = e
                        .get("info")
                        .and_then(|i| i.get("secret"))
                        .and_then(|s| s.as_str())?;
                    let issuer = str_field(e, "issuer");
                    let name = str_field(e, "name");
                    Some(Entry::Totp(import_item(
                        &first_nonempty(&[issuer, name.clone()], ""),
                        &name,
                        secret,
                        None,
                        Vec::new(),
                        OtpParams::from_json(e.get("info"), &["algo"], &["digits"], &["period"]),
                    )))
                })
                .collect(),
        );
    }

    if let Some(services) = value.get("services").and_then(|s| s.as_array()) {
        return Some(
            services
                .iter()
                .filter_map(|s| {
                    if !is_totp_type(json_otp_type(s.get("otp"), "tokenType")) {
                        return Some(Entry::OtherType);
                    }
                    let secret = s
                        .get("otp")
                        .and_then(|o| o.get("secret"))
                        .and_then(|v| v.as_str())
                        .or_else(|| s.get("secret").and_then(|v| v.as_str()))?;
                    let issuer = s
                        .get("otp")
                        .and_then(|o| o.get("issuer"))
                        .and_then(|v| v.as_str())
                        .map(String::from)
                        .unwrap_or_default();
                    let name = str_field(s, "name");
                    let otp_account = s
                        .get("otp")
                        .and_then(|o| o.get("account"))
                        .and_then(|v| v.as_str())
                        .map(String::from)
                        .unwrap_or_default();
                    Some(Entry::Totp(import_item(
                        &first_nonempty(&[issuer, name.clone()], ""),
                        &first_nonempty(&[otp_account, name], ""),
                        secret,
                        None,
                        Vec::new(),
                        OtpParams::from_json(
                            s.get("otp"),
                            &["algorithm"],
                            &["digits"],
                            &["period"],
                        ),
                    )))
                })
                .collect(),
        );
    }

    if let Some(accounts) = value.get("accounts").and_then(|a| a.as_array()) {
        return Some(
            accounts
                .iter()
                .filter_map(|a| {
                    let secret = a.get("secret").and_then(|v| v.as_str())?;
                    let issuer = str_field(a, "issuerName");
                    let original = str_field(a, "originalIssuer");
                    let user = str_field(a, "userName");
                    Some(Entry::Totp(import_item(
                        &first_nonempty(&[issuer, original], ""),
                        &user,
                        secret,
                        None,
                        Vec::new(),
                        OtpParams::from_json(Some(a), &["algorithm"], &["digits"], &["timeStep"]),
                    )))
                })
                .collect(),
        );
    }

    if let Some(creds) = value.get("credentials").and_then(|c| c.as_array()) {
        return Some(extract_generic_array(creds));
    }

    value.as_array().map(|arr| extract_generic_array(arr))
}

fn extract_generic_array(arr: &[serde_json::Value]) -> ParsedImport {
    let mut parsed = ParsedImport::default();
    for item in arr {
        if ["type", "kind"]
            .iter()
            .any(|key| names_another_otp_type(json_otp_type(Some(item), key)))
        {
            parsed.extend([Entry::OtherType]);
            continue;
        }
        let secret = item
            .get("secret_base32")
            .and_then(|v| v.as_str())
            .or_else(|| item.get("secret").and_then(|v| v.as_str()))
            .or_else(|| {
                item.get("info")
                    .and_then(|i| i.get("secret"))
                    .and_then(|v| v.as_str())
            })
            .unwrap_or("");
        if secret.is_empty() {
            continue;
        }
        let account = str_field(item, "account");
        let user = str_field(item, "userName");
        let name = str_field(item, "name");
        let account_val = first_nonempty(&[account, user, name], "");
        let issuer = str_field(item, "issuer");
        let issuer = if is_shesh_marker(&issuer) {
            String::new()
        } else {
            first_nonempty(&[issuer], "")
        };
        let label_field = first_nonempty(&[str_field(item, "label")], "");

        let (label, account_val) = if !issuer.is_empty() {
            let account = if account_val.is_empty() {
                label_field
            } else {
                account_val
            };
            (issuer, account)
        } else if !label_field.is_empty() {
            (label_field, account_val)
        } else {
            (account_val, String::new())
        };

        parsed.extend([Entry::Totp(import_item(
            &label,
            &account_val,
            secret,
            Some(str_field(item, "logo")),
            Vec::new(),
            OtpParams::from_json(
                Some(item),
                &["algorithm", "algo"],
                &["digits"],
                &["period", "timer", "timeStep", "interval"],
            ),
        ))]);
    }
    parsed
}

pub fn parse_csv(text: &str) -> Option<ParsedImport> {
    let lines: Vec<&str> = text
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() < 2 {
        return None;
    }
    let headers: Vec<String> = parse_csv_line(lines[0])
        .iter()
        .map(|h| h.trim().to_lowercase().replace('"', ""))
        .collect();
    let find = |name: &str| headers.iter().position(|h| h == name);
    let find_any = |names: &[&str]| headers.iter().position(|h| names.contains(&h.as_str()));

    if let Some(totp_idx) = find("login_totp") {
        let name_idx = find("name");
        let mut parsed = ParsedImport::default();
        for line in &lines[1..] {
            let cols = parse_csv_line(line);
            let totp = cols.get(totp_idx).cloned().unwrap_or_default();
            let totp = totp.trim();
            if totp.is_empty() {
                continue;
            }
            let name = first_nonempty(
                &[name_idx
                    .and_then(|i| cols.get(i))
                    .cloned()
                    .unwrap_or_default()],
                "Imported Code",
            );
            if is_otp_link(totp) {
                parsed.extend(link_entry(totp));
            } else if normalize_secret(totp).len() >= 8 {
                parsed.extend([Entry::Totp(import_item(
                    &name,
                    "",
                    totp,
                    None,
                    Vec::new(),
                    OtpParams::default(),
                ))]);
            }
        }
        return Some(parsed);
    }

    let secret_idx = find_any(&["secret_base32", "secret"])?;
    let label_idx = find_any(&["label", "name", "account", "issuer"]);
    let account_idx = find("account");
    let logo_idx = find("logo");
    let issuer_idx = find("issuer");
    let algorithm_idx = find_any(&["algorithm", "algo"]);
    let digits_idx = find("digits");
    let period_idx = find_any(&["period", "timer", "timestep"]);
    let type_columns: Vec<usize> = (0..headers.len())
        .filter(|&i| matches!(headers[i].as_str(), "type" | "kind"))
        .collect();

    let mut parsed = ParsedImport::default();
    for line in &lines[1..] {
        let cols = parse_csv_line(line);
        let get = |idx: Option<usize>| idx.and_then(|i| cols.get(i)).cloned().unwrap_or_default();
        if type_columns
            .iter()
            .any(|&i| names_another_otp_type(Some(&get(Some(i)))))
        {
            parsed.extend([Entry::OtherType]);
            continue;
        }
        let secret = normalize_secret(&get(Some(secret_idx)));
        if secret.len() < 8 {
            continue;
        }
        let explicit_account = first_nonempty(&[get(account_idx)], "");
        let issuer_val = if issuer_idx.is_some() && issuer_idx != label_idx {
            get(issuer_idx)
        } else {
            String::new()
        };
        let issuer_val = if is_shesh_marker(&issuer_val) {
            String::new()
        } else {
            first_nonempty(&[issuer_val], "")
        };
        let label_val = first_nonempty(&[get(label_idx)], "");

        let (label, account) = if !explicit_account.is_empty() {
            (label_val, explicit_account)
        } else if !issuer_val.is_empty() {
            (issuer_val, label_val)
        } else if let Some(i) = label_val.find(':') {
            (
                label_val[..i].trim().to_string(),
                label_val[i + 1..].trim().to_string(),
            )
        } else {
            (label_val, String::new())
        };

        let (algorithm, digits, period) = (get(algorithm_idx), get(digits_idx), get(period_idx));
        parsed.extend([Entry::Totp(import_item(
            &label,
            &account,
            &secret,
            Some(get(logo_idx)),
            Vec::new(),
            OtpParams::from_text(Some(&algorithm), Some(&digits), Some(&period)),
        ))]);
    }
    Some(parsed)
}

fn parse_csv_line(line: &str) -> Vec<String> {
    let mut cols = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '"' {
            if in_quotes && chars.peek() == Some(&'"') {
                current.push('"');
                chars.next();
            } else {
                in_quotes = !in_quotes;
            }
        } else if ch == ',' && !in_quotes {
            cols.push(current.trim().to_string());
            current.clear();
        } else {
            current.push(ch);
        }
    }
    cols.push(current.trim().to_string());
    cols
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AegisError {
    NotEncrypted,
    Malformed,
    UnsupportedVersion,
    WrongPassword,
    PasswordTooShort,
}

impl AegisError {
    pub fn code(self) -> &'static str {
        match self {
            AegisError::NotEncrypted => "aegis_not_encrypted",
            AegisError::Malformed => "aegis_invalid_file",
            AegisError::UnsupportedVersion => "aegis_unsupported_version",
            AegisError::WrongPassword => "aegis_wrong_password",
            AegisError::PasswordTooShort => "export_password_too_short",
        }
    }
}

impl std::fmt::Display for AegisError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

pub const AEGIS_VAULT_VERSION: u64 = 1;
pub const AEGIS_DB_VERSION: u64 = 2;
pub const AEGIS_SCRYPT_N: u32 = 32768;
pub const AEGIS_SCRYPT_LOG_N: u8 = 15;
pub const AEGIS_SCRYPT_R: u32 = 8;
pub const AEGIS_SCRYPT_P: u32 = 1;
pub const AEGIS_SLOT_TYPE_PASSWORD: u64 = 1;
pub const AEGIS_SALT_LEN: usize = 32;
pub const AEGIS_KEY_LEN: usize = 32;
pub const AEGIS_NONCE_LEN: usize = 12;
pub const AEGIS_TAG_LEN: usize = 16;
pub const AEGIS_MIN_PASSWORD_LEN: usize = 8;

pub fn aegis_entry_uuid(issuer: &str, name: &str, secret: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(issuer.as_bytes());
    hasher.update([0u8]);
    hasher.update(name.as_bytes());
    hasher.update([0u8]);
    hasher.update(secret.as_bytes());
    let digest = hasher.finalize();
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest[..16]);
    uuid::Builder::from_custom_bytes(b).into_uuid().to_string()
}

#[derive(Serialize)]
struct AegisEntry {
    #[serde(rename = "type")]
    kind: &'static str,
    uuid: String,
    name: String,
    issuer: String,
    note: String,
    icon: Option<String>,
    info: AegisInfo,
}

#[derive(Serialize)]
struct AegisInfo {
    secret: String,
    algo: String,
    digits: u32,
    period: u64,
}

#[derive(Serialize)]
struct AegisDb {
    version: u64,
    entries: Vec<AegisEntry>,
}

#[derive(Serialize)]
struct AegisVaultFile {
    version: u64,
    header: AegisHeader,
    db: String,
}

#[derive(Serialize)]
struct AegisHeader {
    slots: Vec<AegisSlot>,
    params: AegisParams,
}

#[derive(Serialize)]
struct AegisParams {
    nonce: String,
    tag: String,
}

#[derive(Serialize)]
struct AegisSlot {
    #[serde(rename = "type")]
    kind: u64,
    uuid: String,
    key: String,
    key_params: AegisParams,
    n: u32,
    r: u32,
    p: u32,
    salt: String,
}

pub fn export_aegis_db(creds: &[&Credential]) -> String {
    let entries: Vec<AegisEntry> = creds
        .iter()
        .map(|c| {
            let issuer = c.label.trim().to_string();
            let name = c.account.clone().unwrap_or_default().trim().to_string();
            let secret = c.secret_base32.replace(' ', "").to_uppercase();
            AegisEntry {
                kind: "totp",
                uuid: aegis_entry_uuid(&issuer, &name, &secret),
                name,
                issuer,
                note: String::new(),
                icon: None,
                info: AegisInfo {
                    secret,
                    algo: c.algorithm.clone(),
                    digits: c.digits,
                    period: c.period,
                },
            }
        })
        .collect();
    serde_json::to_string(&AegisDb {
        version: AEGIS_DB_VERSION,
        entries,
    })
    .unwrap_or_default()
}

pub fn is_aegis_encrypted(text: &str) -> bool {
    let value: serde_json::Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(_) => return false,
    };
    value.get("db").and_then(|d| d.as_str()).is_some()
        && value
            .get("header")
            .and_then(|h| h.get("slots"))
            .and_then(|s| s.as_array())
            .map(|s| !s.is_empty())
            .unwrap_or(false)
}

fn aegis_slot_key(password: &str, salt: &[u8]) -> Result<[u8; AEGIS_KEY_LEN], AegisError> {
    let params = scrypt::Params::new(AEGIS_SCRYPT_LOG_N, AEGIS_SCRYPT_R, AEGIS_SCRYPT_P)
        .map_err(|_| AegisError::Malformed)?;
    let mut out = [0u8; AEGIS_KEY_LEN];
    scrypt::scrypt(password.as_bytes(), salt, &params, &mut out)
        .map_err(|_| AegisError::Malformed)?;
    Ok(out)
}

fn aegis_seal(
    key: &[u8; AEGIS_KEY_LEN],
    nonce: &[u8; AEGIS_NONCE_LEN],
    plaintext: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let key_bytes: &Key<Aes256Gcm> = key.into();
    let cipher = Aes256Gcm::new(key_bytes);
    let sealed = cipher
        .encrypt(&Nonce::from(*nonce), plaintext)
        .expect("AES-256-GCM cannot fail on a fixed-width key and nonce");
    let split = sealed.len() - AEGIS_TAG_LEN;
    (sealed[..split].to_vec(), sealed[split..].to_vec())
}

fn aegis_open(
    key: &[u8; AEGIS_KEY_LEN],
    nonce: &[u8; AEGIS_NONCE_LEN],
    ciphertext: &[u8],
    tag: &[u8],
) -> Result<Vec<u8>, AegisError> {
    let key_bytes: &Key<Aes256Gcm> = key.into();
    let cipher = Aes256Gcm::new(key_bytes);
    let mut joined = Vec::with_capacity(ciphertext.len() + tag.len());
    joined.extend_from_slice(ciphertext);
    joined.extend_from_slice(tag);
    cipher
        .decrypt(&Nonce::from(*nonce), joined.as_slice())
        .map_err(|_| AegisError::WrongPassword)
}

pub fn encrypt_aegis_vault(db_plaintext: &str, password: &str) -> Result<String, AegisError> {
    if password.chars().count() < AEGIS_MIN_PASSWORD_LEN {
        return Err(AegisError::PasswordTooShort);
    }
    let mut master_key = [0u8; AEGIS_KEY_LEN];
    let mut salt = [0u8; AEGIS_SALT_LEN];
    let mut slot_nonce = [0u8; AEGIS_NONCE_LEN];
    let mut db_nonce = [0u8; AEGIS_NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut master_key);
    rand::rngs::OsRng.fill_bytes(&mut salt);
    rand::rngs::OsRng.fill_bytes(&mut slot_nonce);
    rand::rngs::OsRng.fill_bytes(&mut db_nonce);
    let slot_uuid = uuid::Uuid::new_v4().to_string();

    let vault = encrypt_aegis_vault_with(
        db_plaintext,
        password,
        &master_key,
        &salt,
        &slot_nonce,
        &db_nonce,
        &slot_uuid,
    );
    master_key.zeroize();
    vault
}

#[allow(clippy::too_many_arguments)]
fn encrypt_aegis_vault_with(
    db_plaintext: &str,
    password: &str,
    master_key: &[u8; AEGIS_KEY_LEN],
    salt: &[u8; AEGIS_SALT_LEN],
    slot_nonce: &[u8; AEGIS_NONCE_LEN],
    db_nonce: &[u8; AEGIS_NONCE_LEN],
    slot_uuid: &str,
) -> Result<String, AegisError> {
    let mut slot_key = aegis_slot_key(password, salt)?;
    let (wrapped_key, key_tag) = aegis_seal(&slot_key, slot_nonce, master_key);
    slot_key.zeroize();
    let (db_ciphertext, db_tag) = aegis_seal(master_key, db_nonce, db_plaintext.as_bytes());

    let vault = AegisVaultFile {
        version: AEGIS_VAULT_VERSION,
        header: AegisHeader {
            slots: vec![AegisSlot {
                kind: AEGIS_SLOT_TYPE_PASSWORD,
                uuid: slot_uuid.to_string(),
                key: HEXLOWER.encode(&wrapped_key),
                key_params: AegisParams {
                    nonce: HEXLOWER.encode(slot_nonce),
                    tag: HEXLOWER.encode(&key_tag),
                },
                n: AEGIS_SCRYPT_N,
                r: AEGIS_SCRYPT_R,
                p: AEGIS_SCRYPT_P,
                salt: HEXLOWER.encode(salt),
            }],
            params: AegisParams {
                nonce: HEXLOWER.encode(db_nonce),
                tag: HEXLOWER.encode(&db_tag),
            },
        },
        db: BASE64.encode(&db_ciphertext),
    };
    serde_json::to_string_pretty(&vault).map_err(|_| AegisError::Malformed)
}

pub fn export_aegis_encrypted(creds: &[&Credential], password: &str) -> Result<String, AegisError> {
    encrypt_aegis_vault(&export_aegis_db(creds), password)
}

fn aegis_hex(value: Option<&serde_json::Value>, want: usize) -> Result<Vec<u8>, AegisError> {
    let text = value
        .and_then(|v| v.as_str())
        .ok_or(AegisError::Malformed)?;
    let bytes = HEXLOWER
        .decode(text.to_ascii_lowercase().as_bytes())
        .map_err(|_| AegisError::Malformed)?;
    if bytes.len() != want {
        return Err(AegisError::Malformed);
    }
    Ok(bytes)
}

fn aegis_nonce(value: Option<&serde_json::Value>) -> Result<[u8; AEGIS_NONCE_LEN], AegisError> {
    let bytes = aegis_hex(value, AEGIS_NONCE_LEN)?;
    let mut out = [0u8; AEGIS_NONCE_LEN];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn decrypt_aegis_vault(text: &str, password: &str) -> Result<String, AegisError> {
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|_| AegisError::NotEncrypted)?;
    if value.get("db").and_then(|d| d.as_str()).is_none() {
        return Err(AegisError::NotEncrypted);
    }
    match value.get("version").and_then(|v| v.as_u64()) {
        Some(AEGIS_VAULT_VERSION) => {}
        Some(_) => return Err(AegisError::UnsupportedVersion),
        None => return Err(AegisError::Malformed),
    }

    let header = value.get("header").ok_or(AegisError::Malformed)?;
    let params = header.get("params").ok_or(AegisError::Malformed)?;
    let db_nonce = aegis_nonce(params.get("nonce"))?;
    let db_tag = aegis_hex(params.get("tag"), AEGIS_TAG_LEN)?;
    let db_ciphertext = BASE64
        .decode(
            value
                .get("db")
                .and_then(|d| d.as_str())
                .unwrap_or_default()
                .as_bytes(),
        )
        .map_err(|_| AegisError::Malformed)?;

    let slots = header
        .get("slots")
        .and_then(|s| s.as_array())
        .ok_or(AegisError::Malformed)?;

    for slot in slots {
        if slot.get("type").and_then(|t| t.as_u64()) != Some(AEGIS_SLOT_TYPE_PASSWORD) {
            continue;
        }
        let salt = match aegis_hex(slot.get("salt"), AEGIS_SALT_LEN) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let log_n = match slot.get("n").and_then(|n| n.as_u64()) {
            Some(n) if n >= 2 && n.is_power_of_two() => n.trailing_zeros() as u8,
            _ => continue,
        };
        let r = match slot.get("r").and_then(|r| r.as_u64()) {
            Some(r) if r > 0 && r <= u32::MAX as u64 => r as u32,
            _ => continue,
        };
        let p = match slot.get("p").and_then(|p| p.as_u64()) {
            Some(p) if p > 0 && p <= u32::MAX as u64 => p as u32,
            _ => continue,
        };
        let key_params = match slot.get("key_params") {
            Some(kp) => kp,
            None => continue,
        };
        let (slot_nonce, key_tag, wrapped) = match (
            aegis_nonce(key_params.get("nonce")),
            aegis_hex(key_params.get("tag"), AEGIS_TAG_LEN),
            aegis_hex(slot.get("key"), AEGIS_KEY_LEN),
        ) {
            (Ok(n), Ok(t), Ok(k)) => (n, t, k),
            _ => continue,
        };

        let params = match scrypt::Params::new(log_n, r, p) {
            Ok(params) => params,
            Err(_) => continue,
        };
        let mut slot_key = [0u8; AEGIS_KEY_LEN];
        if scrypt::scrypt(password.as_bytes(), &salt, &params, &mut slot_key).is_err() {
            continue;
        }
        let unwrapped = aegis_open(&slot_key, &slot_nonce, &wrapped, &key_tag);
        slot_key.zeroize();
        let master = match unwrapped {
            Ok(m) if m.len() == AEGIS_KEY_LEN => m,
            _ => continue,
        };
        let mut master_key = [0u8; AEGIS_KEY_LEN];
        master_key.copy_from_slice(&master);
        let plaintext = aegis_open(&master_key, &db_nonce, &db_ciphertext, &db_tag);
        master_key.zeroize();
        let plaintext = plaintext?;
        return String::from_utf8(plaintext).map_err(|_| AegisError::Malformed);
    }

    Err(AegisError::WrongPassword)
}

pub fn parse_aegis_encrypted(text: &str, password: &str) -> Result<ParsedImport, AegisError> {
    Ok(parse_json(&decrypt_aegis_vault(text, password)?).unwrap_or_default())
}

fn str_field(v: &serde_json::Value, key: &str) -> String {
    v.get(key)
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string()
}

fn first_nonempty(candidates: &[String], fallback: &str) -> String {
    for c in candidates {
        if !c.trim().is_empty() {
            return c.trim().to_string();
        }
    }
    fallback.to_string()
}

fn opt(s: String) -> Option<String> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::PendingEdits;
    use uuid::Uuid;

    fn json_items(text: &str) -> Vec<ImportItem> {
        parse_json(text).unwrap_or_default().items
    }

    fn csv_items(text: &str) -> Vec<ImportItem> {
        parse_csv(text).unwrap_or_default().items
    }

    fn import_items(text: &str) -> Vec<ImportItem> {
        parse_import(text).items
    }

    fn uri_items(text: &str) -> Vec<ImportItem> {
        parse_uri_text(text).items
    }

    fn migration_items(uri: &str) -> Vec<ImportItem> {
        parse_google_migration(uri).items
    }

    fn cred(label: &str, account: Option<&str>, secret: &str) -> Credential {
        cred_with_params(label, account, secret, "SHA1", 6, 30)
    }

    fn cred_with_params(
        label: &str,
        account: Option<&str>,
        secret: &str,
        algorithm: &str,
        digits: u32,
        period: u64,
    ) -> Credential {
        Credential {
            id: Uuid::new_v4(),
            label: label.to_string(),
            account: account.map(String::from),
            secret_base32: secret.to_string(),
            algorithm: algorithm.to_string(),
            digits,
            period,
            folder_ids: Vec::new(),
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
        }
    }

    fn ident(label: &str, account: Option<&str>, secret: &str) -> (String, Option<String>, String) {
        (
            label.to_string(),
            account.map(String::from),
            secret.to_string(),
        )
    }

    fn item_ident(i: &ImportItem) -> (String, Option<String>, String) {
        (i.label.clone(), i.account.clone(), i.secret_base32.clone())
    }

    #[test]
    fn json_export_import_roundtrip_identical() {
        let creds = [
            cred("GitHub", Some("octocat"), "JBSWY3DPEHPK3PXP"),
            cred("Google", Some("user@example.com"), "KRSXG5CTMVRXEZLU"),
            cred("Acme", None, "GEZDGNBVGY3TQOJQ"),
        ];
        let refs: Vec<&Credential> = creds.iter().collect();

        let json = export_json(ClientKind::Desktop, &refs);
        let parsed = json_items(&json);

        assert_eq!(parsed.len(), creds.len());
        let expected: Vec<_> = vec![
            ident("GitHub", Some("octocat"), "JBSWY3DPEHPK3PXP"),
            ident("Google", Some("user@example.com"), "KRSXG5CTMVRXEZLU"),
            ident("Acme", None, "GEZDGNBVGY3TQOJQ"),
        ];
        let got: Vec<_> = parsed.iter().map(item_ident).collect();
        assert_eq!(got, expected);
    }

    #[test]
    fn the_json_export_names_the_app_that_wrote_it() {
        for (client, app) in [
            (ClientKind::Desktop, "code-shesh-desktop"),
            (ClientKind::Android, "code-shesh-android"),
        ] {
            let json: serde_json::Value = serde_json::from_str(&export_json(client, &[])).unwrap();
            assert_eq!(json["app"], app);
            assert_eq!(json["version"], 1);
        }
    }

    #[test]
    fn otpauth_uri_export_import_roundtrip_identical() {
        let creds = [
            cred("GitHub", Some("octocat"), "JBSWY3DPEHPK3PXP"),
            cred("Acme", None, "GEZDGNBVGY3TQOJQ"),
        ];
        let refs: Vec<&Credential> = creds.iter().collect();

        let uris = export_uris(&refs);
        let parsed = uri_items(&uris);

        assert_eq!(parsed.len(), 2);
        assert_eq!(
            parsed.iter().map(item_ident).collect::<Vec<_>>(),
            vec![
                ident("GitHub", Some("octocat"), "JBSWY3DPEHPK3PXP"),
                ident("Acme", None, "GEZDGNBVGY3TQOJQ"),
            ]
        );
    }

    #[test]
    fn csv_export_import_roundtrip_identical() {
        let creds = [
            cred("Serv, Inc", Some("a@example.com"), "JBSWY3DPEHPK3PXP"),
            cred("Plain", None, "GEZDGNBVGY3TQOJQ"),
        ];
        let refs: Vec<&Credential> = creds.iter().collect();

        let csv = export_csv(&refs);
        let parsed = csv_items(&csv);

        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].label, "Serv, Inc");
        assert_eq!(parsed[0].account.as_deref(), Some("a@example.com"));
        assert_eq!(parsed[0].secret_base32, "JBSWY3DPEHPK3PXP");
        assert_eq!(parsed[1].label, "Plain");
        assert_eq!(parsed[1].account, None);
    }

    #[test]
    fn parses_aegis_json() {
        let json = r#"{ "db": { "entries": [
            { "issuer": "GitHub", "name": "octocat", "info": { "secret": "jbswy3dpehpk3pxp" } }
        ] } }"#;
        let items = json_items(json);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].label, "GitHub");
        assert_eq!(items[0].secret_base32, "JBSWY3DPEHPK3PXP");
    }

    #[test]
    fn parses_bitwarden_csv() {
        let csv = "folder,name,login_totp\n,GitHub,JBSWY3DPEHPK3PXP\n,Google,otpauth://totp/Google:me?secret=KRSXG5CTMVRXEZLU&issuer=Google";
        let items = csv_items(csv);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].label, "GitHub");
        assert_eq!(items[0].secret_base32, "JBSWY3DPEHPK3PXP");
        assert_eq!(items[1].label, "Google");
        assert_eq!(items[1].secret_base32, "KRSXG5CTMVRXEZLU");
    }

    #[test]
    fn parses_google_migration_payload() {
        let secret_bytes = BASE32_NOPAD.decode(b"JBSWY3DPEHPK3PXP").unwrap();
        let mut otp = Vec::new();
        otp.push(0x0a);
        otp.push(secret_bytes.len() as u8);
        otp.extend_from_slice(&secret_bytes);
        otp.push(0x12);
        otp.push(7);
        otp.extend_from_slice(b"octocat");
        otp.push(0x1a);
        otp.push(6);
        otp.extend_from_slice(b"GitHub");

        let mut payload = Vec::new();
        payload.push(0x0a);
        payload.push(otp.len() as u8);
        payload.extend_from_slice(&otp);

        let data = BASE64.encode(&payload);
        let uri = format!("otpauth-migration://offline?data={}", pct_encode(&data));
        let items = migration_items(&uri);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].label, "GitHub");
        assert_eq!(items[0].account.as_deref(), Some("octocat"));
        assert_eq!(items[0].secret_base32, "JBSWY3DPEHPK3PXP");
    }

    #[test]
    fn parse_import_dispatches_by_content() {
        assert_eq!(import_items("[]").len(), 0);
        let uri = "otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP&issuer=GitHub";
        let items = import_items(uri);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].label, "GitHub");
    }

    #[test]
    fn parses_ente_code_display_tags() {
        let uri = "otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP&issuer=GitHub\
                   &codeDisplay=%7B%22pinned%22%3Afalse%2C%22tags%22%3A%5B%22Work%22%2C%22Dev%22%5D%7D";
        let item = parse_otpauth_uri(uri).expect("parsed");
        assert_eq!(item.tags, vec!["Work".to_string(), "Dev".to_string()]);

        let plain = parse_otpauth_uri("otpauth://totp/A:b?secret=JBSWY3DPEHPK3PXP").unwrap();
        assert!(plain.tags.is_empty());
        assert!(parse_code_display_tags("{\"tags\":[]}").is_empty());
        assert!(parse_code_display_tags("not json").is_empty());
    }

    #[test]
    fn shesh_issuer_marker_does_not_become_the_label() {
        let uri = "otpauth://totp/GitHub%20%28octocat%29?secret=JBSWY3DPEHPK3PXP&issuer=Shesh";
        let item = parse_otpauth_uri(uri).unwrap();
        assert_eq!(item.label, "GitHub (octocat)");
        assert_eq!(item.account, None);

        let json =
            r#"[{ "label": "Amazon", "secret_base32": "NBSWY3DPEB3W64TM", "issuer": "Shesh" }]"#;
        assert_eq!(json_items(json)[0].label, "Amazon");

        let csv = "label,secret_base32,logo,issuer\nAmazon,NBSWY3DPEB3W64TM,,Shesh\n";
        assert_eq!(csv_items(csv)[0].label, "Amazon");

        let mine =
            parse_otpauth_uri("otpauth://totp/Shesh:me?secret=JBSWY3DPEHPK3PXP&issuer=Shesh")
                .unwrap();
        assert_eq!(mine.label, "Shesh");
        assert_eq!(mine.account.as_deref(), Some("me"));
    }

    #[test]
    fn one_name_is_never_stored_twice() {
        let secret = random_secret();
        let cases: Vec<(&str, String, &str, Option<&str>)> = vec![
            (
                "bare name",
                format!("otpauth://totp/Acme?secret={secret}"),
                "Acme",
                None,
            ),
            (
                "issuer equal to the name",
                format!("otpauth://totp/Amazon?secret={secret}&issuer=Amazon"),
                "Amazon",
                None,
            ),
            (
                "issuer prefix equal to the account",
                format!("otpauth://totp/Amazon:Amazon?secret={secret}&issuer=Amazon"),
                "Amazon",
                None,
            ),
            (
                "issuer prefix with email",
                format!("otpauth://totp/Dropbox:me%40example.com?secret={secret}"),
                "Dropbox",
                Some("me@example.com"),
            ),
            (
                "email name with issuer",
                format!("otpauth://totp/user%40example.com?secret={secret}&issuer=Google"),
                "Google",
                Some("user@example.com"),
            ),
            (
                "email name without issuer",
                format!("otpauth://totp/octocat%40example.com?secret={secret}"),
                "octocat",
                Some("octocat@example.com"),
            ),
            (
                "email name with the shesh marker",
                format!("otpauth://totp/me%40example.com?secret={secret}&issuer=Shesh"),
                "me@example.com",
                None,
            ),
        ];
        for (case, uri, label, account) in cases {
            let item = parse_otpauth_uri(&uri).unwrap_or_else(|_| panic!("{case} did not parse"));
            assert_eq!(
                (item.label.as_str(), item.account.as_deref()),
                (label, account),
                "{case}"
            );
        }

        let csv = csv_items("label,secret_base32,logo,issuer\nGitHub,JBSWY3DPEHPK3PXP,,GitHub\n");
        assert_eq!(csv[0].label, "GitHub");
        assert_eq!(csv[0].account, None);
        let json = json_items(r#"[{ "name": "Acme", "secret": "JBSWY3DPEHPK3PXP" }]"#);
        assert_eq!(json[0].label, "Acme");
        assert_eq!(json[0].account, None);
        let csv_email = csv_items("label,secret_base32\nme@example.com,JBSWY3DPEHPK3PXP\n");
        assert_eq!(csv_email[0].label, "me@example.com");
        assert_eq!(csv_email[0].account, None);
    }

    #[test]
    fn an_issuer_beside_a_label_column_reads_the_same_in_json_and_csv() {
        let json = json_items(
            r#"[{ "issuer": "GitHub", "label": "octocat", "secret": "JBSWY3DPEHPK3PXP" }]"#,
        );
        let csv = csv_items("label,secret_base32,issuer\noctocat,JBSWY3DPEHPK3PXP,GitHub\n");
        for items in [json, csv] {
            assert_eq!(items[0].label, "GitHub");
            assert_eq!(items[0].account.as_deref(), Some("octocat"));
        }
    }

    #[test]
    fn csv_quotes_and_spaced_secrets_survive() {
        let items =
            csv_items("label,account,secret_base32\n\"Acme \"\"Best\"\", Ltd\",ops@acme.example,JBSWY3DPEHPK3PXP\n");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].label, "Acme \"Best\", Ltd");
        assert_eq!(items[0].account.as_deref(), Some("ops@acme.example"));

        let secret = random_secret();
        let spaced = secret
            .as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join(" ");
        let first_secret =
            |items: Vec<ImportItem>| items.into_iter().next().map(|i| i.secret_base32);
        let cases = [
            (
                "link",
                parse_otpauth_uri(&format!(
                    "otpauth://totp/GitHub?secret={}",
                    spaced.replace(' ', "%20")
                ))
                .ok()
                .map(|i| i.secret_base32),
            ),
            (
                "csv",
                first_secret(csv_items(&format!(
                    "label,secret_base32\nGitHub,\"{spaced}\"\n"
                ))),
            ),
            (
                "json",
                first_secret(json_items(&format!(
                    "[{{ \"label\": \"GitHub\", \"secret_base32\": \"{spaced}\" }}]"
                ))),
            ),
            (
                "bitwarden",
                first_secret(csv_items(&format!(
                    "name,login_totp\nGitHub,\"{spaced}\"\n"
                ))),
            ),
        ];
        for (case, read) in cases {
            assert!(read.as_deref() == Some(secret.as_str()), "{case}");
        }
    }

    type Params<'a> = (Option<&'a str>, Option<u32>, Option<u64>);

    fn params_of(i: &ImportItem) -> Params<'_> {
        (i.algorithm.as_deref(), i.digits, i.period)
    }

    #[test]
    fn an_otpauth_uri_carries_its_algorithm_digits_and_period() {
        let item = parse_otpauth_uri(
            "otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP&issuer=GitHub\
             &algorithm=SHA256&digits=8&period=60",
        )
        .unwrap();
        assert_eq!(params_of(&item), (Some("SHA256"), Some(8), Some(60)));

        let odd = parse_otpauth_uri(
            "otpauth://totp/A:b?secret=JBSWY3DPEHPK3PXP&Algorithm=sha512&Digits=7&Period=15",
        )
        .unwrap();
        assert_eq!(params_of(&odd), (Some("SHA512"), Some(7), Some(15)));
    }

    #[test]
    fn parameter_names_are_read_in_any_case() {
        for (query, expected) in [
            (
                "digits=8&period=60&algorithm=SHA256",
                (Some("SHA256"), Some(8), Some(60)),
            ),
            (
                "Digits=8&Period=60&Algorithm=SHA256",
                (Some("SHA256"), Some(8), Some(60)),
            ),
            (
                "DIGITS=8&PERIOD=45&ALGORITHM=sha512",
                (Some("SHA512"), Some(8), Some(45)),
            ),
            (
                "dIgItS=7&pErIoD=3&aLgOrItHm=Sha256",
                (Some("SHA256"), Some(7), Some(3)),
            ),
        ] {
            let secret = BASE32_NOPAD.encode(Uuid::new_v4().as_bytes());
            let uri = format!("otpauth://totp/Test:me@example.com?secret={secret}&{query}");
            let item = parse_otpauth_uri(&uri).unwrap();
            assert_eq!(params_of(&item), expected, "{query}");
        }
    }

    #[test]
    fn a_parameter_equal_to_the_default_is_absent() {
        let spelled = parse_otpauth_uri(
            "otpauth://totp/A:b?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&digits=6&period=30",
        )
        .unwrap();
        assert_eq!(params_of(&spelled), (None, None, None));

        let silent = parse_otpauth_uri("otpauth://totp/A:b?secret=JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(params_of(&silent), (None, None, None));
    }

    #[test]
    fn an_unusable_parameter_is_absent_rather_than_stored() {
        for query in [
            "digits=9",
            "digits=0",
            "digits=six",
            "digits=",
            "period=0",
            "period=-30",
            "period=30.5",
            "algorithm=MD5",
            "algorithm=garbage",
        ] {
            let uri = format!("otpauth://totp/A:b?secret=JBSWY3DPEHPK3PXP&{query}");
            let item = parse_otpauth_uri(&uri).unwrap();
            assert_eq!(params_of(&item), (None, None, None), "{query}");
        }
    }

    #[test]
    fn the_normalizers_agree_with_the_website_on_every_edge() {
        assert_eq!(normalize_algorithm(" sha256 ").as_deref(), Some("SHA256"));
        assert_eq!(normalize_algorithm("SHA512").as_deref(), Some("SHA512"));
        assert_eq!(normalize_algorithm("SHA1"), None);
        assert_eq!(normalize_algorithm("MD5"), None);
        assert_eq!(normalize_algorithm(""), None);

        assert_eq!(normalize_digits("7"), Some(7));
        assert_eq!(normalize_digits(" 8 "), Some(8));
        assert_eq!(normalize_digits("6"), None);
        assert_eq!(normalize_digits("9"), None);
        assert_eq!(normalize_digits("-8"), None);
        assert_eq!(normalize_digits("eight"), None);

        assert_eq!(normalize_period("60"), Some(60));
        assert_eq!(normalize_period("1"), Some(1));
        assert_eq!(normalize_period("120"), Some(120));
        assert_eq!(normalize_period("121"), Some(121));
        assert_eq!(normalize_period("301"), Some(301));
        assert_eq!(normalize_period("0"), None);
        assert_eq!(normalize_period("30"), None);
    }

    #[test]
    fn string_typed_parameters_coerce_the_way_raivo_writes_them() {
        let raivo = json_items(
            r#"[{ "issuer": "GitHub", "account": "octocat", "secret": "JBSWY3DPEHPK3PXP",
                  "algorithm": "SHA256", "digits": "8", "timer": "60" }]"#,
        );
        assert_eq!(params_of(&raivo[0]), (Some("SHA256"), Some(8), Some(60)));

        let aegis = json_items(
            r#"{ "db": { "entries": [ { "issuer": "GitHub", "name": "octocat",
                  "info": { "secret": "JBSWY3DPEHPK3PXP", "algo": "SHA512", "digits": 8, "period": 45 } } ] } }"#,
        );
        assert_eq!(params_of(&aegis[0]), (Some("SHA512"), Some(8), Some(45)));

        let twofas = json_items(
            r#"{ "services": [ { "name": "GitHub", "otp": { "account": "octocat",
                  "secret": "JBSWY3DPEHPK3PXP", "algorithm": "SHA256", "digits": 8, "period": 60 } } ] }"#,
        );
        assert_eq!(params_of(&twofas[0]), (Some("SHA256"), Some(8), Some(60)));

        let lastpass = json_items(
            r#"{ "accounts": [ { "issuerName": "GitHub", "userName": "octocat",
                  "secret": "JBSWY3DPEHPK3PXP", "algorithm": "SHA256", "digits": 7, "timeStep": 20 } ] }"#,
        );
        assert_eq!(params_of(&lastpass[0]), (Some("SHA256"), Some(7), Some(20)));

        for key in ["period", "timer", "timeStep", "interval"] {
            let json = format!(
                "[{{ \"label\": \"A\", \"secret\": \"JBSWY3DPEHPK3PXP\", \"{key}\": 90 }}]"
            );
            assert_eq!(json_items(&json)[0].period, Some(90), "{key}");
        }
    }

    #[test]
    fn a_generic_csv_carries_the_parameter_columns() {
        let items = csv_items(
            "label,account,secret_base32,algorithm,digits,period,logo\n\
             GitHub,octocat,JBSWY3DPEHPK3PXP,SHA256,8,60,github\n",
        );
        assert_eq!(params_of(&items[0]), (Some("SHA256"), Some(8), Some(60)));

        let alt = csv_items("name,secret,algo,digits,timer\nAcme,JBSWY3DPEHPK3PXP,sha512,7,15\n");
        assert_eq!(params_of(&alt[0]), (Some("SHA512"), Some(7), Some(15)));
        let bare = csv_items("label,secret_base32\nAcme,JBSWY3DPEHPK3PXP\n");
        assert_eq!(params_of(&bare[0]), (None, None, None));

        let bitwarden = csv_items(
            "folder,name,login_totp\n,GitHub,otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP&digits=8&period=60\n",
        );
        assert_eq!(params_of(&bitwarden[0]), (None, Some(8), Some(60)));
    }

    #[test]
    fn google_migration_reads_the_algorithm_and_digit_enums() {
        let cases: Vec<(u64, u64, Params)> = vec![
            (2, 2, (Some("SHA256"), Some(8), None)),
            (3, 1, (Some("SHA512"), None, None)),
            (1, 0, (None, None, None)),
            (4, 9, (None, None, None)),
            (0, 0, (None, None, None)),
        ];
        for (algorithm, digits, expected) in cases {
            let secret_bytes = BASE32_NOPAD.decode(b"JBSWY3DPEHPK3PXP").unwrap();
            let mut otp = Vec::new();
            otp.push(0x0a);
            otp.push(secret_bytes.len() as u8);
            otp.extend_from_slice(&secret_bytes);
            otp.push(0x12);
            otp.push(7);
            otp.extend_from_slice(b"octocat");
            otp.push(0x1a);
            otp.push(6);
            otp.extend_from_slice(b"GitHub");
            otp.push(0x20);
            otp.push(algorithm as u8);
            otp.push(0x28);
            otp.push(digits as u8);

            let mut payload = Vec::new();
            payload.push(0x0a);
            payload.push(otp.len() as u8);
            payload.extend_from_slice(&otp);
            let uri = format!(
                "otpauth-migration://offline?data={}",
                pct_encode(&BASE64.encode(&payload))
            );

            let items = migration_items(&uri);
            assert_eq!(items.len(), 1, "algorithm {algorithm} digits {digits}");
            assert_eq!(
                params_of(&items[0]),
                expected,
                "algorithm {algorithm} digits {digits}"
            );
            assert_eq!(items[0].label, "GitHub");
            assert_eq!(items[0].account.as_deref(), Some("octocat"));
        }
    }

    #[test]
    fn the_apps_own_exports_reimport_with_their_parameters() {
        let creds = [
            cred_with_params(
                "GitHub",
                Some("octocat"),
                "JBSWY3DPEHPK3PXP",
                "SHA256",
                8,
                60,
            ),
            cred_with_params("Acme, Inc", None, "GEZDGNBVGY3TQOJQ", "SHA512", 7, 15),
            cred("Amazon", None, "NBSWY3DPEB3W64TM"),
        ];
        let refs: Vec<&Credential> = creds.iter().collect();
        let expected = vec![
            (Some("SHA256"), Some(8), Some(60)),
            (Some("SHA512"), Some(7), Some(15)),
            (None, None, None),
        ];

        for content in [
            export_json(ClientKind::Desktop, &refs),
            export_csv(&refs),
            export_uris(&refs),
        ] {
            let items = import_items(&content);
            assert_eq!(items.len(), 3, "{content}");
            assert_eq!(
                items.iter().map(params_of).collect::<Vec<_>>(),
                expected,
                "round trip lost the parameters for:\n{content}"
            );
        }
    }

    fn tests_js_dir() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests-js")
    }

    fn fixtures_dir() -> std::path::PathBuf {
        tests_js_dir().join("fixtures")
    }

    fn normalize(items: &[ImportItem]) -> serde_json::Value {
        serde_json::Value::Array(
            items
                .iter()
                .map(|i| {
                    serde_json::json!({
                        "label": i.label,
                        "account": i.account,
                        "secret_base32": i.secret_base32,
                        "tags": i.tags,
                        "algorithm": i.algorithm,
                        "digits": i.digits,
                        "period": i.period,
                    })
                })
                .collect(),
        )
    }

    #[test]
    fn rust_parsers_match_the_website_on_every_fixture() {
        let expected: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(tests_js_dir().join("expected-site.json")).expect(
                "expected-site.json is missing; create it with `node tests-js/run.js --update`",
            ),
        )
        .expect("valid expected-site.json");

        let names: Vec<String> = expected
            .as_object()
            .expect("object")
            .keys()
            .cloned()
            .collect();
        assert!(!names.is_empty(), "no fixtures to check");

        for name in names {
            let content = std::fs::read_to_string(fixtures_dir().join(&name))
                .unwrap_or_else(|_| panic!("fixture {name} is missing"));
            let got = normalize(&import_items(&content));
            assert_eq!(
                got, expected[&name],
                "fixture {name}: desktop parser disagrees with the reference"
            );
        }
    }

    fn reference_creds() -> Vec<Credential> {
        vec![
            cred("GitHub", Some("octocat"), "JBSWY3DPEHPK3PXP"),
            cred("Amazon", None, "NBSWY3DPEB3W64TM"),
            cred("Acme, Inc", Some("ops@acme.example"), "GEZDGNBVGY3TQOJQ"),
            cred_with_params("Bank", None, "ONXW2ZJAMRXXO2LT", "SHA256", 8, 60),
        ]
    }

    fn reference_exports() -> Vec<(&'static str, String)> {
        let creds = reference_creds();
        let refs: Vec<&Credential> = creds.iter().collect();
        vec![
            (
                "shesh-app-export.json",
                export_json(ClientKind::Desktop, &refs),
            ),
            ("shesh-app-export.csv", export_csv(&refs)),
            ("shesh-app-export.txt", format!("{}\n", export_uris(&refs))),
        ]
    }

    #[test]
    fn committed_app_export_fixtures_are_current() {
        for (name, content) in reference_exports() {
            let on_disk = std::fs::read_to_string(fixtures_dir().join(name))
                .unwrap_or_else(|_| panic!("fixture {name} is missing — run the regen test"));
            assert_eq!(
                on_disk.replace("\r\n", "\n"),
                content,
                "fixture {name} is stale; run `cargo test regen_app_export_fixtures -- --ignored`"
            );
        }
    }

    #[test]
    #[ignore]
    fn regen_app_export_fixtures() {
        for (name, content) in reference_exports() {
            std::fs::write(fixtures_dir().join(name), content).expect("write fixture");
        }
    }

    fn random_password(len: usize) -> String {
        uuid::Uuid::new_v4().simple().to_string()[..len].to_string()
    }

    #[test]
    fn aegis_entry_uuid_is_derived_from_the_entry() {
        assert_eq!(
            aegis_entry_uuid("GitHub", "octocat", "JBSWY3DPEHPK3PXP"),
            "16c7215a-e5bf-88de-84d9-419cc82048eb"
        );
        assert_ne!(
            aegis_entry_uuid("GitHub", "octocat", "JBSWY3DPEHPK3PXP"),
            aegis_entry_uuid("GitHub", "octocat", "NBSWY3DPEB3W64TM")
        );
        assert_ne!(
            aegis_entry_uuid("GitHub", "octocat", "JBSWY3DPEHPK3PXP"),
            aegis_entry_uuid("GitHub", "hubot", "JBSWY3DPEHPK3PXP")
        );
        assert_ne!(
            aegis_entry_uuid("GitHub", "octocat", "JBSWY3DPEHPK3PXP"),
            aegis_entry_uuid("GitHubocto", "cat", "JBSWY3DPEHPK3PXP")
        );
    }

    #[test]
    fn aegis_db_names_the_service_and_the_account_the_way_other_apps_read_them() {
        let creds = reference_creds();
        let refs: Vec<&Credential> = creds.iter().collect();
        let db: serde_json::Value = serde_json::from_str(&export_aegis_db(&refs)).expect("json");
        assert_eq!(db["version"], AEGIS_DB_VERSION);
        let entries = db["entries"].as_array().expect("entries");
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0]["issuer"], "GitHub");
        assert_eq!(entries[0]["name"], "octocat");
        assert_eq!(entries[0]["type"], "totp");
        assert_eq!(entries[1]["issuer"], "Amazon");
        assert_eq!(entries[1]["name"], "");
        assert_eq!(entries[3]["info"]["algo"], "SHA256");
        assert_eq!(entries[3]["info"]["digits"], 8);
        assert_eq!(entries[3]["info"]["period"], 60);
    }

    #[test]
    fn aegis_encrypted_export_round_trips() {
        let creds = reference_creds();
        let refs: Vec<&Credential> = creds.iter().collect();
        let password = random_password(32);
        let vault = export_aegis_encrypted(&refs, &password).expect("export");

        assert!(is_aegis_encrypted(&vault));
        let items = parse_aegis_encrypted(&vault, &password)
            .expect("import")
            .items;
        let got: Vec<_> = items.iter().map(item_ident).collect();
        let expected: Vec<_> = creds
            .iter()
            .map(|c| (c.label.clone(), c.account.clone(), c.secret_base32.clone()))
            .collect();
        assert_eq!(got, expected);
        let bank = items
            .iter()
            .find(|i| i.secret_base32 == "ONXW2ZJAMRXXO2LT")
            .expect("the non-default credential");
        assert_eq!(bank.algorithm.as_deref(), Some("SHA256"));
        assert_eq!(bank.digits, Some(8));
        assert_eq!(bank.period, Some(60));
    }

    #[test]
    fn two_exports_of_the_same_vault_are_different_files() {
        let creds = reference_creds();
        let refs: Vec<&Credential> = creds.iter().collect();
        let password = random_password(32);
        let a = export_aegis_encrypted(&refs, &password).expect("export");
        let b = export_aegis_encrypted(&refs, &password).expect("export");
        assert_ne!(a, b);
        assert_eq!(
            decrypt_aegis_vault(&a, &password).expect("a"),
            decrypt_aegis_vault(&b, &password).expect("b")
        );
    }

    #[test]
    fn a_short_export_password_is_refused_before_anything_is_written() {
        let creds = reference_creds();
        let refs: Vec<&Credential> = creds.iter().collect();
        assert_eq!(
            export_aegis_encrypted(&refs, &random_password(7)),
            Err(AegisError::PasswordTooShort)
        );
        assert!(export_aegis_encrypted(&refs, &random_password(8)).is_ok());
    }

    #[test]
    fn the_wrong_password_is_reported_as_the_wrong_password() {
        let creds = reference_creds();
        let refs: Vec<&Credential> = creds.iter().collect();
        let password = random_password(32);
        let vault = export_aegis_encrypted(&refs, &password).expect("export");
        assert_eq!(
            decrypt_aegis_vault(&vault, &random_password(31)),
            Err(AegisError::WrongPassword)
        );
        assert_eq!(AegisError::WrongPassword.code(), "aegis_wrong_password");
    }

    #[test]
    fn a_plain_vault_is_not_mistaken_for_an_encrypted_one() {
        let plain = std::fs::read_to_string(fixtures_dir().join("aegis.json")).expect("fixture");
        assert!(!is_aegis_encrypted(&plain));
        assert_eq!(
            decrypt_aegis_vault(&plain, &random_password(32)),
            Err(AegisError::NotEncrypted)
        );
        assert_eq!(import_items(&plain).len(), 3);

        for junk in ["", "not json", "{}", "[1,2,3]", "otpauth://totp/X?secret=A"] {
            assert!(!is_aegis_encrypted(junk), "{junk} looked encrypted");
        }
    }

    #[test]
    fn a_tampered_vault_never_yields_a_credential() {
        let creds = reference_creds();
        let refs: Vec<&Credential> = creds.iter().collect();
        let password = random_password(32);
        let vault = export_aegis_encrypted(&refs, &password).expect("export");
        let mut value: serde_json::Value = serde_json::from_str(&vault).expect("json");
        let db = value["db"].as_str().expect("db").to_string();
        let flipped = format!(
            "{}{}{}",
            &db[..4],
            if db.as_bytes()[4] == b'A' { 'B' } else { 'A' },
            &db[5..]
        );
        value["db"] = serde_json::Value::String(flipped);
        let tampered = serde_json::to_string(&value).expect("json");
        assert!(decrypt_aegis_vault(&tampered, &password).is_err());
    }

    #[test]
    fn app_export_roundtrips_through_every_format() {
        let creds = reference_creds();
        let refs: Vec<&Credential> = creds.iter().collect();
        let expected: Vec<_> = creds
            .iter()
            .map(|c| (c.label.clone(), c.account.clone(), c.secret_base32.clone()))
            .collect();

        for content in [
            export_json(ClientKind::Desktop, &refs),
            export_csv(&refs),
            export_uris(&refs),
        ] {
            let got: Vec<_> = import_items(&content).iter().map(item_ident).collect();
            assert_eq!(got, expected, "round trip lost data for:\n{content}");
        }
    }

    fn random_secret() -> String {
        BASE32_NOPAD.encode(&rand::random::<[u8; 10]>())
    }

    const TYPED_FORMATS: &[&str] = &[
        "aegis",
        "2fas",
        "andotp",
        "raivo",
        "google-migration",
        "bitwarden",
        "otpauth-links",
        "csv-with-type",
    ];

    fn other_types_of(format: &str) -> &'static [&'static str] {
        match format {
            "raivo" | "google-migration" => &["hotp"],
            "bitwarden" | "otpauth-links" => &["hotp", "steam", "steam-encoder"],
            _ => &["hotp", "steam"],
        }
    }

    fn migration_uri(entries: &[(&str, &str, &str)]) -> String {
        let mut payload = Vec::new();
        for (otp_type, name, secret) in entries {
            let secret_bytes = BASE32_NOPAD.decode(secret.as_bytes()).unwrap();
            let mut otp = vec![0x0a, secret_bytes.len() as u8];
            otp.extend_from_slice(&secret_bytes);
            otp.extend_from_slice(&[0x12, name.len() as u8]);
            otp.extend_from_slice(name.as_bytes());
            otp.extend_from_slice(&[0x30, if *otp_type == "hotp" { 1 } else { 2 }]);
            payload.extend_from_slice(&[0x0a, otp.len() as u8]);
            payload.extend_from_slice(&otp);
        }
        format!(
            "otpauth-migration://offline?data={}",
            pct_encode(&BASE64.encode(&payload))
        )
    }

    fn link_of(otp_type: &str, name: &str, secret: &str) -> String {
        match otp_type {
            "steam" => format!("steam://{secret}"),
            "hotp" => format!("otpauth://hotp/{name}?secret={secret}&issuer={name}&counter=0"),
            "steam-encoder" => {
                format!("otpauth://totp/{name}?secret={secret}&issuer={name}&encoder=Steam")
            }
            _ => format!("otpauth://totp/{name}?secret={secret}&issuer={name}"),
        }
    }

    fn file_in(format: &str, entries: &[(&str, &str, &str)]) -> String {
        let upper = |t: &str| t.to_ascii_uppercase();
        let list = |entry: &dyn Fn(&str, &str, &str) -> serde_json::Value| {
            serde_json::Value::Array(entries.iter().map(|(t, n, s)| entry(t, n, s)).collect())
        };
        match format {
            "aegis" => serde_json::json!({
                "version": 1,
                "db": { "version": 2, "entries": list(&|t, n, s| serde_json::json!({
                    "type": t, "name": n, "issuer": n,
                    "info": { "secret": s, "algo": "SHA1", "digits": 6 }
                })) }
            })
            .to_string(),
            "2fas" => serde_json::json!({
                "schemaVersion": 4,
                "services": list(&|t, n, s| serde_json::json!({
                    "name": n, "secret": s,
                    "otp": { "issuer": n, "tokenType": upper(t), "digits": 6 }
                }))
            })
            .to_string(),
            "andotp" => list(&|t, n, s| {
                serde_json::json!({
                    "secret": s, "issuer": n, "label": n, "type": upper(t), "digits": 6
                })
            })
            .to_string(),
            "raivo" => list(&|t, n, s| {
                serde_json::json!({
                    "issuer": n, "account": "", "secret": s, "kind": upper(t),
                    "digits": "6", "timer": "30", "counter": "0"
                })
            })
            .to_string(),
            "google-migration" => migration_uri(entries),
            "bitwarden" => {
                let mut csv = String::from("folder,type,name,login_username,login_totp\n");
                for (t, n, s) in entries {
                    csv.push_str(&format!(",login,{n},me@example.com,{}\n", link_of(t, n, s)));
                }
                csv
            }
            "otpauth-links" => entries
                .iter()
                .map(|(t, n, s)| link_of(t, n, s))
                .collect::<Vec<_>>()
                .join("\n"),
            "csv-with-type" => {
                let mut csv = String::from("name,secret,type\n");
                for (t, n, s) in entries {
                    csv.push_str(&format!("{n},{s},{}\n", upper(t)));
                }
                csv
            }
            other => panic!("no builder for {other}"),
        }
    }

    #[test]
    fn a_file_of_only_hotp_or_steam_entries_is_recognized_and_counted() {
        for format in TYPED_FORMATS {
            let entries: Vec<(String, String, String)> = other_types_of(format)
                .iter()
                .flat_map(|t| {
                    [1, 2].map(|i| (t.to_string(), format!("Acme{t}{i}"), random_secret()))
                })
                .collect();
            let entries: Vec<(&str, &str, &str)> = entries
                .iter()
                .map(|(t, n, s)| (t.as_str(), n.as_str(), s.as_str()))
                .collect();
            let parsed = parse_import(&file_in(format, &entries));
            assert_eq!(
                (parsed.items.len(), parsed.skipped),
                (0, entries.len() as u32),
                "{format}"
            );
        }
    }

    #[test]
    fn a_mixed_file_imports_its_totp_entries_and_counts_the_rest() {
        for format in TYPED_FORMATS {
            let (first, last) = (random_secret(), random_secret());
            let others: Vec<(String, String, String)> = other_types_of(format)
                .iter()
                .map(|t| (t.to_string(), format!("Acme{t}"), random_secret()))
                .collect();
            let mut entries = vec![("totp", "First", first.as_str())];
            entries.extend(
                others
                    .iter()
                    .map(|(t, n, s)| (t.as_str(), n.as_str(), s.as_str())),
            );
            entries.push(("totp", "Last", last.as_str()));
            let parsed = parse_import(&file_in(format, &entries));
            let labels: Vec<&str> = parsed.items.iter().map(|i| i.label.as_str()).collect();
            assert_eq!(labels, ["First", "Last"], "{format}");
            let secrets: Vec<&str> = parsed
                .items
                .iter()
                .map(|i| i.secret_base32.as_str())
                .collect();
            assert!(secrets == [first.as_str(), last.as_str()], "{format}");
            assert_eq!(parsed.skipped, others.len() as u32, "{format}");
        }
    }

    #[test]
    fn a_type_field_reads_in_any_case_and_its_absence_means_totp() {
        let secret = random_secret();
        for otp_type in [None, Some("totp"), Some("TOTP"), Some(" Totp ")] {
            let mut entry = serde_json::json!({ "secret": secret, "issuer": "Acme" });
            if let Some(t) = otp_type {
                entry["type"] = serde_json::json!(t);
            }
            let parsed = parse_import(&serde_json::json!([entry]).to_string());
            assert_eq!((parsed.items.len(), parsed.skipped), (1, 0), "{otp_type:?}");
        }
    }

    #[test]
    fn a_generic_type_column_skips_only_another_otp_type() {
        let (login, hotp) = (random_secret(), random_secret());
        let csv = format!("name,secret,type\nWeb,{login},login\nCounter,{hotp},HOTP\n");
        let json = serde_json::json!([
            { "name": "Web", "secret": login, "type": "login" },
            { "name": "Counter", "secret": hotp, "type": "hotp" },
        ])
        .to_string();
        for (format, text) in [("csv", csv), ("json", json)] {
            let parsed = parse_import(&text);
            let labels: Vec<&str> = parsed.items.iter().map(|i| i.label.as_str()).collect();
            assert_eq!((labels, parsed.skipped), (vec!["Web"], 1), "{format}");
            assert!(parsed.items[0].secret_base32 == login, "{format}");
        }
    }

    #[test]
    fn an_encrypted_aegis_vault_counts_the_entries_it_skips() {
        let (kept, skipped) = (random_secret(), random_secret());
        let db = file_in(
            "aegis",
            &[("totp", "Kept", &kept), ("hotp", "Skipped", &skipped)],
        );
        let db = serde_json::from_str::<serde_json::Value>(&db).unwrap()["db"].to_string();
        let password = random_password(16);
        let vault = encrypt_aegis_vault(&db, &password).unwrap();
        let parsed = parse_aegis_encrypted(&vault, &password).unwrap();
        assert_eq!(parsed.items.len(), 1);
        assert!(parsed.items[0].secret_base32 == kept);
        assert_eq!(parsed.skipped, 1);
    }

    #[test]
    fn a_bitwarden_link_without_a_secret_is_dropped_not_read_as_a_raw_secret() {
        let (raw, hotp) = (random_secret(), random_secret());
        let csv = format!(
            "type,name,login_totp\n\
             login,Broken,otpauth://totp/Broken?issuer=Broken\n\
             login,Raw,{raw}\n\
             login,Counter,{}\n",
            link_of("hotp", "Counter", &hotp)
        );
        let parsed = parse_import(&csv);
        let labels: Vec<&str> = parsed.items.iter().map(|i| i.label.as_str()).collect();
        assert_eq!(labels, ["Raw"]);
        assert!(parsed.items[0].secret_base32 == raw);
        assert_eq!(parsed.skipped, 1);
    }

    #[test]
    fn link_decoding_itself_refuses_every_type_but_totp() {
        let secret = random_secret();
        let refused = [
            ("hotp", link_of("hotp", "Acme", &secret)),
            ("steam scheme", link_of("steam", "Acme", &secret)),
            ("steam encoder", link_of("steam-encoder", "Acme", &secret)),
            (
                "lower-case steam encoder",
                format!("otpauth://totp/Acme?secret={secret}&encoder=steam"),
            ),
        ];
        for (kind, link) in refused {
            assert_eq!(
                parse_otpauth_uri(&link).err(),
                Some(LinkError::OtherType),
                "{kind}"
            );
            assert_eq!(
                read_otpauth_uri(&link).err(),
                Some(LinkError::OtherType),
                "{kind}"
            );
        }
        assert_eq!(
            parse_otpauth_uri("otpauth://totp/Acme?issuer=Acme").err(),
            Some(LinkError::Unreadable)
        );
        assert!(parse_otpauth_uri(&link_of("totp", "Acme", &secret)).is_ok());
    }

    fn kept_labels(parsed: &ParsedImport) -> Vec<&str> {
        parsed.items.iter().map(|i| i.label.as_str()).collect()
    }

    #[test]
    fn a_byte_order_mark_does_not_hide_the_first_csv_header() {
        let csv = format!(
            "\u{feff}type,name,secret\nHOTP,Counter,{}\nTOTP,Kept,{}\n",
            random_secret(),
            random_secret()
        );
        let parsed = parse_import(&csv);
        assert_eq!(kept_labels(&parsed), ["Kept"]);
        assert_eq!(parsed.skipped, 1);
    }

    #[test]
    fn either_type_field_naming_another_otp_type_skips_the_entry() {
        let json = serde_json::json!([
            { "type": "login", "kind": "HOTP", "issuer": "Counter", "secret": random_secret() },
            { "type": "steam", "kind": "login", "issuer": "Steam", "secret": random_secret() },
            { "type": "login", "kind": "TOTP", "issuer": "Kept", "secret": random_secret() },
        ])
        .to_string();
        let parsed = parse_import(&json);
        assert_eq!(kept_labels(&parsed), ["Kept"], "json");
        assert_eq!(parsed.skipped, 2, "json");

        for (order, header, counter_row, kept_row) in [
            ("type first", "type,kind", "login,HOTP", "login,TOTP"),
            ("kind first", "kind,type", "HOTP,login", "TOTP,login"),
        ] {
            let csv = format!(
                "{header},name,secret\n{counter_row},Counter,{}\n{kept_row},Kept,{}\n",
                random_secret(),
                random_secret()
            );
            let parsed = parse_import(&csv);
            assert_eq!(kept_labels(&parsed), ["Kept"], "{order}");
            assert_eq!(parsed.skipped, 1, "{order}");
        }
    }

    #[test]
    fn the_link_decoder_trims_and_reads_only_otp_schemes() {
        let secret = random_secret();
        let cases = [
            (
                "hotp after a space",
                format!(" otpauth://hotp/Acme?secret={secret}&counter=0"),
                Some(LinkError::OtherType),
            ),
            (
                "steam after a space",
                format!(" steam://{secret}"),
                Some(LinkError::OtherType),
            ),
            (
                "web address",
                format!("https://example.com/totp/Acme?secret={secret}"),
                Some(LinkError::Unreadable),
            ),
            (
                "totp inside spaces",
                format!("  otpauth://totp/Acme?secret={secret}  "),
                None,
            ),
        ];
        for (case, link, refusal) in cases {
            assert_eq!(read_otpauth_uri(&link).err(), refusal, "{case}");
        }
    }
}
