use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum TotpError {
    #[error("invalid_base32_secret")]
    InvalidBase32,
    #[error("unsupported_algorithm")]
    UnsupportedAlgorithm,
    #[error("invalid_digits")]
    InvalidDigits,
    #[error("invalid_period")]
    InvalidPeriod,
}

pub fn decode_base32_secret(secret_base32: &str) -> Result<Vec<u8>, TotpError> {
    let cleaned: String = secret_base32
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .filter(|c| *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();

    if cleaned.is_empty() {
        return Err(TotpError::InvalidBase32);
    }

    BASE32_NOPAD
        .decode(cleaned.as_bytes())
        .map_err(|_| TotpError::InvalidBase32)
}

fn hmac_digest(algorithm: &str, key: &[u8], counter: &[u8; 8]) -> Result<Vec<u8>, TotpError> {
    match algorithm.to_ascii_uppercase().as_str() {
        "SHA1" => {
            let mut mac =
                <Hmac<Sha1>>::new_from_slice(key).map_err(|_| TotpError::InvalidBase32)?;
            mac.update(counter);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        "SHA256" => {
            let mut mac =
                <Hmac<Sha256>>::new_from_slice(key).map_err(|_| TotpError::InvalidBase32)?;
            mac.update(counter);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        "SHA512" => {
            let mut mac =
                <Hmac<Sha512>>::new_from_slice(key).map_err(|_| TotpError::InvalidBase32)?;
            mac.update(counter);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        _ => Err(TotpError::UnsupportedAlgorithm),
    }
}

pub fn generate(
    secret_base32: &str,
    algorithm: &str,
    digits: u32,
    period: u64,
    unix_time: u64,
) -> Result<String, TotpError> {
    if period == 0 {
        return Err(TotpError::InvalidPeriod);
    }
    if !(1..=10).contains(&digits) {
        return Err(TotpError::InvalidDigits);
    }

    let key = decode_base32_secret(secret_base32)?;
    let counter = unix_time / period;
    let counter_bytes = counter.to_be_bytes();

    let hs = hmac_digest(algorithm, &key, &counter_bytes)?;

    let offset = (hs[hs.len() - 1] & 0x0f) as usize;
    let bin_code = ((u64::from(hs[offset]) & 0x7f) << 24)
        | (u64::from(hs[offset + 1]) << 16)
        | (u64::from(hs[offset + 2]) << 8)
        | u64::from(hs[offset + 3]);

    Ok(code_digits(bin_code, digits))
}

fn code_digits(truncated: u64, digits: u32) -> String {
    let code = truncated % 10u64.pow(digits);
    format!("{:0width$}", code, width = digits as usize)
}

pub fn seconds_remaining(period: u64, unix_time: u64) -> u64 {
    if period == 0 {
        return 0;
    }
    period - (unix_time % period)
}

#[cfg(test)]
mod tests {
    use super::*;
    use data_encoding::BASE32;

    fn seed_sha1() -> String {
        BASE32.encode(b"12345678901234567890")
    }
    fn seed_sha256() -> String {
        BASE32.encode(b"12345678901234567890123456789012")
    }
    fn seed_sha512() -> String {
        BASE32.encode(b"1234567890123456789012345678901234567890123456789012345678901234")
    }

    const VECTORS: &[(u64, &str, &str, &str)] = &[
        (59, "94287082", "46119246", "90693936"),
        (1111111109, "07081804", "68084774", "25091201"),
        (1111111111, "14050471", "67062674", "99943326"),
        (1234567890, "89005924", "91819424", "93441116"),
        (2000000000, "69279037", "90698825", "38618901"),
        (20000000000, "65353130", "77737706", "47863826"),
    ];

    #[test]
    fn rfc6238_vectors_all_algorithms() {
        for (t, s1, s256, s512) in VECTORS {
            assert_eq!(
                generate(&seed_sha1(), "SHA1", 8, 30, *t).unwrap(),
                *s1,
                "SHA1 @ {t}"
            );
            assert_eq!(
                generate(&seed_sha256(), "SHA256", 8, 30, *t).unwrap(),
                *s256,
                "SHA256 @ {t}"
            );
            assert_eq!(
                generate(&seed_sha512(), "SHA512", 8, 30, *t).unwrap(),
                *s512,
                "SHA512 @ {t}"
            );
        }
    }

    #[test]
    fn six_digit_case() {
        let code = generate(&seed_sha1(), "SHA1", 6, 30, 59).unwrap();
        assert_eq!(code, "287082");
        assert_eq!(code.len(), 6);
    }

    const RFC4226_TRUNCATED: &[(u64, &str, &str)] = &[
        (1284755224, "1284755224", "755224"),
        (1094287082, "1094287082", "287082"),
        (137359152, "0137359152", "359152"),
        (1726969429, "1726969429", "969429"),
        (1640338314, "1640338314", "338314"),
        (868254676, "0868254676", "254676"),
        (1918287922, "1918287922", "287922"),
        (82162583, "0082162583", "162583"),
        (673399871, "0673399871", "399871"),
        (645520489, "0645520489", "520489"),
    ];

    #[test]
    fn nine_and_ten_digit_codes_keep_every_digit_of_the_truncated_value() {
        for (truncated, ten, six) in RFC4226_TRUNCATED {
            assert_eq!(code_digits(*truncated, 10), *ten);
            assert_eq!(code_digits(*truncated, 9), ten[1..]);
            assert_eq!(code_digits(*truncated, 6), *six);
        }
    }

    #[test]
    fn tolerant_decoding_spaces_dashes_lowercase_and_missing_padding() {
        let base = seed_sha1();
        let messy = format!(
            " {} ",
            base.to_lowercase()
                .as_bytes()
                .chunks(4)
                .map(|c| String::from_utf8_lossy(c).to_string())
                .collect::<Vec<_>>()
                .join("-")
        );
        let code = generate(&messy, "SHA1", 8, 30, 59).unwrap();
        assert_eq!(code, "94287082");
    }

    #[test]
    fn next_code_is_one_period_ahead() {
        let seed = seed_sha1();
        let now = 59u64;
        let period = 30u64;
        let current = generate(&seed, "SHA1", 8, period, now).unwrap();
        let next = generate(&seed, "SHA1", 8, period, now + period).unwrap();
        assert_ne!(current, next, "next period should yield a different code");
        assert_eq!(next, generate(&seed, "SHA1", 8, period, 60).unwrap());
        assert_eq!(next, generate(&seed, "SHA1", 8, period, 89).unwrap());
    }

    #[test]
    fn seconds_remaining_edges() {
        assert_eq!(seconds_remaining(30, 0), 30);
        assert_eq!(seconds_remaining(30, 29), 1);
        assert_eq!(seconds_remaining(30, 10), 20);
        assert_eq!(seconds_remaining(30, 30), 30);
        assert_eq!(seconds_remaining(30, 59), 1);
    }

    #[test]
    fn invalid_inputs_error() {
        assert!(matches!(
            generate(&seed_sha1(), "SHA1", 8, 0, 59),
            Err(TotpError::InvalidPeriod)
        ));
        assert!(matches!(
            generate(&seed_sha1(), "SHA1", 0, 30, 59),
            Err(TotpError::InvalidDigits)
        ));
        assert!(matches!(
            generate(&seed_sha1(), "MD5", 8, 30, 59),
            Err(TotpError::UnsupportedAlgorithm)
        ));
        assert!(matches!(
            generate("!!!not-base32!!!@", "SHA1", 8, 30, 59),
            Err(TotpError::InvalidBase32)
        ));
    }
}
