use thiserror::Error;

use crate::vault::VaultError;

#[cfg_attr(feature = "ffi", derive(uniffi::Error))]
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CoreError {
    #[error("{code}")]
    Failed { code: String },
}

impl CoreError {
    pub fn new(code: impl Into<String>) -> Self {
        CoreError::Failed { code: code.into() }
    }

    pub fn code(&self) -> &str {
        match self {
            CoreError::Failed { code } => code,
        }
    }
}

impl From<&str> for CoreError {
    fn from(code: &str) -> Self {
        CoreError::new(code)
    }
}

impl From<String> for CoreError {
    fn from(code: String) -> Self {
        CoreError::new(code)
    }
}

pub(crate) fn map_vault_err(e: VaultError) -> CoreError {
    match e {
        VaultError::FileExists => "vault_exists",
        VaultError::FileNotFound => "vault_not_found",
        VaultError::WrongPasswordOrCorrupt => "wrong_password",
        VaultError::Corrupt => "corrupt_vault",
        VaultError::NotFound => "not_found",
        VaultError::ReadOnly => "credential_read_only",
        VaultError::FolderNameTooLong => "folder_name_too_long",
        VaultError::FolderNameTaken => "folder_name_taken",
        VaultError::Kdf => "kdf_error",
        VaultError::Crypto => "crypto_error",
        VaultError::Serialization => "serialization_error",
        VaultError::Io(_) | VaultError::NotDurable(_) => "io_error",
    }
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_code_is_the_message() {
        let e = CoreError::new("vault_not_found");
        assert_eq!(e.code(), "vault_not_found");
        assert_eq!(e.to_string(), "vault_not_found");
    }

    #[test]
    fn vault_errors_keep_the_codes_the_apps_translate() {
        for (error, code) in [
            (VaultError::FileExists, "vault_exists"),
            (VaultError::FileNotFound, "vault_not_found"),
            (VaultError::WrongPasswordOrCorrupt, "wrong_password"),
            (VaultError::Corrupt, "corrupt_vault"),
            (VaultError::NotFound, "not_found"),
            (VaultError::ReadOnly, "credential_read_only"),
            (VaultError::FolderNameTooLong, "folder_name_too_long"),
            (VaultError::FolderNameTaken, "folder_name_taken"),
            (VaultError::Kdf, "kdf_error"),
            (VaultError::Crypto, "crypto_error"),
            (VaultError::Serialization, "serialization_error"),
            (VaultError::Io(std::io::Error::other("x")), "io_error"),
            (
                VaultError::NotDurable(std::io::Error::other("x")),
                "io_error",
            ),
        ] {
            assert_eq!(map_vault_err(error).code(), code);
        }
    }
}
