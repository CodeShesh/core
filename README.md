# Code Shesh core

The shared engine behind the Code Shesh apps: the encrypted vault, one-time codes, import and export, and sync with your Code Shesh account.

Code Shesh is a two-factor authentication hub. Its apps keep your codes in an encrypted vault on the device and can sync them with your Code Shesh account. This repository holds the part the desktop and Android apps are meant to share, written once in Rust, so they read the same vault, produce the same codes and follow the same rules.

## Main features

- An encrypted vault file: Argon2id key derivation and AES-256-GCM, in the `shesh-vault` format version 2 that the desktop app already writes.
- Time-based one-time codes (TOTP) with SHA-1, SHA-256 and SHA-512.
- QR code reading from an image.
- Import from Aegis (plain and password-encrypted), 2FAS, andOTP, Bitwarden, Ente Auth, Google Authenticator export, LastPass Authenticator, Raivo OTP, Code Shesh exports and `otpauth://` links.
- Export to JSON, CSV, `otpauth://` links and a password-encrypted Aegis file.
- Verification of the signed organization policy, with protection against a policy being rolled back.
- The sealed transport that protects codes on their way to and from the account.
- The rules that merge the account's codes with the codes on the device.
- Kotlin bindings for the Android app, generated with UniFFI.

## Installation

An app uses the core as a Cargo dependency pinned to a reviewed commit:

```toml
[dependencies]
shesh-core = { git = "https://github.com/CodeShesh/core", rev = "<commit>" }
```

Each app keeps its own `Cargo.lock`, so it never builds against core code that was not reviewed for it.

The Android app builds the `shesh-ffi` crate from the same commit with `cargo-ndk` and generates its Kotlin bindings with the crate's `uniffi-bindgen` binary. `AGENTS.md` lists the commands.

## Common questions

**Is this open source?**
No. The source is published so that anyone can read it, but no licence to use it is granted. See [LICENSE](LICENSE).

**Does the core connect to the internet?**
No. It has no network library. The app makes every request, and the core prepares and checks what goes over the wire.

**Where is the app I install?**
The apps live in their own repositories. The desktop app for Windows is [CodeShesh/desktop](https://github.com/CodeShesh/desktop).

**How do I report a security problem?**
Privately, as [SECURITY.md](SECURITY.md) explains.

## Documents

- [AGENTS.md](AGENTS.md): how to build and test, and the rules for changes.
- [SECURITY.md](SECURITY.md): how to report a vulnerability.
- [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md): third-party material and its licences.

<details>
<summary>Stack</summary>

- Rust (the release in `rust-toolchain.toml`), one Cargo workspace.
- UniFFI for the Kotlin bindings, built for Android with the Android NDK and `cargo-ndk`.
- Cryptography from the RustCrypto crates (`argon2`, `aes-gcm`, `scrypt`, `p256`, `hkdf`, `hmac`, `sha1`, `sha2`) and `ed25519-dalek`.
- QR reading with `image` and `rqrr`.
- Import compatibility checks in Node.js, against a copy of the import parsers the Code Shesh website uses.

</details>

## License

All rights reserved. See [LICENSE](LICENSE). Third-party material keeps its own licence; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
