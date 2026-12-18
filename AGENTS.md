# AGENTS.md

Orientation for an AI agent working in this repository. Read it before your first edit.

## What this is

The shared Rust core of the Code Shesh apps: the encrypted vault, TOTP, QR reading, import and export, signed organization policy, the sealed sync transport and the sync merge rules. The desktop app ([CodeShesh/desktop](https://github.com/CodeShesh/desktop)) and the Android app are meant to depend on it as a Cargo git dependency pinned to a commit. Until the desktop app moves over, it keeps its own copy of this code. Real users' vaults are read and written by this code, so assume every change reaches somebody.

The server and the website live in other repositories. This repository is public. Its source is readable by anyone, but it is not open source: see `LICENSE`.

Product boundary: Code Shesh is a two-factor authentication hub. It is not a password manager and does not become one.

Layout: `crates/shesh-core/` is the library. `crates/shesh-ffi/` exports it to Kotlin for the Android app with UniFFI: a thin `Core` object that delegates each method to `shesh_core::Core`, and the `uniffi-bindgen` binary that generates the Kotlin bindings. The core's `ffi` feature adds the UniFFI derives to its public types; only `shesh-ffi` enables it, and the desktop app never does. `crates/shesh-core/examples/aegis_crosscheck.rs` is a small program that `tests-js/run.js` drives to check the Rust Aegis import and export against the website's parsers. `tests-js/` holds those parsers (`site-parsers.js`), the import fixtures and their snapshot (`expected-site.json`).

## Running things

On Windows, run every `cargo` command from PowerShell, never from Git Bash: Git Bash puts its own `link.exe` ahead of the MSVC linker and every Rust binary fails to link.

```powershell
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
node tests-js/run.js
cargo deny --locked check
```

The Android libraries and the Kotlin bindings, on Linux with the Android NDK installed and `ANDROID_NDK_HOME` set (CI uses NDK r29 and `cargo-ndk` 4.1.2):

```sh
rustup target add aarch64-linux-android x86_64-linux-android
cargo install --locked cargo-ndk --version 4.1.2
cargo ndk -t arm64-v8a -t x86_64 build --release --locked --lib -p shesh-ffi
cargo build --locked -p shesh-ffi --features cli --bin uniffi-bindgen
cargo build --locked -p shesh-ffi
target/debug/uniffi-bindgen generate target/debug/libshesh_ffi.so --language kotlin --out-dir <dir>
```

Library-mode generation reads the unstripped host library, and writes one Kotlin package per crate (`uniffi.shesh_core` and `uniffi.shesh_ffi`). The `panic-probe` feature of `shesh-ffi` adds `probe_panic`, which panics on purpose so that an app's debug build can show a panic arriving as an error. A release build leaves it out even with the feature on. To generate its bindings, build with `--features panic-probe` and run the generator before the next build, because every build of `shesh-ffi` rewrites `target/debug/libshesh_ffi.so`.

`node tests-js/run.js` builds and runs the `aegis_crosscheck` example, so it needs the Rust toolchain too. `node tests-js/run.js --update` rewrites `expected-site.json` from the fixtures; review the diff before you commit it.

CI (`.github/workflows/ci.yml`) runs clippy and the tests on Linux and Windows, clippy on `shesh-core` alone so that the build without the `ffi` feature is checked too, and the format check, `run.js` and `cargo deny` on Linux only. Its `android` job builds `shesh-ffi` for both Android targets, generates the Kotlin bindings with and without `panic-probe`, and fails when `Core` or `Http` is missing from them or when the default bindings or a release build with `panic-probe` expose the probe. `.github/workflows/gitleaks.yml` scans the whole history with gitleaks.

## Hard rules

Breaking one is a defect.

1. **The vault format does not change by accident.** A vault written by an older build must still open. A format change is a deliberate, versioned change with a test that opens the old format.
2. **No AI attribution anywhere**: not in commit messages, pull request text, code comments or issue comments.
3. **Errors are `snake_case` codes, never sentences.** The apps translate them.
4. **Test data uses fake domains only**: `example.com`, `.test`, `.invalid`. Never a real person's name, email address, user name, home folder or network address.
5. **No working secret in a tracked file.** A password, PIN or key that a test needs is random for each run (see `random_password` in the Aegis tests, `generate_keypair` in the transport tests and the per-run signing keys in the policy tests). Encrypted fixtures are made at run time too: `run.js` and the `aegis_crosscheck` example encrypt with fresh passwords and open each other's output. The only secret-shaped values in the tree are the published example TOTP seeds of the import fixtures. The few that gitleaks flags are allowlisted in `.gitleaks.toml` by exact value, never by path. A value that was ever committed is public forever, even after it is removed.
6. **No comments in code.** Make the code explain itself through names, structure and types. Configuration files may explain a setting.

## Public repository rules

- Pull request text, commit messages, issues and comments are in English only.
- Pull request text, commit messages and issues never describe a vulnerability that is not fixed and released. A security fix goes through a private GitHub security advisory and is disclosed after the release.
- Never name internal hosts, private servers or customers. A server address in a test, an example or a document is `https://shesh.net` or an `example.test` name.
- A dependency, a GitHub Action or a toolchain version is adopted only after it has been public for at least seven days. Dependabot's `cooldown` enforces this for version updates, but not for security updates, so a security-update pull request merges only when the new version has been public for seven days.
- Every action in a workflow is pinned to a full commit SHA. A downloaded tool is pinned to a version and checked against its SHA-256.
- Workflows get `permissions: contents: read` and no secrets.
- Documents about the core, such as how the apps pin it and how a change is released, live in the private repository GlikMedia/Shesh. Add no document here: this repository holds the code, `README.md`, `SECURITY.md`, `AGENTS.md`, the licence and the third-party notices.
- Adding a collaborator to this repository is a security decision for the owner.
- The owner merges.

## Things that pair with each other

- `tests-js/site-parsers.js` mirrors the website's import parsers. `tests-js/run.js` runs them over `tests-js/fixtures/` against `tests-js/expected-site.json`, and `rust_parsers_match_the_website_on_every_fixture` in `portable.rs` checks the Rust parsers against the same snapshot. Change both sides together.
- The Aegis entry UUID literal is pinned in both `run.js` and `portable.rs`.
- `deny.toml` lists the licences allowed. When a dependency change alters the crates in `Cargo.lock`, refresh the table in `THIRD_PARTY_NOTICES.md`: run `cargo metadata --format-version 1 --locked --all-features`, take every package with a `source`, and count its `license` field.
- `rust-toolchain.toml` names the Rust release CI builds with. Move it deliberately, after seven days.
