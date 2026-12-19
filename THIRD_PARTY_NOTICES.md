# Third-party notices

Code Shesh is not open source (see `LICENSE`). This file lists the third-party material in this repository and in what is built from it, and the licence each part keeps.

## Trademarks

The import code and its test files name other authenticator apps (Aegis, 2FAS, andOTP, Bitwarden, Ente Auth, Google Authenticator, LastPass Authenticator and Raivo OTP) so that their export formats can be read. These names are trademarks of their owners and are used only to identify those products.

## Rust crates

`Cargo.lock` holds 220 crates from crates.io, the test-only and build-tool ones included. Each crate keeps its own licence; the licence texts ship with each crate's source on crates.io.

Licences, as each crate declares them:

| Crates | Licence expression |
| ---: | --- |
| 106 | `MIT OR Apache-2.0` |
| 34 | `Apache-2.0 OR MIT` |
| 18 | `MIT` |
| 18 | `Unicode-3.0` |
| 9 | `MIT/Apache-2.0` |
| 9 | `MPL-2.0` |
| 4 | `Unlicense OR MIT` |
| 3 | `BSD-3-Clause` |
| 3 | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` |
| 2 | `BSD-3-Clause OR Apache-2.0` |
| 2 | `BSD-2-Clause OR Apache-2.0 OR MIT` |
| 2 | `MIT OR Apache-2.0 OR Zlib` |
| 1 | `0BSD OR MIT OR Apache-2.0` |
| 1 | `Zlib OR Apache-2.0 OR MIT` |
| 1 | `Apache-2.0` |
| 1 | `Apache-2.0 WITH LLVM-exception` |
| 1 | `MIT OR Apache-2.0 OR BSD-1-Clause` |
| 1 | `Zlib` |
| 1 | `MIT OR Zlib OR Apache-2.0` |
| 1 | `MIT OR Apache-2.0 OR LGPL-2.1-or-later` |
| 1 | `(MIT OR Apache-2.0) AND ISC` |
| 1 | `(MIT OR Apache-2.0) AND Unicode-3.0` |

`deny.toml` lists the licences allowed, and CI fails when a crate brings another one.

## UniFFI (MPL-2.0)

The Android library (`shesh-ffi`) is built with these UniFFI crates, version 0.33.0, which are licensed under the Mozilla Public License 2.0:

- `uniffi`
- `uniffi_core`
- `uniffi_macros`
- `uniffi_internal_macros`
- `uniffi_meta`
- `uniffi_pipeline`

They are used unmodified. Their source code is available at https://github.com/mozilla/uniffi-rs (tag `v0.33.0`) and on crates.io, and the licence text is at https://mozilla.org/MPL/2.0/. The crates `uniffi_bindgen`, `uniffi_parse_rs` and `uniffi_udl`, under the same licence, only generate the Kotlin bindings and are not part of the library.

## isbot (Unlicense)

`tests-js/vendor/isbot-5.1.42-patterns.json` is the bot pattern list of isbot version 5.1.42, unmodified. It is released into the public domain under the Unlicense (https://unlicense.org/). Its source is https://github.com/omrilotan/isbot/blob/v5.1.42/src/patterns.json. Only `tests-js/run.js` reads it, to check that the user agents the apps send to Umami are not taken for bots; it is not part of the library or the apps.
