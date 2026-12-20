# yubikeykit

YubiKey device protocols (management, OTP, OATH, PIV management, FIDO) as typed, I/O-free Rust crates, built from Yubico's published documentation

Status: scaffold. Nothing here is implemented beyond `name()`.

## Use

    cargo add yubikeykit    # after the first publish; the name is not yet reserved
    cargo run

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.
