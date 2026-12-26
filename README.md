# ybkit

YubiKey device protocols (management, OTP, OATH, PIV management, FIDO) as typed, I/O-free Rust crates, built from Yubico's published documentation

Status: protocols as typed values with gaps (`ROADMAP.md`), and one command that reads a device.

## Use

    cargo run -p ybkit-cli -- info --device <path or Windows instance id>
    cargo run -p ybkit-cli -- decode <hex of a device-information answer>

`info` reads the key's firmware, serial number and which applications are supported and enabled. It writes
no configuration, and opens only the device you name. On Windows the FIDO interface opens only from an
administrator terminal; find the instance id there with:

    Get-PnpDevice -PresentOnly -Class HIDClass | Where-Object InstanceId -like 'HID\VID_1050*'

On Linux the device is the key's `/dev/hidrawN`.

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.
