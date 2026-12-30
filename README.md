# ybkit

YubiKey device protocols (management, OTP, OATH, PIV management, FIDO) as typed, I/O-free Rust crates, built from Yubico's published documentation

Status: protocols as typed values with gaps (`ROADMAP.md`), and a command that reads a device, changes and unblocks
PINs and resets applications. `docs/ykman-parity.md` sets it beside Yubico's `ykman`.

## Use

    cargo run -p ybkit-cli -- info --device <path or Windows instance id>
    cargo run -p ybkit-cli -- decode <hex of a device-information answer>

`info` reads the key's firmware, serial number and which applications are supported and enabled. It writes
no configuration, and opens only the device you name. On Windows the FIDO interface opens only from an
administrator terminal; find the instance id there with:

    Get-PnpDevice -PresentOnly -Class HIDClass | Where-Object InstanceId -like 'HID\VID_1050*'

On Linux the device is the key's `/dev/hidrawN`.

## Reading the applications

    ybkit info --reader <name>
    ybkit openpgp info --reader <name>
    ybkit piv info --reader <name>
    ybkit oath info --reader <name>
    ybkit oath accounts list|code --reader <name>
    ybkit otp info --reader <name>
    ybkit fido info --device <path or Windows instance id>

None sends a PIN or writes a setting. `oath accounts code` computes TOTP codes only, skips accounts that need a touch,
and cannot unlock a password-protected application. These have been tested against fake devices only.

## PINs and resets

    ybkit readers
    ybkit openpgp change-pin|change-admin-pin|unblock-pin|reset --reader <name>
    ybkit piv change-pin|change-puk|unblock-pin|reset --reader <name>
    ybkit oath reset --reader <name>
    ybkit fido reset --device <path or Windows instance id>

The reader or device is always named. PINs are read from standard input, one per line, and **are visible as you type
them**. A reset asks for a word first (`ERASE-OPENPGP`, `ERASE-PIV`, `ERASE-OATH`, `ERASE-FIDO`) and cannot be undone.
`ybkit` never retries a failed step and never blocks a PIN for you:

- `piv reset` works only when the PIN and the PUK are both blocked already.
- `openpgp reset` needs the admin PIN unless it is already blocked.
- `fido reset` must reach the key within 10 seconds of plugging it in, and needs a touch.

These have been tested against fake devices only, never against a key. Not built: PIN blocks and derived (KDF) OpenPGP
PINs, a PIV PUK shorter than eight characters, the FIDO PIN and the OATH access code (both need cryptography).

Building needs the PC/SC library: on Debian, `libpcsclite-dev`; Windows has it.

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.
