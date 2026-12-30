# ybkit: YubiKey device protocols as typed, I/O-free Rust

Status: **scaffolded 2026-12-20 at the owner's request; untiered and unsequenced.** Rungs 1 to 6 are built with gaps; the library does no I/O, and the `ybkit` command (`crates/ybkit/src/bin/ybkit`, feature `cli`) does. `ROADMAP.md` has the state of each obligation.

## The idea

A YubiKey is one USB device that presents several interfaces, each with its own protocol: a management interface that
reports and configures the device, a one-time-password interface (keyboard-style HID, with configurable slots), a
smart-card interface (CCID) carrying the OATH, PIV and OpenPGP applets, and a FIDO interface (CTAP over HID). This
project holds the **Yubico-specific parts as typed values with no I/O in the core**: how the management and OTP
interfaces are framed, how the OATH applet is addressed, which parts of PIV are Yubico's own additions to the standard.
It exists so a passkey, smart-card or attestation test can talk to, or stand in for, a YubiKey without hand-written bytes.

## Where the neighbours stop

| Concern | Where it lives |
|---|---|
| CCID framing, APDU exchange, standard PIV | `cardkit` (`ccid-proto`, `ccid-usb`, `apdu-core`, `apdu-exchange`, `piv-model`) and `piv-card` |
| FIDO CTAP2 client and virtual authenticator | `ctapkit` (a plan directory) |
| Relying-party verification of a registration | `webauthnkit` (a plan directory) |
| A TPM | `tpmkit`, and `vtpmkit` for a software TPM device |
| Passkey passthrough into a Hyper-V guest | `hyperward` (`ROADMAP.md` rows `passkey.*`) and `rdpkit` |

`ybkit` does **not** re-implement any of those. Whether it takes a path dependency on `cardkit` for the APDU
layer is open decision D3 in `ROADMAP.md`; there is no dependency on it today. For the PIN and reset commands the
library carries the few standard PIV shapes they need (`SELECT`, `CHANGE REFERENCE DATA`, `RESET RETRY COUNTER`),
and the command, not the library, depends on `gpgkit` (OpenPGP card commands) and `pcsckit` (PC/SC transport),
both pinned by revision.

## What it must not do

- **Touch a real device unless the caller names it.** Enumeration sends no command that could consume a PIN or PUK
  retry. Changing a management key, resetting an applet, writing a slot or changing a PIN are separate calls that a
  caller must ask for by name.
- **Change anything on a device except as asked.** `ybkit` sends a reset, a PIN change, a command that can consume
  a retry, or a write of a key, certificate, data object, credential, slot, management key or setting only from a
  subcommand written for it, to a reader or device named on that command line, with a typed confirmation word for
  anything that erases or overwrites something or can lock the user out (owner, 2026-12-29). It never blocks a PIN or PUK to make a reset possible, never retries a failed step, and
  never takes a PIN as an argument.
- **Return, log or persist secret material** (OATH secrets, slot keys, management keys, PINs).
- **Claim a byte layout, command code, applet identifier, tag or status word from memory.** Each is read from Yubico's
  published documentation (or the standard it extends) and cited in `docs/sources.md` in the same change. The `yubico`
  collection of `primarysource` serves them; a part not yet read is named as unread.
- **Pretend a software stand-in is hardware.** Any emulated device identifies itself as emulated.

## Ladder

0. Sources: decide how Yubico's documentation is imported and read, and record what was read.
1. Typed constants and the status-word table for each interface, taken from the documents.
2. Management interface framing and the device-information record.
3. OATH applet command framing over `apdu-core`'s shapes, with a fixed-vector TOTP and HOTP test from the RFCs.
4. OTP slot framing and the keyboard-style report layout.
5. Yubico's PIV additions on top of `piv-model`.
6. An in-memory device that answers rungs 2 to 5, for tests; marked as emulated.

A rung is done when its rows are `[ok]` with a test that can fail.
