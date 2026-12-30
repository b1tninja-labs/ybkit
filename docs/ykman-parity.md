# Parity with `ykman`

Yubico's `ykman` command line against `ybkit`, command by command. The aim (owner, 2026-12-29) is that `ybkit` can do
what `ykman` 5.9.1 does.

The command list was read on 2026-12-29 from <https://docs.yubico.com/software/yubikey/tools/ykman/index.html> and its
pages `Base_Commands`, `APDU_Commands`, `Config_Commands`, `FIDO_Commands`, `HSMauth_Commands`, `OATH_Commands`,
`OpenPGP_Commands`, `OTP_Commands`, `PIV_Commands` and `Security_Domain_SD_Commands`, by an agent that fetched and
summarised them. Documentation only; no `ykman` source. The pages read state no single version (they mark features
5.3 to 5.9), so that they describe 5.9.1 exactly is not confirmed.

The `ybkit` side is read from the code. Nothing here says a command has worked against a key: except `info --device`
(run once, `docs/sources.md`), every command is tested against fakes only.

| Status | Meaning |
|---|---|
| done | a `ybkit` command does it, within the limit noted |
| library only | `ybkit`, or `gpgkit` for standard OpenPGP card commands, builds the card commands; no command line sends them |
| needs cryptography | cannot work without an operation not yet built: management key authentication, a signature, `PIN/UV` authentication for a command not yet covered, secure messaging |
| needs a specification | the bytes are in no page served by `primarysource` |
| needs a transport | `ybkit` has `CTAPHID` to a named device and `PC/SC` only |
| not built | nothing above stands in the way |

A row that names two needs has both.

## Base commands and global options

| `ykman` | `ybkit` | Status | Note |
|---|---|---|---|
| `info` | `info --device`, `info --reader` | done | the `CCID` read goes through the OTP application, so needs it (firmware 4.1) |
| `info --check-fips` | | needs a specification | YubiKey 4 FIPS only |
| `list`, `list --serials` | | needs a transport | no enumeration of USB devices |
| `list --readers` | `readers` | done | |
| `--reader NAME` | `--reader` | done | always required, never chosen for you |
| `--device SERIAL` | | needs a transport | `--device` of `ybkit` is a HID path, not a serial number |
| `--scp`, `--scp-password`, `--scp-ca`, `--scp-sd`, `--scp-oce` | | needs cryptography, needs a specification | |
| `--log-level`, `--log-file`, `--diagnose`, `--version` | | not built | |
| `script` | | not built | runs Python; the library is the Rust counterpart |
| `apdu` | | not built | a raw sender would pass by the rule that each change has its own subcommand (`AGENTS.md`) |

## Config

| `ykman` | `ybkit` | Status | Note |
|---|---|---|---|
| `config usb --list`, `config nfc --list` | `info` | done | shown as supported and enabled applications |
| `config usb --enable`, `--disable`, `--enable-all`, timeouts, touch eject | | library only | `management::write` builds the data; no page gives `CCID` `P1`/`P2`, and the `FIDO` write is not sent |
| `config usb --lock-code`, `config set-lock-code` (`--clear`) | | library only | same builder; `--generate` is not built |
| `config nfc --enable`, `--disable`, `--restrict` | | needs a specification | the pages disagree on the NFC write tag (`docs/sources.md`) |
| `config mode` | | needs a specification | keys before the 5 series |
| `config reset` | | not built | Bio Multi-protocol only; `yubico:bio-mpe` gives the bytes |

## FIDO

| `ykman` | `ybkit` | Status | Note |
|---|---|---|---|
| `fido info` | `fido info --device` | done | `authenticatorGetInfo` as sent, and the PIN tries left when a PIN is set |
| `fido reset` | `fido reset --device` | done | |
| `fido access change-pin` | `fido access change-pin --device` | done | sets a PIN when none is set, after `SET-FIDO-PIN`; printable `ASCII` only |
| `fido access change-pin --u2f` | | needs a specification | the `U2F` PIN of FIPS keys |
| `fido access verify-pin`, `unlock`, `force-change`, `set-min-length` (`--rp-id`) | | not built | the `PIN/UV` protocols are there; `unlock`, `force-change` and `set-min-length` write, which the safety rule does not cover yet |
| `fido config enable-ep-attestation`, `toggle-always-uv` | | not built | writes `authenticatorConfig`, which the safety rule does not cover yet |
| `fido credentials list` | `fido credentials list --device` | done | asks for the PIN, takes one try if wrong; `--csv` is not built |
| `fido credentials delete` | | not built | destroys a credential, which the safety rule does not cover yet |
| `fido fingerprints add`, `list`, `delete`, `rename` | | not built | writes, which the safety rule does not cover yet; `list` needs no new cryptography |

## OATH

A password-protected application is unlocked with its password, asked for on standard input.

| `ykman` | `ybkit` | Status | Note |
|---|---|---|---|
| `oath info` | `oath info --reader` | done | version and whether a password is set; needs no password |
| `oath reset` | `oath reset --reader` | done | |
| `oath access change` | `oath access change --reader` | done | asks for `SET-OATH-PASSWORD`; sets or changes; `--new-password` is not taken, since a password on a command line is kept in histories |
| `oath access change --clear` | `oath access change --clear --reader` | done | asks for `REMOVE-OATH-PASSWORD`; the removal bytes are a reading of the page |
| `oath access remember`, `forget`, `--remember` | | not built | needs a store on the host |
| `oath accounts list` | `oath accounts list --reader` | done | `--oath-type` and `--period` columns and `--show-hidden` are not built |
| `oath accounts code` | `oath accounts code --reader` | done | every TOTP account that needs no touch |
| `oath accounts code QUERY`, `--single` | | not built | |
| `oath accounts code` of an HOTP or touch account | | library only | `calculate`; it moves the counter or waits for a touch |
| `oath accounts add` | | library only | `put`; Base32 input, `--generate` and PSKC output are not built |
| `oath accounts uri` | | not built | parsing `otpauth://`, then `put` |
| `oath accounts delete` | | library only | |
| `oath accounts rename` | | not built | `yubico:oath-commands§Rename credential` gives it; `ykoath` does not |
| `oath accounts import` (PSKC) | | not built | encrypted files need cryptography |

## OpenPGP

| `ykman` | `ybkit` | Status | Note |
|---|---|---|---|
| `openpgp info` | `openpgp info --reader` | done | Yubico's firmware version (needs a specification) is not shown |
| `openpgp reset` | `openpgp reset --reader` | done | |
| `openpgp access change-pin`, `change-admin-pin` | the same words | done | derived (KDF) PINs are computed; no PIN block format |
| `openpgp access unblock-pin` with the admin PIN | `openpgp unblock-pin` | done | |
| `openpgp access unblock-pin --reset-code` | `openpgp unblock-pin --reset-code` | done | derived (KDF) codes are computed; no PIN block format |
| `openpgp access change-reset-code` | `openpgp change-reset-code` | done | asks for `SET-RESET-CODE`; derived (KDF) codes are computed; clearing the code is not built |
| `openpgp access set-retries` | | needs a specification | no served page gives the OpenPGP command |
| `openpgp access set-signature-policy` | `openpgp set-signature-policy once\|always` | done | refused if the card does not say `C4` can be written |
| `openpgp keys info` | `openpgp info`, `openpgp keys info att` | done | the attestation key's `DA` to `DD` as bytes, and `D9` |
| `openpgp keys set-touch` | `openpgp keys set-touch` | done | `sig`, `dec`, `aut`, `att`; a fixed policy asks for `PERMANENT-TOUCH` |
| `openpgp keys import att` | | not built | the attestation key template is known; the import and reading a private key file are not built |
| `openpgp keys attest` | `openpgp keys attest` | done | overwrites that key's cardholder certificate, then prints it; `--verify` sends a PIN first, since `yubico:pgp-attestation` names none; `att` is not a choice |
| `openpgp certificates export` | `openpgp certificates export` | done | `sig`, `dec`, `aut`, `att`; PEM on standard output, no file or DER option |
| `openpgp certificates import` | `openpgp certificates import` | done | PEM or DER, one certificate; `att` replaces the factory one for good |
| `openpgp certificates delete` | `openpgp certificates delete` | done | `sig`, `dec`, `aut`. Not `att`: no page read says `FC` can be emptied |

## OTP

Over `CCID` only: no served page gives the `HID` report framing. `yubico:otp-configure-slot` says configuring over
`USB` `CCID` is disabled after firmware 5, so on a current key over `USB` a write may be refused (not tried).

| `ykman` | `ybkit` | Status | Note |
|---|---|---|---|
| `otp info` | `otp info --reader` | done | which byte carries the slot bits is read from an example |
| `otp yubiotp` | `otp yubiotp <slot> --reader` | done | public identity as `ModHex` (nibble order inferred); `--generate-private-id`, `--generate-key`; no serial-number identity, no upload |
| `otp static` | | needs a specification | no served page says how a password or keyboard layout goes into the fields |
| `otp chalresp` | `otp chalresp <slot> --reader` | done | hexadecimal secret or `--generate`, `--touch`; where the secret goes is inferred; no `--totp` input |
| `otp hotp` | `otp hotp <slot> --reader` | done | hexadecimal secret (no Base32), 20 bytes at most, `--digits`, `--no-enter`; counter starts at zero (inferred), no `--counter`, token identifier or `--identifier` |
| `otp calculate` | `otp calculate <slot> --reader` | done | a hexadecimal challenge, sent unpadded; the `APDU` is inferred; no `--totp`, `--digits` |
| `otp delete`, `swap`, `settings`, `ndef` | | needs a specification | the slot bytes are in `ykdef`, the data of these commands is not served |
| `otp ... --new-access-code` | `--new-access-code` on the three writes | done | `ybkit` cannot present the code afterwards |
| `otp --access-code`, `--delete-access-code` | | needs a specification | presenting an existing access code |

## PIV

Writes to PIV need the management key to authenticate, which needs a cipher.

| `ykman` | `ybkit` | Status | Note |
|---|---|---|---|
| `piv info` | `piv info --reader` | done | version, serial, PIN, PUK, management key and occupied slots; no certificate, CHUID or CCC; tries need 5.3 |
| `piv reset` | `piv reset --reader` | done | only when PIN and PUK are blocked already |
| `piv access change-pin`, `change-puk`, `unblock-pin` | the same words | done | a PUK is exactly 8 characters |
| `piv access change-management-key` (`--generate`, `--protect`, `--touch`) | | needs cryptography | `Triple-DES` data built; `AES` also needs a specification; `--protect` is not built |
| `piv access set-retries` | | needs cryptography | `set_pin_retries` is built |
| `piv keys info` | `piv info` | done | |
| `piv keys generate` | | needs cryptography | standard `GENERATE` belongs to `cardkit`; `Ed25519` and `X25519` are not listed by the served pages |
| `piv keys import` (`--pin-policy`, `--touch-policy`) | | needs cryptography | `import_key` is built |
| `piv keys move`, `delete` | | needs cryptography | `move_key` and `delete_key` are built |
| `piv keys attest` | | library only | |
| `piv keys export` (`--verify`) | | not built | `GET METADATA` gives the public key from 5.3; PEM, and verifying, are not built |
| `piv certificates export` | | not built | standard `GET DATA` |
| `piv certificates generate`, `import`, `delete` | | needs cryptography | |
| `piv certificates request` | | needs cryptography | a signature by the key, after the PIN |
| `piv objects export` | | not built | some objects need the PIN |
| `piv objects import`, `generate` | | needs cryptography | |

## YubiHSM Auth and Security Domain

| `ykman` | `ybkit` | Status |
|---|---|---|
| `hsmauth info`, `reset`, `access change-management-password` | | needs a specification |
| `hsmauth credentials list`, `generate`, `import`, `export`, `symmetric`, `derive`, `change-password`, `delete` | | needs a specification |
| `sd info`, `reset`, `sd keys generate`, `import`, `export`, `delete`, `set-allowlist` | | needs a specification |

## Transports ybkit lacks

The OTP HID interface, NFC other than through a `PC/SC` reader, and enumeration of USB devices.
