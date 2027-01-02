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
| `info` | `info --device`, `info --reader` | done | `CCID`: through the OTP application, or the management application when there is no OTP applet (`P1 P2` inferred) |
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
| `config usb --enable`, `--disable`, `--enable-all`, timeouts, touch eject | `config usb --device` | done | firmware 5, over `FIDO` `HID` only; refuses to leave neither `u2f` nor `fido2` on `USB`; no reboot, so unplug the key afterwards; also `--remote-wakeup` |
| `config usb --lock-code`, `config set-lock-code` (`--clear`) | `config usb --lock-code`, `config set-lock-code` | done | codes from standard input; `--generate` is not built |
| `config nfc --enable`, `--disable`, `--enable-all`, `--disable-all` (`--lock-code`) | `config nfc --device` | done | firmware 5, over `FIDO` `HID` only; the write tag `0e` is inferred, since the pages disagree (`docs/sources.md`); unplug the key afterwards |
| `config nfc --restrict` | | needs a specification | no served page says what it writes |
| `config mode` | `config mode <mode> --device\|--reader` | done | firmware 3 and 4; only modes that keep the way used (`--device`: `u2f`, `otp+u2f`, `u2f+ccid`, all; `--reader`: `otp+ccid`, all), so no `otp` or `ccid` alone; `--chalresp-timeout`; no touch eject or eject time; the bytes are inferred (`docs/sources.md`) |
| `config reset` | `config reset --reader` | done | Bio Multi-protocol only, over `CCID`; erases `FIDO` and `PIV`; asks `ERASE-YUBIKEY`; reads the device information first and refuses any key not identified as that edition |

## FIDO

| `ykman` | `ybkit` | Status | Note |
|---|---|---|---|
| `fido info` | `fido info --device` | done | `authenticatorGetInfo` as sent, and the PIN tries left when a PIN is set |
| `fido reset` | `fido reset --device` | done | |
| `fido access change-pin` | `fido access change-pin --device` | done | sets a PIN when none is set, after `SET-FIDO-PIN`; printable `ASCII` only |
| `fido access change-pin --u2f` | `fido access change-pin --u2f --device` | done | the `U2F` PIN of FIPS 4 keys; the framing is inferred (`docs/sources.md`); `--no-current-pin` sets the first one; **three wrong tries block `U2F`**, and a reset ends FIPS mode |
| `fido access verify-pin` | `fido access verify-pin --device` | done | `getPinToken`; one try if wrong |
| `fido access force-change` | `fido access force-change --device` | done | needs a `PIN`; asks `FORCE-PIN-CHANGE` |
| `fido access set-min-length` (`--rp-id`) | `fido access set-min-length <length> [--rp-id]... --device` | done | needs a `PIN`; 63 at most; it only goes up |
| `fido access unlock` | | not built | keeps a token on the host |
| `fido config enable-ep-attestation`, `toggle-always-uv` | the same words, `--device` | done | need a `PIN`; only a reset turns enterprise attestation off again |
| `fido credentials list` | `fido credentials list --device` | done | asks for the PIN, takes one try if wrong; `--csv` is not built |
| `fido credentials delete` | `fido credentials delete <id> --device` | done | the whole id as listed; shows whose it is, then asks; `CTAP` 2.1 keys only |
| `fido fingerprints add`, `list`, `delete`, `rename` | the same words, `--device` | done | never tried on a fingerprint key; `delete` and `rename` take the id from `list`, not a name; `CTAP` 2.1 keys only |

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
| `oath accounts code QUERY`, `--single` | the same words | done | a whole name takes that account alone; otherwise a part of the name, in either case |
| `oath accounts code` of an HOTP or touch account | `oath accounts code <whole name>` | done | only when named in full; a `HOTP` code moves the counter; the empty `HOTP` challenge is inferred |
| `oath accounts add` | `oath accounts add --reader` | done | Base32 secret from standard input, or `--generate` (printed once, after the write); issuer, type, hash, digits, period, touch and `--force`; no initial counter or PSKC output |
| `oath accounts uri` | `oath accounts add --uri --reader` | done | the URI from standard input; `--touch`, `--force`; a `HOTP` counter other than 0 and unknown parameters are refused |
| `oath accounts delete` | `oath accounts delete --reader` | done | the whole name as listed, not a search |
| `oath accounts rename` | `oath accounts rename --reader` | done | firmware 5.3; whole names; a period cannot change |
| `oath accounts import` (PSKC) | | not built | encrypted files need cryptography |

## OpenPGP

| `ykman` | `ybkit` | Status | Note |
|---|---|---|---|
| `openpgp info` | `openpgp info --reader` | done | with the cardholder data, URL, login data and signature counter; Yubico's firmware version (needs a specification) is not shown |
| `openpgp reset` | `openpgp reset --reader` | done | |
| `openpgp access change-pin`, `change-admin-pin` | the same words | done | derived (KDF) PINs are computed; no PIN block format |
| `openpgp access unblock-pin` with the admin PIN | `openpgp unblock-pin` | done | |
| `openpgp access unblock-pin --reset-code` | `openpgp unblock-pin --reset-code` | done | derived (KDF) codes are computed; no PIN block format |
| `openpgp access change-reset-code` | `openpgp change-reset-code` | done | asks for `SET-RESET-CODE`; derived (KDF) codes are computed; clearing the code is not built |
| `openpgp access set-retries` | `openpgp set-retries` | done | 1 to 99; all PINs return to defaults; documented for the NEO applet, inferred for later keys; refused on `KDF` cards |
| `openpgp access set-signature-policy` | `openpgp set-signature-policy once\|always` | done | refused if the card does not say `C4` can be written |
| `openpgp keys info` | `openpgp info`, `openpgp keys info` | done | `sig`, `dec`, `aut` with the public key; the attestation key's `DA` to `DD` as bytes, and `D9` |
| | `openpgp keys generate` | done | beside the pages read, which list no such command; RSA 2048 to 4096, NIST, brainpool, `ed25519`, `cv25519`, as the card's `FA` offers; no `secp256k1` |
| | `openpgp keys export-public` | done | beside the pages read; an armored public key signed on the card; no signing subkey |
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
| `otp static` | `otp static <slot> --reader` | done | 38 characters; `--layout us` (default) or `modhex` only; `--generate`, `--length`, `--no-enter`; the fixed size and the zero padding are inferred: test the slot |
| `otp chalresp` | `otp chalresp <slot> --reader` | done | hexadecimal secret or `--generate`, `--touch`; where the secret goes is inferred; no `--totp` input |
| `otp hotp` | `otp hotp <slot> --reader` | done | hexadecimal secret (no Base32), 20 bytes at most, `--digits`, `--no-enter`; counter starts at zero (inferred), no `--counter`, token identifier or `--identifier` |
| `otp calculate` | `otp calculate <slot> --reader` | done | a hexadecimal challenge, sent unpadded; the `APDU` is inferred; no `--totp`, `--digits` |
| `otp delete` | `otp delete <slot> --reader` | done | asks `DELETE-SLOT-n`; the bytes are inferred |
| `otp swap` | `otp swap --reader` | done | firmware 2.3.2 |
| `otp settings` | `otp settings <slot> --reader` | done | firmware 2.3; only slots that allow updates; settings not named go off |
| `otp ndef` | `otp ndef <slot> --prefix <URI> --reader` | done | `https://` URIs only; no text records, no access code; reading the tag back is not built |
| `otp ... --access-code`, `--new-access-code`, `--delete-access-code` | the same words on the three writes and `settings`; `--access-code` on `delete` | done | `--access-code` takes no value: codes come from standard input; given alone, the code is kept |

## PIV

Writes to PIV authenticate the management key first (`Triple-DES` or `AES`). Tested against fake devices only. The
inferred bytes are listed in `docs/sources.md`, "PIV management from the command line".

| `ykman` | `ybkit` | Status | Note |
|---|---|---|---|
| `piv info` | `piv info --reader` | done | version, serial, PIN, PUK, management key and occupied slots; no certificate, CHUID or CCC; tries need 5.3 |
| `piv reset` | `piv reset --reader` | done | only when PIN and PUK are blocked already |
| `piv access change-pin`, `change-puk`, `unblock-pin` | the same words | done | a PUK is exactly 8 characters |
| `piv access change-management-key` (`--generate`, `--touch`) | the same words | done | the `AES` form of the command is inferred; no `--protect` |
| `piv access set-retries` | the same words | done | puts the PIN and PUK back to their defaults |
| `piv keys info` | `piv keys info` | done | one slot; needs 5.3 |
| `piv keys generate` (`--pin-policy`, `--touch-policy`) | the same words | done | RSA 1024 to 4096, P-256, P-384; no `Ed25519` or `X25519`; the policy tags in `GENERATE` are inferred |
| `piv keys import` (`--pin-policy`, `--touch-policy`) | the same words | done | unencrypted files only; value widths are inferred |
| `piv keys move`, `delete` | the same words | done | need 5.7 |
| `piv keys attest` | the same words | done | the certificate is printed, not checked |
| `piv keys export` (`--verify`) | `piv keys export` | done | from 5.3; no `--verify` |
| `piv certificates export` | the same words | done | compressed certificates are not read |
| `piv certificates import`, `delete` | the same words | done | the CHUID is not updated; the form of a deletion is inferred |
| `piv certificates generate`, `request` | the same words | done | version 1, no extensions; SHA-256, or SHA-384 for P-384; the signature is verified before anything is stored |
| `piv objects export`, `import` | the same words | done | `export` of a PIN-protected object needs a new file |
| `piv objects generate` | | needs a specification | the served pages do not give the encoding of the CHUID's FASC-N or fix the CCC's contents |

## YubiHSM Auth and Security Domain

`sd info --reader` reads the Security Domain with `GET DATA` only, with no secure channel. Nothing else of `sd` is built.

| `ykman` | `ybkit` | Status |
|---|---|---|
| `hsmauth info` | `hsmauth info --reader` | done: version and management key tries left |
| `hsmauth reset` | `hsmauth reset --reader` | done: asks `ERASE-HSMAUTH` |
| `hsmauth access change-management-password` | `hsmauth access change-management-key --reader` | done: a 16-byte key as hexadecimal, not a password; no `--generate` |
| `hsmauth credentials list` | `hsmauth credentials list --reader` | done: with each credential's password tries left |
| `hsmauth credentials symmetric` (`--touch`) | `hsmauth credentials symmetric <label> --reader` | done: `ENC` and `MAC` keys and the credential password as 32 hexadecimal digits; no `--generate` |
| `hsmauth credentials delete` | `hsmauth credentials delete <label> --reader` | done: the whole label as listed; one with unprintable characters cannot be named |
| `hsmauth credentials derive` | | needs a specification: no served page gives the derivation |
| `hsmauth credentials generate`, `import`, `export` | | needs a specification: no served page gives an asymmetric credential |
| `hsmauth credentials change-password` | | needs a specification: no served page gives the command |
| `sd info` | `sd info --reader` | done |
| `sd reset`, `sd keys generate`, `import`, `export`, `delete`, `set-allowlist` | | needs a specification |

## Transports ybkit lacks

The OTP HID interface, NFC other than through a `PC/SC` reader, and enumeration of USB devices.
