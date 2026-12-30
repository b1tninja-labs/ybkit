# ybkit roadmap: the obligation matrix and the open decisions

Written 2026-12-20. `ybkit` is a Rust workspace; `PLAN.md` holds the design and the ladder, `docs/sources.md` the
sources and what was read. Rows are `Status | Obligation | Anchor | Test`, the grammar `projecthub sync` reads for Rust
projects. No I/O is built; rungs 1 to 6 have code and gaps. An anchor names `primarysource` sections that were read
(`docs/sources.md`); "unread" means the source is named and must be read before the row can say what the obligation is.

Status:

- `[ok]` the named test exists and passed on the date given.
- `[open]` not built; the test cell names the stub, or says `none` for a row whose work is not code.

## Row identity

`projecthub` derives a row's id from the first 80 normalised characters of its Obligation cell. That id ties a row to
its GitHub issue, so do not reword the start of a row that has an issue; edit after the first 80 characters.

## Obligations

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | Source import: Yubico's published developer documentation for the management, OTP, OATH and PIV interfaces is imported into a served collection or pinned locally, and the choice is recorded (rung 0) | `docs/sources.md`, "The `yubico` collection": imported 2026-12-23; a restarted MCP server has not been checked yet | none: review of `primarysource_collections` |
| [open] | Spine: read each interface's document and write its title, version and what was read into `docs/sources.md`, then replace the "unread" anchors in this table with sections (rung 0) | `docs/sources.md`, "The `yubico` collection" and "Pages read whole on 2026-12-27": no page is left with only its outline read | none: review |
| [open] | Constants: interface, applet and tag identifiers and the status-word table, carried as typed values with names and checked against the documents (rung 1) | `yubico:ykoath`, `yubico:piv-extensions`, `yubico:config-reference`, `yubico:ykdef`; gaps listed in `docs/sources.md`, "What rung 1 took" | `crates/ybkit/tests/constants.rs` (9 tests pass, 2026-12-23; open until the gaps are read) |
| [open] | Management interface: framing of the device-information read and the configuration write, kept apart so a read can never send a write (rung 2) | `yubico:config-reference§Reading Information` and `§Writing Information` (reference, not a specification; NFC tag conflict open in `docs/sources.md`); tag `0x0f` of the read from `yubico:u2f-commands§table-1-list-of-deviceinfo-elements` (listed for the `U2F` read; inferred for the others) | `crates/ybkit/tests/management.rs` (12 tests pass, 2026-12-27; open: no NFC or reboot write, no `CCID` `P1`/`P2`; looked again 2026-12-25, `yubico:u2f-commands` names `0e` for reading only) |
| [open] | OATH: applet selection, list, calculate and put framing over APDU shapes, with the RFC 4226 and RFC 6238 vectors as tests, found through `primarysource` `rfc_*` tools (rung 3) | RFC 4226 §5.3 and Appendix D, RFC 6238 Appendix B with verified erratum 2866 (read), via `primarysource`; `yubico:ykoath`, read whole | `crates/ybkit/tests/oath.rs` (16 tests pass, 2026-12-27; open: of RFC 6238 only the time steps, its codes need an HMAC) |
| [open] | OTP interface: slot configuration and status report layout (rung 4) | `yubico:otp-commands§Status structure`, `yubico:otp-configure-slot§data-configuration-structure` (SDK manual, omits a field) and `yubico:ykdef`; the configuration CRC is checked against one example; the frame is `ykdef`'s `frame_st`, its split into HID reports not found | `crates/ybkit/tests/otp.rs` (10 tests pass, 2026-12-25; open: no HID feature reports or frame CRC) |
| [open] | PIV additions: the vendor commands layered on `cardkit`'s `piv-model`, in a way that does not duplicate it (rung 5) | NIST SP 800-73-5 Part 2 §3 (`sp800-73pt2-5`, read; tables extract scrambled); `yubico:piv-extensions§Instructions` and `§GET METADATA`; `yubico:piv-attestation§Implementation`, `yubico:piv-auth-mgmt`, `yubico:piv-metadata`, `yubico:piv-version`, `yubico:piv-attest`; `nist:sp800-73pt2-5` Appendix A.1 to A.3, `nist:fips197§1`, `RFC 5280` §4.1 | `crates/ybkit/tests/piv.rs` (27 tests pass, 2026-12-25; open: no `SET MANAGEMENT KEY` for `AES`; no Yubico page gives the `AES` challenge width; long length forms of import inferred) |
| [open] | An in-memory emulated device for rungs 2 to 5 that reports itself as emulated in its device information (rung 6) | `PLAN.md`, "What it must not do" | `crates/ybkit/tests/emulated.rs`, `emulated_piv_otp.rs` (2026-12-25; open: the pages leave device behaviour unsettled, see `docs/sources.md`) |
| [open] | OpenPGP additions: attestation and the user interaction flags, Yubico's own commands and data objects on the standard card application | `yubico:pgp-attestation`, `yubico:openpgp-enhancements`, `gnupg:openpgp-card§7.2`, `RFC 5280` §4.1, §4.2 | `crates/ybkit/tests/openpgp.rs` and `emulated_openpgp.rs` (25 tests pass, 2026-12-27; statement extensions are parsed, nothing is verified; open: no real statement seen, so their wrapping in `extnValue` is partly inferred, no value reader for the `FIPS` and `CSPN` marks, the generation date stays raw, the emulator makes no statement, attestation key not imported or generated) |
| [open] | Safety rule as a test: enumeration and every read-only call send only commands the documents mark as not consuming a retry (rung 2 onward) | `PLAN.md`, "What it must not do" | `crates/ybkit/tests/emulated.rs` (reads change no emulated state); `info_sends_only_init_and_the_device_information_read` in `crates/ybkit-cli/src/main.rs` (`ybkit info` over a fake transport, passes 2026-12-27); open: no other read-only call and no enumeration has a real caller to check, and no page read is recorded as saying that these two commands leave the retry counters alone |
| [open] | Command-line device information: `ybkit info` sends only `CTAPHID_INIT` and the read, to a device the user names | `fido:ctap-2.3§11.2`, `yubico:config-reference§Reading Information`, `yubico:u2f-commands§table-1-list-of-deviceinfo-elements` (tag `0x0f`, by inference) | `crates/ybkit/tests/ctaphid.rs` (5 tests) and the unit tests of `crates/ybkit-cli` (7 tests), pass 2026-12-27; run once on a firmware 5.7.4 key on Windows, on 2026-12-25, not since; open: Linux not tried, tags `0x10`, `0x20`, `0x21` not documented and shown raw |
| [open] | Command-line PIN changes and application resets (`OpenPGP`, `PIV`, `OATH`, `FIDO`), each its own subcommand to a named reader or device, a confirmation word before anything erases | `gnupg:openpgp-card§7.2.2` to `§7.2.4`, `§7.2.16`, `§7.2.17`; `nist:sp800-73pt2-5§3.2.2`, `§3.2.3`; `yubico:piv-reset`; `yubico:ykoath§RESET INSTRUCTION`; `fido:ctap-2.3§6.6` | `crates/ybkit-cli/src/admin_tests.rs` (22 tests) and two in `crates/ybkit/tests/piv.rs`, pass 2026-12-29 over fake devices; open: never run against a key, no PIN block; `KDF`, `FIDO` PIN and `OATH` password are the row on cryptography |
| [open] | Command-line passwords and FIDO PIN with cryptography: `OATH` unlock and password, `FIDO` PIN set, change and tries, credential list (read only), `OpenPGP` `KDF` | `yubico:ykoath`; `fido:ctap-2.3§6.5`, `§6.8`; `gnupg:openpgp-card§4.3.2`; `RFC 4880` §3.7.1.3; `docs/sources.md`, "Cryptography for the command line" | `crates/ybkit-cli/src/secret_tests.rs`, `crypto_tests.rs` and one in `crates/ybkit/tests/ctaphid.rs`, pass 2026-12-29 over fake devices; open: never run against a key, `FIDO` PIN is `ASCII` only, `OATH` `PBKDF2` `PRF` inferred |
| [open] | Parity with `ykman` 5.9.1, command by command; read-only commands first (`info`, `openpgp info`, `piv info`, `oath info` and `accounts`, `otp info`, `fido info`) | `docs/ykman-parity.md`; `docs/sources.md`, "Read-only commands" | `crates/ybkit-cli/src/info_tests.rs` (11 tests) and one in `crates/ybkit/tests/otp.rs`, pass 2026-12-29 over fake devices; open: never run against a key, the rows of the parity document that are not "done" |

## Open decisions (owner)

| # | Decision | Default until answered |
|---|---|---|
| D1 | Name: the owner chose `ybkit` on 2026-12-23 (renamed from `yubikeykit`, `yubikit`, then `ykit`); `ybkit` was not in the crates.io index or on PyPI that day, while `yubikit` is taken on crates.io by Yubico, whose own libraries use that name; publish at all? | `publish = false` stays |
| D2 | Which Yubico documents are the primary source, and are they imported into `primarysource` or pinned locally. Answered 2026-12-23: the eleven pages, in the `yubico` collection | answered |
| D3 | Path dependency on `cardkit` for the APDU layer, or a copy of the few shapes | no dependency |
| D4 | Is a real device ever opened by a test, and on which host | no: emulated device only |
