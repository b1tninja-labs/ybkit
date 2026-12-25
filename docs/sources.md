# Sources

The sources for `ybkit`. Rule: a row of `ROADMAP.md` names an obligation only where the source below was **read**;
otherwise it is `[open]` and names the source to read. "Located" means a search found it and nothing more was read.

## The `yubico` collection

Imported 2026-12-23 (ROADMAP D2): the owner approved the eleven pages and ran them into the `yubico` collection of
`primarysource` (commits `ef7da1d`, `7d5eca8` there). The bytes live under `$PRIMARYSOURCE_HOME/yubico/`, outside both
repositories; Yubico grants no licence to redistribute them, so **no page text enters this tree**. A running MCP server
lists the collection only after a restart; the CLI is `primarysource yubico read "<ref>"`. The pages carry no version,
so a citation is the ref plus the fetch date and the page's sha256.

Read means the named sections below were opened. Everything else in a page is unread. Tables that were read came out
with their columns intact; none was compared with the page in a browser.

| doc id | Kind | sha256 | Sections read |
|---|---|---|---|
| `ykoath` | specification | `44b94628c1a6` | the whole page |
| `piv-extensions` | specification | `4a4936f9c832` | the whole page |
| `config-reference` | reference | `e4775437c704` | Concepts, Reading Information, Writing Information |
| `set-device-info` | sdk-manual | `0b971806ef12` | Full command APDU info, Response APDU info |
| `otp-commands` | sdk-manual | `51d95dfb1ba4` | Status structure, Commands (a list of links) |
| `otp-configure-slot` | sdk-manual | `ffdfd1f571ff` | Command APDU info, Data: Configuration structure, Response APDU info, Examples |
| `ykdef` | source | `c0ca58a5c187` | the whole header |
| `oath-commands` | sdk-manual | `797e93ac4ef2` | Types; the rest searched, not read |
| `piv-commands` | sdk-manual | `2ec2d307d8df` | from "Verify" on, searched; Create attestation statement, Get Data, Encoded certificate, Import Asymmetric read |
| `piv-attestation` | reference | `eba19cc5e671` | Implementation and the other subsections |
| `otp-read-status` | sdk-manual | `d1aea9a53d32` | Command APDU info, Response APDU info, Examples |

## What rung 1 took

Identifiers only, in `crates/ybkit/src/`: `oath.rs` from `ykoath`; `piv.rs` from `piv-extensions`; `management.rs`
from `config-reference` (its two interface slots agree with `ykdef`); `otp.rs` from `ykdef`, its applet identifier
from the examples of `otp-read-status` and `otp-configure-slot`. An independent review compared the values with the
four main pages on 2026-12-23 and found no wrong number.

**Not taken:**

- The management applet identifier was not served then; it is now taken (see "Gaps").
- Status words for PIV and for the management and OTP interfaces over their own instructions. The PIV specification
  page lists none (standard PIV words stay with `cardkit`); the OTP manual shows only success. `set-device-info`
  gives words for the older U2F path, which is not modelled.
- `ykdef` also defines OTP configuration flags (rung 4; their bytes are reused across hardware versions) and product
  identifiers up to the YubiKey 4. Neither is taken yet.

## What rungs 2 and 3 took

`management/read.rs` and `write.rs` from `config-reference` (Reading Information, Writing Information), widths partly
from `set-device-info§Full command APDU info`. `oath/command.rs` and `response.rs` from `ykoath`, its instruction
sections read again when the code was checked. `RFC 4226` Appendix D and the `T` column of `RFC 6238` Appendix B are
the test vectors. Choices the documents do not settle:

- The management total-length byte is read and written as not counting itself.
- A tag-length-value length of 128 or more is refused: no document gives a longer form.
- Capability fields stay raw bytes (two; `USB` ones may be one), the HOTP initial counter four: no byte order is given.
- A time-based challenge is `RFC 6238`'s `T`; `ykoath` does not say what the challenge holds.
- The `PUT` property entry is a tag and a value with no length byte, as its table is laid out. Never checked against
  a device.

**Added after:** `VALIDATE`, `SET CODE`, removing the code, `DELETE` and `RESET`, from `ykoath`. The caller derives the
key and computes the `HMAC`. "Length 0" removes the code; it is sent as an empty key entry (`73 00`), and empty
command data is the other reading. Not checked against a device.

## What rungs 4 and 5 took

**OTP** (`otp/status.rs`, `otp/config.rs`): `ykdef` (whole header), `otp-commands§Status structure`,
`otp-read-status§Read status`, `otp-configure-slot§Configure slot`. The caller supplies the CRC, computed over the
first 50 bytes (a reading of "all fields"). The touch level stays two raw bytes. HID framing and presenting an
existing access code are not built. The manual says `CCID` configuration is disabled from firmware 5, so the builder
may not work on current keys.

**PIV** (`piv/`): `piv-extensions`, `piv-attestation`, and `nist:sp800-166§9.1` for the `81`/`82` length forms. That
Yubico's entries use those forms is an inference; the page gives none. Set-management-key data is read as
`03 9b 18` then the key. Metadata values stay raw and an unlisted tag is refused. `GET VERSION` and the attestation
certificate are not parsed.

## What rung 6 took

`emulated/` from `ykoath` and `config-reference`. It takes `ybkit::Command` values and answers with data and a status
word. It says it is emulated in its `SELECT` name (`ybkit-emulated`) and an undefined form factor (`0x00`). Assumed,
because no page states it: the `CCID` management read takes zero `CLA`, `P1` and `P2` and answers `0x9000`. Where a
page does not say how a device behaves, it refuses with no status word. Keys are not protected by any code: `SET CODE`
is refused.

Added with rung 2 to 5 coverage (`piv/` and `otp/` in the emulator, from `piv-extensions`, `ykdef` and the `OTP`
pages). Assumed, because no page states it: `PIV` success is `0x9000`; move and delete need management
authentication; `81`/`82` lengths and any import algorithm byte are accepted; `OTP` status bits sit in the first touch
byte (from the manual's examples); the sequence number steps by one; the configuration `CRC` is not checked. `LIST`
and `CALCULATE ALL` are whole unless the caller sets a split size, then end in `0x6100`: the size and the meaning of
`xx` are chosen. A new command drops an unfetched remainder.
Any slot byte the page does not give to something else is taken as a key slot. Slot writes over `CCID` are accepted up
to firmware 5: the manual says they are disabled "after 5.x", and its own example writes on 5.3.

## What the OpenPGP module took

On 2026-12-23 (pages stamped 2026-12-24, UTC) the owner had the `gnupg` collection and the newer `yubico` pages
fetched. Read: `yubico:pgp-attestation` (`77da864a47a8`) and `yubico:openpgp-enhancements` (`d700f8246781`) whole;
`gnupg:openpgp-card` version 3.4 (`2d2652a2bd69`) §4.2.1, §4.4.3.6, §7.2.1, §7.2.5, §7.2.6, §7.2.8, and the user
interaction flag rows of §4.4.1 and §4.4.2. Neither Yubico page says which `PIN`, if any, must be verified
before the attestation instruction. No terms were read for the GnuPG documents.

Not built: `VERIFY` and the other standard commands, the `KDF`, the algorithm attributes of the three standard keys,
import and generation of the attestation key, and parsing a statement certificate. No status words are listed by the Yubico pages.

**Emulated after** (`emulated/openpgp.rs`), with `gnupg:openpgp-card` §4.4.3.6, §7.2 and §7.9 also read. Attestation is
refused and writes no statement; reading the factory attestation certificate is refused, since the device has none; a
certificate put in its place is read back. `VERIFY` is stated by the caller, and so is a stored cardholder certificate.
A write without `PW3` answers `0x6982` (§7.9, "PW not checked (command not allowed)"), which the Yubico pages do not
repeat. A write to a permanent policy (`02`, and `04` taken to be the same) is refused: §4.4.2 says it aborts, with no
status word. No factory reset is emulated. Assumed, because no page states it:

- `SELECT` answers no data (§7.2.1 allows it) and `0x9000`; other commands are refused before it.
- A slot with no certificate answers empty (as in the §7.2.7 example), and a fresh device has none.
- All four user interaction flags start disabled; §4.4.2 gives that default, not one for `D9`.
- The second byte of a flag is `0x20`, a button; no other is accepted.
- `D9` needs firmware 5.2. `SELECT DATA` and the `FC` object need 5.2.3, which is what `openpgp-enhancements` says of
  the certificate slots; `pgp-attestation` dates attestation to 5.2, and the later one is taken. Touch caching needs
  5.2.3. `D6` to `D8` have no limit.
- The attestation template's own slot is not selectable: `openpgp-enhancements` says "index 4", and §7.2.5 defines only
  `00` to `02`, so what `P1` that is stays unsettled.
- A selected later occurrence is kept until another object is read or written; after that the read is refused.
- Selecting the application again keeps `PW3`, and `PIV` and `OATH` do not deselect it.

**Added 2026-12-24:** the attestation key's data objects `DA` to `DD`, from `pgp-attestation`, with
`gnupg:openpgp-card` §4.4.1 (widths, the date's meaning of zero), §4.4.2 and §5 (write needs `PW3`; §5 extracts as
running text, so its read column was not relied on beyond these four). The page does not say whether `DB` to `DD` are
among the objects §4.4.1 marks in cursive as not readable alone (the extraction keeps no type style); each is read
alone here. An empty write is refused (§4.4.2: it deletes). Emulator assumptions: the four need firmware 5.2 (the
page's date for attestation); a value never written is refused, since the factory ones are not given; writing one
leaves the other three; no key is held, so the wipe `openpgp-enhancements` describes for changed attributes is not
modelled.

## What the PIV attestation module took

On 2026-12-24, `piv/attestation.rs` from `piv-attestation§Implementation`: the arc, the six extensions, the firmware
version, policy and form-factor values. Not decoded: the serial number ("encoded as an integer", with no encoding
detail) and the two presence-only certification marks have no reader. The page does not say whether an extension value
wraps its bytes in another `DER` type, so the functions take the bytes alone. Finding an extension in the `X.509`
certificate is left to the caller. The `53`/`70`/`71`/`FE` certificate object of `piv-commands§Encoded certificate` is
standard `PIV` `GET DATA`, which is `cardkit`'s, and is not parsed here.

## Looked for again, 2026-12-24

Nothing served settles these, so they stay open: a `CCID` `P1`/`P2` for management `0x1d` and `0x1c` (the `00 00`
that `set-device-info`, `get-device-info` and `bio-mpe` show belong to the `U2F` instruction `C3`, the `OTP` slot
read and the reset instruction `1F`); a second source for the `NFC` write tag or for reboot, which shares `0x0c` with
it; the `GET VERSION` answer (`piv-commands` names a firmware version and links to a page that is not served); and
whether Yubico's `PIV` entries use the `81`/`82` length forms.

Acted on 2026-12-25: the `YubiKey` 4.3.7 example in `get-device-info§Examples` sends tags `01` and `03` as one byte,
and `config-reference§Device Information` calls its format compatible with the `YubiKey` 4 one, expanded.
`DeviceInfo::parse` takes one or two bytes for those two tags alone, raw. No page shows a one-byte `NFC` field.
The page's annotations do not all match its own dumps (checked the same day): 4.3.7 serial (bytes read 7050602,
note says 7060602); 5.2.3 total (`2E`, note `2B`), serial (`00 A8 57 9B`, note `00 AB 57 9B`), a trailing `0F 01 00`
the note leaves out (kept as unknown), and auto-eject `00 0A` noted as 40,960 (big-endian gives 10).

## Gaps, searched 2026-12-23

Searched 2026-12-23, and read again once the later pages were fetched (`bio-mpe` `283e1bb1f7e2`, `yubico-otp`
`23695dc8577b`, `get-device-info` `ee11cfd6f7ea`, `piv-verify` `02962d530079`, `piv-reset` `8d6707e094c9`,
`piv-set-mgmt-key` `d949061ecc0e`). No implementation source was opened.

Closed:

- The management applet identifier, from the `OpenSC` example in `bio-mpe`.
- Two `PIV` status words: `6985` for a reset while not blocked, `6982` for setting the management key without
  authentication. The page also gives `P2` `fd` for a cached touch. That cached touch needs firmware 4.3, and the flag
  4 or 5, is the emulator's inference.
- The checksum inside a Yubico `OTP` passcode: `yubico-otp§Checksum` (ISO 13239, residual `0xf0b8`).

Still open:

| Gap | Where it stands |
|---|---|
| `CRC` of a configuration | `ykdef` names a `CRC16` without an algorithm. `otp::config::crc` (the passcode's checksum, complemented, low byte first) reproduces the last two bytes of the example in `otp-configure-slot§Examples`; no page says it in words. The `CRC` of a `HID` frame stays unknown |
| OTP `HID` report framing | not found on a current page; `usb:device-class-definition-hid-111§7.2` is only the generic requests |
| `NFC` write tag | `0x0e` is confirmed for reading only |
| `AES` management keys (firmware 5.4.2) | `piv-commands` gives key lengths, no algorithm bytes |
| `PIV` `GET VERSION` answer | `piv-commands` links to a per-command page that is not served |
| Other `PIV` status words | only the pages above were read; `VERIFY` belongs to `cardkit` |

## Open questions from the reading

- **Management tags disagree.** `config-reference§Writing Information` gives `0x0c` as the tag for Enabled NFC
  Capabilities, and also as the tag for Reset. `config-reference§Reading Information` and
  `set-device-info§Full command APDU info` use `0x0e` for enabled NFC capabilities. Do not write either from this until
  a third source (Yubico's SDK source; `ykdef` predates these tags) settles it: it is a configuration write.
- **OTP configuration.** `otp-configure-slot§Data: Configuration structure` omits `fixedSize`, so its fields total one
  byte less than the length the same page sends. `ykdef`'s `config_st` has the field: build from `ykdef`. The CRC
  algorithm, the byte order of multibyte fields and the HID feature-report framing are not given by anything read.
- **The SDK manual disagrees with the OATH specification.** `oath-commands§Types` numbers HOTP and TOTP `0x01` and
  `0x02`, `ykoath§TYPES` `0x10` and `0x20`; the manual's `SET CODE` key length also differs. The code follows the
  specification. The manual adds a rename command (`0x05`) the specification does not have.
- No versioned specification for the management or OTP interface was found, and no prose description of the OTP HID
  feature-report protocol.

## Read through served collections

| Source | Collection and id | Version, status | What was read |
|---|---|---|---|
| RFC 4226, HOTP | `rfc` `RFC4226` | Informational, 2005-12, current, 4 verified errata | `rfc_info`; §5.3 "Generating an HOTP Value" (HMAC-SHA-1, dynamic truncation, mod 10^Digit). Appendix D (vectors, read by a subagent). §5.3 errata are reported or held; reported 6756 (which byte gives the offset) matters for SHA-256 and SHA-512. Reported 5129 would change Appendix D values: do **not** apply without verifying |
| RFC 6238, TOTP | `rfc` `RFC6238` | Informational, 2011-05, current, 2 verified errata | `rfc_info`, §5; Appendix B (test vectors, read by a subagent). Verified erratum 2866 **applies**: the SHA1, SHA256 and SHA512 vectors use different secrets |
| NIST SP 800-73-5 Part 2, PIV card command interface | `nist` `sp800-73pt2-5` | final, 2024-07, sha256 `fd34a264…ff48f` | §3 lines 593-1434 (by a subagent). Command syntax blocks read cleanly; Table 2 and several status-word tables extract with columns interleaved, so **never pair code and meaning by line position**: check the PDF. NIST errata not checked |
| USB-IF CCID Rev 1.1 | `usb` `usb-ccid-1-1` | final, 2005-04, sha256 `bdea660b…9013` | `usb_info` and search hits only (§3, §5.2 headings); no clause read. Neighbour `cardkit` owns CCID framing |
| PC/SC Parts 1-10, GlobalPlatform 2.3.1 | `card` | not examined beyond a "YubiKey" search | nothing read |

## Reading log

| Date | What | Result |
|---|---|---|
| 2026-12-20 | Scaffold only | nothing read |
| 2026-12-20 | Rung 0: `primarysource_collections`; searches for YubiKey/Yubico in card, usb, nist, fido; info for RFC 4226, RFC 6238, SP 800-73pt2-5, USB CCID 1.1; read RFC 4226 §5.3, RFC 6238 §5, SP 800-73pt2-5 §3 (head) | no Yubico source served; generic anchors located |
| 2026-12-21 | Three subagents: Yubico pages located (HTML digests); RFC 4226 Appendix D, RFC 6238 Appendix B, errata, SP 800-73pt2-5 §3 | candidates for D2 recorded; still nothing Yubico served |
| 2026-12-23 | `primarysource yubico sync` (eleven pages, all fetched); read the sections listed above | Yubico sources served; rungs 1 to 5 can be anchored; one tag conflict open |
| 2026-12-24 | `piv-attestation`, `piv-commands` (parts above), `gnupg:openpgp-card` §4.4.1, §4.4.2, §4.4.3.8, §5; searches of the `yubico` pages for management parameters and `PIV` length forms; `nist:sp800-166§9.1` again | attestation extension values and attestation key data built; management, `GET VERSION` and length forms unchanged |
| 2026-12-23 | Rung 1: `ykoath`, `piv-extensions` and `ykdef` whole; `config-reference` Concepts | identifier tables built; NFC tag conflict still open |
