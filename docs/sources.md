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

| doc id | Title | Kind | sha256 | Sections read |
|---|---|---|---|---|
| `ykoath` | YKOATH Protocol Specification | specification | `44b94628c1a6` | the whole page |
| `piv-extensions` | Yubico extensions to PIV | specification | `4a4936f9c832` | the whole page |
| `config-reference` | YubiKey 5 Series Configuration Reference Guide | reference | `e4775437c704` | the whole page (2026-12-27) |
| `set-device-info` | Set device info | sdk-manual | `0b971806ef12` | the whole page (2026-12-27) |
| `otp-commands` | OTP commands and APDUs | sdk-manual | `51d95dfb1ba4` | the whole page (2026-12-27) |
| `otp-configure-slot` | OTP configure slot | sdk-manual | `ffdfd1f571ff` | the whole page (2026-12-27) |
| `ykdef` | ykdef.h of yubikey-personalization | source | `c0ca58a5c187` | the whole header |
| `oath-commands` | OATH commands and APDUs | sdk-manual | `797e93ac4ef2` | the whole page (2026-12-27) |
| `piv-commands` | PIV commands | sdk-manual | `2ec2d307d8df` | the whole page (2026-12-27) |
| `piv-attestation` | PIV Attestation | reference | `eba19cc5e671` | the whole page (2026-12-27) |
| `otp-read-status` | OTP read status | sdk-manual | `d1aea9a53d32` | the whole page (2026-12-27) |
| `piv-auth-mgmt` | PIV authenticate management key APDU | sdk-manual | `6cf7afb6b2ec` | the whole page (fetched 2026-12-25) |
| `piv-metadata` | PIV get metadata APDU | sdk-manual | `996c7ed6ed91` | the whole page (fetched 2026-12-25) |
| `piv-version` | PIV get version APDU | sdk-manual | `27947d4b16f8` | the whole page (fetched 2026-12-25) |
| `piv-attest` | PIV attest APDU | sdk-manual | `6742fd68bf44` | the whole page (fetched 2026-12-25) |
| `u2f-commands` | U2F commands and APDUs | sdk-manual | `9bb727c5df9a` | the whole page (fetched 2026-12-25) |
| `bio-mpe` | YubiKey Bio Multi-protocol Edition | sdk-manual | `283e1bb1f7e2` | the whole page (2026-12-27) |
| `yubico-otp` | Yubico OTP | sdk-manual | `23695dc8577b` | the whole page (2026-12-27) |
| `get-device-info` | Get device info | sdk-manual | `ee11cfd6f7ea` | the whole page (2026-12-27) |
| `piv-verify` | PIV verify APDU | sdk-manual | `02962d530079` | the whole page (2026-12-27) |
| `piv-reset` | PIV reset APDU | sdk-manual | `8d6707e094c9` | the whole page (2026-12-27) |
| `piv-set-mgmt-key` | PIV set management key APDU | sdk-manual | `d949061ecc0e` | the whole page (2026-12-27) |

## Pages read whole on 2026-12-27

Fourteen pages that had been read in part, or whose extent was not recorded, were read whole: `config-reference`,
`set-device-info`, `otp-commands`, `otp-configure-slot`, `otp-read-status`, `oath-commands`, `piv-commands`,
`piv-attestation`, `bio-mpe`, `yubico-otp`, `get-device-info`, `piv-verify`, `piv-reset` and `piv-set-mgmt-key`. The
four that the rung 0 row counted as outline only are among them. All were fetched 2026-12-24. None carries a version or
a date of its own. The `docs.yubico.com` pages say their SDK text covers the V1 .NET SDK only; `config-reference` says
its format is for the YubiKey 5 Series and above and the Security Key; `piv-attestation` speaks of YubiKey 4.3 and 5.
Only the served text was read: no linked page, no linked source, and nothing was compared in a browser.

What the reading adds. Nothing here has changed code.

- **OATH type codes and `PUT` layout.** The `oath-commands§Put credential` example sends key byte `0x21` and labels it
  TOTP with SHA-1, which is `ykoath`'s type `0x20`, not the `0x02` of the manual's own Types table. It sends the
  property as `78 02`, with no length byte, and its total length (`0x30`) counts it that way. Both agree with what the
  code does, and `put_builds_the_example_command_of_the_manual` compares the whole command data with the example. It is a manual's example, not a device.
- **OATH `SET CODE` key length.** The `§Set Password` table says key length plus 2; its example sends `73 11` for a
  16-byte key, which is plus 1. Neither says whether removal is `73 00` or empty data.
- **OATH short secrets.** `§Put credential` says a secret under 14 bytes is padded with zeros. `ykoath` was not seen to
  say this, and `oath::put` sends the secret as given.
- **Require touch on the management key.** `piv-commands§Set management key` says it is available on YubiKey 4 and 5
  only, which is what the emulator refuses outside of. It gives no firmware for cached touch.
- **Set PIN retries** needs the management key and the `PIN` (`piv-commands§Set PIN retries`), and resets `PIN` and
  `PUK` to defaults, as the emulator does.
- **What consumes a retry.** `piv-commands` and `piv-verify` say so of a wrong `PIN` (Verify, Change reference data),
  a wrong `PUK` (Change reference data, Reset retry) and a failed biometric match. **No page read says that a read
  (device information, `GET METADATA`, `GET VERSION`, serial number, OTP status, OATH `LIST`) leaves the counters
  alone**, and none mentions `CTAPHID_INIT`. The safety row stays open.
- **`PIV` status words for `VERIFY`** are `63 Cx` (x tries left, at most 15) and `69 83` (blocked). `VERIFY` is
  `cardkit`'s, so neither is taken.
- **Tag `0x0F`.** The YubiKey 5.2.3 dump in `get-device-info§Examples`, read over `OTP`, ends `0F 01 00`: one byte, the
  width `u2f-commands` gives. The page does not name the tag.
- **`NFC` write tag.** `set-device-info§Full command APDU info` says the lock code is the difference between its data
  and the `u2f-commands` table, which names `0E` enabled `NFC`. `config-reference§Writing Information`, whole, still
  says `0x0c`, also the tag of Reset. Not settled.
- **Bio Multi-protocol keys** share one `PIN` between FIDO and PIV, have no `PUK`, and do not take the PIV reset
  (`bio-mpe`, `piv-reset`).
- **Yubico `OTP` passcode** fields, their widths and little-endian order are in `yubico-otp§Components of a Yubico
  OTP`. This is the passcode, not the slot configuration or the `HID` frame.

Still not given by any of the fourteen: how the OTP frame is split into `HID` reports, the frame or configuration `CRC`
in words, the `AES` challenge width, the `SET MANAGEMENT KEY` data for `AES` (`piv-commands` gives key lengths 16, 24
and 32 only), `CCID` `P1`/`P2` of management `0x1d` and `0x1c`, and long length forms of `IMPORT ASYMMETRIC KEY`.

Linked from these pages, not served, and worth asking the owner to import (not fetched, so what they say is unknown).
All are under `https://docs.yubico.com/yesdk/users-manual/`:

| Page | For which gap |
|---|---|
| `application-otp/hid.html` | OTP `HID` report framing |
| `application-piv/apdu/import-asym.html` | length forms of import |
| `yubikey-reference/apdu.html` | length forms |
| `application-piv/pin-puk-mgmt-key.html`, `application-piv/access-control.html` | what consumes a retry, what needs authentication |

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

- The management total-length byte is read and written as not counting itself. The example of
  `u2f-commands§Get device info` (2026-12-25) agrees and is a test.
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
first 50 bytes (a reading of "all fields"). The touch level stays two raw bytes. HID framing is not built; presenting
an existing access code was added later (`otp/slot.rs`). The manual says `CCID` configuration is disabled from firmware 5, so the builder
may not work on current keys.

**PIV** (`piv/`): `piv-extensions`, `piv-attestation`, and `nist:sp800-166§9.1` for the `81`/`82` length forms. That
Yubico's entries use those forms is an inference; the page gives none. Set-management-key data is read as
`03 9b 18` then the key. Metadata values stay raw and an unlisted tag is refused. `GET VERSION` and the attestation
certificate are not parsed.
Since 2026-12-25 metadata values are decoded and `GET VERSION` is parsed; see "What the Yubico PIV
command pages added".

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
import and generation of the attestation key, and parsing a statement certificate (built since, see
"Statement extensions" below). No status words are listed by the Yubico pages.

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

**Statement extensions**, added 2026-12-27 (`openpgp/attestation.rs`): `pgp-attestation` (`77da864a47a8`), the table
under "Implementation", and `openpgp-enhancements` (`d700f8246781`) again, which names no extension. The page gives the
arc `1.3.6.1.4.1.41482.5`, the eleven last arcs, a type and width for each, and the key source, touch flag and form
factor values. The path to an extension is `RFC 5280` §4.1, a repeated one is refused (§4.2), and the walk is the one
`piv/attestation.rs` uses, now in `x509.rs`.

- `RFC 5280` §4.2 says `extnValue` holds the `DER` encoding of a value of the extension's type. The name is read as a
  `UTF8String`, its length in the fewest octets (`X.690` 02/2021 §10.1), and the integers as `INTEGER` (identifier
  octets from `X.680` §8.6 Table 1). **That the page's "UTF-8
  String" and "Integer" are those types is a reading**; no `OpenPGP` statement was seen.
- Octet strings are taken as a `DER` `OCTET STRING` or bare. **Bare is inferred** from the `PIV` example of
  `yubico:piv-attest`; each has a fixed width, so the two cannot be confused.
- Integers over 32 bits or negative are refused; the page gives no range.
- The form factor is `00` to `05`. The `81` to `85` of the `PIV` page are not on this one and are refused.
- Not given, so not decoded: the meaning of the `FIPS` and `CSPN` byte, and the epoch and byte order of the generation
  date (`openpgp-card§4.4.1` gives them for the data object `DD`, not for this extension).
- Not verified: signature, chain, validity, subject, or the public key against the fingerprint. The tests use an
  invented certificate shape (`tests/common/mod.rs`).

## What the PIV attestation module took

On 2026-12-24, `piv/attestation.rs` from `piv-attestation§Implementation`: the arc, the six extensions, the firmware
version, policy and form-factor values. Not decoded: the serial number ("encoded as an integer", with no encoding
detail) and the two presence-only certification marks have no reader. The page does not say whether an extension value
wraps its bytes in another `DER` type, so the functions take the bytes alone. Finding an extension in the `X.509`
certificate is left to the caller (built since, see "Gaps taken up 2026-12-25"). The `53`/`70`/`71`/`FE` certificate object of `piv-commands§Encoded certificate` is
standard `PIV` `GET DATA`, which is `cardkit`'s, and is not parsed here.
The serial number is decoded since 2026-12-25; see the next section.

## What the Yubico PIV command pages added

Five pages fetched and read whole on 2026-12-25: `piv-auth-mgmt`, `piv-metadata`, `piv-version`, `piv-attest`,
`u2f-commands`.

- `piv/auth.rs`: the management key authentication commands and answers, single and mutual, with `P1` `03`, `08`,
  `0a`, `0c`. Framing only. **Nothing read says a failed one consumes a retry**, and `piv-metadata` lists retry counts
  for the `PIN` and `PUK` only; that the management key has none is an inference from that.
- The pages give eight bytes for each challenge and response and nothing of the width for `AES`. No width is fixed: a
  challenge is returned as long as sent, a response framed as long as given.
- `piv/response.rs`: the metadata entries are decoded (algorithm, both policy bytes, origin, default flag, the two
  retry counts in the order the page names them; its examples have both counts equal). The `81 xx` and `82 xx xx`
  forms are now read from `piv-metadata` for this command. Public keys: `81` modulus and `82` exponent, or `86` point,
  from the examples (`RSA` 2048 and one curve). `GET VERSION` is three bytes.
- `piv/attestation.rs`: the example certificate of `piv-attest` shows firmware version, policy and form factor bare
  in the extension's `OCTET STRING` and the serial number as a `DER` `INTEGER` (`X.690` 02/2021 §8.3 for its form).
  One example of one slot says so.
- `u2f-commands` names `0d` and `0e` as the `NFC` capability tags **in the read answer only**. It lists what `Set device
  info` takes, with no tags. Nothing of the write tag is settled, and none is written. No `U2F` command is built.

Not built: `SET MANAGEMENT KEY` for an `AES` key. `piv-set-mgmt-key` and `piv-extensions` give its data for
`Triple-DES` only, and none of the five pages has that command. `piv-commands§Set management key` gives the key
lengths. Putting the `AES` algorithm bytes and lengths into the `03 9b 18` shape would be an inference about a command
that overwrites the key.

Emulator, added: `GET VERSION` answers the device's firmware (that the two are the same is an inference; `piv-extensions`
calls it the version of the implementation). `ATTEST` refuses a slot the pages do not list and firmware below 4.3, and
still makes no certificate. `GET METADATA` needs 5.3 and answers only for what was set through the emulator: `PIN` and
`PUK` after `SET PIN RETRIES` (default flag set, both counts as set), the management key after `SET MANAGEMENT KEY`.
Inferred: a blocked device shows no tries remaining, the management key's `PIN` policy byte is zero as in the example,
its touch values map from `P2`, its default flag clears even if the default key is sent, and no authentication is
needed. A key slot is refused, since no public key is kept. Authentication is not emulated: it needs a cipher.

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
| `CRC` of a configuration | `ykdef` names a `CRC16` without an algorithm. `otp::config::crc` (the passcode's checksum, complemented, low byte first) reproduces the last two bytes of the example in `otp-configure-slot§Examples`; no page says it in words. The `CRC` of a `HID` frame stays unknown: algorithm, byte order and covered bytes |
| OTP `HID` report framing | the 70-byte frame is `ykdef`'s `frame_st` (built); how it is split into feature reports, and which byte carries the report flags `ykdef` defines, is not found. `usb:device-class-definition-hid-111§7.2` is only the generic requests |
| `NFC` write tag | `0x0e` is confirmed for reading only (`u2f-commands` agrees, 2026-12-25). See "Gaps taken up 2026-12-25" |
| `CCID` `P1`/`P2` of management `0x1d` and `0x1c` | not given (see "Looked for again, 2026-12-24") |
| Long length forms of `IMPORT ASYMMETRIC KEY` | neither `piv-extensions§IMPORT ASYMMETRIC KEY` nor `piv-commands§Import Asymmetric` gives a length form; the latter links to an `APDU` page that is not served |
| `SET MANAGEMENT KEY` data for an `AES` key (firmware 5.4.2) | algorithm bytes are given for authentication (`piv-auth-mgmt`, `piv-metadata`); no page gives this command for `AES` |
| Width of an `AES` authentication challenge on a `YubiKey` | `piv-auth-mgmt` shows eight bytes only. The `PIV` standard gives sixteen for `AES-128` (see "Gaps taken up 2026-12-25"); no Yubico page confirms it |
| Other `PIV` status words | only the pages above were read; `VERIFY` belongs to `cardkit` |

## Gaps taken up 2026-12-25

Read for this: `nist:sp800-73pt2-5` (`fd34a264…ff48f`, as above) §3.2.4 and Appendix A.1 to A.4.1; `nist:fips197§1`;
`RFC 5280` §4.1 and §4.2 (`rfc` mirror; errata list looked at, none touches these sections' structure);
`X.690` (02/2021) §8.1.2, §8.1.3, §8.9.1, §8.19, §10.1; `X.680` (02/2021) §8.6 Table 1.

- `piv/attestation.rs`, `find_extension`: the path `Certificate`, `tbsCertificate`, `extensions [3]`, then each
  `Extension`, from `RFC 5280` §4.1; a repeated extension is refused (§4.2). Run by hand against the example
  certificate of `yubico:piv-attest` (kept out of the tree): it found firmware, serial, policy and form factor, and
  the serial parsed. The tests use an invented certificate shape. Nothing is verified.
- `ManagementKeyAlgorithm::challenge_length`: `nist:sp800-73pt2-5§A.1` and `§A.2` show 16-byte values with `P1`
  `08` (`AES-128`), `nist:fips197§1` gives a 128-bit block for all three sizes, and `yubico:piv-auth-mgmt` shows 8
  for its key. That a `YubiKey` uses 16 for `AES` is an inference, so the parsers do not enforce a width. The printed
  `Lc` bytes of the two appendix tables do not match their data (the collection warns of one); no `Lc` was taken.
- Long length forms: authentication is `PIV`'s `GENERAL AUTHENTICATE`, whose `§A.3` example uses `82 xx xx` inside
  `7C`. Import stays inferred.
- `otp::frame`: `ykdef`'s packed `frame_st` (64 payload, slot, 2 `CRC`, 3 filler). The caller gives the `CRC` bytes.
  Zero filler is a choice.

Looked at and left open:

- `NFC` write tag: `set-device-info§Full command APDU info`, a write command, lists `0e 02` in its layout, and
  `u2f-commands` Table 1 names `0E` enabled `NFC`. The same layout lists tags `01`, `04`, `05` and `0d`, which that
  table describes as things a device reports, so it reads as a copy of the answer's layout. `config-reference§Writing
  Information` still says `0x0c`. Not written.
- `SET MANAGEMENT KEY` for `AES`: `piv-commands§Set management key` gives the key lengths (16, 24, 32) and that the
  command takes the algorithm; `piv-set-mgmt-key` gives the bytes for `Triple-DES` only. `SP 800-73` part 2 was not
  seen to define this command. Not built.
- `yubico search` for "feature report", "frame", "CRC", "reboot", "AES management key" and "set management key AES",
  and `usb search "feature report"`, turned up nothing further.

## Open questions from the reading

- **Management tags disagree.** `config-reference§Writing Information` gives `0x0c` as the tag for Enabled NFC
  Capabilities, and also as the tag for Reset. `config-reference§Reading Information` and
  `set-device-info§Full command APDU info` use `0x0e` for enabled NFC capabilities. `0x0e` is now written, by inference:
  see "NFC applications, the U2F PIN and static passwords".
- **OTP configuration.** `otp-configure-slot§Data: Configuration structure` omits `fixedSize`, so its fields total one
  byte less than the length the same page sends. `ykdef`'s `config_st` has the field: build from `ykdef`. The CRC
  algorithm, the byte order of multibyte fields and the HID feature-report framing are not given by anything read.
- **The SDK manual disagrees with the OATH specification.** `oath-commands§Types` numbers HOTP and TOTP `0x01` and
  `0x02`, `ykoath§TYPES` `0x10` and `0x20`; the manual's `SET CODE` key length also differs. The code follows the
  specification. The manual adds a rename command (`0x05`) the specification does not have.
- **Attest slot list.** `piv-attest` lists `9A, 9C, 9D, 9E, 82, 93, 84` to `95`: `93` twice and no `83`.
  `piv-commands§Create attestation statement` says `82` to `95`, and `piv-metadata` counts 20 retired slots. The code
  takes the range (`piv::is_attestable_slot`).
- **Authentication `P1`.** `piv-auth-mgmt` says `P1` holds the algorithm (`03`, `08`, `0A`, `0C`); all its `opensc-tool`
  examples send `00`. The code sends the algorithm.
- **Public key encoding.** `piv-metadata` and `piv-commands` call the value of tag `04` the `DER` encoding of the public
  key. The examples of `piv-metadata` are `86` (a point), or `81` and `82` (modulus and exponent), not a `DER` public
  key structure. The code follows the examples.
- **Chaining.** The examples of `piv-attest` and `piv-metadata` answer `9000` to each part and still send `GET
  RESPONSE`. Transport is the caller's.
- **`U2F` wrapper length.** The echo example of `u2f-commands` wraps a 13-byte (`0x0D`) inner command and gives its
  length as `0B`. Nothing is built from it.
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

## CTAPHID framing and the `ybkit` command

Added 2026-12-25. `crates/ybkit/src/ctaphid.rs` is from `fido:ctap-2.3`: the two packet layouts (§11.2.4),
`CTAPHID_INIT` and the broadcast channel (§11.2.9.1.3), `CTAPHID_ERROR` (§11.2.9.1.6) and `CTAPHID_KEEPALIVE`
(§11.2.9.1.7). The 64-byte packet is what §11.2.4 calls the maximum for full speed; the report descriptor is not read.
The read itself is `FIDO_READ_COMMAND` (`yubico:config-reference§Reading Information`), sent with no data.

Not from a served document: the report-number byte that precedes a packet on Windows and on a Linux write is
operating-system `HID` behaviour; the Windows interface-class identifier in `crates/ybkit/src/bin/ybkit/device.rs` was read
from this machine's registry. Without elevation, Windows refused to open the `FIDO` interface.

Run once on 2026-12-25, at the owner's request, against a firmware 5.7.4 key with form-factor byte `0x07`: the answer
parsed. It carried tags `0x0f`, `0x10`, `0x20` and `0x21`, which `yubico:config-reference` does not list; `ybkit` then
kept all four unread (for `0x0f` since, see "Tag 0x0F of the device information"). The answer's serial number is not
recorded.

Added 2026-12-27: a unit test of `crates/ybkit/src/bin/ybkit/main.rs` runs `ybkit info` over a fake transport and compares
every report written: `CTAPHID_INIT` and `FIDO_READ_COMMAND` with no data, nothing else. It opens no device, so the
opening of the file and its time limit are outside it.

## Tag 0x0F of the device information

Read 2026-12-27: `yubico:u2f-commands§table-1-list-of-deviceinfo-elements` (`9bb727c5df9a`, fetched 2026-12-25). It
lists `0F` as "iAP Detection", one byte, "currently ignored". `ybkit` names it `InfoTag::IapDetection`, keeps the byte
and shows it as `iAP detection`.

- The page is about the `U2F` read. **That the tag means the same in the `FIDO` `HID` read `ybkit` sends (and in the
  `CCID` and `OTP` reads) is an inference**; `yubico:config-reference` does not list it.
- An `0x0f` entry that is not one byte is kept raw instead of refusing the answer, since the width comes from another
  read. The value and width the key sent on 2026-12-25 were not recorded, and the key has not been read since.
- Tags `0x10`, `0x20` and `0x21` are not in that table and stay raw.

## PIN changes and resets from the command line

Read 2026-12-29 for `crates/ybkit/src/bin/ybkit` and the standard `PIV` shapes in `crates/ybkit/src/piv`. No implementation
source was read for a layout: `gpgkit` and `pcsckit` are the owner's libraries, used through their public interfaces.

| Source | Sections | Used for |
|---|---|---|
| `nist:sp800-73pt1-5` | §2.2 | the `PIV` `AID` and its right-truncated form |
| `nist:sp800-73pt2-5` (sha256 as above) | §2.4.3, §3.1.1, §3.2.1, §3.2.2, §3.2.3 | `PIN` padding and `PUK` length, `SELECT`, `CHANGE REFERENCE DATA`, `RESET RETRY COUNTER`, their status words |
| `yubico:piv-reset`, `piv-verify`, `piv-commands` (§Change Reference Data, §Reset Retry) | the sections named | the reset and its `6985`; any `ASCII` character in a `PIN`; `63Cx` shows at most 15 |
| `yubico:ykoath` | §SELECT INSTRUCTION, §RESET INSTRUCTION | `OATH` select and reset |
| `gnupg:openpgp-card` (`2d2652a2bd69`) | §4.3.1, §4.3.3, §4.3.4, §7.1, §7.2.1 to §7.2.4, §7.2.16, §7.2.17, §7.8, §7.9 | default and minimum lengths, `PIN` commands, `TERMINATE DF` and `ACTIVATE FILE`, status words |
| `fido:ctap-2.3` (`3bdbce1ba4ec`) | §5 (user action timeout), §6.6, §8.2, §11.2.9.1.2, §11.2.9.1.3, §11.2.9.1.7 | `authenticatorReset`, its ten seconds and errors, `CTAPHID_CBOR`, the capability flag, keepalives |

Choices and inferences:

- **`PIV` `PIN`.** The standard allows digits only; Yubico's page allows any `ASCII` character. Printable ones are
  taken, 6 to 8, padded with `FF` as the standard says.
- **`PIV` `PUK`.** Exactly 8, the standard's width. Yubico says 6 to 8 but no page read says how a shorter one travels,
  and a wrong guess would cost a try, so it is refused.
- **`PIV` status words of `RESET RETRY COUNTER`** are taken from the prose of §3.2.3: its table extracts scrambled.
- **`PIV` reset is never prepared.** Blocking the `PIN` and `PUK` with wrong guesses is left to the person.
- **`OpenPGP` before a `PIN` is sent:** the `PIN` status (`C4`) and the `KDF` object (`F9`) are read, and a card
  wanting a `PIN` block or a derived value is refused, since plain text would count as a wrong `PIN`. `6A88` for `F9`
  is taken to mean no `KDF`. The objects are parsed by `gpgkit`.
- **`OpenPGP` wrong `PIN`** answers `6982` (§7.9), which has no count; `C4` is read again to report it.
- **`OpenPGP` reset** verifies `PW3` when it has tries left, and sends no `PIN` when it is blocked (§7.2.16). A
  `SELECT` answering `6285` is an application left terminated, and only `ACTIVATE FILE` is sent.
- **No chaining.** `PIN`s are held to 127 bytes, so every command fits one short `APDU`. `61xx` is followed with
  `GET RESPONSE` for `OpenPGP` reads only; after a `SELECT` the rest is not wanted.
- **`FIDO` reset** sends one `authenticatorReset` after asking the person to replug, and waits 60 s at most. That the
  device keeps its path or instance id across a replug into the same port is an assumption.
- **Nothing here was run against a key.** Every test uses a fake card or `HID` device.

## Read-only commands

Read 2026-12-29 for the reading commands of `crates/ybkit/src/bin/ybkit`. No `ykman` or other implementation source.

| Source | Sections | Used for |
|---|---|---|
| `yubico:get-device-info` | the whole page | device information over `CCID`: `SELECT` of the OTP application, `00 01 13 00` |
| `yubico:otp-read-status`, `otp-commands` (§Status structure), `ykdef` (`status_st`) | the sections named | `00 03 00 00`, the six bytes, the slot bits |
| `yubico:piv-extensions` (§GET METADATA, §GET SERIAL), `piv-metadata`, `piv-version` | whole or the sections named | `FD`, `F8`, `F7`, the slots, `00 C0 00 00` after `61xx` |
| `yubico:ykoath`, `oath-commands` | both whole | `SELECT`, `LIST`, `CALCULATE ALL`, `CALCULATE`, `SEND REMAINING`, the `period/issuer:account` name |
| `RFC 6238` | §5.2 | the default period of 30 s |
| `gnupg:openpgp-card` (`2d2652a2bd69`) | §4.2.1, §4.4.1 | `AID` version and serial, the objects inside `6E` |
| `fido:ctap-2.3` (`3bdbce1ba4ec`) | §6.4, §8 | `authenticatorGetInfo`, its members, `CTAP2` canonical `CBOR` |
| `RFC 8949` | §3, §3.1, §3.3 | the `CBOR` head and major types (the one verified erratum, 8589, is in §5.6.1) |

Choices and inferences:

- **Management application not used.** `config-reference` gives `0x1d` as the `CCID` read but no `P1` or `P2`, and no
  page read shows that command whole. `info --reader` reads through the OTP application, which `get-device-info` shows
  byte for byte. A key with that application turned off will refuse it. Changed on 2027-01-01 for `info --reader`: see
  "Device information with the OTP application turned off".
- **OTP slot bits** are taken from the first touch-level byte, from the examples; `ykdef` gives no byte order. Both
  bytes are shown.
- **Empty PIV slot.** No page gives the status word of `GET METADATA` for a slot with no key, so every answer but
  `9000` is reported with its word.
- **No PIN is sent**, so no retry counter can move. No page says that the reads themselves leave the counters alone.
- **`CALCULATE ALL`** calculates no HOTP credential and none that needs a touch (`ykoath`), and only its calculated
  credentials are calculated again for another period. It first sends every TOTP credential the 30 s time step. **For
  a credential with the "only increasing" property and a longer period**, that step is higher than its own; if the key
  keeps the highest challenge seen, later codes of its own period would be refused. No page says what is kept, and
  `LIST` does not show the property.
- **A period in a name** is digits then `/` at its start. A name that only looks like one would be calculated with
  that period.
- **`CBOR`** read is bounded by the answer's length and four levels; canonical integer length and key order are not
  checked.
- **Nothing here was run against a key.** Every test uses a fake card or `HID` device.

## Cryptography for the command line

Read 2026-12-29 for `crates/ybkit/src/bin/ybkit`: the `OATH` password, the `FIDO` `PIN` and credential list, and the `OpenPGP`
`KDF`. The primitives are `RustCrypto` crates (the owner approved them for this crate only); random bytes come from the
operating system through `getrandom`. No implementation source was read for a layout or a derivation; `gpgkit`, the
owner's library, was used through its public types.

| Source | Sections | Used for |
|---|---|---|
| `yubico:ykoath` | the whole page | `SELECT` name, challenge and algorithm, `VALIDATE`, `SET CODE`, `PBKDF2` (1000 rounds, 16 bytes) |
| `yubico:oath-commands` | §Set Password, §Validate | the same commands; its key length differs (see "Open questions from the reading") |
| `fido:ctap-2.3` (`3bdbce1ba4ec`) | §6.4, §6.5.1, §6.5.4 to §6.5.8, §6.8 to §6.8.4, §6.13, §8, §8.2, §11.2.4 | `PIN` rules, `authenticatorClientPIN`, both `PIN/UV` auth protocols, permissions, credential management and its preview, canonical `CBOR`, status codes, packets |
| `gnupg:openpgp-card` (`2d2652a2bd69`) | §4.3.2 | the `KDF` object, which salt is whose, its worked example |
| `RFC 4880` (obsoleted by `RFC 9580`; the card specification names 4880) | §3.7.1.3 | iterated and salted `S2K`: a count of octets, and both salt and password hashed once in any case |
| `RFC 8018` | Appendix A.2 | `PBKDF2-params` gives `prf` as `DEFAULT algid-hmacWithSHA1` (its verified erratum 6156 is editorial, on the `PRF` set) |

Known answers in the tests: `RFC 2202` §3 case 2 and `RFC 4231` §4.3 (`HMAC`), `RFC 6070` §2 (`PBKDF2`), `RFC 5869`
A.1 (`HKDF`), `RFC 5903` §8.1 (`ECDH` on `P-256`), `nist:sp800-38a§F.2.5` (`AES-256-CBC`) and the example of
`gnupg:openpgp-card` §4.3.2 (`S2K`). The expected command bytes of the whole flows were computed with Python's
`hashlib` and `cryptography` libraries from the `RFC 5903` keys.

Choices and inferences:

- **`OATH` `PBKDF2` uses `HMAC-SHA-1`, an inference.** The `YKOATH` page names no `PRF`. `RFC 8018` §A.2 makes
  `HMAC-SHA-1` the default of its `ASN.1` parameters, which is not a statement about `YKOATH`. If that is wrong, `VALIDATE` fails and nothing else
  is sent; a password set by `ybkit` would not be accepted by other software.
- **`OATH` algorithm.** `VALIDATE` uses the one `SELECT` names, `HMAC-SHA1` when it names none. `SET CODE` stores
  `HMAC-SHA1` (`0x01`), as the manual's example does.
- **`OATH` wrong password.** The `VALIDATE` tables list no status word for it and no page read gives a try counter, so
  none is shown; any answer but `9000` ends the command.
- **`OATH` removal** sends `73 00`, unverified as before.
- **`FIDO` `PIN` text** is held to printable `ASCII`. §6.5.1 wants Unicode normalization form C, which would need
  another crate; unnormalized text could cost a try or set a `PIN` no other program can reproduce.
- **`getPINRetries`** carries only the sub-command, as §6.5.5.2 lists it. A `CTAP` 2.0 key that insists on the
  protocol number would refuse it, which costs no try.
- **Protocol two** is taken whenever offered, not the first listed (§6.5.5.4 says "SHOULD" only without a preference).
- **Token for listing** is asked with the `cm` permission alone. The preview command (`0x41`) is used with
  `getPinToken` when `credMgmt` with `pinUvAuthToken` is not offered; §6.13 points to a prototype document that was
  not read, so that it takes the same sub-commands and bytes as `0x0A` is an inference.
- **`KDF` count** above 65 011 712 octets, the most `RFC 4880` can code, is refused.

## Configuration and OATH account commands

Read 2026-12-29 for `config` and `oath accounts add|delete|rename`. No `ykman` or other implementation source.

| Source | Sections | Used for |
|---|---|---|
| `yubico:config-reference` | §Capabilities, §Configuration Lock, §Device Flags, §Reading Information, §Writing Information | `FIDO` `HID` command `0xc3`, its tags, the lock code, all zero to remove it |
| `yubico:set-device-info` | the whole page | the lock and unlock examples; firmware 5 |
| `yubico:ykoath` | §SELECT, §PUT, §DELETE, §LIST | the account commands and status words |
| `yubico:oath-commands` | §Put, §Rename, §Delete | `period/issuer:account`, the 14-byte padding, `INS` `05` and firmware 5.3.0 |
| `rfc` `RFC4648` | §3.2, §3.3, §3.5, §6, §10 | Base32 and its vectors (the listed verified errata do not touch §6) |
| `iana` `uri-schemes` | the `otpauth` record | it is provisional and the record defines no format |

Choices and inferences:

- **Only the `FIDO` write is sent.** The `CCID` write (`0x1c`) still has no `P1` or `P2`, and the `OTP` slot write has no
  `HID` framing. So a change that leaves neither `U2F` nor `FIDO2` enabled on `USB` is refused.
- **What the write answers** is not given. Any answer to `0xc3` is taken as received, and the device information is read
  again to see whether the change took. A wrong lock code is expected to show there or as `CTAPHID_ERROR`. A change
  from one lock code to another cannot be checked.
- **Capability bytes** are written high byte first, as the example dumps read. Bits no option names are sent back as
  read, including `0x0004`, which is "not settable".
- **No reboot.** Its tag, `0x0c`, is the one `config-reference` also gives to enabled NFC. When a change takes effect
  without it is not given, so the person is told to replug.
- **NFC applications** were added later; see "NFC applications, the U2F PIN and static passwords".
- **OATH versions.** The firmware versions the pages name for touch (4.2.4), SHA-512 (4.3.1) and rename (5.3.0) are
  compared with the version `SELECT` answers; that they are the same number is an inference.
- **Rename** is not in `ykoath`; the manual's example is inconsistent in its lengths, so the layout is from its table.
- **HOTP initial counter** is not sent: `ykoath` gives four bytes and no order.
- **A password-protected application** is unlocked with `VALIDATE` (the "`OATH` password" work) before `PUT`, `DELETE`,
  `LIST` or rename; a refused password or a wrong proof sends nothing after it.
- **`--generate`** makes a secret as long as the hash output (`rfc` `RFC6238` §5.1; `RFC4226` §4, R6, asks at least
  128 bits and recommends 160) and prints it once, after the card takes it, as `otp` `--generate` does.
- **`otpauth` URIs** are read as `yubico:oath-uri-format` lays them out ("Slot, OATH URI and OpenPGP retry commands").
- **Nothing here was run against a key.** Every test uses a fake card or `HID` device.

## OTP slot writes and challenge-response

Read 2026-12-29 for `crates/ybkit/src/otp/program.rs` and `crates/ybkit/src/bin/ybkit/otp_write.rs`. No implementation source
beyond the header the collection serves was read.

| Source | Sections | Used for |
|---|---|---|
| `yubico:ykdef` | the whole header | `config_st`, the ticket, configuration and extended flags, `KEY_SIZE_OATH`, `SHA1_DIGEST_SIZE`, `SHA1_MAX_BLOCK_SIZE`, `SLOT_CHAL_HMAC1`/`2`, `MODHEX_MAP` |
| `yubico:otp-configure-slot` | the whole page | `00 01 01|03 00 34`, the status answer, "disabled after 5.x" over `USB` `CCID` |
| `yubico:otp-commands`, `otp-read-status` | the whole pages | the sequence number as the sign of a write; one `APDU` told apart by its first parameter |
| `yubico:yubico-otp` | §Components of a Yubico OTP | public identity (6 bytes there, up to 16 in `config_st`), private identity, `AES` key |
| `RFC 2104` | §2, §3 | a secret shorter than the block is padded with zeros, so padding to 20 bytes keeps its `HMAC` |

Inferred, stated by no page read:

- **Where an `HMAC-SHA1` challenge-response secret goes.** `ykdef` gives "key field + first 4 of `UID` field" for
  `OATH-HOTP` only. The same split is used.
- **The counter of a new `HOTP` slot.** The two bytes of `uid` after the secret are left zero, taken to start it at 0.
- **`ModHex` nibble order:** the first character of a pair is the high half.
- **An access code of zeros** is taken to mean none, and is refused as a new code.
- **The configuration `CRC`**, as before (see "Gaps").

Choices: every write sets `EXTFLAG_SERIAL_API_VISIBLE` alone among the extended flags; `CFGFLAG_HMAC_LT64` is set unless
`--full-challenge`; `CR` is appended unless `--no-enter`.

Not built here: `static` (built later, "Static passwords, mode switching and the Security Domain") and `HID` reports. The rest is in
"Slot, OATH URI and OpenPGP retry commands" below. Nothing here was run against a key.

## Slot, OATH URI and OpenPGP retry commands

Read 2026-12-29 for `crates/ybkit/src/otp/slot.rs`, and `otp_write/slot.rs`, `oath_accounts/uri.rs` and
`openpgp/retries.rs` under `crates/ybkit/src/bin/ybkit/`. No implementation source beyond `ykdef`, and nothing was run
against a key.

| Source | Used for |
|---|---|
| `yubico:otp-swap-slots` | `00 01 06 00`, no data; firmware 2.3.2; the example's sequence number rises |
| `yubico:otp-update-slot` | `P1` `04`/`05`, 52 bytes, firmware 2.3, the slot must allow updates, the flags that may change |
| `yubico:otp-program-ndef`, `otp-ndef`, `otp-read-ndef` | `P1` `08`/`09`, length, type `55`, 54 bytes, access code; identifier `02`; firmware 3 and 5 |
| `yubico:ykdef` | `ndef_st`, `config_st`, the update masks, `CFGFLAG_PACING_10MS`/`20MS` |
| `yubico:otp-api-slot-configure-base`, `otp-api-delete-slot` | the present access code after the 52 bytes (size 58, offset 52); deletion is an empty configuration |
| `yubico:otp-access-codes` | a code not given again is removed; zeros mean none; a slot without one accepts any |
| `yubico:otp-challenge-response` | `00 01 30`/`38`, at most 64 bytes, 20 bytes back: what was inferred before, unchanged |
| `yubico:oath-uri-format` | `otpauth://totp|hotp/issuer:account?secret=...` and its parameters |
| `yubico:openpgp-pin-retries` | `00 f1 00 00` (three version bytes), `00 20 00 83`, `00 f2 00 00 03 <user> <reset> <admin>`; `ykneo-openpgp` 1.0.7 |

Where the pages disagree:

- **Update.** `otp-update-slot` leaves out the fixed size, gives the configuration flags two bytes and says not to set the
  access code. `ykdef` and `otp-api-slot-configure-base` give one byte each for size and flags, and `otp-access-codes`
  changes a code by an update. The last three are followed.
- **`NDEF` on a protected slot.** `otp-program-ndef` has a field for the current code; `otp-access-codes` says the call
  fails even with the right one. The field is sent as zeros and no code is taken.

Inferred, stated by no page read:

- **Deletion** is `00 01 01|03 00 34` and 52 zero bytes, `CRC` field included.
- **The `NDEF` identifier `04`** is `https://`, from the `otp-read-ndef` example. Other prefixes are refused. That the
  sequence number rises on an `NDEF` write is assumed; a write that leaves it is reported as unconfirmed.
- **`set-retries` on a YubiKey 4 or 5.** The page is about the NEO's applet. `ybkit` goes on when `F1` answers three
  bytes of at least 1.0.7, and says it is inferred. A card with derived (`KDF`) PINs is refused: what a reset to the
  default PINs leaves there is not known.
- **A `HOTP` counter of 0** is the same as no initial counter. Any other is refused: `ykoath` does not give the order of
  the four bytes.

Choices: `settings` turns off whatever is not named, but always keeps the serial number readable through the `API` and
the slot updatable. `ykdef`'s pacing bits are the challenge-response bits for short challenges and touch, so `settings`
says so before it writes. A present access code given alone is written back and typed twice. `set-retries` takes 1 to 99.
An unknown `otpauth` parameter is refused.

Left out, because a wrong byte could lock someone out:

- **`config mode`** (keys before the 5 series; built later, below). `u2f-set-legacy-config` gives `00 40 00 00` and four bytes but names
  neither the application nor the `CTAPHID` command that carries it, and `40` is also the `Echo` inner command. `ykdef`
  gives slot `11` and `device_config_st`, but no page shows that `APDU`. The page numbers the eject bytes wrongly and
  the two differ on the unit of the eject time.
- **`fido access change-pin --u2f`** was left out here and built later, below.

## OpenPGP writes, certificates and attestation from the command line

Read 2026-12-29 for `crates/ybkit/src/bin/ybkit/openpgp/manage.rs`. No `ykman` or other implementation source; `gpgkit` is
used through its public interface.

| Source | Sections | Used for |
|---|---|---|
| `gnupg:openpgp-card` (`2d2652a2bd69`) | §4.3.4, §7.2.4 | the resetting code (at least 8, three tries), `RESET RETRY COUNTER` with `P1` `00` |
| the same | §4.4.2, §4.4.3.6, §4.4.3.7 | `D3`, `C4`, `D6` to `D8`, `7F21`, deleting with no data, the permanent touch flag, the bit that lets `C4` be written, the certificate's longest length |
| the same | §7.2.2, §7.2.5 to §7.2.8, §7.7 | `VERIFY` references `81` to `83`, `SELECT DATA`, `GET DATA` and `61xx`, `PUT DATA`, chaining |
| `yubico:pgp-attestation` (`77da864a47a8`) | the whole page | `80 FB`, its slot order, `FC` and its 2048 bytes, `DA` to `DD`, `D9` |
| `yubico:openpgp-enhancements` (`d700f8246781`) | the whole page | certificate slots, firmware 5.2.3 |
| `RFC 7468` | §2, §3, §5.1, §5.2 | the textual encoding of a certificate (verified erratum 4508 is in the §3 grammar of the boundary) |
| `RFC 4648` | §3.2, §3.3, §3.5, §4, §10 | base64, its padding and test vectors |

Choices and inferences:

- **`set-retries` for OpenPGP** is Yubico's own command: "Slot, OATH URI and OpenPGP retry commands" below.
- **Attestation asks for no PIN unless `--verify` is given.** The pages name none. Which of the three references a key
  wants, if any, is left to the person.
- **`FC` is written like the certificate,** with `P1` `P2` set to `00 FC`, and held to what the card announces for
  chaining and extended lengths. `FC` is not emptied: no page read says it can be.
- **The resetting code takes the user PIN's format** (§4.3.4: the same as for `PW1`; `C4` has no format bit for it).
- **A touch setting is read before the admin PIN is sent,** and a permanent one (`02`, `04`) is refused. A card that
  reports no flag for `sig`, `dec` or `aut` in `6E` is refused too. Whether a factory reset undoes a fixed `D9` is not
  said by any page read.
- **The cardholder certificate is taken to be the whole answer of `GET DATA 7F21`,** as in the §7.2.6 example, and is
  exported only if it is one `DER` `SEQUENCE`.
- **A `KDF` card is sent derived values** (§4.3.2): each `PIN` and code goes through the parent module's `S2K`, the
  user `PIN` with salt `84`, the resetting code with `85` (a new one for `D3` too) and the admin `PIN` with `86`. §4.3.2
  makes `85` the resetting code's and says all codes in the card then have derived content. A `KDF` with no `85` is
  refused for the two commands that take the code; the other salts are not used in its place. The test values for the
  user and admin `PIN` are the section's example; those for the code were computed with Python's `hashlib`.
- **Nothing here was run against a key.** Every test uses a fake card.

## PIV management from the command line

`crates/ybkit/src/bin/ybkit/piv_manage*`. Read 2026-12-29. Nothing here was run against a key.

| Built | From |
|---|---|
| management key authentication, `Triple-DES` and `AES` | `yubico:piv-auth-mgmt`; `nist:sp800-73pt2-5§A.1` (the client encrypts the challenge; the `AES-128` example has 16 bytes), `§3.2.4`; `nist:sp800-78-5§6.2`; `yubico:piv-metadata` (algorithm of `9B`) |
| `change-management-key`, `set-retries` | `yubico:piv-set-mgmt-key`, `piv-commands` ("Set management key": `AES` from 5.4.2, 16, 24 or 32 bytes, touch on 4 and 5; "Set PIN retries": management key and PIN, both reset to defaults), `piv-extensions` (`INS` values), `piv-verify` |
| `keys generate` | `nist:sp800-73pt2-5§3.3.2` (`00 47 00 <slot>`, `AC { 80 }`, answer `7F49 { 81 82 86 }`), `sp800-78-5§6.2`, `yubico:piv-commands` (key types, overwriting) |
| `keys import`, `attest`, `move`, `delete`, `info`, `export` | `yubico:piv-extensions`, `piv-attest`, `piv-metadata` |
| certificates and data objects | `yubico:piv-commands` ("Get Data" tag tables, "Encoded certificate", "Put data"), `nist:sp800-73pt2-5§3.1.2`, `§3.3.1`, `sp800-73pt1-5§A` (`CertInfo`) |
| signing | `nist:sp800-73pt2-5§3.2.4`, `§A.3`, `§A.4.1`; `yubico:piv-commands` (the block is built off the card); `RFC 8017` §9.2 |
| certificate and request | `RFC 5280` §4.1, `RFC 2986` §4.1 and §4.2, `RFC 3279` §2.3.1, `RFC 4055` §5, `RFC 5480` §2.1, `RFC 5758` §3.2, `RFC 4514` §2.1 and §3, `nist:sp800-85a-4§8.1` (`ECDSA` signature form), `RFC 7468` §7, §13. Errata of `RFC 2986` were not checked |
| private key files | `RFC 5958` §2, `RFC 5915` §3, `RFC 8017` §A.1.2 |
| known answers in the tests | `nist:sp800-38a§F.1.1`, `§F.1.3`, `§F.1.5`; `nist:sp800-67r1` Appendix B.1 (withdrawn; the published Triple-DES example) |

**Inferred, stated by no page read.** A key that does not take one of these forms should refuse it, but none was tried.

- `SET MANAGEMENT KEY` for `AES`: `00 FF FF <FF or FE> <Lc> <alg> 9B <len> <key>`, the `Triple-DES` form with the
  other algorithm byte and length. The library still does not build it; the command line does, in its own commit.
- A 16 byte challenge for an `AES` key on a `YubiKey` (the standard's width; the Yubico page shows 8 bytes only).
- Yubico's policy entries `AA` and `AB` inside `GENERATE`'s `AC` template.
- Import: each `RSA` value half the modulus long, the `EC` scalar the width of the curve's order, both filled with zeros
  in front; an exponent of 65537; two and three byte lengths; command chaining; the `RSA 4096` identifier `16`, which
  `sp800-78-5` does not list and `yubico:piv-metadata` does.
- Deleting a certificate as `PUT DATA` with an empty `53`, from "completely replaces" (`§3.3.1`).

**Left out.** `objects generate` (the `CHUID`'s `FASC-N` is defined outside the served documents, and no page fixes the
`CCC`'s contents); `--protect` (no page gives how a protected key is kept); compressed certificates; `Ed25519` and
`X25519`; mutual authentication; encrypted key files; verifying an exported key or a signature; updating the `CHUID`
after a certificate changes; certificate extensions.

## FIDO writes, the Bio reset and named OATH codes

Read 2026-12-29 for `crates/ybkit/src/bin/ybkit`. No `ykman` or other implementation source.

| Source | Sections | Used for |
|---|---|---|
| `fido:ctap-2.3` (`3bdbce1ba4ec`) | §6.4 | the options `authnrCfg`, `setMinPINLength`, `ep`, `alwaysUv`, `bioEnroll`, `pinUvAuthToken`; members `0x02`, `0x0C`, `0x0D`, `0x10`, `0x1F` |
| the same | §6.5.2.1, §6.5.5.7, §6.5.5.7.1, §6.5.5.7.2 | `getPinToken` for `verify-pin`, the permissions `cm`, `be`, `acfg`, how long a token lasts |
| the same | §6.7, §6.7.1 to §6.7.8 | `authenticatorBioEnrollment` `0x09`: subcommands, parameters, the `pinUvAuthParam` message, sample feedback |
| the same | §6.8.5 | `deleteCredential` |
| the same | §6.11, §6.11.1, §6.11.2, §6.11.4 | `authenticatorConfig` `0x0D`: subcommands, `32×0xff ‖ 0x0d ‖ subCommand ‖ subCommandParams`, the minimum length rules |
| the same | §6.12, §6.13, §7.1, §7.2.3, §7.2.4, §8.2 | the prototypes, enterprise attestation after a reset, `alwaysUv` and `U2F`, status codes |
| `yubico:bio-mpe` (`283e1bb1f7e2`) | §DeviceReset APDUs, §OpenSC example | `SELECT` of the management application, then `00 1F 00 00` |
| the same | §Shared PIN, no PUK, §Resetting a YubiKey Bio MPE | the edition has both `PIV` and `FIDO`; only it takes the device-wide reset |
| `yubico:config-reference` (`e4775437c704`) | §Form Factor, §List of Capabilities, §Reading Information | `0x06` and `0x07` are Bio; the `PIV` and `CTAP2` bits; tags `0x04` and `0x01` |
| `yubico:get-device-info` (`ee11cfd6f7ea`) | §Command APDU info, §Examples | the read before the reset, the same as `info --reader` |
| `yubico:ykoath`, `oath-commands` | §CALCULATE INSTRUCTION, §Calculate | `CALCULATE` for one named account |

Choices and inferences:

- **`HOTP` challenge.** Neither page says what `CALCULATE` carries for a `HOTP` account. The challenge entry is sent
  empty (`74 00`). A touch account is sent the time step; `CALCULATE ALL` does not say which kind it is.
- **Prototype commands.** `0x40` and `0x41` point to documents that are not served, so bio enrollment is not sent as
  `0x40` and nothing is deleted through `0x41`.
- **`authenticatorConfig` without a `PIN`** is allowed by §6.11 on a key with no user verification; `ybkit` asks for a
  `PIN` to be set.
- **A deletion is confirmed after the `PIN`**, so that whose credential or which fingerprint can be shown. §6.5.2.1
  lets a key expire an idle token after 30 seconds, and a slow answer may then be refused.
- **Bio reset.** The page says what the command does on the Bio Multi-protocol Edition only, so the device information
  is read first. No page gives a field that names the edition. `config-reference` gives `0x06` and `0x07` as Bio, under
  both the standard and the Security Key column, and `bio-mpe` says the edition has `PIV` and `FIDO`. That a Bio key
  whose supported `USB` applications include `PIV` and `CTAP2` is that edition is an inference, the strictest the two
  allow. Supported is read, not enabled. Anything else, or no answer, sends no reset. The two capability bytes are read
  high byte first, as elsewhere; were that wrong the key would be refused.
- **Bio reset, the read.** It goes through the `OTP` applet, as `info --reader` does. No served page says that a Bio
  Multi-protocol key has that applet or answers the read there; if it does not, the command refuses it. The `CCID`
  management read (`0x1d`) is documented without `P1` and `P2` and is not used.
- **Nothing here was run against a key,** and no fingerprint key has been tried. Every test uses a fake card or `HID`
  device; the `pinUvAuthParam`s they expect were computed with Python's `hmac`.

## NFC applications, the U2F PIN and static passwords

Read 2026-12-29, through `primarysource` at its `origin/main` (`d6ac902`). Nothing was run against a key.

| Source | Used for |
|---|---|
| `yubico:set-device-info` (`0b971806ef12`), `u2f-commands` (`9bb727c5df9a`), `config-reference` (`e4775437c704`) | the `NFC` write tag |
| `yubico:u2f-set-pin` (`646517c73700`), `u2f-fips-mode` (`ab8b709d33a3`) | `00 44 00 00`, the data, the status words, three tries, what a reset ends |
| `fido:u2f-hid-protocol-1.2` (`9c025adb96f6`) §2, §4.1.1; `fido:u2f-raw-message-formats-1.2` (`6ae291e173c1`) §3, §6.2 | extended length over `HID`; vendor instructions `40` to `bf` |
| `fido:ctap-2.3` (`3bdbce1ba4ec`) §11.2.9.1.1, §11.2.9.1.3 | `CTAPHID_MSG` `03`; `CAPABILITY_NMSG` `08` |
| `yubico:otp-static-password` (`a47bf4469c62`), `otp-scan-code-map` (`7725fac1fcdd`), `otp-configure-slot`, `ykdef` | `static`, not built |

Inferred:

- **`NFC` is written under `0x0e`.** `config-reference§Writing Information` says `0x0c`, and gives `0x0c` to reboot in
  the same section, so one of its two is wrong. `set-device-info`, a page for a write, lays out `0e 02`, and the table
  it refers to names `0E` enabled `NFC`. The value is two bytes of the same bits as `USB`. The key is read again after
  the write, so a key that does not take the tag is reported, not called done. Applications are reached over `USB`
  afterwards whatever `NFC` holds.
- **The `U2F` set-`PIN` command goes as the data of `CTAPHID_MSG`, in extended length.** `u2f-commands` shows a wrapper
  `00 03 00 00 len inner`. It is read as the `SDK`'s way of naming the `HID` command `03`, as `set-device-info`'s
  `00 C3` names the command `C3` of `config-reference`; `len` is then not on the wire, so the wrong length of the
  page's echo example changes nothing. The inner command's encoding follows `FIDO`, which requires extended length for
  every raw message over `HID`, not the short form of Yubico's inner-command examples. `Le` is left out, since no
  response data is expected. A key that reads it otherwise would refuse the message; it has not been tried.
- **Two command lines, not a question to the key.** Whether a `PIN` is set is answered by `u2f-commands`' "Verify FIPS
  mode", whose `APDU` page is not served. So the current `PIN` is asked for unless `--no-current-pin` is given.

Choices: a `U2F` `PIN` is printable `ASCII` here (the page allows any bytes); 6 to 32 characters; `SET-U2F-PIN` or
`CHANGE-U2F-PIN` is asked first; the message is sent once. No check of the model is made: the page says other keys
answer `6D00`.

**`otp static` was not built then** (it is built below). `otp-static-password` says a password is stored as `HID` usage `ID`s, at most 38 of them,
and `otp-scan-code-map` gives the codes of the `US` characters it lists (`0x80` for shift). Neither it, `ykdef` nor
`otp-configure-slot` says which of `fixed`, `uid` and `key` hold them, what `fixedSize` is then, or which ticket and
configuration flags make the key type those bytes as they are and not as `ModHex` of a ticket. That 16, 6 and 16 add up
to 38 is suggestive only. A wrong guess overwrites the slot and types something other than the password.

## Static passwords, mode switching and the Security Domain

Read 2026-12-29, the Yubico pages from the newly served `yubico` collection. Nothing was run against a key.

| Source | Used for |
|---|---|
| `yubico:ykpersonalize-manual` (`cc66bb26a57b`) | scan-code mode (`short-ticket` without `static-ticket`, `fixed`, `uid`, `key`), its `Hello World!` example, `-m` modes, the eject time in seconds |
| `yubico:ykdef` (`c0ca58a5c187`) | `config_st`, `SHIFT_FLAG`, `SLOT_DEVICE_CONFIG`, `device_config_st`, `MODE_*`, the eject flag "mode 1 only", the eject time in tens of seconds, `DEFAULT_CHAL_TIMEOUT` |
| `yubico:otp-scan-code-map` (`7725fac1fcdd`), `otp-static-password` | `ModHex` codes; 38 characters |
| `usb:hid-usage-tables-17` §10 (`65e85bd8cb14`) | the `US` usage `ID`s |
| `usb:device-class-definition-hid-111` §8.3 (`206272dacaf0`) | an array code of `00` while no key of the array is down |
| `yubico:u2f-set-legacy-config` (`d9cefac85288`), `yubikit-management` | the four bytes; `CTAP_YUBIKEY_DEVICE_CONFIG = 64`, `SLOT_DEVICE_CONFIG = 17` |
| `yubico:scp-specifics` (`cf578b7fd1ee`) | the Security Domain `AID`, `GET DATA` `INS` `CA` and `9F7F`, `CPLC`, version `FF` |
| `yubico:yubikit-securitydomain` (`b2715cf82b19`), `yubikit-scp` (`92c81bca23d7`) | tags `E0`, `66`, `FF33`, `FF34`; key types and identifiers |
| `globalplatform:gp-card-2.3.1` §11.3.2, §11.3.3.1.1 | `GET DATA` with the tag in `P1` `P2` and `Le` `00`; the key information template |

`otp static`, inferred:

- **The number of fixed bytes** is the password's length up to 16 and 16 beyond. No page gives it for this mode.
- **Unused bytes are zero and are taken to type nothing** (HID §8.3; the usage tables' entry for `00` did not survive
  text extraction). Either way of reading the fixed size then gives the same output.
- **`append-cr` is taken to apply in scan-code mode,** and Enter is sent unless `--no-enter`.

`config mode`, inferred:

- **Over `CCID`** `00 01 11 00 04` and the record, to the `OTP` application: put together from `otp-commands`, `ykdef`
  and the `APDU` of the sibling slot `12`.
- **Over `FIDO` `HID`** the command `C0` (vendor `40`) with the record as its whole payload. `u2f-set-legacy-config`
  writes it as `00 40 00 00`, read like `set-device-info`'s `00 C3` above.
- **The `OTP` application's `CCID` status gives the firmware**; over `HID` the device information must report 3 or 4,
  so a key that does not answer that read is refused.

Choices: a mode must keep the route used (`U2F` for `--device`; `OTP` and `CCID` for `--reader`). `ccid` alone is
left out because nothing read says the `OTP` application still answers over the smart card with the `OTP` interface
off, and `ykpersonalize-manual` names another tool for that state. The eject flag belongs to that mode by `ykdef`, so it
is not offered; the eject time is sent as zero since the two units differ. The timeout is sent as 15 unless given.
The write is not verified.

`sd info`: each object is asked for in turn and a refused one is reported by its status word. A key information
answer that is not the basic structure of §11.3.3.1.1 is shown as hexadecimal; the other objects always are. `61xx` is
followed with `GET RESPONSE` as `info` does. The certificate store (`BF21`) is not read: no page gives the data that
names the key. **Not built:** any Security Domain write or reset, whose encodings are in no page read.

## YubiHSM Auth from the command line

Read 2027-01-01 for `crates/ybkit/src/hsmauth.rs` and `crates/ybkit/src/bin/ybkit/hsmauth.rs`: the `yubico` pages
`hsmauth-commands`, `hsmauth-add-credential`, `hsmauth-delete-credential`, `hsmauth-list-credentials`,
`hsmauth-change-mgmt-key`, `hsmauth-mgmt-key-retries`, `hsmauth-version`, `hsmauth-reset` and `hsmauth-session-keys`.

**One value from source, an owner-approved exception to the clean-room rule.** No documentation page read gives the
applet identifier. On 2027-01-01 the owner approved reading exactly that one value from Yubico's rendered source view,
<https://developers.yubico.com/yubikey-manager/API_Documentation/_modules/yubikit/core/smartcard.html>, class `AID`:
`HSMAUTH = bytes.fromhex("a000000527210701")`. The value was handed to the agent that built this; it did not open the
page, and no other source code was read.

Where the pages disagree with themselves, the tag tables are followed:

- `hsmauth-change-mgmt-key` gives `Lc` as `20`, but its table is two `7B` entries of 16 bytes, which is 36 (`24`).
  `Lc` is the length of what the table describes.
- The example of `hsmauth-add-credential` ends its byte array `74 01 00`; its table and its notated lines give the
  touch flag tag `7A`, which is sent. The same example's `Lc` (`4c`) is not the length of its data, and its `MAC` key
  is 12 bytes under a length of 16.
- The same page's add example sends the label `abc` with no zero byte; the list example returns `abc` followed by one.
  None is sent, and one is dropped from a listed label.
- `hsmauth-change-mgmt-key` lists `6983`, "a credential with that label already exists", among its failures. It is
  explained only after adding.

Choices and inferences:

- `SELECT` is `00 A4 04 00 08` and the identifier, the form of the other applets.
- `version`, the retry count and the list are sent with no `Le`, as the tables say.
- A list answered with `61xx` is continued with `GET RESPONSE` (`00 C0 00 00`). No page says how a long list is split.
- The only key type in the pages is `26`, `AES-128`; another is listed by its byte.
- A credential password is "byte array" of 16 bytes. It is typed as hexadecimal; no page says how text becomes it.

Looked for and not served (searches of the `yubico` collection): how a password is turned into `ENC` and `MAC` keys,
any asymmetric credential, changing a credential password. None is built. Nothing was run against a key.

## Reading log

| Date | What | Result |
|---|---|---|
| 2026-12-20 | Scaffold only | nothing read |
| 2026-12-20 | Rung 0: `primarysource_collections`; searches for YubiKey/Yubico in card, usb, nist, fido; info for RFC 4226, RFC 6238, SP 800-73pt2-5, USB CCID 1.1; read RFC 4226 §5.3, RFC 6238 §5, SP 800-73pt2-5 §3 (head) | no Yubico source served; generic anchors located |
| 2026-12-21 | Three subagents: Yubico pages located (HTML digests); RFC 4226 Appendix D, RFC 6238 Appendix B, errata, SP 800-73pt2-5 §3 | candidates for D2 recorded; still nothing Yubico served |
| 2026-12-23 | `primarysource yubico sync` (eleven pages, all fetched); read the sections listed above | Yubico sources served; rungs 1 to 5 can be anchored; one tag conflict open |
| 2026-12-24 | `piv-attestation`, `piv-commands` (parts above), `gnupg:openpgp-card` §4.4.1, §4.4.2, §4.4.3.8, §5; searches of the `yubico` pages for management parameters and `PIV` length forms; `nist:sp800-166§9.1` again | attestation extension values and attestation key data built; management, `GET VERSION` and length forms unchanged |
| 2026-12-25 | `piv-auth-mgmt`, `piv-metadata`, `piv-version`, `piv-attest`, `u2f-commands` whole; `piv-commands` (parts above), `X.690` §8.3 | authentication framing, metadata values, `GET VERSION`, serial extension built; `AES` set-key and `NFC` write tag open |
| 2026-12-25 | open gaps: `SP 800-73` part 2 §3.2.4 and A.1 to A.4.1, `FIPS 197` §1, `RFC 5280` §4.1 and §4.2, `X.690` and `X.680` parts above | attestation extensions located, `AES` challenge width, `OTP` frame layout; `NFC` write tag, `CCID` `P1`/`P2`, `AES` set-key and `HID` reports open |
| 2026-12-23 | Rung 1: `ykoath`, `piv-extensions` and `ykdef` whole; `config-reference` Concepts | identifier tables built; NFC tag conflict still open |
| 2026-12-27 | the fourteen pages of "Pages read whole on 2026-12-27" | read whole; `OATH` example bytes agree with the code; `HID` reports, `NFC` write tag, `AES` challenge and set-key, retry safety of reads open |
| 2026-12-27 | `u2f-commands`, Table 1 of "Get device info" | tag `0x0f` named (inferred for the `FIDO` read); `0x10`, `0x20`, `0x21` not listed there |
| 2026-12-29 | the sections of "PIN changes and resets from the command line" | `PIN` and reset subcommands built over fake devices |
| 2026-12-29 | the sections of "Read-only commands"; the `ykman` documentation pages for `docs/ykman-parity.md` | read-only subcommands built over fake devices |
| 2026-12-29 | the sections of "Cryptography for the command line" | `OATH` password, `FIDO` `PIN` and credential list, `OpenPGP` `KDF` built over fake devices |
| 2026-12-29 | the sections of "OpenPGP writes, certificates and attestation from the command line" | reset code, signature policy, touch, attestation and certificate subcommands built over fake devices; OpenPGP `set-retries` not served |
| 2026-12-29 | the sections of "PIV management from the command line" | `PIV` management, key, certificate and object subcommands built over fake devices |
| 2026-12-29 | the sections of "FIDO writes, the Bio reset and named OATH codes" | `FIDO` settings, credential deletion, fingerprints, `config reset` and named `OATH` codes built over fake devices |
| 2026-12-29 | `u2f-set-pin`, `u2f-fips-mode`, `otp-static-password`, `otp-scan-code-map` and the `FIDO` sections of "NFC applications, the U2F PIN and static passwords" | `config nfc` and the `U2F` `PIN` built, both with inferences; `static` left out |
| 2027-01-01 | the sections of "YubiHSM Auth from the command line"; one value from Yubico's source view, owner-approved | `hsmauth` subcommands built over fake devices; derived and asymmetric credentials left out |

## Checks on what is stored and typed

Read 2026-12-29.

| Source | Sections | Used for |
|---|---|---|
| `rfc` `RFC5280` | §4.1 (one held erratum, not applied) | the shape a file must have to be stored as a certificate |
| `rfc` `RFC5480` | §2.2 | a point starts `04`, or `02` and `03` when compressed; a compressed one is refused on import |
| `yubico:piv-commands` | Table 1, Table 2 | the metadata of `9B` holds the touch policy |
| `yubico:piv-extensions` | §GET METADATA, §TOUCH POLICY | its tag and values |

Choices and inferences:

- **A certificate object** is taken as `70` with a certificate, then at most `71 00` and an empty `FE`, and `7F21` in
  the secure messaging signer's. A compressed certificate cannot be looked into and is refused.
- **A signature** the card returns is verified against the public key before a certificate is stored or a request is
  printed: below firmware 5.3 that key is only the one of the file given.
- **Which characters of a name are unprintable** is a list in `names.rs`: controls, spaces other than `20`, and
  format, bidirectional and filler characters.

## OpenPGP key generation, key details and public key export

Read 2026-12-29 for `crates/ybkit/src/bin/ybkit/openpgp/manage/keys.rs` and `openpgp info`. No `ykman` or other
implementation source. `gpgkit` at `c753f64` is the project's own library: its parsers, `PUT DATA` commands, `PSO`
framing, fingerprints and signature packets are used, and its `tests/data/card_exports.txt` is copied to
`openpgp_card_exports.txt`.

| Source | Sections | Used for |
|---|---|---|
| `gnupg:openpgp-card` (`2d2652a2bd69`) | §7.2.14 | `GENERATE` and reading a public key (`47`, `P1` `80`/`81`, `B6`, `B8`, `A4`); the card sets no fingerprint; the signature counter resets |
| the same | §4.4.1, §4.4.3.3 to §4.4.3.5 | `65`, `5E`, `5F50`, `7A`; the name's `ISO 8859-1` and `<` fillers, languages, sex |
| the same | §4.4.3.7, §4.4.3.9 to §4.4.3.11 | the bit that lets `C1` to `C3` be written; a key that no longer matches its attributes may be deleted; an `FA` entry is copied unchanged |
| the same | §5, §7.2.2, §7.2.10 | `PW3` for generation; `PW1` `81` before `PSO: CDS`, good for one signature unless `C4` says otherwise |
| `yubico:openpgp-enhancements` (`d700f8246781`) | Elliptic Curves | the curves offered; `ed25519` is algorithm `22`, `cv25519` decrypts only |
| `RFC 9580` | §5.5.4, §9.1, §9.2 | the version 4 fingerprint, `EdDSALegacy` `22`, the curve identifiers |
| `RFC 9580` | §11.5.1 | the recommended `ECDH` hash and cipher of each curve |
| `RFC 8017` | §5.2.2, §9.2 | checking the card's RSA signature |

Choices and inferences:

- **A card does not keep the `ECDH` parameters.** A new key gets the recommended ones. For an existing key the export
  tries those first, then SHA2-256, 384 and 512 with AES-128, 192 and 256, and takes the one whose fingerprint is the
  card's. No match stops the export.
- **The export is refused** unless every key it includes has a fingerprint and time on the card that fit its public
  key. The primary key states certify and sign; `dec` states both encryption flags; `aut` states authentication.
- **A signature's time** is the host's clock, or the key's generation time if that is later.
- **`secp256k1` is not offered:** `gpgkit` has no curve for it and no identifier for it was read.
- **Yubico's firmware version is not shown** for this applet: no page read gives the command.
- **Nothing here was run against a key,** and no export from a real card has been given to `gpg`. The RSA, `P-256`,
  `P-384` and `Ed25519` export bytes are those `gpgkit` records that `GnuPG` 2.4.9 accepted from stand-in keys.
| 2026-12-29 | the sections of "Static passwords, mode switching and the Security Domain" | `otp static`, `config mode` and `sd info` built over fake devices, with inferences |

## Device information with the OTP application turned off (2027-01-01)

A key with OTP disabled over `USB` answers `SELECT OTP` with `6A82`, so `info --reader` failed on it. On that answer
alone it now selects the management application (`yubico:bio-mpe§OpenSC example`) and sends `INS 1D`
(`yubico:config-reference§Reading Information`).

- **`P1` and `P2` are `00 00` by inference.** No served page gives them. The owner chose this on 2027-01-01.
- **Checked on one key,** a FIPS Nano with firmware 5.4.3: the answer gave the same fields and values as the `CTAP` read
  of the same key. Nothing else was sent, and no `PIN`.
- `config reset` still reads through the OTP application only, so what it refuses has not changed.
