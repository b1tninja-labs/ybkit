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
| `set-device-info` | sdk-manual | `0b971806ef12` | Full command APDU info |
| `otp-commands` | sdk-manual | `51d95dfb1ba4` | Status structure, Commands (a list of links) |
| `otp-configure-slot` | sdk-manual | `ffdfd1f571ff` | Data: Configuration structure |
| `ykdef` | source | `c0ca58a5c187` | the whole header |
| `oath-commands` | sdk-manual | `797e93ac4ef2` | fetched; outline only |
| `piv-commands` | sdk-manual | `2ec2d307d8df` | fetched; outline only |
| `piv-attestation` | reference | `eba19cc5e671` | fetched; outline only |
| `otp-read-status` | sdk-manual | `d1aea9a53d32` | fetched; outline only |

## What rung 1 took

Identifiers only, in `crates/ybkit/src/`: `oath.rs` from `ykoath`; `piv.rs` from `piv-extensions`; `management.rs`
from `config-reference` (its two interface slots agree with `ykdef`); `otp.rs` from `ykdef`. **Not taken, because
nothing read gives it:** the management and OTP applet identifiers, status words for PIV, management and OTP (the PIV
page lists none; standard PIV words stay with `cardkit`), OTP configuration flags (rung 4, their bytes are reused across
hardware versions), and product identifiers (`ykdef` stops at the YubiKey 4).

## Open questions from the reading

- **Management tags disagree.** `config-reference§Writing Information` gives `0x0c` as the tag for Enabled NFC
  Capabilities, and also as the tag for Reset. `config-reference§Reading Information` and
  `set-device-info§Full command APDU info` use `0x0e` for enabled NFC capabilities. Do not write either from this until
  a third source (Yubico's SDK source; `ykdef` predates these tags) settles it: it is a configuration write.
- **OTP configuration** cannot be built from the manual alone: `otp-configure-slot` defers how to make a valid one to a
  "TBD" page.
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
| 2026-12-23 | Rung 1: `ykoath`, `piv-extensions` and `ykdef` whole; `config-reference` Concepts | identifier tables built; NFC tag conflict still open |
