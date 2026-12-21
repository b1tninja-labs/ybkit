# Sources

The sources for `ykit`. Rule: a row of `ROADMAP.md` names an obligation only where the source below was **read**;
otherwise it is `[open]` and names the source to read. "Located" means a search found it and nothing more was read.

## Blocker: no Yubico document is served

`primarysource_collections` was listed on 2026-12-20 (rung 0). It serves 38 collections: bluetooth, c2sp, can, card,
chm, cimschema, dotnet, draft, dwarf, ecma, elf, fido, gm, iana, iec, ieee802, info, iso, itu, itur, man, msdocs, msos,
nist, oid, openspecs, plan9, posix, rfc, sae, sysvabi, tcg, tianocore, truststore, uefi, usb, virtio, w3c. **None is a
Yubico collection.** Searches for "YubiKey" / "Yubico" found nothing in `card` and `usb`; in `nist` only incidental
mentions in SP 1800-13 and SP 1800-17 (deployment prose, no interface); in `fido` only a YubiKey 5 name string inside a
Convenience Metadata Service example. None of these describes a YubiKey interface. Nothing was downloaded.

So the Yubico management interface, OTP interface, OATH applet and PIV extensions are **unread and not served**.
Until a source is imported or pinned (ROADMAP row 1, decision D2) there is no layout, tag, applet identifier, command
code or status word that may be written.

## What must be imported

- Yubico's developer documentation for the management interface, the OTP interface, the OATH applet and the PIV
  extensions (located only by name; unread). Importing means a human fetching the pages or PDFs into a new
  `primarysource` collection (or pinning them locally with a hash); nothing was fetched here.

## Located on Yubico's site (not served, not imported)

Found 2026-12-21 by search subagents reading HTML through a fetch tool that returns a digest, not the raw page. Nothing
was saved. This is **located**, not read: titles and headings are unverified, and no `ROADMAP.md` anchor may cite them
until the page itself is read. No page seen carries a version or date except where said.

| Interface | Page | Kind (our classification) |
|---|---|---|
| OATH | <https://developers.yubico.com/OATH/YKOATH_Protocol.html> "YKOATH Protocol Specification" | device-level specification |
| OATH | <https://docs.yubico.com/yesdk/users-manual/application-oath/oath-commands.html> | SDK V1 manual with APDUs; lists a rename command the specification's headings lack |
| PIV | <https://developers.yubico.com/PIV/Introduction/Yubico_extensions.html> "Yubico extensions" | device-level description |
| PIV | <https://developers.yubico.com/PIV/Introduction/PIV_attestation.html> | feature description |
| PIV | <https://docs.yubico.com/yesdk/users-manual/application-piv/commands.html> | SDK V1 manual; lists biometric commands the "Yubico extensions" headings lack |
| Management | <https://developers.yubico.com/yubikey-manager/Config_Reference.html> "YubiKey 5 Series Configuration Reference Guide" | closest to a protocol document; calls itself a reference guide |
| Management | <https://docs.yubico.com/yesdk/users-manual/application-u2f/apdu/set-device-info.html> | SDK manual, APDU level |
| OTP | <https://docs.yubico.com/yesdk/users-manual/application-otp/otp-commands.html> (and `commands-read-status.html`, `commands-configure-slot.html` beside it) | SDK V1 manual, APDU level; how to build a valid configuration is left to a "TBD" page |
| OTP | <https://github.com/Yubico/yubikey-personalization/blob/master/ykcore/ykdef.h> | source code, BSD-2-Clause repository, archived 2025-02-20 |

Not found (not proof of absence): a versioned specification for the management or OTP interface, and prose
documentation of the OTP HID feature-report protocol.

Terms: the Technical Manual says all rights reserved; the website terms (2020-05-13) showed no grant to copy or
redistribute site text. Treat the pages as not redistributable when deciding D2 (our inference). SDK repository
licences (Apache-2.0, BSD) were not checked to cover the manual pages.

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
