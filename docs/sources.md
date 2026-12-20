# Sources

The sources for `yubikeykit`. Rule: a row of `ROADMAP.md` names an obligation only where the source below was **read**;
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

## Read through served collections

| Source | Collection and id | Version, status | What was read |
|---|---|---|---|
| RFC 4226, HOTP | `rfc` `RFC4226` | Informational, 2005-12, current, 4 verified errata | `rfc_info`; §5.3 "Generating an HOTP Value" (HMAC-SHA-1, dynamic truncation, mod 10^Digit). Errata on §5.3 are reported or held, not applied: check `rfc_errata` before implementing |
| RFC 6238, TOTP | `rfc` `RFC6238` | Informational, 2011-05, current, 2 verified errata | `rfc_info` only; §5 security considerations opened, and it holds no vectors. The test-vector appendix is **not read** |
| NIST SP 800-73-5 Part 2, PIV card command interface | `nist` `sp800-73pt2-5` | final, 2024-07, sha256 `fd34a264…ff48f` | `nist_info`; §3 and its Table 2 (card commands, security conditions, chaining) only the first 20 lines, whose table extraction is garbled. Command codes **not** taken from it yet |
| USB-IF CCID Rev 1.1 | `usb` `usb-ccid-1-1` | final, 2005-04, sha256 `bdea660b…9013` | `usb_info` and search hits only (§3, §5.2 headings); no clause read. Neighbour `cardkit` owns CCID framing |
| PC/SC Parts 1-10, GlobalPlatform 2.3.1 | `card` | not examined beyond a "YubiKey" search | nothing read |

## Reading log

| Date | What | Result |
|---|---|---|
| 2026-12-20 | Scaffold only | nothing read |
| 2026-12-20 | Rung 0: `primarysource_collections`; searches for YubiKey/Yubico in card, usb, nist, fido; info for RFC 4226, RFC 6238, SP 800-73pt2-5, USB CCID 1.1; read RFC 4226 §5.3, RFC 6238 §5, SP 800-73pt2-5 §3 (head) | no Yubico source served; generic anchors located |
