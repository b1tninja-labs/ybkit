# Sources

The sources for `yubikeykit`. Rule: a row of `ROADMAP.md` names an obligation only where the source below was **read**;
otherwise it is `[open]` and names the source to read. "Located" means a search found it and nothing more was read.

## Blocker: no Yubico document is served

`primarysource_collections` was **not** re-listed when this file was written (2026-12-20); the collections known from
other projects' notes include `fido`, `usb`, `card` (PC/SC, PKCS #11, GlobalPlatform), `nist` and `rfc`, and none is a
Yubico collection. So nothing about a YubiKey's own interfaces has been read. Until a source is imported or pinned
(ROADMAP row 1, decision D2) there is no behaviour to build.

## What must be imported

- Yubico's developer documentation for the management interface, the OTP interface, the OATH applet and the PIV
  extensions (located only by name; unread).
- Through collections that already exist: RFC 4226 and RFC 6238 (`rfc`), NIST SP 800-73 (`nist`), the USB and CCID
  class documents (`usb`), the PC/SC parts (`card`). These were not read for this project yet.

## Reading log

| Date | What | Result |
|---|---|---|
| 2026-12-20 | Scaffold only | nothing read |
