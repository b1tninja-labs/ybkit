# ykit roadmap: the obligation matrix and the open decisions

Written 2026-12-20. `ykit` is a Rust workspace; `PLAN.md` holds the design and the ladder, `docs/sources.md` the
sources and what was read. Rows are `Status | Obligation | Anchor | Test`, the grammar `projecthub sync` reads for Rust
projects. Every row is `[open]` today: no Yubico document is served by `primarysource`, and nothing here was read, so an
anchor reading "unread" means the source must be imported and read before the row can say what the obligation is.

Status:

- `[ok]` the named test exists and passed on the date given.
- `[open]` not built; the test cell names the stub, or says `none` for a row whose work is not code.

## Row identity

`projecthub` derives a row's id from the first 80 normalised characters of its Obligation cell. That id ties a row to
its GitHub issue, so do not reword the start of a row that has an issue; edit after the first 80 characters.

## Obligations

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | Source import: Yubico's published developer documentation for the management, OTP, OATH and PIV interfaces is imported into a served collection or pinned locally, and the choice is recorded (rung 0) | `docs/sources.md`, "What must be imported"; owner or a `primarysource` session. Checked 2026-12-20: still no Yubico collection served | none: review of `primarysource_collections` |
| [open] | Spine: read each interface's document and write its title, version and what was read into `docs/sources.md`, then replace the "unread" anchors in this table with sections (rung 0) | Yubico developer documentation (unread, not served); generic anchors recorded in `docs/sources.md` 2026-12-20 | none: review |
| [open] | Constants: interface, applet and tag identifiers and the status-word table, carried as typed values with names and checked against the documents (rung 1) | Yubico developer documentation (unread) | none: not started |
| [open] | Management interface: framing of the device-information read and the configuration write, kept apart so a read can never send a write (rung 2) | Yubico developer documentation (unread) | none: not started |
| [open] | OATH: applet selection, list, calculate and put framing over APDU shapes, with the RFC 4226 and RFC 6238 vectors as tests, found through `primarysource` `rfc_*` tools (rung 3) | RFC 4226 §5.3 and Appendix D, RFC 6238 Appendix B with verified erratum 2866 (read), via `primarysource`; Yubico OATH documentation (unread, not served) | none: not started |
| [open] | OTP interface: slot configuration and status report layout (rung 4) | Yubico developer documentation (unread) | none: not started |
| [open] | PIV additions: the vendor commands layered on `cardkit`'s `piv-model`, in a way that does not duplicate it (rung 5) | NIST SP 800-73-5 Part 2 §3 (`sp800-73pt2-5`, read; tables extract scrambled); Yubico PIV documentation (unread, not served) | none: not started |
| [open] | An in-memory emulated device for rungs 2 to 5 that reports itself as emulated in its device information (rung 6) | `PLAN.md`, "What it must not do" | none: not started |
| [open] | Safety rule as a test: enumeration and every read-only call send only commands the documents mark as not consuming a retry (rung 2 onward) | `PLAN.md`, "What it must not do" | none: not started |

## Open decisions (owner)

| # | Decision | Default until answered |
|---|---|---|
| D1 | Name: the owner chose `ykit` (renamed from `yubikeykit`, then `yubikit`); `ykit` was free on crates.io on 2026-12-20, while `yubikit` is taken there by Yubico, whose own libraries use that name; publish at all? | `publish = false` stays |
| D2 | Which Yubico documents are the primary source, and are they imported into `primarysource` or pinned locally (candidates: `docs/sources.md`, "Located on Yubico's site") | nothing built until answered |
| D3 | Path dependency on `cardkit` for the APDU layer, or a copy of the few shapes | no dependency |
| D4 | Is a real device ever opened by a test, and on which host | no: emulated device only |
