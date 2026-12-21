# Plan: a `yubico` collection in primarysource

Written 2026-12-21 for ROADMAP decision D2 and row 1. **Nothing here is built and nothing has been imported.** The work
lands in `D:\code\primarysource`, under that repository's `AGENTS.md`, not in this one.

## What to import

The pages in `docs/sources.md`, "Located on Yubico's site". First cut, one document each:

| doc id | Source | Why |
|---|---|---|
| `ykoath` | developers.yubico.com `OATH/YKOATH_Protocol.html` | rung 3 |
| `piv-extensions`, `piv-attestation` | developers.yubico.com `PIV/Introduction/` | rung 5 |
| `config-reference` | developers.yubico.com `yubikey-manager/Config_Reference.html` | rung 2 |
| `otp-commands`, `otp-read-status`, `otp-configure-slot` | docs.yubico.com `yesdk/users-manual/application-otp/` | rung 4 |
| `oath-commands`, `piv-commands`, `set-device-info` | docs.yubico.com `yesdk/users-manual/` | cross-check: they list commands the primary pages' headings lack |
| `ykdef` | `yubikey-personalization` `ykcore/ykdef.h`, pinned to one commit | rung 4, HID-level structures; BSD-2-Clause, archived repository |

The catalogue is a fixed list, not a crawl. Each entry records title, URL, kind (specification, reference guide, SDK
manual, source), the date fetched and the sha256, since the pages carry no version.

## Shape

Follow the `uefi` collection, which also reads a publisher's HTML:

1. `primarysource/yubico/`: `catalogue.py`, `sync.py`, `library.py`, `cli.py`, `server.py`, `__init__.py`; one line in
   `BUILTIN` in `registry.py`; `docs/yubico.md`.
2. `sync` fetches only the listed URLs, one request per second, and keeps the bytes under
   `$PRIMARYSOURCE_HOME/yubico/` with a manifest. `index` rebuilds from disk with no network.
3. Reuse `readers/html.py`, `fetch.py` and `index.py`. `ykdef.h` is served as one fenced code block per structure.
4. Tools `yubico_search`, `yubico_read`, `yubico_cite`, `yubico_outline`, `yubico_docs`, `yubico_info`. Every result
   from an SDK manual or source file says its kind, so it is not mistaken for a specification.
5. Tests use invented HTML only and pass with no corpus. No Yubico text enters the tree.

## Terms

- `www.yubico.com/robots.txt` disallows `/documentation/`, search and tag paths. `developers.yubico.com` and
  `docs.yubico.com` answered 404 for `robots.txt` on 2026-12-21, so neither states a rule. `sync` reads it again.
- No grant to redistribute the pages was found. The corpus stays on the owner's disk, and `catalog.json` records that
  note and the date it was read. The owner reads the terms before the first `sync`.

## Done means

- `primarysource yubico sync` then `search` and `read` work on the owner's machine; the MCP server, restarted, lists the
  collection in `primarysource_collections`.
- Tables and APDU blocks of each page are compared by eye with the page in a browser, and any that extract scrambled are
  listed in `docs/yubico.md`.
- `primarysource`'s four commands pass.
- Then in this repository: `docs/sources.md` records what was read, and `ROADMAP.md` rows 1 and 2 get real anchors.

## Order

`ykoath` and `config-reference` first: they unblock rungs 3 and 2. The rest follows in any order.

## Owner decisions

- Approve this list and the fetch. The default is that nothing is fetched.
- A served collection (this plan) or files pinned by hash inside `yubikit`'s own machine. This plan recommends the
  collection: it gives citations, and keeps the text out of both repositories.
