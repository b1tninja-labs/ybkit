# Instructions for coding agents

`ybkit` is a Rust workspace (edition 2024, MSRV 1.85). Read `docs/layout.md` before adding modules.

## Commands

Run these from this directory; all of them must pass before a change is done.

    cargo fmt --check
    cargo clippy --all-targets --all-features -- -D warnings
    cargo clippy --all-targets -- -D warnings
    cargo test --all-features
    cargo test
    cargo doc --no-deps --all-features

The `ybkit` command is behind the `cli` feature, which is not a default. Without `--all-features` cargo skips the
command and its tests without saying so. The runs without it check the library alone, which has no dependencies.

## Invariants

- `unsafe` is forbidden by the lint table in `Cargo.toml`; do not relax it to make something compile.
- Never run `cargo fmt` or `cargo clippy --fix` outside this directory.
- Do not raise `rust-version` without updating `clippy.toml`, `docs/msrv.md` and CI together.
- Do not add a dependency without saying why in the commit message.
- Write scratch output outside the repository; `git add -A` will commit it.
- A test that cannot fail is not a test: break the code once, watch it fail, revert.
- Commit messages carry no AI attribution trailer.

## This project

`PLAN.md` is the design and the ladder, `ROADMAP.md` the obligation matrix and the open owner decisions, `docs/sources.md`
the sources and what was read. Scaffolded 2026-12-20 at the owner's request. Yubico's pages are in the `yubico`
collection of `primarysource`; rungs 1 to 6 are built, with gaps, and no I/O
(`ROADMAP.md`).

- Clean room: build from specifications served by `primarysource`. If one is not served, find where the standard is
  defined and add it there as a collection. Do not read implementation source code to fill a gap; downloading source
  is a last resort the owner approves.
- No layout, tag, applet identifier, command code or status word from memory. Read it, cite it in `docs/sources.md`.
- Never open a real device in a test or a tool without the owner naming it; never send a command that can consume a PIN
  or PUK retry, write a slot, change a management key or reset an applet. One exception, made at the owner's request on
  2026-12-29: the `ybkit` command may send a reset, PIN-changing or retry-consuming command, or one that writes a key,
  certificate, data object, credential, slot, management key or device setting, only from a subcommand written for that
  purpose, to a device or reader the user names on the command line, with an explicit confirmation for anything that
  erases or overwrites something or can lock the user out. Tests and agents still never open a real device, through that
  command or otherwise.
- No secret material (OATH secrets, keys, PINs) in the repository, a log, a test fixture or a commit message.
- An emulated device reports itself as emulated.
