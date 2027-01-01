# ybkit

YubiKey device protocols (management, OTP, OATH, PIV management, FIDO) as typed, I/O-free Rust crates, built from Yubico's published documentation

Status: protocols as typed values with gaps (`ROADMAP.md`), and a command that reads a device, changes and unblocks
PINs and passwords, lists `FIDO` credentials, resets applications, writes OTP slots and manages PIV keys and certificates.
`docs/ykman-parity.md` sets it beside Yubico's `ykman`.

## Install

    cargo install --path crates/ybkit --features cli

The command is the `cli` feature of the `ybkit` crate. It is not a default feature, so a program that depends on the
library gets no dependencies.

## Use

    cargo run -p ybkit --features cli -- info --device <path or Windows instance id>
    cargo run -p ybkit --features cli -- decode <hex of a device-information answer>

`info` reads the key's firmware, serial number and which applications are supported and enabled. It writes
no configuration, and opens only the device you name. On Windows the FIDO interface opens only from an
administrator terminal; find the instance id there with:

    Get-PnpDevice -PresentOnly -Class HIDClass | Where-Object InstanceId -like 'HID\VID_1050*'

On Linux the device is the key's `/dev/hidrawN`.

## Reading the applications

    ybkit info --reader <name>
    ybkit openpgp info --reader <name>
    ybkit piv info --reader <name>
    ybkit oath info --reader <name>
    ybkit oath accounts list --reader <name>
    ybkit oath accounts code [<query>] [--single] --reader <name>
    ybkit otp info --reader <name>
    ybkit fido info --device <path or Windows instance id>

None writes a setting. `oath accounts code` computes TOTP codes and skips HOTP accounts and accounts that need a
touch, unless the query is the account's whole name: an HOTP code **moves the key's counter on**, and a touch account
waits for a touch. A query otherwise matches a part of a name. `--single` wants exactly one account and prints only its
code. When the OATH application has a password, `list` and `code` ask for it. `fido info` shows the PIN tries left. These have been
tested against fake devices only.

## Passwords, the FIDO PIN and credentials

    ybkit oath access change [--clear] --reader <name>
    ybkit fido access change-pin --device <path or Windows instance id>
    ybkit fido credentials list  --device <path or Windows instance id>

`oath access change` sets or changes the OATH password, or removes it with `--clear`. A forgotten password cannot be
recovered without erasing the application. `fido access change-pin` sets the PIN when none is set (only a reset removes
it again) and changes it otherwise. `fido credentials list` shows the discoverable credentials and changes nothing.
Before `oath access change` sends anything it asks for a word (`SET-OATH-PASSWORD`, or `REMOVE-OATH-PASSWORD` with
`--clear`), and setting a first FIDO PIN asks for `SET-FIDO-PIN` before any PIN is asked for or sent. The FIDO
commands show the PIN tries left before asking, send the PIN once and never retry. A FIDO PIN must be printable ASCII
here.

## The U2F PIN of a YubiKey 4 FIPS

    ybkit fido access change-pin --u2f --device <path or instance id>
    ybkit fido access change-pin --u2f --no-current-pin --device <path or instance id>

The first changes the U2F PIN, the second sets the first one, which **puts U2F in FIPS mode and cannot be removed**.
**Three wrong current PINs in a row block the U2F application**, and the key does not say how many are left. Only a U2F
reset clears that: it loses every U2F registration, and the key **can never be put in FIPS mode again**. The PIN is 6 to
32 printable ASCII characters, asked for on standard input, and sent once. How the command is framed over USB is
inferred from the FIDO U2F specifications (`docs/sources.md`), and it has **never been tried on a key**.

## FIDO settings, credentials and fingerprints

    ybkit fido access verify-pin --device <path or instance id>
    ybkit fido access force-change --device <...>
    ybkit fido access set-min-length <length> [--rp-id <id>]... --device <...>
    ybkit fido config toggle-always-uv --device <...>
    ybkit fido config enable-ep-attestation --device <...>
    ybkit fido credentials delete <credential id> --device <...>
    ybkit fido fingerprints list|add <name>|delete <id>|rename <id> <name> --device <...>

All need a FIDO PIN, ask for it once and never retry. Those that change a setting or erase or overwrite something ask
for a word first. Some cannot be taken back: the minimum PIN length **only goes up**, enterprise attestation stays
enabled, and a deleted credential is gone; only `fido reset`, which erases every credential, undoes the first two.
The fingerprint commands have **never been tried on a fingerprint key**.

The cryptography comes from the `RustCrypto` crates and is in the `cli` feature alone; without it the library `ybkit` has no
dependencies.

## PINs and resets

    ybkit readers
    ybkit openpgp change-pin|change-admin-pin|unblock-pin|reset --reader <name>
    ybkit piv change-pin|change-puk|unblock-pin|reset --reader <name>
    ybkit oath reset --reader <name>
    ybkit fido reset --device <path or Windows instance id>
    ybkit config reset --reader <name>

`config reset` is the device-wide reset of the YubiKey Bio Multi-protocol Edition: it **erases FIDO and PIV together**,
after the word `ERASE-YUBIKEY`. Yubico describes it for that edition only, so `ybkit` first reads the device information
as `info --reader` does, and sends no reset unless the key reports a Bio form factor with PIV and FIDO2 supported over
USB, or if that cannot be read. There is no override. The read goes through the OTP application: a key that does not
answer it there cannot be reset by this command.

The reader or device is always named. PINs are read from standard input, one per line, and **are visible as you type
them**. A reset asks for a word first (`ERASE-OPENPGP`, `ERASE-PIV`, `ERASE-OATH`, `ERASE-FIDO`) and cannot be undone.
On an OpenPGP card set to derived (KDF) PINs, the derived value is computed and sent.
`ybkit` never retries a failed step and never blocks a PIN for you:

- `piv reset` works only when the PIN and the PUK are both blocked already.
- `openpgp reset` needs the admin PIN unless it is already blocked.
- `fido reset` must reach the key within 10 seconds of plugging it in, and needs a touch.

These have been tested against fake devices only, never against a key. Not built: OpenPGP PIN blocks and a PIV PUK
shorter than eight characters.

Building the command needs the PC/SC library: on Debian, `libpcsclite-dev`; Windows has it.

## OTP slots

    ybkit otp chalresp <1|2> --reader <name> [--generate] [--touch] [--full-challenge] [<code options>]
    ybkit otp hotp <1|2> --reader <name> [--digits <6|8>] [--no-enter] [<code options>]
    ybkit otp yubiotp <1|2> --reader <name> --public-id <modhex> [--generate-private-id] [--generate-key]
        [--no-enter] [<code options>]
    ybkit otp settings <1|2> --reader <name> [--no-enter] [--pacing-10ms] [--pacing-20ms]
        [--use-numeric-keypad] [--fast-trigger] [--invert-led] [--serial-usb-visible]
        [--serial-button-visible] [<code options>]
    ybkit otp delete <1|2> --reader <name> [--access-code]
    ybkit otp swap --reader <name>
    ybkit otp ndef <1|2> --reader <name> --prefix <https URI>
    ybkit otp calculate <1|2> --reader <name> --challenge <hex>

`chalresp`, `hotp` and `yubiotp` **overwrite the slot**, and what it held cannot be read back. Each asks for
`OVERWRITE-SLOT-1` (or `-2`) first. Secrets and access codes are typed as hexadecimal on standard input, **visible as you
type**. A generated secret is printed once, after the write.

The code options are `--access-code` (the slot has a code), with `--new-access-code` or `--delete-access-code`.
`--access-code` alone keeps the code, typed twice, since a slot that had none takes it as its code. A write that leaves
a code asks for `LOCK-SLOT-1`; **a lost code cannot be recovered**.

`delete` erases a slot (`DELETE-SLOT-1`), `swap` exchanges them (`SWAP-SLOTS`), `ndef` sets what an NFC tap sends
(`SET-NDEF`). `settings` (`UPDATE-SLOT-1`) keeps the secret, **turns off every setting not named**, and works only on a
slot that allows updates, which one written by `ybkit` does not. **Do not run it on a challenge-response slot** without
reading what it says: its pacing options are the bits that mean touch and short challenges there.

They go over PC/SC only, and Yubico's page says writing a slot over USB CCID is disabled after firmware 5, so a current
key on USB may refuse. Tested against fake devices only, never against a key. Where `chalresp` keeps its secret and the
bytes of `delete` are inferred (`docs/sources.md`): check a slot before relying on it.

## Static passwords

    ybkit otp static <1|2> --reader <name> [--layout us|modhex] [--generate [--length <1-38>]] [--no-enter]

The slot then types the password on a touch (slot 1 short, slot 2 long). It is read from standard input, twice, or made
with `--generate` (32 characters unless `--length`), and then printed once. It asks `OVERWRITE-SLOT-n`. The key stores
key positions, not characters: `us` types right only on a US keyboard layout; `modhex` takes just `cbdefghijklnrtuv`,
which most Latin layouts put in the same places. **Test the slot in an empty text editor before relying on it**: how the
password is laid into the slot is partly inferred (`docs/sources.md`), and it has not been tried on a key.

## OpenPGP keys and certificates

    ybkit openpgp change-reset-code --reader <name>
    ybkit openpgp unblock-pin --reset-code --reader <name>
    ybkit openpgp set-retries <user> <reset-code> <admin> --reader <name>
    ybkit openpgp set-signature-policy once|always --reader <name>
    ybkit openpgp keys info att --reader <name>
    ybkit openpgp keys set-touch sig|dec|aut|att off|on|fixed|cached|cached-fixed --reader <name>
    ybkit openpgp keys attest sig|dec|aut [--verify user-signing|user|admin] --reader <name>
    ybkit openpgp certificates export sig|dec|aut|att --reader <name>
    ybkit openpgp certificates import sig|dec|aut|att <file> --reader <name>
    ybkit openpgp certificates delete sig|dec|aut --reader <name>

Each command that writes asks for a word first, except unblocking with the reset code, which like the other PIN
commands asks only for the codes. `fixed` and `cached-fixed` touch settings cannot be changed afterwards, and replacing
the attestation certificate loses the factory one for good. `attest` writes over the key's certificate. Yubico's page
names no PIN for it: if the key answers 6982, choose one with `--verify`.
On a card set to derived (KDF) PINs, the reset code is derived too, with the salt the card keeps for it.

`set-retries` (1 to 99 each) **puts all PINs back to the defaults** (123456 and 12345678), after `SET-OPENPGP-RETRIES`.
Yubico documents it for the NEO's applet; on later keys it is inferred. A card with derived (KDF) PINs is refused.

`certificates export` prints PEM. In Windows PowerShell 5.1, `>` writes UTF-16, which `certificates import` refuses;
use `| Set-Content -Encoding ascii <file>`. These have been tested against fake devices only.

## OpenPGP keys

    ybkit openpgp info --reader <name>
    ybkit openpgp keys info sig|dec|aut|att --reader <name>
    ybkit openpgp keys generate sig|dec|aut --algorithm <name> --reader <name>
    ybkit openpgp keys export-public --user-id "Name <name@example.org>" --reader <name>

`info` shows the applet version and serial number, the cardholder data, URL and login data, the PIN tries left, the
signature counter and, for each key, its origin, algorithm, fingerprint, generation time and touch setting. `keys info`
shows one of them with its public key, and whether the card's fingerprint is that key's. Neither sends a PIN.

`keys generate` **overwrites the key in that slot for good**. It says first whether a key is there, asks for
`GENERATE-SIGNATURE-KEY` (or `-DECRYPTION-`, `-AUTHENTICATION-`) and then the admin PIN, and records the new key's
fingerprint and generation time on the card. The names are `rsa2048`, `rsa3072`, `rsa4096`, `nistp256`, `nistp384`,
`nistp521`, `brainpoolP256r1`, `brainpoolP384r1`, `brainpoolP512r1`, `ed25519` (`sig`, `aut`) and `cv25519` (`dec`);
only what the card lists for the slot can be made. `secp256k1` is not offered. Changing a slot's algorithm deletes the
key in it, so a generation that fails after that step leaves the slot without its old key, and the error says so.
`ybkit` has no command to write a fingerprint on its own.

`keys export-public` prints an armored public key that `gpg --import` takes: the signature key as the primary key, the
decryption and authentication keys as subkeys, signed on the card with the user PIN. There is **no signing subkey**:
`gpgkit` does not build the back signature one needs, so the authentication key is bound for authentication only. The
card signs once for the user ID and once per subkey, so a touch policy asks for a touch each time and the counter goes
up each time. The private keys never leave the card, and `gpg` finds them by its own `gpg --card-status`. Signatures of
RSA, `nistp256` and `nistp384` keys are checked before printing; `gpg` checks the others on import. In Windows
PowerShell 5.1 write it with `| Set-Content -Encoding ascii <file>`. All of this has been tested against fake devices
only.

## Configuration and OATH accounts

    ybkit config usb --device <path or instance id> [--enable <app>] [--disable <app>] [--lock-code] ...
    ybkit config nfc --device <path or instance id> [--enable <app>] [--disable <app>] [--lock-code] ...
    ybkit config set-lock-code --device <path or instance id> [--lock-code] [--clear]
    ybkit oath accounts add <account> --reader <name> [--issuer <issuer>] ...
    ybkit oath accounts add --uri [--touch] [--force] --reader <name>
    ybkit oath accounts delete <name> --reader <name>
    ybkit oath accounts rename <name> <new name> --reader <name>

Each asks for a word before it writes (`add` only with `--force`). Lock codes (32 hexadecimal digits) and Base32 secrets
are read from standard input; a change from one lock code to another asks for the current one twice and ends in an
error, since nothing can show that it took. Account names are listed as `delete` and `rename` take them; one with
unprintable characters is listed as `(escaped) ...` and no command acts on it. `oath accounts add --generate` makes a secret instead and prints it once. `config usb` will not leave both FIDO applications disabled, since `ybkit` writes
configuration only through them. When the OATH application has
a password, the account commands ask for it. `oath accounts add --uri` reads a whole `otpauth://` URI from standard
input. Tested against fake devices only.

`config nfc` changes which applications answer over NFC, and also takes `--enable-all` and `--disable-all`. It is written
over USB. Yubico's pages give two different tags for it; `ybkit` sends `0x0e` (`docs/sources.md`) and reads the key back.

## USB mode of keys before the 5 series

    ybkit config mode u2f|otp+u2f|u2f+ccid|otp+u2f+ccid --device <path or instance id> [--chalresp-timeout <seconds>]
    ybkit config mode otp+ccid|otp+u2f+ccid --reader <name> [--chalresp-timeout <seconds>]

For firmware 3 and 4; others are refused. It says which interfaces disappear, asks `SWITCH-MODE`, writes once, and
cannot verify: unplug the key and look. **A mode is offered only if it keeps the way used to set it**, so the same
command can set another. `otp` and `ccid` alone are never offered. The challenge-response timeout is written too (15 s
unless given); auto-eject is left off, and touch eject is not offered. The bytes are put together from several of
Yubico's pages and have not been tried on a key (`docs/sources.md`).

## YubiHSM Auth

    ybkit hsmauth info --reader <name>
    ybkit hsmauth credentials list --reader <name>
    ybkit hsmauth credentials symmetric <label> [--touch] --reader <name>
    ybkit hsmauth credentials delete <label> --reader <name>
    ybkit hsmauth access change-management-key --reader <name>
    ybkit hsmauth reset --reader <name>

`info` shows the applet version (firmware 5.4.3 and later have the application) and the management key tries left;
`list` shows each credential with the tries left for its password. `symmetric` stores an `AES-128` credential from the
`ENC` key, `MAC` key and credential password you type, `delete` erases one, and `reset` erases all of them and puts the
management key back to sixteen zero bytes. Each write asks for a word first (`ADD-CREDENTIAL`, `DELETE-CREDENTIAL`,
`CHANGE-MANAGEMENT-KEY`, `ERASE-HSMAUTH`) and is sent once. Keys and passwords are 32 hexadecimal digits on standard
input, **visible as you type**; `default` means the factory management key.

**Eight wrong management keys in a row block it**, and only `reset` clears that. The tries left are shown before the key
is asked for, and nothing is sent with a key when none are left. A credential password is 16 bytes here: how `ykman`
turns typed text into those bytes is in no page read, so use the same hexadecimal wherever the credential is used. Not
built: derived and asymmetric credentials, and changing a credential password. Tested against fake devices only.

## Security Domain

    ybkit sd info --reader <name>

Reads the key information, card recognition data, CPLC and CA identifiers of the Security Domain (firmware 5.3 and
later has one). It sends `SELECT` and `GET DATA` only. Nothing writes or resets it.

## PIV keys and certificates

    ybkit piv access change-management-key [--algorithm tdes|aes128|aes192|aes256] [--generate] [--touch] --reader <name>
    ybkit piv access set-retries <pin-tries> <puk-tries> --reader <name>
    ybkit piv keys generate <slot> [--algorithm <name>] [--pin-policy <p>] [--touch-policy <p>] --reader <name>
    ybkit piv keys import <slot> <file> [--pin-policy <p>] [--touch-policy <p>] --reader <name>
    ybkit piv keys info|export|attest|delete <slot> --reader <name>
    ybkit piv keys move <from> <to> --reader <name>
    ybkit piv certificates export|delete <slot> --reader <name>
    ybkit piv certificates import <slot> <file> --reader <name>
    ybkit piv certificates generate <slot> [<public-key-file>] --subject CN=<name> [--valid-days <n>] --reader <name>
    ybkit piv certificates request <slot> [<public-key-file>] --subject CN=<name> --reader <name>
    ybkit piv objects export <name-or-tag> [<new-file>] --reader <name>
    ybkit piv objects import <name-or-tag> <file> --reader <name>

Each command that writes asks for a word first, then for the management key (hexadecimal, or `default`) on standard
input, **visible as you type**. Importing and generating overwrite what a slot holds. `set-retries` also puts the PIN
and PUK back to their defaults. The attestation key and certificate in `f9` cannot be restored once replaced. A
generated management key is printed before it is set: keep it. Some bytes are inferred, among them the `AES` form of
`change-management-key` (`docs/sources.md`, "PIV management from the command line"). Tested against fake devices only.

## Develop

    cargo fmt --check
    cargo clippy --all-targets --all-features -- -D warnings
    cargo clippy --all-targets -- -D warnings
    cargo test --all-features
    cargo test
    cargo doc --no-deps --all-features

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.
