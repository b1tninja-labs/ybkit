//! The command lines that work through [`Host`]. The reads (`info`, `list`, `code`) change nothing,
//! except that the code of a `HOTP` account named in full moves its counter; they send a password
//! only to a protected `OATH` application, and `fido credentials list` sends the `FIDO` `PIN`. Each command that changes a `PIN` or password or erases an application sends one
//! thing it was written for.
//!
//! For those the order is always: read the command line, ask for the confirmation word, ask for the `PIN`s
//! and check them, and only then open the reader or device named. A failed step is reported and
//! never tried again. A `FIDO` command opens the device first, to refuse what the key cannot do,
//! and one that deletes shows what it found before it asks for its word. So does
//! `openpgp keys generate`, which reads the card, says whether a key is in the slot, asks, and then
//! opens the reader again, stopping if the card or the slot changed.

use std::io::{Read, Write};

use zeroize::Zeroizing;

use crate::fido::config::Change;
use crate::fido::manage::Fingerprints;
use crate::pcsc::Transmit;
use crate::{
    config, device, fido, hsmauth, info, oath, oath_accounts, openpgp, otp_write, piv, piv_manage,
    sd,
};

/// The lines of the usage text for these commands.
pub const USAGE: &str = "  ybkit readers
  ybkit info                --reader <name>
  ybkit openpgp info        --reader <name>
  ybkit piv info            --reader <name>
  ybkit oath info           --reader <name>
  ybkit oath accounts list  --reader <name>
  ybkit oath accounts code  [<query>] [--single] --reader <name>
                                           (an HOTP or touch account only when named in full;
                                            an HOTP code moves the counter on)
  ybkit otp info            --reader <name>
  ybkit sd info             --reader <name>   (the Security Domain; reads only)
  ybkit fido info           --device <HID path or Windows instance id>
  ybkit openpgp change-pin       --reader <name>
  ybkit openpgp change-admin-pin --reader <name>
  ybkit openpgp unblock-pin      --reader <name>   (with the admin PIN)
  ybkit openpgp reset            --reader <name>   (erases the OpenPGP application)
  ybkit openpgp change-reset-code       --reader <name>
  ybkit openpgp set-retries <user tries> <reset code tries> <admin tries>   --reader <name>
                                           (ALL PINs return to the defaults)
  ybkit openpgp unblock-pin --reset-code --reader <name>
  ybkit openpgp set-signature-policy once|always             --reader <name>
  ybkit openpgp keys set-touch sig|dec|aut|att off|on|fixed|cached|cached-fixed --reader <name>
  ybkit openpgp keys info sig|dec|aut|att                    --reader <name>
  ybkit openpgp keys generate sig|dec|aut --algorithm <name> --reader <name>   (overwrites the slot)
           (rsa2048|rsa3072|rsa4096|nistp256|nistp384|nistp521|brainpoolP256r1|brainpoolP384r1|
            brainpoolP512r1|ed25519 for sig and aut|cv25519 for dec; what the card offers)
  ybkit openpgp keys export-public --user-id <text>          --reader <name>   (armored, on stdout)
           (sig is the primary key; dec and aut are subkeys, aut for authentication only: there is
            no signing subkey)
  ybkit openpgp keys attest sig|dec|aut [--verify user-signing|user|admin] --reader <name>
                                           (writes over that key's certificate)
  ybkit openpgp certificates export sig|dec|aut|att          --reader <name>   (PEM on stdout)
  ybkit openpgp certificates import sig|dec|aut|att <file>   --reader <name>   (PEM or DER)
  ybkit openpgp certificates delete sig|dec|aut              --reader <name>
  ybkit piv change-pin  --reader <name>
  ybkit piv change-puk  --reader <name>
  ybkit piv unblock-pin --reader <name>            (with the PUK)
  ybkit piv reset       --reader <name>            (erases the PIV application)
  ybkit piv access change-management-key [--algorithm tdes|aes128|aes192|aes256] [--generate] [--touch]
                                                             --reader <name>
  ybkit piv access set-retries <PIN tries> <PUK tries>       --reader <name>   (PIN and PUK to defaults)
  ybkit piv keys info|export|attest|delete <slot>            --reader <name>
  ybkit piv keys move <from> <to>                            --reader <name>
  ybkit piv keys generate <slot> [--algorithm rsa1024|rsa2048|rsa3072|rsa4096|eccp256|eccp384]
          [--pin-policy never|once|always] [--touch-policy never|always|cached] --reader <name>
  ybkit piv keys import <slot> <file> [--pin-policy ...] [--touch-policy ...]   --reader <name>
  ybkit piv certificates export|delete <slot>                --reader <name>
  ybkit piv certificates import <slot> <file>                --reader <name>   (PEM or DER)
  ybkit piv certificates generate <slot> [<public key file>] --subject <name> [--valid-days <n>]
                                                             --reader <name>
  ybkit piv certificates request <slot> [<public key file>] --subject <name>    --reader <name>
  ybkit piv objects export <object> [<new file>]             --reader <name>
  ybkit piv objects import <object> <file>                   --reader <name>
  ybkit oath reset      --reader <name>            (erases the OATH application)
  ybkit fido reset      --device <HID path or Windows instance id>   (erases FIDO)
  ybkit oath access change          --reader <name>   (set or change the password; asks first)
  ybkit oath access change --clear  --reader <name>   (remove the password; asks first)
  ybkit fido access change-pin      --device <HID path or Windows instance id>
  ybkit fido access change-pin --u2f [--no-current-pin]      --device <...>
                                           (YubiKey 4 FIPS; 3 wrong tries BLOCK U2F)
  ybkit fido credentials list       --device <HID path or Windows instance id>
  ybkit fido credentials delete <credential id>              --device <...>   (erases it)
  ybkit fido access verify-pin                               --device <...>
  ybkit fido access force-change                             --device <...>
  ybkit fido access set-min-length <length> [--rp-id <id>]...   --device <...>   (only goes up)
  ybkit fido config toggle-always-uv                         --device <...>
  ybkit fido config enable-ep-attestation                    --device <...>   (until a reset)
  ybkit fido fingerprints list|add <name>|delete <id>|rename <id> <name>       --device <...>
                                           (never tried on a fingerprint key)
  ybkit hsmauth info       --reader <name>
  ybkit hsmauth reset      --reader <name>         (ERASES every YubiHSM Auth credential)
  ybkit hsmauth credentials list                             --reader <name>
  ybkit hsmauth credentials symmetric <label> [--touch]      --reader <name>
  ybkit hsmauth credentials delete <label as listed>         --reader <name>
  ybkit hsmauth access change-management-key                 --reader <name>
                                           (keys and passwords: 32 hex digits on standard input)
  ybkit config reset --reader <name>       (Bio Multi-protocol only: ERASES FIDO AND PIV)
  ybkit otp chalresp <1|2> --reader <name> [--generate] [--touch] [--full-challenge]
                                           [<access code options>]  (overwrites the slot)
  ybkit otp hotp     <1|2> --reader <name> [--digits <6|8>] [--no-enter] [<access code options>]
                                                                    (overwrites the slot)
  ybkit otp yubiotp  <1|2> --reader <name> --public-id <modhex> [--generate-private-id]
                                           [--generate-key] [--no-enter] [<access code options>]
                                                                    (overwrites the slot)
  ybkit otp static   <1|2> --reader <name> [--layout us|modhex] [--generate [--length <1-38>]]
                                           [--no-enter] [<access code options>]
                                           (password on standard input; overwrites the slot)
  ybkit otp settings <1|2> --reader <name> [--no-enter] [--pacing-10ms] [--pacing-20ms]
          [--use-numeric-keypad] [--fast-trigger] [--invert-led] [--serial-usb-visible]
          [--serial-button-visible] [<access code options>]         (replaces the settings)
  ybkit otp delete   <1|2> --reader <name> [--access-code]          (erases the slot)
  ybkit otp swap           --reader <name>
  ybkit otp ndef     <1|2> --reader <name> --prefix <https URI>     (what NFC sends)
      access code options: --access-code (the slot has one; kept unless also given one of)
                           --new-access-code | --delete-access-code
  ybkit otp calculate <1|2> --reader <name> --challenge <hex>
  ybkit oath accounts add|delete|rename ... --reader <name>
  ybkit oath accounts add --uri [--touch] [--force] --reader <name>  (otpauth URI on standard input)
  ybkit config usb|set-lock-code ... --device <HID path or Windows instance id>
  ybkit config mode <mode> (--device <...> | --reader <name>) [--chalresp-timeout <seconds>]
          (keys before the 5 series; mode: u2f|otp+u2f|u2f+ccid|otp+u2f+ccid with --device,
           otp+ccid|otp+u2f+ccid with --reader)

A first FIDO PIN asks for a confirmation word too.

The reader or device must be named. PINs, passwords, slot secrets and access codes are read from
standard input, never from the command line; slot secrets and access codes are typed as hexadecimal.
So is a PIV management key; the word default means the factory one. A PIV <slot> is 9a, 9c, 9d,
9e, f9 or 82 to 95; a subject is written like CN=Name,O=Organisation.";

/// What these commands need from the world, so that a test can stand in for all of it.
pub trait Host {
    /// An opened `HID` device.
    type Hid: Read + Write;
    /// Say something to the person.
    fn say(&mut self, line: &str);
    /// Whether what is typed shows on the screen.
    fn input_visible(&self) -> bool;
    /// One line of standard input without its line ending; an error at its end.
    fn read_line(&mut self) -> Result<String, String>;
    /// The names of the smart-card readers.
    fn readers(&mut self) -> Result<Vec<String>, String>;
    /// Run `session` against the card in `reader`.
    fn with_card(
        &mut self,
        reader: &str,
        session: &mut dyn FnMut(&mut dyn Transmit) -> Result<String, String>,
    ) -> Result<String, String>;
    /// Seconds since 1970, for a time-based code.
    fn now(&self) -> u64;
    /// Open the `HID` device at `path` for an exchange that may wait for a touch.
    fn open_hid(&mut self, path: &str) -> Result<Self::Hid, String>;
    /// Fill `buffer` from the operating system's random source.
    fn random(&mut self, buffer: &mut [u8]) -> Result<(), String>;
    /// Write a file that does not exist yet; one that does is left alone.
    fn write_new_file(&mut self, path: &str, bytes: &[u8]) -> Result<(), String> {
        let failed = |error| format!("cannot write the file named: {error}");
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(failed)?
            .write_all(bytes)
            .map_err(failed)
    }
    /// The bytes of a file the command line names, never more than one past
    /// [`openpgp::manage::FILE_LIMIT`]. A file can be a private key, so the bytes are read into
    /// one buffer that is wiped when dropped.
    fn read_file(&mut self, path: &str) -> Result<Zeroizing<Vec<u8>>, String> {
        let failed = |error| format!("cannot read the file named: {error}; nothing was sent");
        let mut bytes = Zeroizing::new(Vec::with_capacity(openpgp::manage::FILE_LIMIT + 2));
        std::fs::File::open(path)
            .map_err(failed)?
            .take(openpgp::manage::FILE_LIMIT as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(failed)?;
        Ok(bytes)
    }
}

/// Carry out one of these command lines. The error for any other never repeats what was typed, in
/// case a `PIN` was.
pub fn run(args: &[&str], host: &mut impl Host) -> Result<String, String> {
    let usage = || format!("usage:\n{USAGE}");
    match *args {
        ["readers"] => {
            let readers = host.readers()?;
            Ok(if readers.is_empty() {
                "no smart-card reader".to_owned()
            } else {
                readers.join("\n")
            })
        }
        ["config", "reset", "--reader", reader] if !reader.is_empty() => {
            config::reset(reader, host)
        }
        ["config", ..] => config::run(&args[1..], host),
        ["oath", "accounts", "add" | "delete" | "rename", ..] => {
            oath_accounts::run(&args[2..], host)
        }
        ["info", "--reader", reader] if !reader.is_empty() => info::device(reader, host),
        ["openpgp", "info", "--reader", reader] if !reader.is_empty() => {
            openpgp::info(reader, host)
        }
        ["piv", "info", "--reader", reader] if !reader.is_empty() => info::piv(reader, host),
        ["oath", "info", "--reader", reader] if !reader.is_empty() => info::oath(reader, host),
        ["oath", "accounts", "list", "--reader", reader] if !reader.is_empty() => {
            info::oath_list(reader, host)
        }
        [
            "oath",
            "accounts",
            "code",
            ref words @ ..,
            "--reader",
            reader,
        ] if !reader.is_empty() => {
            let wanted = codes_wanted(words).ok_or_else(usage)?;
            info::oath_code(reader, wanted, host)
        }
        ["hsmauth", ref words @ .., "--reader", reader] if !reader.is_empty() => {
            hsmauth::run(words, reader, host)
        }
        ["sd", "info", "--reader", reader] if !reader.is_empty() => sd::info(reader, host),
        ["otp", "info", "--reader", reader] if !reader.is_empty() => info::otp(reader, host),
        ["otp", verb, ref words @ ..] if verb != "info" => otp_write::run(verb, words, host),
        ["fido", ref words @ ..] => fido_line(words, host),
        ["oath", "access", "change", "--reader", reader] if !reader.is_empty() => {
            oath::change(reader, host)
        }
        ["oath", "access", "change", "--clear", "--reader", reader] if !reader.is_empty() => {
            oath::clear(reader, host)
        }
        ["openpgp", ref words @ .., "--reader", reader]
            if !reader.is_empty() && openpgp::manage::Manage::parse(words).is_some() =>
        {
            openpgp::manage::Manage::parse(words)
                .ok_or_else(usage)?
                .run(reader, host)
        }
        [
            "openpgp",
            "set-retries",
            user,
            reset,
            admin,
            "--reader",
            reader,
        ] if !reader.is_empty() => openpgp::retries::run([user, reset, admin], reader, host),
        ["openpgp", action, "--reader", reader] if !reader.is_empty() => {
            let action = openpgp::Action::parse(action).ok_or_else(usage)?;
            openpgp::run(action, reader, host)
        }
        [
            "piv",
            group @ ("access" | "keys" | "certificates" | "objects"),
            ref words @ ..,
            "--reader",
            reader,
        ] if !reader.is_empty() => piv_manage::Manage::parse(group, words)
            .ok_or_else(usage)?
            .run(reader, host),
        ["piv", action, "--reader", reader] if !reader.is_empty() => {
            let action = piv::Action::parse(action).ok_or_else(usage)?;
            piv::run(action, reader, host)
        }
        ["oath", "reset", "--reader", reader] if !reader.is_empty() => oath_reset(reader, host),
        _ => Err(usage()),
    }
}

/// The `fido` command lines; `words` is what follows that word.
fn fido_line(words: &[&str], host: &mut impl Host) -> Result<String, String> {
    let usage = || format!("usage:\n{USAGE}");
    match *words {
        ["info", "--device", name] if !name.is_empty() => fido::info(&device::path(name), host),
        ["reset", "--device", name] if !name.is_empty() => {
            fido::reset(&device::path(name), name, host)
        }
        ["access", "change-pin", "--device", name] if !name.is_empty() => {
            fido::change_pin(&device::path(name), name, host)
        }
        ["access", "change-pin", "--u2f", "--device", name] if !name.is_empty() => {
            fido::u2f::change_pin(false, &device::path(name), name, host)
        }
        [
            "access",
            "change-pin",
            "--u2f",
            "--no-current-pin",
            "--device",
            name,
        ] if !name.is_empty() => fido::u2f::change_pin(true, &device::path(name), name, host),
        ["access", "verify-pin", "--device", name] if !name.is_empty() => {
            fido::verify_pin(&device::path(name), host)
        }
        ["access", "force-change", "--device", name] if !name.is_empty() => {
            setting(&Change::ForcePin, name, host)
        }
        ["access", "set-min-length", ref words @ .., "--device", name] if !name.is_empty() => {
            setting(&Change::min_length(words).ok_or_else(usage)?, name, host)
        }
        ["config", "toggle-always-uv", "--device", name] if !name.is_empty() => {
            setting(&Change::AlwaysUv, name, host)
        }
        ["config", "enable-ep-attestation", "--device", name] if !name.is_empty() => {
            setting(&Change::EnterpriseAttestation, name, host)
        }
        ["credentials", "list", "--device", name] if !name.is_empty() => {
            fido::credentials(&device::path(name), host)
        }
        ["credentials", "delete", id, "--device", name] if !name.is_empty() => {
            fido::manage::delete_credential(id, &device::path(name), name, host)
        }
        ["fingerprints", ref words @ .., "--device", name] if !name.is_empty() => {
            let asked = Fingerprints::parse(words).ok_or_else(usage)?;
            fido::manage::fingerprints(asked, &device::path(name), name, host)
        }
        _ => Err(usage()),
    }
}

/// One `authenticatorConfig` command on the device the command line calls `name`.
fn setting(change: &Change, name: &str, host: &mut impl Host) -> Result<String, String> {
    fido::config::run(change, &device::path(name), name, host)
}

/// `[<query>] [--single]`, in either order.
fn codes_wanted<'a>(words: &[&'a str]) -> Option<info::Wanted<'a>> {
    let mut wanted = info::Wanted {
        query: None,
        single: false,
    };
    for &word in words {
        match word {
            "--single" if !wanted.single => wanted.single = true,
            _ if word.starts_with("--") || word.is_empty() || wanted.query.is_some() => {
                return None;
            }
            _ => wanted.query = Some(word),
        }
    }
    Some(wanted)
}

/// The value of an option: the next word, unless it is another option, so that a value left out
/// does not swallow a flag.
pub fn value<'a>(word: Option<&&'a str>) -> Option<&'a str> {
    word.copied().filter(|word| !word.starts_with("--"))
}

/// Say what is about to be lost and go on only if `word` is typed exactly.
pub fn confirm(host: &mut impl Host, word: &str, loss: &str) -> Result<(), String> {
    host.say(loss);
    host.say(&format!("Type {word} to go on:"));
    if host.read_line()? == word {
        Ok(())
    } else {
        // What was typed is not repeated.
        Err("not confirmed; nothing was sent".to_owned())
    }
}

/// Ask for one secret. It is never echoed back, logged or put in a message, and the line returned
/// is wiped when dropped. The terminal and the standard library's input buffer are beyond reach.
pub fn ask(host: &mut impl Host, what: &str) -> Result<Zeroizing<String>, String> {
    if host.input_visible() {
        host.say("warning: what you type next is VISIBLE on the screen");
    }
    host.say(&format!("{what}:"));
    host.read_line().map(Zeroizing::new)
}

/// Ask for a new secret twice.
pub fn ask_new(
    host: &mut impl Host,
    what: &str,
    check: impl Fn(&str) -> Result<(), String>,
) -> Result<Zeroizing<String>, String> {
    let first = ask(host, &format!("New {what}"))?;
    check(&first)?;
    if *ask(host, &format!("New {what} again"))? == *first {
        Ok(first)
    } else {
        Err(format!("the two new {what}s differ; nothing was sent"))
    }
}

/// Send one command and split the answer into data and status word. `what` names the step.
pub fn exchange(
    card: &mut dyn Transmit,
    command: &[u8],
    what: &str,
) -> Result<(Vec<u8>, u16), String> {
    let mut answer = card.transmit(command).map_err(|error| {
        format!("{what}: {error}. Whether the card carried it out is unknown; it is not sent again")
    })?;
    let at = answer
        .len()
        .checked_sub(2)
        .ok_or_else(|| format!("{what}: the answer has no status word"))?;
    let status = u16::from_be_bytes([answer[at], answer[at + 1]]);
    answer.truncate(at);
    Ok((answer, status))
}

/// The bytes of a short command. `le` asks for an answer with a zero `Le`.
pub fn apdu(command: &ybkit::Command, le: bool) -> Result<Vec<u8>, String> {
    // Allocated once: the data can be a secret, and growing would leave copies of it.
    let mut bytes = Vec::with_capacity(command.data.len() + 6);
    bytes.extend([command.cla, command.ins, command.p1, command.p2]);
    if !command.data.is_empty() {
        let length = u8::try_from(command.data.len()).map_err(|_| "a command too long")?;
        bytes.push(length);
        bytes.extend_from_slice(&command.data);
    }
    if le {
        bytes.push(0);
    }
    Ok(bytes)
}

/// Select an application. `61xx` is success with an answer that is not needed here.
pub fn select(card: &mut dyn Transmit, command: &[u8], name: &str) -> Result<(), String> {
    match exchange(card, command, &format!("SELECT {name}"))?.1 {
        0x9000 | 0x6100..=0x61ff => Ok(()),
        status => Err(format!(
            "SELECT {name}: the card answered {status:04X}; nothing else was sent"
        )),
    }
}

/// `ykoath§SELECT INSTRUCTION` and `§RESET INSTRUCTION`.
fn oath_reset(reader: &str, host: &mut impl Host) -> Result<String, String> {
    confirm(
        host,
        "ERASE-OATH",
        &format!("This erases EVERY OATH credential and the access code on: {reader}"),
    )?;
    let select_oath = apdu(&ybkit::oath::command::select(), false)?;
    let reset = apdu(&ybkit::oath::command::reset(), false)?;
    host.with_card(reader, &mut |card| {
        select(card, &select_oath, "OATH")?;
        match exchange(card, &reset, "OATH reset")?.1 {
            0x9000 => Ok("the OATH application is reset".to_owned()),
            status => Err(format!("OATH reset: the card answered {status:04X}")),
        }
    })
}

#[cfg(test)]
#[path = "admin_tests.rs"]
mod tests;
