//! `otp delete`, `swap`, `settings` and `ndef`, and the access code options that `settings` shares
//! with the slot writes. The bytes are built by `ybkit::otp::slot`.

use ybkit::otp::config::{ACCESS_CODE_LENGTH, ConfigSlot, ExtFlag, SlotConfig, TicketFlag, crc};
use ybkit::otp::slot;
use ybkit::otp::status::Status;
use zeroize::{Zeroize, Zeroizing};

use super::{access_code, parse_slot, send_write};
use crate::admin::{self, Host, USAGE, ask, ask_new, confirm};

/// `yubico:ykdef`: `CFGFLAG_PACING_10MS` and `CFGFLAG_PACING_20MS`.
const PACING_10MS: u8 = 0x04;
const PACING_20MS: u8 = 0x08;

/// The options about access codes.
pub const SWITCHES: [&str; 3] = ["--access-code", "--new-access-code", "--delete-access-code"];

/// What the command line says about a slot's access code.
#[derive(Clone, Copy)]
pub struct Protection {
    /// The slot's present code is given to the key.
    current: bool,
    new: bool,
    delete: bool,
}

/// The codes typed: what is presented, and what the slot is left with.
pub struct Codes {
    pub current: Option<Zeroizing<[u8; ACCESS_CODE_LENGTH]>>,
    pub stored: Zeroizing<[u8; ACCESS_CODE_LENGTH]>,
}

impl Protection {
    /// `None` for both a new code and none, or for removing a code without giving it.
    pub fn new(has: impl Fn(&str) -> bool) -> Option<Self> {
        let [current, new, delete] = SWITCHES.map(has);
        (!delete || current && !new).then_some(Self {
            current,
            new,
            delete,
        })
    }

    /// A present code given with nothing else is written back, or the key would drop it
    /// (`yubico:otp-access-codes`).
    fn keeps(self) -> bool {
        self.current && !self.new && !self.delete
    }

    /// Ask for `LOCK-SLOT-n` when the slot is left with a code.
    pub fn confirm(self, number: u8, host: &mut impl Host) -> Result<(), String> {
        if !self.new && !self.keeps() {
            return Ok(());
        }
        confirm(
            host,
            &format!("LOCK-SLOT-{number}"),
            "The slot is left with an access code, and can then be changed only by giving it \
             (--access-code). A lost code cannot be recovered. A slot with no code takes any code \
             as its present one, so a code that is kept becomes its code even if it had none.",
        )
    }

    pub fn ask(self, host: &mut impl Host) -> Result<Codes, String> {
        let current = if self.current {
            let typed = ask(host, "Present access code (12 hexadecimal digits)")?;
            let code = access_code(&typed)?;
            // Written back, a mistyped code would lock a slot that had none.
            if self.keeps() && *ask(host, "Present access code again")? != *typed {
                return Err("the two access codes differ; nothing was sent".to_owned());
            }
            Some(code)
        } else {
            None
        };
        let stored = if self.new {
            let typed = ask_new(host, "access code (12 hexadecimal digits)", |typed| {
                access_code(typed).map(drop)
            })?;
            access_code(&typed)?
        } else if let (true, Some(current)) = (self.keeps(), &current) {
            current.clone()
        } else {
            Zeroizing::new([0; ACCESS_CODE_LENGTH])
        };
        Ok(Codes { current, stored })
    }
}

/// The words of one of these command lines after the verb and slot.
struct Line<'a> {
    reader: &'a str,
    prefix: Option<&'a str>,
    switches: Vec<&'a str>,
}

impl<'a> Line<'a> {
    fn parse(mut words: &[&'a str], switches: &[&str], takes_prefix: bool) -> Option<Self> {
        let (mut reader, mut prefix, mut given) = (None, None, Vec::new());
        while let [word, rest @ ..] = words {
            words = rest;
            if switches.contains(word) {
                if given.contains(word) {
                    return None;
                }
                given.push(*word);
                continue;
            }
            let place = match *word {
                "--reader" => &mut reader,
                "--prefix" if takes_prefix => &mut prefix,
                _ => return None,
            };
            let value = admin::value(words.first())?;
            words = &words[1..];
            if place.replace(value).is_some() || value.is_empty() {
                return None;
            }
        }
        Some(Self {
            reader: reader?,
            prefix,
            switches: given,
        })
    }

    fn has(&self, switch: &str) -> bool {
        self.switches.contains(&switch)
    }
}

fn usage() -> String {
    format!("usage:\n{USAGE}")
}

fn at_least(status: Status, version: [u8; 3]) -> Result<(), String> {
    if [status.major, status.minor, status.patch] < version {
        let [major, minor, patch] = version;
        return Err(format!(
            "this needs firmware {major}.{minor}.{patch}; nothing was written"
        ));
    }
    Ok(())
}

/// `ybkit otp swap --reader <name>`.
pub fn swap(words: &[&str], host: &mut impl Host) -> Result<String, String> {
    let line = Line::parse(words, &[], false).ok_or_else(usage)?;
    confirm(
        host,
        "SWAP-SLOTS",
        &format!(
            "This exchanges what OTP slots 1 and 2 hold, so a touch types or answers with the \
             other one, on: {}",
            line.reader
        ),
    )?;
    let done = send_write(line.reader, &slot::swap(), host, &mut false, &|status| {
        at_least(status, [2, 3, 2])
    })?;
    Ok(format!("OTP slots 1 and 2 are swapped ({done})"))
}

/// `ybkit otp delete <1|2> --reader <name> [--access-code]`.
pub fn delete(words: &[&str], host: &mut impl Host) -> Result<String, String> {
    let (slot, number, words) = parse_slot(words).ok_or_else(usage)?;
    let line = Line::parse(words, &SWITCHES[..1], false).ok_or_else(usage)?;
    confirm(
        host,
        &format!("DELETE-SLOT-{number}"),
        &format!(
            "This ERASES OTP slot {number}, its secret, counter and settings, on: {}\nNothing can \
             read it back. The command's bytes are inferred: check with `otp info`.",
            line.reader
        ),
    )?;
    // Nothing is stored, so the code is only presented.
    let current = if line.has("--access-code") {
        let typed = ask(host, "Present access code (12 hexadecimal digits)")?;
        Some(access_code(&typed)?)
    } else {
        None
    };
    let mut request = slot::delete(slot, current.as_deref());
    let done = send_write(line.reader, &request, host, &mut false, &|_| Ok(()));
    request.data.zeroize();
    Ok(format!("OTP slot {number} is erased ({})", done?))
}

/// `ybkit otp settings <1|2> --reader <name> ...`: the slot keeps its secret and gets exactly the
/// settings given.
pub fn settings(words: &[&str], host: &mut impl Host) -> Result<String, String> {
    let (slot, number, words) = parse_slot(words).ok_or_else(usage)?;
    let flags = [
        ("--serial-usb-visible", ExtFlag::SerialUsbVisible),
        ("--serial-button-visible", ExtFlag::SerialButtonVisible),
        ("--use-numeric-keypad", ExtFlag::UseNumericKeypad),
        ("--fast-trigger", ExtFlag::FastTrigger),
        ("--invert-led", ExtFlag::LedInverted),
    ];
    let mut switches = vec!["--no-enter", "--pacing-10ms", "--pacing-20ms"];
    switches.extend(flags.map(|(word, _)| word));
    switches.extend(SWITCHES);
    let line = Line::parse(words, &switches, false).ok_or_else(usage)?;
    let protection = Protection::new(|word| line.has(word)).ok_or_else(usage)?;
    confirm(
        host,
        &format!("UPDATE-SLOT-{number}"),
        &format!(
            "This replaces every setting of OTP slot {number} on: {}\nA setting not given here \
             goes off; Enter is sent unless --no-enter. The secret is kept. Only a slot that \
             allows updates takes this, which one written by ybkit does not.\nOn a \
             CHALLENGE-RESPONSE slot the two pacing settings are the bits for 'needs a touch' and \
             'short challenges': this can drop the touch requirement or change the responses.",
            line.reader
        ),
    )?;
    protection.confirm(number, host)?;
    let codes = protection.ask(host)?;
    // Kept updatable, or this would be the last change the slot takes.
    let ext = ExtFlag::SerialApiVisible.code() | ExtFlag::AllowUpdate.code();
    let mut config = SlotConfig {
        access_code: *codes.stored,
        ext_flags: flags
            .iter()
            .filter(|(word, _)| line.has(word))
            .fold(ext, |all, (_, flag)| all | flag.code()),
        ticket_flags: if line.has("--no-enter") {
            0
        } else {
            TicketFlag::AppendCr.code()
        },
        config_flags: [
            ("--pacing-10ms", PACING_10MS),
            ("--pacing-20ms", PACING_20MS),
        ]
        .iter()
        .filter(|(word, _)| line.has(word))
        .fold(0, |all, (_, bit)| all | bit),
        ..SlotConfig::default()
    };
    let mut request = slot::update(slot, &config, crc, codes.current.as_deref());
    config.access_code.zeroize();
    let done = send_write(line.reader, &request, host, &mut false, &|status| {
        at_least(status, [2, 3, 0])
    });
    request.data.zeroize();
    Ok(format!("OTP slot {number} is updated ({})", done?))
}

/// `ybkit otp ndef <1|2> --prefix <URI> --reader <name>`.
pub fn ndef(words: &[&str], host: &mut impl Host) -> Result<String, String> {
    let (slot, number, words) = parse_slot(words).ok_or_else(usage)?;
    let line = Line::parse(words, &[], true).ok_or_else(usage)?;
    let prefix = line.prefix.ok_or_else(usage)?;
    let request = slot::ndef(slot, prefix).ok_or(
        "--prefix starts with https:// and has 1 to 53 bytes after it (after https://www. if it \
         starts so); nothing was sent",
    )?;
    confirm(
        host,
        "SET-NDEF",
        &format!(
            "This replaces what a key tapped on an NFC reader sends, with {prefix} and then the \
             password of slot {number}, on: {}\nYubico says a slot with an access code refuses.",
            line.reader
        ),
    )?;
    let done = send_write(line.reader, &request, host, &mut false, &|status| {
        if status.major == 4 {
            return Err("firmware 4 keys have no NDEF record; nothing was written".to_owned());
        }
        at_least(status, [3, 0, 0])
    })?;
    Ok(format!("the NDEF record points at slot {number} ({done})"))
}

/// The slot the words start with.
pub fn slot_named(word: &str) -> Option<(ConfigSlot, u8)> {
    match word {
        "1" => Some((ConfigSlot::One, 1)),
        "2" => Some((ConfigSlot::Two, 2)),
        _ => None,
    }
}
