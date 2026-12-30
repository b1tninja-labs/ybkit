//! `config usb`, `config nfc` and `config set-lock-code`: the device configuration, written over
//! `CTAPHID` (`yubico:config-reference§Writing Information`). `config reset` is apart: it goes over
//! `CCID`.
//!
//! One write is sent, once, between two reads of the device information: the first to refuse what
//! must not be sent, the second to see whether the key took it. Reboot is never asked for, since
//! its tag is also given to another setting.
//!
//! The `FIDO` interface is the only one `ybkit` can write through, so a change that would leave
//! neither `FIDO` application enabled on `USB` is refused.

use std::io::{Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use ybkit::management::read::{CapabilityBytes, DeviceInfo};
use ybkit::management::write::WriteRequest;
use ybkit::management::{
    AID, Capability, DeviceFlag, FIDO_READ_COMMAND, FIDO_WRITE_COMMAND, FormFactor, LOCK_LENGTH,
    form_factor,
};

use zeroize::{Zeroize, Zeroizing};

use crate::admin::{Host, apdu, ask, confirm, exchange, select, value};
use crate::{device, info};

mod mode;

/// Packets of other channels to pass over before giving up.
const PACKET_LIMIT: usize = 256;
/// The names `--enable` and `--disable` take. `CCID` is "not settable".
const NAMES: [(&str, Capability); 6] = [
    ("otp", Capability::Otp),
    ("u2f", Capability::U2f),
    ("openpgp", Capability::OpenPgp),
    ("piv", Capability::Piv),
    ("oath", Capability::Oath),
    ("fido2", Capability::Ctap2),
];
const FIDO: u16 = Capability::U2f.bit() | Capability::Ctap2.bit();
/// The device-wide reset instruction (`yubico:bio-mpe`).
const DEVICE_RESET: u8 = 0x1f;

const USAGE: &str = "usage:
  ybkit config usb --device <HID path or Windows instance id> [--enable <app>]... [--disable <app>]...
                   [--enable-all] [--autoeject-timeout <seconds>] [--chalresp-timeout <seconds>]
                   [--touch-eject|--no-touch-eject] [--remote-wakeup|--no-remote-wakeup] [--lock-code]
  ybkit config nfc --device <...> [--enable <app>]... [--disable <app>]... [--enable-all]
                   [--disable-all] [--lock-code]
  ybkit config set-lock-code --device <...> [--lock-code] [--clear]
Applications: otp u2f openpgp piv oath fido2.
  ybkit config mode <mode> (--device <...> | --reader <name>) [--chalresp-timeout <seconds>]
                   (keys before the 5 series)
--lock-code asks for the current lock code (twice to change it; that change cannot be verified). Lock codes are 32 hexadecimal digits on standard input.";

/// What the command line asks of `config usb` or `config nfc`.
#[derive(Default)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each is one switch of the command line"
)]
struct Apps<'a> {
    /// `config nfc`: the applications on `NFC`, and none of the settings that are not per interface.
    nfc: bool,
    device: Option<&'a str>,
    enable: u16,
    disable: u16,
    enable_all: bool,
    disable_all: bool,
    auto_eject: Option<u16>,
    chalresp: Option<u8>,
    touch_eject: Option<bool>,
    remote_wakeup: Option<bool>,
    lock_code: bool,
}

/// Refuse a key that is not identified as a `YubiKey` Bio Multi-protocol Edition. No page gives a
/// field that names the edition, so two must agree: the form factor is a Bio body
/// (`yubico:config-reference§Form Factor`), and `PIV` and `FIDO2` are both among the applications
/// supported over `USB` (`yubico:bio-mpe§Shared PIN, no PUK`). A field that is absent, or
/// capabilities in another width than two bytes, identify nothing.
fn require_bio_multi_protocol(info: &DeviceInfo) -> Result<(), String> {
    let bio = info
        .form_factor
        .and_then(form_factor)
        .is_some_and(|(body, _)| matches!(body, FormFactor::BioUsbA | FormFactor::BioUsbC));
    let needed = Capability::Piv.bit() | Capability::Ctap2.bit();
    let both = matches!(
        info.supported_usb,
        Some(CapabilityBytes::Two(pair)) if u16::from_be_bytes(pair) & needed == needed
    );
    if bio && both {
        Ok(())
    } else {
        Err(
            "this key does not identify itself as a Bio Multi-protocol Edition (a Bio form factor \
             with PIV and FIDO2 supported over USB); the reset was not sent. `ybkit info --reader` \
             shows what it reports"
                .to_owned(),
        )
    }
}

/// `config reset`, the device-wide reset of the `YubiKey` Bio Multi-protocol Edition: `SELECT` of
/// the management application, then `INS 1F` (`yubico:bio-mpe§DeviceReset APDUs`). It resets `FIDO`
/// and `PIV` together. The device information is read first, as `info` reads it, and the reset is
/// sent only to a key [`require_bio_multi_protocol`] accepts.
pub fn reset(reader: &str, host: &mut impl Host) -> Result<String, String> {
    confirm(
        host,
        "ERASE-YUBIKEY",
        &format!(
            "This ERASES EVERYTHING in FIDO and PIV on: {reader}\nEvery FIDO credential, the PIN, \
             the fingerprints, and every PIV key and certificate. It cannot be undone. Yubico \
             describes it for the Bio Multi-protocol Edition only; the key is asked what it is, \
             and any other is refused."
        ),
    )?;
    let open = apdu(
        &ybkit::Command {
            cla: 0x00,
            ins: 0xa4,
            p1: 0x04,
            p2: 0x00,
            data: AID.to_vec(),
        },
        false,
    )?;
    let request = apdu(
        &ybkit::Command {
            cla: 0x00,
            ins: DEVICE_RESET,
            p1: 0x00,
            p2: 0x00,
            data: Vec::new(),
        },
        false,
    )?;
    host.with_card(reader, &mut |card| {
        info::read(card)
            .map_err(|error| format!("{error}. The reset was not sent"))
            .and_then(|found| require_bio_multi_protocol(&found))?;
        select(card, &open, "management")?;
        match exchange(card, &request, "device reset")?.1 {
            0x9000 => Ok("the key is reset".to_owned()),
            status => Err(format!("device reset: the card answered {status:04X}")),
        }
    })
}

/// Carry out `config ...`; `args` is what follows that word.
pub fn run(args: &[&str], host: &mut impl Host) -> Result<String, String> {
    match args {
        ["usb", rest @ ..] => applications(&parse(rest, false)?, host),
        ["nfc", rest @ ..] => applications(&parse(rest, true)?, host),
        ["set-lock-code", rest @ ..] => set_lock_code(rest, host),
        ["mode", rest @ ..] => mode::run(rest, host),
        _ => Err(USAGE.to_owned()),
    }
}

fn application(name: Option<&&str>) -> Result<u16, String> {
    NAMES
        .iter()
        .find(|(known, _)| Some(known) == name)
        .map(|(_, capability)| capability.bit())
        .ok_or_else(|| USAGE.to_owned())
}

/// Set an option that may be given once.
fn once<T>(field: &mut Option<T>, value: T) -> Result<(), String> {
    match field.replace(value) {
        None => Ok(()),
        Some(_) => Err(USAGE.to_owned()),
    }
}

fn parse<'a>(args: &[&'a str], nfc: bool) -> Result<Apps<'a>, String> {
    let usage = || USAGE.to_owned();
    let mut usb = Apps {
        nfc,
        ..Apps::default()
    };
    let mut words = args.iter();
    while let Some(&word) = words.next() {
        match word {
            "--device" => once(&mut usb.device, value(words.next()).ok_or_else(usage)?)?,
            "--enable" => usb.enable |= application(words.next())?,
            "--disable" => usb.disable |= application(words.next())?,
            "--enable-all" => usb.enable_all = true,
            "--disable-all" if nfc => usb.disable_all = true,
            "--autoeject-timeout" if !nfc => {
                let seconds = words.next().and_then(|word| word.parse().ok());
                once(&mut usb.auto_eject, seconds.ok_or_else(usage)?)?;
            }
            "--chalresp-timeout" if !nfc => {
                let seconds = words.next().and_then(|word| word.parse().ok());
                once(&mut usb.chalresp, seconds.ok_or_else(usage)?)?;
            }
            "--touch-eject" if !nfc => once(&mut usb.touch_eject, true)?,
            "--no-touch-eject" if !nfc => once(&mut usb.touch_eject, false)?,
            "--remote-wakeup" if !nfc => once(&mut usb.remote_wakeup, true)?,
            "--no-remote-wakeup" if !nfc => once(&mut usb.remote_wakeup, false)?,
            "--lock-code" => usb.lock_code = true,
            _ => return Err(usage()),
        }
    }
    if usb.device.is_none_or(str::is_empty) {
        return Err(usage());
    }
    if usb.enable & usb.disable != 0
        || (usb.enable_all && (usb.disable != 0 || usb.disable_all))
        || (usb.disable_all && usb.enable != 0)
    {
        return Err("an application is both enabled and disabled; nothing was sent".to_owned());
    }
    let nothing = usb.enable == 0
        && usb.disable == 0
        && !usb.enable_all
        && !usb.disable_all
        && usb.auto_eject.is_none()
        && usb.chalresp.is_none()
        && usb.touch_eject.is_none()
        && usb.remote_wakeup.is_none();
    if nothing {
        return Err(usage());
    }
    Ok(usb)
}

fn listed(bits: u16) -> String {
    let names: Vec<&str> = NAMES
        .iter()
        .filter(|(_, capability)| bits & capability.bit() != 0)
        .map(|(name, _)| *name)
        .collect();
    names.join(", ")
}

/// A lock code, wiped when dropped.
type Lock = Zeroizing<[u8; LOCK_LENGTH]>;

/// Ask for a lock code. Neither it nor what was typed instead is ever repeated.
fn ask_lock(host: &mut impl Host, what: &str) -> Result<Lock, String> {
    let typed = ask(host, &format!("{what} (32 hexadecimal digits)"))?;
    lock_code(&typed)
}

fn lock_code(typed: &str) -> Result<Lock, String> {
    let wrong = || "a lock code is 32 hexadecimal digits; nothing was sent".to_owned();
    let typed = typed.trim();
    if typed.len() != 2 * LOCK_LENGTH || !typed.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(wrong());
    }
    let mut code = Zeroizing::new([0; LOCK_LENGTH]);
    for (index, byte) in code.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&typed[2 * index..2 * index + 2], 16).map_err(|_| wrong())?;
    }
    Ok(code)
}

/// The bits of every application a command line can name.
fn settable() -> u16 {
    NAMES.iter().fold(0, |bits, (_, c)| bits | c.bit())
}

fn applications(asked: &Apps<'_>, host: &mut impl Host) -> Result<String, String> {
    let name = asked.device.ok_or_else(|| USAGE.to_owned())?;
    let interface = if asked.nfc { "NFC" } else { "USB" };
    let disabled = if asked.disable_all {
        settable()
    } else {
        asked.disable
    };
    let (word, loss) = if disabled == 0 {
        (
            "WRITE-CONFIG",
            format!("This overwrites configuration settings on: {name}"),
        )
    } else {
        (
            "DISABLE-APPLICATIONS",
            format!(
                "WARNING: this disables {} over {interface} on: {name}\nWhatever signs in or gets \
                 codes through them stops working until they are enabled again.{}",
                listed(disabled),
                if asked.nfc || disabled & Capability::Otp.bit() == 0 {
                    ""
                } else {
                    "\nWithout otp, `ybkit info --reader` cannot read this key."
                }
            ),
        )
    };
    confirm(host, word, &loss)?;
    let unlock = if asked.lock_code {
        Some(ask_lock(host, "Current lock code")?)
    } else {
        None
    };
    session(name, host, move |before| {
        plan(asked, before, unlock.as_ref())
    })
}

/// The settings to send and what the key should report afterwards.
fn plan(
    asked: &Apps<'_>,
    before: &DeviceInfo,
    unlock: Option<&Lock>,
) -> Result<(WriteRequest, DeviceInfo), String> {
    let mut request = WriteRequest {
        auto_eject_timeout: asked.auto_eject,
        challenge_response_timeout: asked.chalresp,
        unlock: unlock.map(|code| **code),
        ..WriteRequest::default()
    };
    let mut after = before.clone();
    if let Some(seconds) = asked.auto_eject {
        after.auto_eject_timeout = Some(seconds);
    }
    if let Some(seconds) = asked.chalresp {
        after.challenge_response_timeout = Some(seconds);
    }
    if asked.enable != 0 || asked.disable != 0 || asked.enable_all || asked.disable_all {
        let interface = if asked.nfc { "NFC" } else { "USB" };
        let fields = if asked.nfc {
            before.supported_nfc.zip(before.enabled_nfc)
        } else {
            match (before.supported_usb, before.enabled_usb) {
                (Some(CapabilityBytes::Two(supported)), Some(CapabilityBytes::Two(enabled))) => {
                    Some((supported, enabled))
                }
                _ => None,
            }
        };
        let Some((supported, enabled)) = fields else {
            return Err(format!(
                "the key does not report its {interface} applications in two bytes; nothing was \
                 written"
            ));
        };
        // Two bytes are read high byte first, as `report` does.
        let supported = u16::from_be_bytes(supported);
        let enabled = u16::from_be_bytes(enabled);
        let missing = (asked.enable | asked.disable) & !supported;
        if missing != 0 {
            return Err(format!(
                "the key does not support {} over {interface}; nothing was written",
                listed(missing)
            ));
        }
        let all = if asked.enable_all {
            settable() & supported
        } else {
            0
        };
        let none = if asked.disable_all { settable() } else { 0 };
        // Bits no option names are sent back as they were read.
        let new = (enabled | asked.enable | all) & !(asked.disable | none);
        // `ybkit` writes over `USB` only, so whatever is set for `NFC` can be undone.
        if !asked.nfc && new & FIDO == 0 {
            return Err(
                "refused: this leaves neither u2f nor fido2 enabled over USB, and ybkit writes \
                 configuration only through them, so it could not be undone here; nothing was \
                 written"
                    .to_owned(),
            );
        }
        if new != enabled && asked.nfc {
            request.enabled_nfc = Some(new.to_be_bytes());
            after.enabled_nfc = Some(new.to_be_bytes());
        } else if new != enabled {
            request.enabled_usb = Some(new.to_be_bytes());
            after.enabled_usb = Some(CapabilityBytes::Two(new.to_be_bytes()));
        }
    }
    if asked.touch_eject.is_some() || asked.remote_wakeup.is_some() {
        let mut flags = before
            .device_flags
            .ok_or("the key does not report its device flags; nothing was written")?;
        for (wanted, flag) in [
            (asked.touch_eject, DeviceFlag::Eject),
            (asked.remote_wakeup, DeviceFlag::RemoteWakeup),
        ] {
            match wanted {
                Some(true) => flags |= flag.code(),
                Some(false) => flags &= !flag.code(),
                None => {}
            }
        }
        request.device_flags = Some(flags);
        after.device_flags = Some(flags);
    }
    let unchanged = request.enabled_usb.is_none()
        && request.enabled_nfc.is_none()
        && request.auto_eject_timeout.is_none()
        && request.challenge_response_timeout.is_none()
        && request.device_flags.is_none();
    if unchanged {
        return Err("the key already has these applications; nothing was written".to_owned());
    }
    Ok((request, after))
}

fn set_lock_code(args: &[&str], host: &mut impl Host) -> Result<String, String> {
    let usage = || USAGE.to_owned();
    let (mut name, mut current, mut clear) = (None, false, false);
    let mut words = args.iter();
    while let Some(&word) = words.next() {
        match word {
            "--device" => once(&mut name, value(words.next()).ok_or_else(usage)?)?,
            "--lock-code" => current = true,
            "--clear" => clear = true,
            _ => return Err(usage()),
        }
    }
    let name = name.filter(|name| !name.is_empty()).ok_or_else(usage)?;
    if clear {
        confirm(
            host,
            "CLEAR-LOCK-CODE",
            &format!(
                "This removes the configuration lock code: anyone with the key can then change \
                 its configuration: {name}"
            ),
        )?;
    } else {
        confirm(
            host,
            "SET-LOCK-CODE",
            &format!(
                "This sets the configuration lock code on: {name}\nIf the code is lost, the \
                 configuration of this key may never be changeable again."
            ),
        )?;
    }
    let unlock = if current {
        let code = ask_lock(host, "Current lock code")?;
        // Nothing can show afterwards that a change took, so a mistyped code is caught here.
        if !clear && *ask_lock(host, "Current lock code again")? != *code {
            return Err("the two current lock codes differ; nothing was sent".to_owned());
        }
        Some(code)
    } else {
        None
    };
    // All zero is how the lock is removed (`config-reference§Set Configuration Lock`).
    let new = if clear {
        Zeroizing::new([0; LOCK_LENGTH])
    } else {
        let new = ask_lock(host, "New lock code")?;
        if *new == [0; LOCK_LENGTH] {
            return Err("all zeros removes the lock; use --clear. Nothing was sent".to_owned());
        }
        if *ask_lock(host, "New lock code again")? != *new {
            return Err("the two new lock codes differ; nothing was sent".to_owned());
        }
        new
    };
    session(name, host, move |before| {
        if clear && before.locked == Some(false) {
            return Err("no lock code is set; nothing was written".to_owned());
        }
        let request = WriteRequest {
            set_lock: Some(*new),
            unlock: unlock.as_deref().copied(),
            ..WriteRequest::default()
        };
        let mut after = before.clone();
        after.locked = Some(!clear);
        Ok((request, after))
    })
}

/// Read, let `plan` decide, write once, and read again.
fn session(
    name: &str,
    host: &mut impl Host,
    plan: impl FnOnce(&DeviceInfo) -> Result<(WriteRequest, DeviceInfo), String>,
) -> Result<String, String> {
    let mut transport = host.open_hid(&device::path(name))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    // Only has to differ from another program's nonce, not to be secret.
    let nonce = u64::try_from(now.as_nanos() & u128::from(u64::MAX)).unwrap_or_default();
    let (channel, _) = device::open_channel(&mut transport, nonce.to_be_bytes())?;
    let before = read(&mut transport, channel)?;
    // `set-device-info`: keys before version 5 refuse this.
    if before.firmware.is_none_or(|[major, ..]| major < 5) {
        return Err("configuration needs firmware 5 or later; nothing was written".to_owned());
    }
    let (mut request, expected) = plan(&before)?;
    // The bytes to send are made at once, and the codes wiped out of the request, which the
    // library cannot do for itself.
    let payload = request.payload().map(Zeroizing::new);
    let unlocks = request.unlock.is_some();
    let sets_code = request.set_lock.is_some_and(|new| new != [0; LOCK_LENGTH]);
    request.unlock.zeroize();
    request.set_lock.zeroize();
    if before.locked == Some(true) && !unlocks {
        return Err("the configuration is locked: add --lock-code. Nothing was written".to_owned());
    }
    let payload = payload.map_err(|error| error.to_string())?;
    let unknown = "Whether the key took the change is unknown; it is not sent again";
    device::send(&mut transport, channel, FIDO_WRITE_COMMAND, &payload)
        .map_err(|error| format!("{error}. {unknown}"))?;
    // No page says what a success carries, so only the next read tells.
    let mut answer = ybkit::ctaphid::Answer::new(channel, FIDO_WRITE_COMMAND);
    device::receive(&mut transport, &mut answer, PACKET_LIMIT)
        .map_err(|error| format!("{error}. {unknown}"))?;
    let after = read(&mut transport, channel)
        .map_err(|error| format!("the change was sent, but reading it back failed: {error}"))?;
    let took = after.enabled_usb == expected.enabled_usb
        && after.enabled_nfc == expected.enabled_nfc
        && after.auto_eject_timeout == expected.auto_eject_timeout
        && after.challenge_response_timeout == expected.challenge_response_timeout
        && after.device_flags == expected.device_flags
        && after.locked == expected.locked;
    if !took {
        return Err(
            "the change was sent once, but the key does not report it: the lock code may be \
             wrong, or it shows only after the key is unplugged and plugged in again"
                .to_owned(),
        );
    }
    // A change from one lock code to another reads the same before and after, and no page says
    // what the write answers, so it is not reported as done.
    if sets_code && before.locked != Some(false) {
        return Err(
            "the lock code change was sent once, and is NOT verified: the key reports a lock \
             before and after, and cannot show which code it holds. Keep both the old and the new \
             code until a `config usb --lock-code` that changes a setting shows which one it takes"
                .to_owned(),
        );
    }
    Ok("the key reports the new configuration; unplug it and plug it in again".to_owned())
}

fn read(device: &mut (impl Read + Write), channel: u32) -> Result<DeviceInfo, String> {
    device::send(device, channel, FIDO_READ_COMMAND, &[])?;
    let mut answer = ybkit::ctaphid::Answer::new(channel, FIDO_READ_COMMAND);
    let data = device::receive(device, &mut answer, PACKET_LIMIT)?;
    DeviceInfo::parse(&data).map_err(|error| format!("cannot read the device information: {error}"))
}

#[cfg(test)]
#[path = "config_tests.rs"]
mod tests;
