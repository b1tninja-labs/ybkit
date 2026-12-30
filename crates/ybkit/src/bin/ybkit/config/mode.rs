//! `config mode`: which `USB` interfaces a key before the 5 series has. Over `--device` it is the
//! vendor command of the `FIDO` `HID` interface, over `--reader` the `OTP` application's slot `11`
//! (`ybkit::management::Mode`). One write, never again.
//!
//! **A mode is taken only if it keeps the way it is set**, so that the same command can set another:
//! `U2F` over `--device`, the `OTP` and smart-card interfaces over `--reader`. That leaves out `OTP`
//! alone, and `CCID` alone: nothing read says the `OTP` application answers over the smart card when
//! the `OTP` interface is off. The eject flag belongs to `CCID` alone (`yubico:ykdef`), so it is not
//! offered, and no eject time is sent.

use std::time::{SystemTime, UNIX_EPOCH};

use ybkit::management::{FIDO_MODE_COMMAND, Mode};
use ybkit::otp::status::read_status;
use ybkit::{Command, otp};

use super::{PACKET_LIMIT, read};
use crate::admin::{Host, apdu, confirm, exchange, select, value};
use crate::device;

/// `yubico:ykdef`'s `DEFAULT_CHAL_TIMEOUT`.
const DEFAULT_CHALRESP: u8 = 15;

const NAMES: [(&str, Mode); 7] = [
    ("otp", Mode::Otp),
    ("ccid", Mode::Ccid),
    ("otp+ccid", Mode::OtpCcid),
    ("u2f", Mode::U2f),
    ("otp+u2f", Mode::OtpU2f),
    ("u2f+ccid", Mode::U2fCcid),
    ("otp+u2f+ccid", Mode::OtpU2fCcid),
];

const USAGE: &str = "usage:
  ybkit config mode <mode> (--device <HID path or Windows instance id> | --reader <name>)
                   [--chalresp-timeout <1-255 seconds, default 15>]
Keys before the 5 series. --device sets u2f, otp+u2f, u2f+ccid or otp+u2f+ccid; --reader sets
otp+ccid or otp+u2f+ccid.";

#[derive(Clone, Copy)]
enum Route<'a> {
    Device(&'a str),
    Reader(&'a str),
}

/// Whether the command can be sent the same way once the key is in `mode`.
fn can_return(mode: Mode, route: Route<'_>) -> bool {
    match route {
        Route::Device(_) => mode.u2f(),
        Route::Reader(_) => mode.otp() && mode.ccid(),
    }
}

/// What the key no longer has in `mode`, and what stops with it.
fn gone(mode: Mode) -> Vec<&'static str> {
    [
        (
            mode.otp(),
            "OTP: a touch types nothing, and programs cannot use the slots over USB",
        ),
        (
            mode.u2f(),
            "U2F/FIDO: signing in with the key stops, and so does `ybkit --device`",
        ),
        (
            mode.ccid(),
            "CCID: OATH, PIV and OpenPGP stop, and so does `ybkit --reader`",
        ),
    ]
    .iter()
    .filter(|(kept, _)| !kept)
    .map(|&(_, lost)| lost)
    .collect()
}

fn before_5(major: u8) -> Result<(), String> {
    if matches!(major, 3 | 4) {
        Ok(())
    } else {
        Err(format!(
            "switching modes is for keys of firmware 3 and 4, and this one reports {major}; \
             nothing was written (`ybkit config usb` is for the 5 series)"
        ))
    }
}

/// Carry out `ybkit config mode <words>`.
pub fn run(words: &[&str], host: &mut impl Host) -> Result<String, String> {
    let usage = || USAGE.to_owned();
    let [name, rest @ ..] = words else {
        return Err(usage());
    };
    let &(name, mode) = NAMES
        .iter()
        .find(|(known, _)| known == name)
        .ok_or_else(usage)?;
    let (mut route, mut timeout) = (None, None);
    let mut words = rest.iter();
    while let Some(&word) = words.next() {
        match word {
            "--device" | "--reader" => {
                let target = value(words.next())
                    .filter(|target| !target.is_empty())
                    .ok_or_else(usage)?;
                let given = if word == "--device" {
                    Route::Device(target)
                } else {
                    Route::Reader(target)
                };
                if route.replace(given).is_some() {
                    return Err(usage());
                }
            }
            "--chalresp-timeout" => {
                let seconds: u8 = words
                    .next()
                    .and_then(|word| word.parse().ok())
                    .filter(|&seconds| seconds != 0)
                    .ok_or_else(usage)?;
                if timeout.replace(seconds).is_some() {
                    return Err(usage());
                }
            }
            _ => return Err(usage()),
        }
    }
    let route = route.ok_or_else(usage)?;
    let timeout = timeout.unwrap_or(DEFAULT_CHALRESP);
    if !can_return(mode, route) {
        return Err(format!(
            "refused: in mode {name} ybkit could not be sure of setting another one this way, so it \
             might not be undone; nothing was sent\n{USAGE}"
        ));
    }
    let (Route::Device(target) | Route::Reader(target)) = route;
    let lost = gone(mode);
    let lost = if lost.is_empty() {
        "Every interface stays.".to_owned()
    } else {
        format!("The key will NO LONGER have:\n  {}", lost.join("\n  "))
    };
    confirm(
        host,
        "SWITCH-MODE",
        &format!(
            "This sets the USB mode to {name} on: {target}\n{lost}\nThe challenge-response timeout \
             becomes {timeout} s, auto-eject off. The new mode keeps the way used here, so another \
             `config mode` sent the same way can change it back. These bytes are put together from \
             Yubico's pages and have not been tried on a key."
        ),
    )?;
    match route {
        Route::Device(target) => over_fido(target, mode, timeout, host)?,
        Route::Reader(target) => over_ccid(target, mode, timeout, host)?,
    }
    Ok(format!(
        "the key accepted mode {name}. NOT verified: unplug it, plug it in again and check which \
         interfaces appear"
    ))
}

fn over_fido(target: &str, mode: Mode, timeout: u8, host: &mut impl Host) -> Result<(), String> {
    let mut transport = host.open_hid(&device::path(target))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    // Only has to differ from another program's nonce, not to be secret.
    let nonce = u64::try_from(now.as_nanos() & u128::from(u64::MAX)).unwrap_or_default();
    let (channel, _) = device::open_channel(&mut transport, nonce.to_be_bytes())?;
    let found = read(&mut transport, channel).map_err(|error| {
        format!("{error}. The firmware is not known, so nothing was written; try --reader")
    })?;
    let [major, ..] = found
        .firmware
        .ok_or("the key does not report its firmware; nothing was written (try --reader)")?;
    before_5(major)?;
    let unknown = "Whether the key took the mode is unknown; it is not sent again";
    device::send(
        &mut transport,
        channel,
        FIDO_MODE_COMMAND,
        &mode.record(timeout),
    )
    .map_err(|error| format!("{error}. {unknown}"))?;
    let mut answer = ybkit::ctaphid::Answer::new(channel, FIDO_MODE_COMMAND);
    device::receive(&mut transport, &mut answer, PACKET_LIMIT)
        .map_err(|error| format!("{error}. {unknown}"))?;
    Ok(())
}

fn over_ccid(target: &str, mode: Mode, timeout: u8, host: &mut impl Host) -> Result<(), String> {
    let open = apdu(
        &Command {
            cla: 0x00,
            ins: 0xa4,
            p1: 0x04,
            p2: 0x00,
            data: otp::AID.to_vec(),
        },
        false,
    )?;
    let status = apdu(&read_status(), false)?;
    let write = apdu(&mode.command(timeout), false)?;
    host.with_card(target, &mut |card| {
        select(card, &open, "OTP")?;
        let (data, word) = exchange(card, &status, "read OTP status")?;
        let found = (word == 0x9000)
            .then(|| otp::status::Status::parse(&data))
            .flatten()
            .ok_or("the OTP status cannot be read; nothing was written")?;
        before_5(found.major)?;
        match exchange(card, &write, "set the mode")?.1 {
            0x9000 => Ok(String::new()),
            word => Err(format!(
                "set the mode: the card answered {word:04X}. The mode is not confirmed changed"
            )),
        }
    })?;
    Ok(())
}
