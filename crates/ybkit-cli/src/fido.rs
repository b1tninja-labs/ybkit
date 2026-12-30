//! `authenticatorReset` over `CTAPHID` (`fido:ctap-2.3§6.6`).

use std::time::{SystemTime, UNIX_EPOCH};

use crate::admin::{Host, confirm};
use crate::device;

/// Reset the `FIDO` application of the device at `path`, which the command line called `name`.
pub fn reset(path: &str, name: &str, host: &mut impl Host) -> Result<String, String> {
    confirm(
        host,
        "ERASE-FIDO",
        &format!("This erases EVERY FIDO and U2F credential and the FIDO PIN on: {name}"),
    )?;
    host.say(
        "The key accepts this only within 10 seconds of being powered up. Unplug it, plug it \
         back into the same port, then press Enter at once. When it blinks, touch it (some keys \
         want a long touch).",
    );
    host.read_line()?;
    let mut transport = host.open_hid(path)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let nonce = u64::try_from(now.as_nanos() & u128::from(u64::MAX)).unwrap_or_default();
    host.say("Sending the reset. Touch the key now.");
    match device::reset(&mut transport, nonce.to_be_bytes())? {
        0x00 => Ok("the FIDO application is reset".to_owned()),
        status => Err(format!(
            "FIDO reset: the key answered {status:#04x}: {}",
            meaning(status)
        )),
    }
}

/// `§6.6` and the status codes of `§8.2`.
fn meaning(status: u8) -> &'static str {
    match status {
        0x27 => {
            "denied: the touch was refused, or this key does not take a reset over USB. Nothing \
             was erased"
        }
        0x2f => "no touch in time. Nothing was erased",
        0x30 => {
            "not allowed: more than 10 seconds since the key was powered up. Unplug it, plug it \
             in and run the command again"
        }
        _ => "not reset",
    }
}
