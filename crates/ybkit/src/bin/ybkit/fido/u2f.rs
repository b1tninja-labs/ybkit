//! `fido access change-pin --u2f`: the `U2F` `PIN` of the `YubiKey` 4 `FIPS` series
//! (`ybkit::u2f`), over `CTAPHID_MSG`.
//!
//! Nothing read says how to ask whether a `PIN` is set, so the command line says it: the current `PIN`
//! is asked for unless `--no-current-pin` is given. The message is sent once. Three wrong current
//! `PIN`s block the application, and the key does not say how many are left.

use std::io::{Read, Write};

use ybkit::ctaphid::{self, Answer};
use ybkit::u2f::{LONGEST_PIN, SHORTEST_PIN, set_pin};
use zeroize::Zeroizing;

use crate::admin::{Host, ask, ask_new, confirm};
use crate::device;

/// Packets of other channels, and keepalives, to pass over before giving up.
const PACKET_LIMIT: usize = 100_000;

/// `yubico:u2f-set-pin` calls the `PIN` data bytes; here it is printable `ASCII`, so that what is
/// typed is the same bytes in every terminal.
fn check(pin: &str) -> Result<(), String> {
    if (SHORTEST_PIN..=LONGEST_PIN).contains(&pin.len())
        && pin.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
    {
        Ok(())
    } else {
        Err(format!(
            "a U2F PIN is {SHORTEST_PIN} to {LONGEST_PIN} printable ASCII characters here; nothing \
             was sent"
        ))
    }
}

/// Set the first `U2F` `PIN` (`first`) or change it, on the device at `path`, which the command line
/// called `name`.
pub fn change_pin(
    first: bool,
    path: &str,
    name: &str,
    host: &mut impl Host,
) -> Result<String, String> {
    let (word, loss) = if first {
        (
            "SET-U2F-PIN",
            format!(
                "This sets the first U2F PIN of a YubiKey 4 FIPS on: {name}\nIt cannot be removed: \
                 only a U2F reset clears it, which loses every U2F registration and ends FIPS mode \
                 for good. If a PIN is already set, this may count as one of its three tries."
            ),
        )
    } else {
        (
            "CHANGE-U2F-PIN",
            format!(
                "This changes the U2F PIN of a YubiKey 4 FIPS on: {name}\nTHREE wrong current PINs \
                 in a row BLOCK the U2F application, and the key does not say how many are left. \
                 Only a reset clears the block, which loses every U2F registration and ends FIPS \
                 mode for good."
            ),
        )
    };
    confirm(host, word, &loss)?;
    let current = if first {
        None
    } else {
        let current = ask(host, "Current U2F PIN")?;
        check(&current)?;
        Some(current)
    };
    let new = ask_new(host, "U2F PIN", check)?;
    let message = set_pin(current.as_ref().map(|pin| pin.as_bytes()), new.as_bytes())
        .map(Zeroizing::new)
        .ok_or("the U2F PIN has the wrong length; nothing was sent")?;
    let mut transport = host.open_hid(path)?;
    send(&mut transport, &message)
}

/// Ask for a channel, then send the message, once.
fn send(transport: &mut (impl Read + Write), message: &[u8]) -> Result<String, String> {
    let (channel, capabilities) = device::open_channel(transport, super::nonce())?;
    if capabilities & ctaphid::CAPABILITY_NMSG != 0 {
        return Err("this device takes no U2F messages; only CTAPHID_INIT was sent".to_owned());
    }
    let unknown = "Whether the PIN changed, or a try was used, is unknown; it is not sent again";
    device::send(transport, channel, ctaphid::MSG, message)
        .map_err(|error| format!("{error}. {unknown}"))?;
    let mut answer = Answer::new(channel, ctaphid::MSG);
    let answer = device::receive(transport, &mut answer, PACKET_LIMIT)
        .map_err(|error| format!("{error}. {unknown}"))?;
    let status = <[u8; 2]>::try_from(answer.as_slice())
        .map(u16::from_be_bytes)
        .map_err(|_| format!("the answer is not a status word. {unknown}"))?;
    match status {
        0x9000 => Ok("the U2F PIN is set".to_owned()),
        0x63c0 => Err(
            "the key answered 63C0: the current PIN is wrong. One of its three tries in a row is \
             used; it does not say how many are left. Nothing is retried"
                .to_owned(),
        ),
        0x6983 => Err(
            "the key answered 6983: the U2F PIN is blocked. Only a U2F reset clears it, which ends \
             FIPS mode for good"
                .to_owned(),
        ),
        0x6700 => Err("the key answered 6700: it does not take a PIN of this length".to_owned()),
        0x6d00 => Err(
            "the key answered 6D00: it has no U2F PIN. Only the YubiKey 4 FIPS series and other \
             FIPS keys before version 5 are documented to"
                .to_owned(),
        ),
        other => Err(format!(
            "the key answered {other:04X}; the PIN is not confirmed changed"
        )),
    }
}

#[cfg(test)]
#[path = "../u2f_tests.rs"]
mod tests;
