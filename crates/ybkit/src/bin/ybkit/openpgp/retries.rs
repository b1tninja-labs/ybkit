//! `openpgp set-retries` (`yubico:openpgp-pin-retries`): `INS` `F2` of Yubico's applet, after the
//! admin `PIN`. The page is about the `ykneo-openpgp` applet 1.0.7 and later; that a later
//! `YubiKey` takes the same is inferred.

use gpgkit::{Command, Password, Status};
use zeroize::{Zeroize, Zeroizing};

use super::{Which, ask_current, attempt, ready, select_application, value};
use crate::admin::{Host, confirm, exchange};

/// `INS` that answers the applet's version, three bytes.
const VERSION: [u8; 4] = [0x00, 0xf1, 0x00, 0x00];
/// The first version the page gives.
const FIRST_VERSION: [u8; 3] = [1, 0, 7];
/// The most tries `ybkit` sets. The page states no limit; this one is its own.
const MOST: u8 = 99;

fn tries(word: &str) -> Option<u8> {
    word.parse().ok().filter(|count| (1..=MOST).contains(count))
}

/// `words` are the three counts: user `PIN`, reset code, admin `PIN`.
pub fn run(words: [&str; 3], reader: &str, host: &mut impl Host) -> Result<String, String> {
    let [Some(user), Some(reset), Some(admin)] = words.map(tries) else {
        return Err(format!(
            "set-retries takes three counts of 1 to {MOST}: user PIN, reset code, admin PIN; \
             nothing was sent"
        ));
    };
    confirm(
        host,
        "SET-OPENPGP-RETRIES",
        &format!(
            "This sets the OpenPGP tries to {user} (user PIN), {reset} (reset code) and {admin} \
             (admin PIN) on: {reader}\nALL PINs RETURN TO THE DEFAULTS: user PIN 123456, admin PIN \
             12345678. Change them at once.\nYubico describes this for its ykneo-openpgp applet \
             1.0.7 and later. That a later YubiKey does the same is inferred."
        ),
    )?;
    let pin = ask_current(host, Which::Admin)?;
    host.with_card(reader, &mut |card| {
        select_application(card)?;
        let version = exchange(card, &VERSION, "read the applet version")?;
        match version {
            (data, 0x9000) if data.len() == 3 && data.as_slice() >= FIRST_VERSION.as_slice() => {}
            (_, word) => {
                return Err(format!(
                    "this card does not answer as Yubico's applet 1.0.7 or later (status \
                     {word:04X}); no PIN was sent"
                ));
            }
        }
        let (status, kdf) = ready(card, Which::Admin)?;
        // The defaults would be stored plain, and a KDF card is sent derived values.
        if kdf.is_some() {
            return Err(
                "this card takes derived (KDF) PINs, and what this command would leave is not \
                 known; no PIN was sent"
                    .to_owned(),
            );
        }
        let pin = value(None, Which::Admin, &pin);
        Which::Admin.fits(&status, &pin)?;
        let verify = Command::verify(Password::Admin, &pin).map_err(|error| error.to_string())?;
        attempt(
            card,
            &verify,
            Some(&status),
            Which::Admin,
            "verify admin PIN",
        )?;
        let mut command = Zeroizing::new([0x00, 0xf2, 0x00, 0x00, 0x03, user, reset, admin]);
        let answer = exchange(card, command.as_slice(), "set the PIN retries");
        command.zeroize();
        match Status::from_word(answer?.1) {
            Status::Success => Ok(format!(
                "the OpenPGP tries are {user}, {reset} and {admin}. The PINs are the defaults: \
                 change them"
            )),
            other => Err(format!(
                "set the PIN retries: the card answered {:04X}",
                other.word()
            )),
        }
    })
}
