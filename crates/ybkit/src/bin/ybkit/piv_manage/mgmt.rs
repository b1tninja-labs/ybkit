//! The management key (`yubico:piv-set-mgmt-key`, `piv-commands`) and the retry counts
//! (`yubico:piv-extensions§SET PIN RETRIES`).

use ybkit::Command;
use ybkit::piv::auth::ManagementKeyAlgorithm;
use ybkit::piv::{self, Instruction, ManagementKeyTouch, command};
use zeroize::{Zeroize, Zeroizing};

use super::card::{
    Key, algorithm_name, ask_management_key, ask_pin, authenticate, change, hex_key, key_length,
    management_key, open, parts, refused, require, send, unlock, verify_pin,
};
use crate::admin::{Host, ask_new, confirm};
use crate::pcsc::Transmit;
use crate::report::hex;

/// `AES` management keys (`yubico:piv-commands`, "Set management key").
const AES_SINCE: [u8; 3] = [5, 4, 2];
/// The touch requirement "is available on only 4 and 5" (the same section).
const TOUCH_SINCE: [u8; 3] = [4, 0, 0];

/// `SET MANAGEMENT KEY`. For `Triple-DES` it is the library's, as the page shows it. **For `AES`
/// the data is inferred:** the page gives `03 9B 18 <key>` as algorithm, slot and length, and
/// `piv-commands` that `AES` keys of 16, 24 and 32 bytes are taken; the algorithm bytes are those of
/// `piv-auth-mgmt`. No page shows this command for `AES`.
fn set_key(algorithm: ManagementKeyAlgorithm, key: &[u8], touch: bool) -> Result<Command, String> {
    let touch = if touch {
        ManagementKeyTouch::Always
    } else {
        ManagementKeyTouch::Never
    };
    if algorithm == ManagementKeyAlgorithm::TripleDes {
        let key = <&[u8; 24]>::try_from(key).map_err(|_| "a Triple-DES key is 24 bytes")?;
        return Ok(command::set_management_key(key, touch));
    }
    let length = u8::try_from(key.len()).map_err(|_| "a management key too long")?;
    let mut data = vec![algorithm.code(), piv::SLOT_MANAGEMENT_KEY, length];
    data.extend_from_slice(key);
    Ok(Command {
        cla: 0x00,
        ins: Instruction::SetManagementKey.code(),
        p1: piv::SET_MANAGEMENT_KEY_P1,
        p2: if touch == ManagementKeyTouch::Always {
            piv::SET_MANAGEMENT_KEY_P2_TOUCH
        } else {
            piv::SET_MANAGEMENT_KEY_P2_NO_TOUCH
        },
        data,
    })
}

/// Ask for the new key twice.
fn ask_new_key(host: &mut impl Host) -> Result<Key, String> {
    let wrong = "a management key is 32, 48 or 64 hexadecimal digits; nothing was sent";
    let typed = ask_new(host, "management key (hexadecimal)", |typed| {
        hex_key(typed).map(drop).ok_or_else(|| wrong.to_owned())
    })?;
    hex_key(&typed).ok_or_else(|| wrong.to_owned())
}

/// A new random key, shown before it is sent, so that it cannot be set and then lost.
fn generate_key(algorithm: ManagementKeyAlgorithm, host: &mut impl Host) -> Result<Key, String> {
    let mut key = Zeroizing::new(vec![0; key_length(algorithm)]);
    host.random(&mut key)?;
    let text = Zeroizing::new(hex(&key));
    host.say(&format!(
        "new {} management key. KEEP IT, and the current one, until this command says which is in \
         force:\n{}",
        algorithm_name(algorithm),
        text.as_str()
    ));
    Ok(key)
}

pub fn change_key(
    wanted: Option<ManagementKeyAlgorithm>,
    generate: bool,
    touch: bool,
    reader: &str,
    host: &mut impl Host,
) -> Result<String, String> {
    // A key to be drawn needs its length before the card is opened.
    if generate && wanted.is_none() {
        return Err("--generate needs --algorithm tdes|aes128|aes192|aes256".to_owned());
    }
    let untouched = if touch {
        ""
    } else {
        "\nWithout --touch the new key needs no touch, whatever the current one needs"
    };
    confirm(
        host,
        "CHANGE-MANAGEMENT-KEY",
        &format!(
            "This replaces the PIV management key on: {reader}\nIf the new key is lost, only a PIV \
             reset, which erases every key, brings management back{untouched}"
        ),
    )?;
    let current = ask_management_key(host)?;
    let new = match wanted {
        Some(algorithm) if generate => generate_key(algorithm, host)?,
        _ => {
            let new = ask_new_key(host)?;
            if wanted.is_some_and(|algorithm| new.len() != key_length(algorithm)) {
                return Err(
                    "the new key does not have the length of that algorithm; nothing was sent"
                        .to_owned(),
                );
            }
            new
        }
    };
    if touch {
        host.say("afterwards, using the management key needs a touch");
    }
    host.say("if the current key needs a touch, touch it when the card asks");
    let change = Change {
        wanted,
        touch,
        current,
        new,
    };
    let mut drops_touch = false;
    let done = host.with_card(reader, &mut |card| {
        change.send(card, false, &mut drops_touch)
    })?;
    if !drops_touch {
        return Ok(done);
    }
    // Nothing but reads was sent. The card is let go of while the person is asked.
    confirm(
        host,
        "DROP-TOUCH",
        "The current management key needs a touch. The new one will NOT: any program with the key \
         can then use it unnoticed. Give --touch to keep the requirement",
    )?;
    host.with_card(reader, &mut |card| {
        change.send(card, true, &mut drops_touch)
    })
}

/// What `change_key` sends.
struct Change {
    wanted: Option<ManagementKeyAlgorithm>,
    touch: bool,
    current: Key,
    new: Key,
}

impl Change {
    /// Unless dropping the touch was `agreed` to, a key that needs a touch is not replaced by one that
    /// does not: `drops_touch` is set and nothing is changed.
    fn send(
        &self,
        card: &mut dyn Transmit,
        agreed: bool,
        drops_touch: &mut bool,
    ) -> Result<String, String> {
        let version = open(card)?;
        let (old_algorithm, old_touch) = management_key(card, version)?;
        if old_touch == Some(true) && !self.touch && !agreed {
            *drops_touch = true;
            return Ok(String::new());
        }
        let algorithm = self.wanted.unwrap_or(old_algorithm);
        if algorithm != ManagementKeyAlgorithm::TripleDes {
            require(version, AES_SINCE, "an AES management key")?;
        }
        if self.touch {
            require(version, TOUCH_SINCE, "a touch requirement")?;
        }
        if self.new.len() != key_length(algorithm) {
            return Err(format!(
                "a {} key is {} bytes; nothing was changed",
                algorithm_name(algorithm),
                key_length(algorithm)
            ));
        }
        authenticate(card, old_algorithm, &self.current)?;
        let mut request = set_key(algorithm, &self.new, self.touch)?;
        let framed = parts(&request, false);
        request.data.zeroize();
        let what = "set management key";
        match send(card, &framed?, what) {
            Ok((_, 0x9000)) => {}
            Ok((_, status)) => return Err(refused(what, status)),
            Err(error) => {
                return Err(format!(
                    "{error}. The new key may be in force. Keep both the old and the new key until \
                     one of them authenticates"
                ));
            }
        }
        // Shows that the card holds the key that was meant.
        unlock(card, version, &self.new).map_err(|error| {
            format!(
                "the card took the command, but the new key did not authenticate afterwards: \
                 {error}. Keep both the old and the new key"
            )
        })?;
        Ok(format!(
            "the PIV management key is changed ({}), and the new one authenticates",
            algorithm_name(algorithm)
        ))
    }
}

pub fn set_retries(
    pin_tries: u8,
    puk_tries: u8,
    reader: &str,
    host: &mut impl Host,
) -> Result<String, String> {
    confirm(
        host,
        "RESET-PIN-AND-PUK",
        &format!(
            "This sets {pin_tries} PIN tries and {puk_tries} PUK tries on: {reader}\nIt also puts \
             the PIN and the PUK back to their DEFAULTS, which anyone knows (PIN 123456, PUK \
             12345678). Change both afterwards"
        ),
    )?;
    let key = ask_management_key(host)?;
    let pin = ask_pin(host)?;
    host.with_card(reader, &mut |card| {
        let version = open(card)?;
        unlock(card, version, &key)?;
        verify_pin(card, version, &pin)?;
        change(
            card,
            &command::set_pin_retries(pin_tries, puk_tries),
            "set PIN retries",
        )?;
        Ok(format!(
            "PIN tries: {pin_tries}, PUK tries: {puk_tries}. The PIN and the PUK are now the \
             DEFAULTS: change them with `piv change-pin` and `piv change-puk`"
        ))
    })
}
