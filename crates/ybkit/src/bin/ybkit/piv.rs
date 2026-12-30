//! `PIV`: change the `PIN` or `PUK`, unblock the `PIN`, reset.

use ybkit::piv::{PIN_FIELD_LENGTH, RESET_NOT_BLOCKED, command, pin_field, puk_field};

use zeroize::{Zeroize, Zeroizing};

use crate::admin::{Host, apdu, ask, ask_new, confirm, exchange, select};

/// What to do.
#[derive(Debug, Clone, Copy)]
pub enum Action {
    /// `CHANGE REFERENCE DATA` of the `PIN`.
    ChangePin,
    /// `CHANGE REFERENCE DATA` of the `PUK`.
    ChangePuk,
    /// `RESET RETRY COUNTER`.
    UnblockPin,
    /// Yubico's reset.
    Reset,
}

impl Action {
    /// The action a word of the command line names.
    pub fn parse(word: &str) -> Option<Self> {
        match word {
            "change-pin" => Some(Self::ChangePin),
            "change-puk" => Some(Self::ChangePuk),
            "unblock-pin" => Some(Self::UnblockPin),
            "reset" => Some(Self::Reset),
            _ => None,
        }
    }
}

/// The field a `PIN` or `PUK` travels in, wiped when dropped.
type Field = Zeroizing<[u8; PIN_FIELD_LENGTH]>;

#[derive(Clone, Copy)]
enum Kind {
    Pin,
    Puk,
}

impl Kind {
    const fn name(self) -> &'static str {
        match self {
            Self::Pin => "PIN",
            Self::Puk => "PUK",
        }
    }

    fn field(self, typed: &str) -> Result<Field, String> {
        let field = match self {
            Self::Pin => pin_field(typed.as_bytes()).ok_or_else(|| {
                "a PIV PIN is 6 to 8 printable ASCII characters; nothing was sent".to_owned()
            }),
            Self::Puk => puk_field(typed.as_bytes()).ok_or_else(|| {
                "a PIV PUK is exactly 8 printable ASCII characters here; nothing was sent"
                    .to_owned()
            }),
        };
        field.map(Zeroizing::new)
    }
}

/// The current secret of one kind, then the new one of another.
fn ask_both(host: &mut impl Host, current: Kind, new: Kind) -> Result<(Field, Field), String> {
    let typed = ask(host, &format!("Current {}", current.name()))?;
    let current = current.field(&typed)?;
    let typed = ask_new(host, new.name(), |typed| new.field(typed).map(drop))?;
    Ok((current, new.field(&typed)?))
}

/// Carry out one action on the card in `reader`.
pub fn run(action: Action, reader: &str, host: &mut impl Host) -> Result<String, String> {
    // Which secret a wrong answer counts against, and what to say on success.
    let (request, what, counted, done) = match action {
        Action::ChangePin => {
            let (current, new) = ask_both(host, Kind::Pin, Kind::Pin)?;
            let request = command::change_pin(&current, &new);
            (request, "change PIN", "PIN", "the PIV PIN is changed")
        }
        Action::ChangePuk => {
            let (current, new) = ask_both(host, Kind::Puk, Kind::Puk)?;
            let request = command::change_puk(&current, &new);
            (request, "change PUK", "PUK", "the PIV PUK is changed")
        }
        Action::UnblockPin => {
            let (puk, new) = ask_both(host, Kind::Puk, Kind::Pin)?;
            let request = command::unblock_pin(&puk, &new);
            (
                request,
                "unblock PIN",
                "PUK",
                "the PIV PIN is set and unblocked",
            )
        }
        Action::Reset => {
            confirm(
                host,
                "ERASE-PIV",
                &format!("This erases the PIV keys and certificates on: {reader}"),
            )?;
            (
                command::reset(),
                "PIV reset",
                "",
                "the PIV application is reset",
            )
        }
    };
    let select_piv = apdu(&command::select(), true)?;
    let mut request: ybkit::Command = request;
    let bytes = apdu(&request, false).map(Zeroizing::new);
    request.data.zeroize();
    let request = bytes?;
    host.with_card(reader, &mut |card| {
        select(card, &select_piv, "PIV")?;
        match exchange(card, &request, what)?.1 {
            0x9000 => Ok(done.to_owned()),
            status => Err(format!(
                "{what}: the card answered {status:04X}: {}",
                meaning(action, status, counted)
            )),
        }
    })
}

/// `nist:sp800-73pt2-5§3.2.2` and `§3.2.3`, `yubico:piv-reset`, and for 15 the `PIV` commands page.
fn meaning(action: Action, status: u16, counted: &str) -> String {
    match (action, status) {
        (Action::Reset, RESET_NOT_BLOCKED) => {
            "not reset. The PIN and the PUK must both be blocked \
             first. ybkit does not block them for you"
                .to_owned()
        }
        (Action::Reset, _) => "not reset".to_owned(),
        (_, 0x63c0..=0x63cf) => {
            let tries = status & 0x0f;
            let more = if tries == 15 { " or more" } else { "" };
            format!("the {counted} was wrong. {counted} tries left: {tries}{more}")
        }
        (_, 0x6983) => format!("the {counted} is blocked. {counted} tries left: 0"),
        (_, 0x6a80) => "the card refused the data; it may not take these characters".to_owned(),
        _ => "not done".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use zeroize::Zeroizing;

    use super::Kind;

    #[test]
    fn a_pin_field_is_held_in_a_buffer_that_is_wiped() {
        let field: Zeroizing<[u8; 8]> = Kind::Pin.field("123456").unwrap();
        assert_eq!(*field, *b"123456\xff\xff");
    }
}
