//! The smart-card side: the system's `PC/SC` service, over `pcsckit`, which carries bytes only.

use std::ffi::CString;

use pcsckit::{Card, Transaction, list_readers};

/// Something that takes a command `APDU` and gives the card's answer, status word included.
pub trait Transmit {
    /// Send one command. No chaining, no `GET RESPONSE`, no retry.
    fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>, String>;
}

struct Link<'a, 'card>(&'a mut Transaction<'card>);

impl Transmit for Link<'_, '_> {
    fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>, String> {
        let mut answer = vec![0; 4096];
        let length = self
            .0
            .transmit(command, &mut answer)
            .map_err(|error| error.to_string())?;
        answer.truncate(length);
        Ok(answer)
    }
}

/// The names of the readers.
pub fn readers() -> Result<Vec<String>, String> {
    let names = list_readers().map_err(|error| error.to_string())?;
    Ok(names
        .iter()
        .map(|name| name.to_string_lossy().into_owned())
        .collect())
}

/// Connect to the reader named and hold the card while `session` runs. The card is reset when the
/// connection closes, so no verified `PIN` outlives the command.
pub fn with_card(
    reader: &str,
    session: &mut dyn FnMut(&mut dyn Transmit) -> Result<String, String>,
) -> Result<String, String> {
    let name = CString::new(reader).map_err(|_| "a reader name has no NUL in it")?;
    let mut card = Card::connect(&name)
        .map_err(|error| format!("cannot connect to the reader named: {error}"))?;
    let mut held = card
        .transaction()
        .map_err(|error| format!("cannot hold the card: {error}"))?;
    session(&mut Link(&mut held))
}
