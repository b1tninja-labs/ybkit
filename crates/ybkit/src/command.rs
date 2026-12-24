//! A command as header and data. How it travels is the caller's business.

use std::fmt;

/// One command. `Debug` shows the header and the data length, never the data, which can hold a key.
#[derive(Clone, PartialEq, Eq)]
pub struct Command {
    /// Class byte.
    pub cla: u8,
    /// Instruction byte.
    pub ins: u8,
    /// First parameter.
    pub p1: u8,
    /// Second parameter.
    pub p2: u8,
    /// Command data.
    pub data: Vec<u8>,
}

impl fmt::Debug for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            cla,
            ins,
            p1,
            p2,
            data,
        } = self;
        write!(
            f,
            "Command({cla:02x} {ins:02x} {p1:02x} {p2:02x}, {} bytes)",
            data.len()
        )
    }
}
