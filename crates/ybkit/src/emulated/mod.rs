//! An in-memory `YubiKey` that is **not** one, for tests: management device information and `OATH`.
//!
//! It takes [`Command`](crate::oath::command::Command) values and answers with data and a status
//! word, as `yubico:ykoath`, `yubico:config-reference` and `yubico:set-device-info` describe. There
//! is no I/O and no cryptography; the caller supplies the `HMAC`.
//!
//! It reports itself as emulated without inventing protocol bytes: the `OATH` `SELECT` name, a free
//! identifier, is [`NAME`], and the device information gives form factor `0x00`, the documented
//! "undefined".
//!
//! Where the documents do not say what a device does, the answer is a [`Refusal`], never a status
//! word, and nothing changes.

use std::fmt;

use crate::oath::Algorithm;

mod management;
mod oath;

pub use management::Settings;

/// The name the `OATH` applet of an emulated device answers `SELECT` with.
pub const NAME: &[u8] = b"ybkit-emulated";

const SUCCESS: u16 = 0x9000;

/// The data and status word of an answer. `Debug` shows the data length, not the data.
#[derive(Clone, PartialEq, Eq)]
pub struct Response {
    /// Response data.
    pub data: Vec<u8>,
    /// Status word.
    pub status: u16,
}

impl Response {
    const fn new(data: Vec<u8>, status: u16) -> Self {
        Self { data, status }
    }

    const fn status(status: u16) -> Self {
        Self::new(Vec::new(), status)
    }
}

impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Response({:04x}, {} bytes)",
            self.status,
            self.data.len()
        )
    }
}

/// Why the emulator would not answer: nothing read says what a device does here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// A class, parameter, identifier or data the command's document does not give.
    Form,
    /// An instruction not emulated.
    Instruction(u8),
    /// An `OATH` command before `SELECT`.
    NotSelected,
    /// A management configuration write.
    ManagementWrite,
    /// `SET CODE`.
    SetCode,
    /// `SEND REMAINING`: every answer here is sent whole.
    SendRemaining,
    /// `CALCULATE` of a counter-based credential: how the counter moves is not given.
    HotpCalculate,
    /// `CALCULATE` of a credential that needs a touch.
    TouchCalculate,
    /// Calculating an only-increasing credential: the answer to a lower challenge is not given.
    OnlyIncreasing,
    /// `CALCULATE ALL` over a credential that is both counter-based and needs a touch.
    HotpTouch,
    /// A truncated response for a hash other than `SHA-1`.
    Truncation,
    /// A `PUT` whose name, type, hash, properties or key the specification does not allow for.
    Credential,
    /// A `PUT` that needs newer firmware than the device reports.
    Firmware,
    /// A length of 128 or more, which no document gives a form for.
    Length,
    /// The caller's `HMAC` returned a length that cannot be answered with.
    Hmac,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the emulated device refuses: {self:?}")
    }
}

impl std::error::Error for Refusal {}

/// Everything an emulated device keeps. Selecting the applet is not part of it.
#[derive(Clone, PartialEq, Eq)]
pub struct State {
    settings: Settings,
    credentials: Vec<oath::Credential>,
}

impl fmt::Debug for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("State")
            .field("settings", &self.settings)
            .field("credentials", &self.credentials.len())
            .finish()
    }
}

/// An emulated device. `H` computes `HMAC(key, message)` with the given hash.
pub struct Emulated<H> {
    state: State,
    selected: bool,
    hmac: H,
}

impl<H> fmt::Debug for Emulated<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Emulated")
            .field("state", &self.state)
            .field("selected", &self.selected)
            .finish_non_exhaustive()
    }
}

impl<H: Fn(Algorithm, &[u8], &[u8]) -> Vec<u8>> Emulated<H> {
    /// A device with no credentials and no code.
    pub const fn new(settings: Settings, hmac: H) -> Self {
        Self {
            state: State {
                settings,
                credentials: Vec::new(),
            },
            selected: false,
            hmac,
        }
    }

    /// What the device keeps, to compare before and after a call.
    #[must_use]
    pub const fn state(&self) -> &State {
        &self.state
    }
}
