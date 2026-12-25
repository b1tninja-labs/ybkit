//! An in-memory `YubiKey` that is **not** one, for tests: management device information, `OATH`,
//! the `OTP` status and slot configuration, and Yubico's `PIV` commands and `OpenPGP` additions.
//!
//! It takes [`Command`](crate::Command) values and answers with data and a status word, as the
//! Yubico pages named in each of its modules describe. There is no I/O and no cryptography; the
//! caller supplies the `HMAC`, and no certificate or signature is made.
//!
//! It reports itself as emulated without inventing protocol bytes: the `OATH` `SELECT` name, a free
//! identifier, is [`NAME`], and the device information gives form factor `0x00`, the documented
//! "undefined".
//!
//! Where the documents do not say what a device does, the answer is a [`Refusal`], never a status
//! word, and nothing changes.

use std::fmt;
use std::num::NonZeroUsize;

use crate::oath::Algorithm;

mod management;
mod oath;
mod openpgp;
mod otp;
mod piv;

pub use management::Settings;
pub use openpgp::OpenPgpAccess;
pub use piv::PivAccess;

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
    /// An `OATH` or `OpenPGP` command before `SELECT`.
    NotSelected,
    /// A management configuration write.
    ManagementWrite,
    /// `SET CODE`.
    SetCode,
    /// `SEND REMAINING` with nothing left to send.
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
    /// A command or option the pages do not give to the reported firmware.
    Firmware,
    /// A length of 128 or more, which no document gives a form for.
    Length,
    /// The caller's `HMAC` returned a length that cannot be answered with.
    Hmac,
    /// A `PIV` command without the authentication it is given.
    Authentication,
    /// `PIV` `GET VERSION`: the layout of the answer is not given.
    Version,
    /// `PIV` or `OpenPGP` attestation, or reading the factory `OpenPGP` attestation certificate:
    /// no certificate is made.
    Certificate,
    /// Reading `OpenPGP` attestation key data that was never written: the factory values are not
    /// given.
    KeyData,
    /// `PIV` `GET METADATA`: the widths and codes of its values are not given.
    Metadata,
    /// `PIV` `GET SERIAL` on a device with no serial number set.
    Serial,
    /// A `PIV` slot the command cannot name.
    Slot,
    /// A `PIV` move or delete from a slot with no key.
    EmptySlot,
    /// A `PIV` move onto a key: what happens to it is not given.
    Occupied,
    /// `PIV` import data that is not one key with known policies.
    Key,
    /// An `OTP` configuration whose effect is not given.
    Configuration,
    /// Writing an `OTP` slot that has an access code: how to present it is not given.
    AccessCode,
    /// The `OTP` sequence number is at its largest, and what follows is not given.
    Sequence,
    /// Writing a permanent `OpenPGP` touch policy: the write aborts, with no status word given.
    Permanent,
    /// Reading a cardholder certificate after another object was accessed: nothing read says
    /// whether a later occurrence stays selected.
    Pointer,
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
    otp: otp::Otp,
    piv: piv::Piv,
    openpgp: openpgp::OpenPgp,
}

impl fmt::Debug for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("State")
            .field("settings", &self.settings)
            .field("credentials", &self.credentials.len())
            .field("otp", &self.otp)
            .field("piv", &self.piv)
            .field("openpgp", &self.openpgp)
            .finish()
    }
}

/// An emulated device. `H` computes `HMAC(key, message)` with the given hash.
pub struct Emulated<H> {
    state: State,
    selected: bool,
    split: Option<NonZeroUsize>,
    pending: Vec<u8>,
    piv_access: PivAccess,
    openpgp_access: OpenPgpAccess,
    /// `None` until the application is selected.
    openpgp_pointer: Option<openpgp::Pointer>,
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
    /// A device with no credentials, no code, no `PIV` keys beyond the attestation key, empty
    /// `OTP` slots and no `OpenPGP` cardholder certificates.
    pub fn new(settings: Settings, hmac: H) -> Self {
        Self {
            state: State {
                settings,
                credentials: Vec::new(),
                otp: otp::Otp::default(),
                piv: piv::Piv::default(),
                openpgp: openpgp::OpenPgp::default(),
            },
            selected: false,
            split: None,
            pending: Vec::new(),
            piv_access: PivAccess::default(),
            openpgp_access: OpenPgpAccess::default(),
            openpgp_pointer: None,
            hmac,
        }
    }

    /// Send `LIST` and `CALCULATE ALL` answers at most `limit` bytes at a time, ending each part but
    /// the last with `0x6100`, for `SEND REMAINING` to fetch the rest. The specification gives
    /// `61xx` but neither the size that splits an answer nor a meaning for `xx`, so both are chosen
    /// here. Without this, answers are whole, which a real device's long answers are not.
    #[must_use]
    pub const fn split_answers(mut self, limit: NonZeroUsize) -> Self {
        self.split = Some(limit);
        self
    }

    /// What the device keeps, to compare before and after a call.
    #[must_use]
    pub const fn state(&self) -> &State {
        &self.state
    }
}
