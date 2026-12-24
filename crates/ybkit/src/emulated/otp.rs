//! The `OTP` status read and slot configuration on the emulated device
//! (`yubico:otp-read-status`, `yubico:otp-configure-slot`, `yubico:otp-commands`, `yubico:ykdef`).
//!
//! `SELECT` is not answered: the two examples of it differ in length, so calling
//! [`Emulated::otp`] is addressing the applet. No secret of a configuration is kept.

use super::{Emulated, Refusal, Response, SUCCESS};
use crate::Command;
use crate::otp::Slot;
use crate::otp::StatusBit;
use crate::otp::config::{
    CONFIG_LENGTH, CONFIGURE_INS, ConfigFlag, ExtFlag, FIXED_LENGTH, TicketFlag,
};
use crate::otp::status::READ_STATUS_INS;

/// Where `config_st` keeps what is looked at.
const ACCESS_CODE: std::ops::Range<usize> = 38..44;
const FIXED_SIZE: usize = 44;
const EXT_FLAGS: usize = 45;
const TICKET_FLAGS: usize = 46;
/// The ticket bit `ykdef` gives to both `OATH-HOTP` and challenge-response.
const OATH_HOTP_OR_CHALLENGE: u8 = 0x40;
/// The configuration bit both challenge-response modes set.
const CHALLENGE_RESPONSE: u8 = 0x20;
const RESERVED: std::ops::Range<usize> = 48..50;
const CONFIG_FLAGS: usize = 47;
const CRC: usize = 50;

/// What the `OTP` application keeps.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Otp {
    sequence: u8,
    /// Per slot: `None` when empty, else whether a non-zero access code protects it.
    protected: [Option<bool>; 2],
}

/// Refuse a flag `ykdef` gives to later hardware than this.
fn newer_flags(config: &[u8; CONFIG_LENGTH], firmware: [u8; 3]) -> Result<(), Refusal> {
    let [major, minor, _] = firmware;
    let ticket = config[TICKET_FLAGS];
    let flags = config[CONFIG_FLAGS];
    let two = major >= 2;
    // `OATH-HOTP` is 2.1; with the challenge-response configuration bit it is 2.2.
    let shared = ticket & OATH_HOTP_OR_CHALLENGE != 0;
    let early = (!two && (config[EXT_FLAGS] != 0 || flags & ConfigFlag::ManualUpdate.code() != 0))
        || (shared && (major, minor) < (2, 1))
        || (shared && flags & CHALLENGE_RESPONSE != 0 && (major, minor) < (2, 2));
    if early {
        Err(Refusal::Firmware)
    } else {
        Ok(())
    }
}

impl<H> Emulated<H> {
    /// Answer a command sent to the `OTP` application over `CCID`.
    ///
    /// The `CRC` of a configuration is **not** checked, since no page read gives its algorithm.
    ///
    /// # Errors
    ///
    /// Where nothing read says what a device does; see [`Refusal`]. Nothing changes then.
    pub fn otp(&mut self, command: &Command) -> Result<Response, Refusal> {
        match command.ins {
            READ_STATUS_INS => {
                if (command.cla, command.p1, command.p2) != (0, 0, 0) || !command.data.is_empty() {
                    return Err(Refusal::Form);
                }
                if self.state.settings.firmware[0] < 3 {
                    return Err(Refusal::Firmware);
                }
            }
            CONFIGURE_INS => self.configure(command)?,
            other => return Err(Refusal::Instruction(other)),
        }
        Ok(Response::new(self.status(), SUCCESS))
    }

    /// `status_st`. The order of the two touch-level bytes is read off the manual's examples,
    /// which carry the status bits in the first. No page says which configurations need a touch,
    /// so those bits stay clear.
    fn status(&self) -> Vec<u8> {
        let [one, two] = self.state.otp.protected;
        let [major, minor, build] = self.state.settings.firmware;
        // The valid bits start at firmware 2.1.
        let reports = (major, minor) >= (2, 1);
        let mut bits = 0;
        if reports && one.is_some() {
            bits |= StatusBit::Config1Valid.code();
        }
        if reports && two.is_some() {
            bits |= StatusBit::Config2Valid.code();
        }
        vec![major, minor, build, self.state.otp.sequence, bits, 0]
    }

    fn configure(&mut self, command: &Command) -> Result<(), Refusal> {
        let (index, oldest) = match Slot::from_code(command.p1) {
            Some(Slot::Config1) => (0, 1),
            Some(Slot::Config2) => (1, 2),
            _ => return Err(Refusal::Form),
        };
        let Ok(config) = <&[u8; CONFIG_LENGTH]>::try_from(command.data.as_slice()) else {
            return Err(Refusal::Form);
        };
        if (command.cla, command.p2) != (0, 0) {
            return Err(Refusal::Form);
        }
        // "Disabled after 5.x" over `CCID`; the page's own example writes on 5.3.
        let major = self.state.settings.firmware[0];
        if major < oldest || major > 5 {
            return Err(Refusal::Firmware);
        }
        if usize::from(config[FIXED_SIZE]) > FIXED_LENGTH
            || config[RESERVED] != [0, 0]
            || config[..CRC].iter().all(|&b| b == 0)
            || config[EXT_FLAGS] & ExtFlag::LedInverted.code() != 0
            || config[TICKET_FLAGS] & TicketFlag::ProtectConfig2.code() != 0
        {
            return Err(Refusal::Configuration);
        }
        newer_flags(config, self.state.settings.firmware)?;
        if self.state.otp.protected[index] == Some(true) {
            return Err(Refusal::AccessCode);
        }
        let sequence = self.state.otp.sequence.checked_add(1);
        self.state.otp.sequence = sequence.ok_or(Refusal::Sequence)?;
        self.state.otp.protected[index] = Some(config[ACCESS_CODE].iter().any(|&b| b != 0));
        Ok(())
    }
}
