//! The device-information read of the emulated device.

use super::{Emulated, Refusal, Response, SUCCESS};
use crate::management::{CCID_READ_INS, CCID_WRITE_INS, InfoTag};
use crate::oath::Algorithm;
use crate::oath::command::Command;
use crate::tlv;

/// What the caller says the device is. Capability fields are the two bytes sent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Settings {
    /// Firmware version: major, minor, build. `OATH` `SELECT` reports it too.
    pub firmware: [u8; 3],
    /// Serial number, if one is set.
    pub serial: Option<u32>,
    /// Applications the `USB` interface supports.
    pub supported_usb: [u8; 2],
    /// Applications enabled on `USB`; masked with the supported ones.
    pub enabled_usb: [u8; 2],
    /// Supported and enabled applications on `NFC`, if the device has it.
    pub nfc: Option<([u8; 2], [u8; 2])>,
    /// Auto-eject timeout in seconds.
    pub auto_eject_timeout: u16,
    /// Challenge-response timeout in seconds.
    pub challenge_response_timeout: u8,
    /// Device flag bits.
    pub device_flags: u8,
}

const fn masked(enabled: [u8; 2], supported: [u8; 2]) -> [u8; 2] {
    [enabled[0] & supported[0], enabled[1] & supported[1]]
}

impl Settings {
    fn device_info(&self) -> Result<Vec<u8>, Refusal> {
        let mut out = vec![0];
        let mut add = |tag: InfoTag, value: &[u8]| {
            tlv::push(&mut out, tag.code(), &[value]).map_err(|_| Refusal::Length)
        };
        add(InfoTag::SupportedUsb, &self.supported_usb)?;
        let enabled = masked(self.enabled_usb, self.supported_usb);
        add(InfoTag::EnabledUsb, &enabled)?;
        if let Some(serial) = self.serial {
            add(InfoTag::Serial, &serial.to_be_bytes())?;
        }
        // "Undefined": no real body is claimed.
        add(InfoTag::FormFactor, &[0x00])?;
        add(InfoTag::FirmwareVersion, &self.firmware)?;
        add(
            InfoTag::AutoEjectTimeout,
            &self.auto_eject_timeout.to_be_bytes(),
        )?;
        add(
            InfoTag::ChallengeResponseTimeout,
            &[self.challenge_response_timeout],
        )?;
        add(InfoTag::DeviceFlags, &[self.device_flags])?;
        if let Some((supported, enabled)) = self.nfc {
            add(InfoTag::SupportedNfc, &supported)?;
            add(InfoTag::EnabledNfc, &masked(enabled, supported))?;
        }
        // No write is emulated, so no lock can be set.
        add(InfoTag::Locked, &[0])?;
        out[0] = u8::try_from(out.len() - 1).map_err(|_| Refusal::Length)?;
        Ok(out)
    }
}

impl<H: Fn(Algorithm, &[u8], &[u8]) -> Vec<u8>> Emulated<H> {
    /// Answer a `CCID` command sent to the management application. Its identifier was not in
    /// anything read, so there is no `SELECT`: calling this is addressing it.
    ///
    /// The guide gives the instruction only. A zero class, `P1` and `P2` and no data are accepted,
    /// and success is `0x9000`, which no page read states for this read.
    ///
    /// # Errors
    ///
    /// For a write, any other instruction, or any other header or data.
    pub fn management(&self, command: &Command) -> Result<Response, Refusal> {
        match command.ins {
            CCID_READ_INS => {}
            CCID_WRITE_INS => return Err(Refusal::ManagementWrite),
            other => return Err(Refusal::Instruction(other)),
        }
        if (command.cla, command.p1, command.p2) != (0, 0, 0) || !command.data.is_empty() {
            return Err(Refusal::Form);
        }
        Ok(Response::new(self.state.settings.device_info()?, SUCCESS))
    }
}
