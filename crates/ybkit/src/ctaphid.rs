//! `CTAPHID` framing: a request in one or more packets, and its answer.
//!
//! Source: `fido:ctap-2.3§11.2.4` (packets), `§11.2.9.1.3` (`CTAPHID_INIT`), `§11.2.9.1.6`
//! (`CTAPHID_ERROR`), `§11.2.9.1.7` (`CTAPHID_KEEPALIVE`) and `§11.2.9.1.1` (`CTAPHID_MSG`). No I/O: the
//! caller moves the packets.

use std::fmt;

/// Size of a packet on a full-speed device with 64-byte endpoints (`§11.2.4`, `§11.2.8.1`). The size
/// is vendor defined and is assumed here, not read from the report descriptor.
pub const PACKET_LENGTH: usize = 64;
/// The channel on which a channel is asked for.
pub const BROADCAST_CHANNEL: u32 = 0xffff_ffff;
/// The bit set in the command byte of a first packet, and clear in a continuation.
const FIRST_PACKET: u8 = 0x80;
/// `CTAPHID_INIT`, with the first-packet bit.
pub const INIT: u8 = FIRST_PACKET | 0x06;
/// `CTAPHID_KEEPALIVE`, with the first-packet bit.
pub const KEEPALIVE: u8 = FIRST_PACKET | 0x3b;
/// `CTAPHID_ERROR`, with the first-packet bit.
pub const ERROR: u8 = FIRST_PACKET | 0x3f;
/// `CTAPHID_CBOR`, with the first-packet bit (`§11.2.9.1.2`).
pub const CBOR: u8 = FIRST_PACKET | 0x10;
/// The capability flag of a `CTAPHID_INIT` answer that says `CTAPHID_CBOR` is implemented.
pub const CAPABILITY_CBOR: u8 = 0x04;
/// `CTAPHID_MSG`, with the first-packet bit: a `U2F` raw message (`§11.2.9.1.1`).
pub const MSG: u8 = FIRST_PACKET | 0x03;
/// The capability flag that says `CTAPHID_MSG` is **not** implemented (`§11.2.9.1.3`).
pub const CAPABILITY_NMSG: u8 = 0x08;
/// Where those flags are in a `CTAPHID_INIT` answer.
pub const CAPABILITIES_AT: usize = 16;
/// The `CTAP` command byte of `authenticatorReset` (`fido:ctap-2.3§6.6`), which **destroys every
/// credential**. It is sent alone as the data of [`CBOR`].
pub const AUTHENTICATOR_RESET: u8 = 0x07;
/// The `CTAP` command byte of `authenticatorClientPIN` (`fido:ctap-2.3§6.5`).
pub const AUTHENTICATOR_CLIENT_PIN: u8 = 0x06;
/// The `CTAP` command byte of `authenticatorBioEnrollment` (`fido:ctap-2.3§6.7`).
pub const AUTHENTICATOR_BIO_ENROLLMENT: u8 = 0x09;
/// The `CTAP` command byte of `authenticatorConfig` (`fido:ctap-2.3§6.11`).
pub const AUTHENTICATOR_CONFIG: u8 = 0x0d;
/// The `CTAP` command byte of `authenticatorCredentialManagement` (`fido:ctap-2.3§6.8`).
pub const AUTHENTICATOR_CREDENTIAL_MANAGEMENT: u8 = 0x0a;
/// The same command as `FIDO_2_1_PRE` authenticators know it (`fido:ctap-2.3§6.13`).
pub const AUTHENTICATOR_CREDENTIAL_MANAGEMENT_PREVIEW: u8 = 0x41;
/// The longest message: one first packet and 128 continuations (`§11.2.4`).
pub const MESSAGE_LIMIT: usize = PACKET_LENGTH - FIRST_HEADER + 128 * (PACKET_LENGTH - NEXT_HEADER);
/// The `CTAP` command byte of `authenticatorGetInfo` (`fido:ctap-2.3§6.4`). It takes no parameters
/// and is sent alone as the data of [`CBOR`].
pub const AUTHENTICATOR_GET_INFO: u8 = 0x04;
/// Length of the `CTAPHID_INIT` nonce.
pub const NONCE_LENGTH: usize = 8;

const FIRST_HEADER: usize = 7;
const NEXT_HEADER: usize = 5;

/// Why a request could not be framed or an answer read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HidError {
    /// The request does not fit: one packet for [`request`], a message for [`packets`].
    TooLong(usize),
    /// The device answered `CTAPHID_ERROR` with this code.
    Device(u8),
    /// A packet that does not belong at this point of the answer.
    Unexpected(u8),
    /// A `CTAPHID_INIT` answer shorter than 17 bytes.
    ShortInit(usize),
}

impl fmt::Display for HidError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::TooLong(n) => write!(f, "a request of {n} bytes does not fit"),
            Self::Device(code) => write!(f, "the device answered error {code:#04x}"),
            Self::Unexpected(byte) => write!(f, "unexpected packet, byte {byte:#04x}"),
            Self::ShortInit(n) => write!(f, "an init answer of {n} bytes is under 17"),
        }
    }
}

impl std::error::Error for HidError {}

/// A request that fits in one packet, zero-filled to the full size.
///
/// # Errors
///
/// When `data` is longer than 57 bytes.
pub fn request(channel: u32, command: u8, data: &[u8]) -> Result<[u8; PACKET_LENGTH], HidError> {
    let mut packet = [0; PACKET_LENGTH];
    if data.len() > PACKET_LENGTH - FIRST_HEADER {
        return Err(HidError::TooLong(data.len()));
    }
    let length = u16::try_from(data.len()).map_err(|_| HidError::TooLong(data.len()))?;
    packet[..4].copy_from_slice(&channel.to_be_bytes());
    packet[4] = command;
    packet[5..FIRST_HEADER].copy_from_slice(&length.to_be_bytes());
    packet[FIRST_HEADER..FIRST_HEADER + data.len()].copy_from_slice(data);
    Ok(packet)
}

/// A request as packets: the first as [`request`] makes it, then continuations numbered from zero,
/// each zero-filled to the full size (`§11.2.4`).
///
/// # Errors
///
/// When `data` is longer than [`MESSAGE_LIMIT`].
pub fn packets(
    channel: u32,
    command: u8,
    data: &[u8],
) -> Result<Vec<[u8; PACKET_LENGTH]>, HidError> {
    if data.len() > MESSAGE_LIMIT {
        return Err(HidError::TooLong(data.len()));
    }
    let length = u16::try_from(data.len()).map_err(|_| HidError::TooLong(data.len()))?;
    let (head, rest) = data.split_at(data.len().min(PACKET_LENGTH - FIRST_HEADER));
    let mut first = request(channel, command, head)?;
    first[5..FIRST_HEADER].copy_from_slice(&length.to_be_bytes());
    let mut all = vec![first];
    for (sequence, part) in (0_u8..).zip(rest.chunks(PACKET_LENGTH - NEXT_HEADER)) {
        let mut packet = [0; PACKET_LENGTH];
        packet[..4].copy_from_slice(&channel.to_be_bytes());
        packet[4] = sequence;
        packet[NEXT_HEADER..][..part.len()].copy_from_slice(part);
        all.push(packet);
    }
    Ok(all)
}

/// The answer to one request, collected packet by packet.
#[derive(Debug)]
pub struct Answer {
    channel: u32,
    command: u8,
    length: Option<usize>,
    sequence: u8,
    data: Vec<u8>,
}

impl Answer {
    /// Expect the answer to `command` on `channel`.
    #[must_use]
    pub const fn new(channel: u32, command: u8) -> Self {
        Self {
            channel,
            command,
            length: None,
            sequence: 0,
            data: Vec::new(),
        }
    }

    /// Take one packet. `Some` once the whole answer is in. Packets of other channels and
    /// keepalives are passed over.
    ///
    /// # Errors
    ///
    /// When the device reports an error, or a packet is out of order.
    pub fn push(&mut self, packet: &[u8; PACKET_LENGTH]) -> Result<Option<Vec<u8>>, HidError> {
        if packet[..4] != self.channel.to_be_bytes() {
            return Ok(None);
        }
        let kind = packet[4];
        let body = if let Some(length) = self.length {
            if kind != self.sequence {
                return Err(HidError::Unexpected(kind));
            }
            self.sequence += 1;
            let wanted = length - self.data.len();
            &packet[NEXT_HEADER..][..wanted.min(PACKET_LENGTH - NEXT_HEADER)]
        } else {
            match kind {
                KEEPALIVE => return Ok(None),
                ERROR => return Err(HidError::Device(packet[FIRST_HEADER])),
                k if k != self.command => return Err(HidError::Unexpected(k)),
                _ => {}
            }
            let length = usize::from(u16::from_be_bytes([packet[5], packet[6]]));
            // 128 continuations carry the most an answer can hold (`§11.2.4`).
            if length > MESSAGE_LIMIT {
                return Err(HidError::Unexpected(packet[5]));
            }
            self.length = Some(length);
            &packet[FIRST_HEADER..][..length.min(PACKET_LENGTH - FIRST_HEADER)]
        };
        self.data.extend_from_slice(body);
        if Some(self.data.len()) == self.length {
            self.length = None;
            self.sequence = 0;
            return Ok(Some(std::mem::take(&mut self.data)));
        }
        Ok(None)
    }
}

/// The channel a `CTAPHID_INIT` answer gives, or `None` when it answers someone else's nonce.
///
/// # Errors
///
/// When the answer is shorter than 17 bytes. A longer one is accepted, as `§11.2.9.1.3` requires.
pub fn init_channel(answer: &[u8], nonce: [u8; NONCE_LENGTH]) -> Result<Option<u32>, HidError> {
    if answer.len() < 17 {
        return Err(HidError::ShortInit(answer.len()));
    }
    if answer[..NONCE_LENGTH] != nonce {
        return Ok(None);
    }
    Ok(Some(u32::from_be_bytes([
        answer[8], answer[9], answer[10], answer[11],
    ])))
}
