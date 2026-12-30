//! Slot configurations for four modes, and the challenge-response request.
//!
//! The structure and the flag bits are `yubico:ykdef` (`config_st`, `TKTFLAG_*`, `CFGFLAG_*`,
//! `EXTFLAG_*`, `SLOT_CHAL_HMAC1`/`2`, `MODHEX_MAP`); each constructor says what of it is inferred.
//! Every configuration makes the serial number readable through the `API` (`EXTFLAG_SERIAL_API_VISIBLE`)
//! and sets no other extended flag, so none can be updated in place. No access code is set.

use super::Slot;
use super::config::{
    ConfigSlot, ExtFlag, FIXED_LENGTH, Fixed, KEY_LENGTH, SlotConfig, TicketFlag, UID_LENGTH,
};
use crate::Command;

/// The longest secret of `HOTP` and challenge-response (`ykdef`'s `KEY_SIZE_OATH`).
pub const HMAC_KEY_LENGTH: usize = 20;
/// An `HMAC-SHA1` response (`ykdef`'s `SHA1_DIGEST_SIZE`).
pub const RESPONSE_LENGTH: usize = 20;
/// The longest challenge (`ykdef`'s `SHA1_MAX_BLOCK_SIZE`).
pub const CHALLENGE_LENGTH: usize = 64;

/// The longest static password: `fixed`, `uid` and `key` together (16 + 6 + 16).
pub const PASSWORD_LENGTH: usize = FIXED_LENGTH + UID_LENGTH + KEY_LENGTH;

/// `CFGFLAG_SHORT_TICKET`.
const SHORT_TICKET: u8 = 0x02;
/// `ykdef`'s `SHIFT_FLAG`.
const SHIFT: u8 = 0x80;
/// The ticket bit of both `OATH-HOTP` and challenge-response.
const OATH_HOTP_OR_CHALLENGE: u8 = 0x40;
/// `CFGFLAG_OATH_HOTP8`.
const HOTP_EIGHT_DIGITS: u8 = 0x02;
/// `CFGFLAG_CHAL_HMAC`.
const CHALLENGE_HMAC: u8 = 0x22;
/// `CFGFLAG_HMAC_LT64`.
const CHALLENGE_SHORTER_THAN_64: u8 = 0x04;
/// `CFGFLAG_CHAL_BTN_TRIG`.
const CHALLENGE_NEEDS_TOUCH: u8 = 0x08;
/// `ykdef`'s `MODHEX_MAP`: a character's place is its value.
const MODHEX: &str = "cbdefghijklnrtuv";

/// A configuration that holds a secret of at most [`HMAC_KEY_LENGTH`] bytes in `key` and the first
/// four bytes of `uid`. A shorter secret is padded with zeros, which leaves its `HMAC` the same
/// (`RFC 2104` §2). The two remaining bytes of `uid` are zero.
fn with_hmac_key(secret: &[u8]) -> Option<SlotConfig> {
    if secret.is_empty() || secret.len() > HMAC_KEY_LENGTH {
        return None;
    }
    let mut whole = [0; HMAC_KEY_LENGTH];
    whole[..secret.len()].copy_from_slice(secret);
    let mut config = SlotConfig {
        ext_flags: ExtFlag::SerialApiVisible.code(),
        ..SlotConfig::default()
    };
    config.key.copy_from_slice(&whole[..KEY_LENGTH]);
    config.uid[..HMAC_KEY_LENGTH - KEY_LENGTH].copy_from_slice(&whole[KEY_LENGTH..]);
    Some(config)
}

fn enter(append: bool) -> u8 {
    if append {
        TicketFlag::AppendCr.code()
    } else {
        0
    }
}

/// An `OATH-HOTP` slot. `ykdef` states where the secret goes. **That the two zero bytes left in
/// `uid` start the counter at zero is inferred.** `None` unless the secret is 1 to 20 bytes.
#[must_use]
pub fn hotp(secret: &[u8], eight_digits: bool, append_enter: bool) -> Option<SlotConfig> {
    let mut config = with_hmac_key(secret)?;
    config.ticket_flags = OATH_HOTP_OR_CHALLENGE | enter(append_enter);
    config.config_flags = if eight_digits { HOTP_EIGHT_DIGITS } else { 0 };
    Some(config)
}

/// An `HMAC-SHA1` challenge-response slot. **Where the secret goes is inferred**: `ykdef` states the
/// split into `key` and `uid` for `OATH-HOTP` only. `shorter` sets `CFGFLAG_HMAC_LT64`, "set when
/// `HMAC` message is less than 64 bytes". `None` unless the secret is 1 to 20 bytes.
#[must_use]
pub fn challenge_response(secret: &[u8], touch: bool, shorter: bool) -> Option<SlotConfig> {
    let mut config = with_hmac_key(secret)?;
    config.ticket_flags = OATH_HOTP_OR_CHALLENGE;
    config.config_flags = CHALLENGE_HMAC
        | if shorter {
            CHALLENGE_SHORTER_THAN_64
        } else {
            0
        }
        | if touch { CHALLENGE_NEEDS_TOUCH } else { 0 };
    Some(config)
}

/// A Yubico `OTP` slot: the public identity in the fixed part, the private identity in `uid`, the
/// `AES` key in `key`, and no mode flag. `None` if the public identity is longer than 16 bytes.
#[must_use]
pub fn yubico_otp(
    public_id: &[u8],
    private_id: [u8; UID_LENGTH],
    aes_key: [u8; KEY_LENGTH],
    append_enter: bool,
) -> Option<SlotConfig> {
    Some(SlotConfig {
        fixed: Fixed::new(public_id)?,
        uid: private_id,
        key: aes_key,
        ext_flags: ExtFlag::SerialApiVisible.code(),
        ticket_flags: enter(append_enter),
        ..SlotConfig::default()
    })
}

/// Bytes written as `ModHex`. **That the first character of a pair is the high half is inferred.**
#[must_use]
pub fn modhex_decode(text: &str) -> Option<Vec<u8>> {
    let halves: Vec<usize> = text
        .chars()
        .map(|c| MODHEX.find(c))
        .collect::<Option<_>>()?;
    if halves.len() % 2 != 0 {
        return None;
    }
    halves
        .chunks(2)
        .map(|pair| u8::try_from(pair[0] * 16 + pair[1]).ok())
        .collect()
}

/// The scan code that types `c` on a keyboard set to the `US` layout: the usage `ID` of the
/// Keyboard page (`usb:hid-usage-tables-17§10`), with `ykdef`'s `SHIFT_FLAG` for a shifted key.
/// `None` for anything but a space or a printable `ASCII` character.
#[must_use]
pub fn us_scan_code(c: char) -> Option<u8> {
    // Keys 2D to 38 but 32, which no US keyboard has: unshifted, then shifted.
    const MARKS: [(char, char, u8); 11] = [
        ('-', '_', 0x2d),
        ('=', '+', 0x2e),
        ('[', '{', 0x2f),
        (']', '}', 0x30),
        ('\\', '|', 0x31),
        (';', ':', 0x33),
        ('\'', '"', 0x34),
        ('`', '~', 0x35),
        (',', '<', 0x36),
        ('.', '>', 0x37),
        ('/', '?', 0x38),
    ];
    // Keys 1E to 27: the digit row.
    const DIGITS: &str = "1234567890";
    const SHIFTED_DIGITS: &str = "!@#$%^&*()";
    let at = |row: &str| row.find(c).and_then(|at| u8::try_from(at).ok());
    match c {
        'a'..='z' => Some(0x04 + (u8::try_from(c).ok()? - b'a')),
        'A'..='Z' => Some(SHIFT | (0x04 + (u8::try_from(c).ok()? - b'A'))),
        ' ' => Some(0x2c),
        _ => at(DIGITS)
            .map(|at| 0x1e + at)
            .or_else(|| at(SHIFTED_DIGITS).map(|at| SHIFT | (0x1e + at)))
            .or_else(|| {
                MARKS.iter().find_map(|&(plain, shifted, code)| {
                    (c == plain)
                        .then_some(code)
                        .or_else(|| (c == shifted).then_some(SHIFT | code))
                })
            }),
    }
}

/// [`us_scan_code`] for the sixteen `ModHex` letters only, in either case; `yubico:ykpersonalize-manual`
/// says they were chosen for being in the same place on most keyboard layouts.
#[must_use]
pub fn modhex_scan_code(c: char) -> Option<u8> {
    MODHEX
        .contains(c.to_ascii_lowercase())
        .then(|| us_scan_code(c))
        .flatten()
}

/// A static password, typed as the raw scan codes given: `CFGFLAG_SHORT_TICKET` without
/// `CFGFLAG_STATIC_TICKET`, the codes in `fixed`, `uid` and `key` in turn
/// (`yubico:ykpersonalize-manual`, "scan-code mode"). `None` unless there are 1 to
/// [`PASSWORD_LENGTH`] codes and none is zero.
///
/// **Two things are inferred.** The number of fixed bytes is the password's length up to 16, and 16
/// beyond; no page says what it is in this mode. The rest of the three fields is zero, taken to type
/// nothing: an array code of zero is no key (`usb:device-class-definition-hid-111§8.3`). With that,
/// the output is the same whether the key sends the fixed part by its size or all 16 bytes of it.
#[must_use]
pub fn static_password(codes: &[u8], append_enter: bool) -> Option<SlotConfig> {
    if codes.is_empty() || codes.len() > PASSWORD_LENGTH || codes.contains(&0) {
        return None;
    }
    let mut whole = [0; PASSWORD_LENGTH];
    whole[..codes.len()].copy_from_slice(codes);
    let (fixed, rest) = whole.split_at(FIXED_LENGTH);
    let (uid, key) = rest.split_at(UID_LENGTH);
    Some(SlotConfig {
        fixed: Fixed::new(&fixed[..codes.len().min(FIXED_LENGTH)])?,
        uid: uid.try_into().ok()?,
        key: key.try_into().ok()?,
        ext_flags: ExtFlag::SerialApiVisible.code(),
        ticket_flags: enter(append_enter),
        config_flags: SHORT_TICKET,
        ..SlotConfig::default()
    })
}

/// The `CCID` request for the `HMAC-SHA1` of `challenge` under a slot's secret; it writes nothing.
///
/// `yubico:otp-challenge-response§Command APDU info`: `00 01`, `P1` `30` or `38`, then the
/// challenge, of at most 64 bytes. It is sent as given, not padded. `None` unless it is 1 to 64
/// bytes.
#[must_use]
pub fn calculate(slot: ConfigSlot, challenge: &[u8]) -> Option<Command> {
    if challenge.is_empty() || challenge.len() > CHALLENGE_LENGTH {
        return None;
    }
    let code = match slot {
        ConfigSlot::One => Slot::ChallengeHmac1,
        ConfigSlot::Two => Slot::ChallengeHmac2,
    };
    Some(Command {
        cla: 0x00,
        ins: super::status::API_REQUEST_INS,
        p1: code.code(),
        p2: 0x00,
        data: challenge.to_vec(),
    })
}
