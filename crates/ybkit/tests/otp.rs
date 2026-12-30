//! The `OTP` status structure and slot configuration. Every byte here is invented.

use ybkit::otp::config::{
    CONFIG_LENGTH, ConfigFlag, ConfigSlot, ExtFlag, Fixed, SlotConfig, TicketFlag, configure,
};
use ybkit::otp::status::{Status, read_device_info, read_status};

fn sample() -> SlotConfig {
    SlotConfig {
        fixed: Fixed::new(&[0xc1, 0xc2, 0xc3]).unwrap(),
        uid: [0xd1; 6],
        key: [0xe7; 16],
        access_code: [0xf9; 6],
        ext_flags: 0x11,
        ticket_flags: 0x22,
        config_flags: 0x33,
    }
}

#[test]
fn status_fields_are_read_in_order() {
    let status = Status::parse(&[9, 8, 7, 6, 0xaa, 0xbb]).unwrap();
    assert_eq!(
        status,
        Status {
            major: 9,
            minor: 8,
            patch: 7,
            sequence: 6,
            touch_level: [0xaa, 0xbb],
        }
    );
}

#[test]
fn status_needs_exactly_six_bytes() {
    assert_eq!(Status::parse(&[0; 5]), None);
    assert_eq!(Status::parse(&[0; 7]), None);
    assert_eq!(Status::parse(&[]), None);
}

#[test]
fn structure_is_laid_out_as_config_st() {
    let mut seen = Vec::new();
    let bytes = sample().encode(|input| {
        seen = input.to_vec();
        [0x5a, 0xa5]
    });
    let mut expected = vec![0xc1, 0xc2, 0xc3];
    expected.resize(16, 0);
    expected.extend([0xd1; 6]);
    expected.extend([0xe7; 16]);
    expected.extend([0xf9; 6]);
    expected.extend([3, 0x11, 0x22, 0x33, 0, 0]);
    assert_eq!(seen, expected);
    expected.extend([0x5a, 0xa5]);
    assert_eq!(expected.len(), CONFIG_LENGTH);
    assert_eq!(bytes.to_vec(), expected);
}

#[test]
fn fixed_field_is_bounded() {
    assert!(Fixed::new(&[1; 16]).is_some());
    assert!(Fixed::new(&[1; 17]).is_none());
    let empty = SlotConfig::default().encode(|_| [0; 2]);
    assert_eq!(empty, [0; CONFIG_LENGTH]);
}

#[test]
fn commands_carry_the_documented_headers() {
    let header = |c: &ybkit::oath::command::Command| (c.cla, c.ins, c.p1, c.p2, c.data.len());
    assert_eq!(header(&read_status()), (0, 0x03, 0, 0, 0));
    let one = configure(ConfigSlot::One, &sample(), |_| [0; 2]);
    let two = configure(ConfigSlot::Two, &sample(), |_| [0; 2]);
    assert_eq!(header(&one), (0, 0x01, 0x01, 0, 52));
    assert_eq!(header(&two), (0, 0x01, 0x03, 0, 52));
}

#[test]
fn debug_shows_no_secret() {
    let config = sample();
    let command = configure(ConfigSlot::One, &config, |_| [0; 2]);
    assert_eq!(
        format!("{config:?}"),
        "SlotConfig { fixed: Fixed(3 bytes), uid: \"redacted\", key: \"redacted\", \
         access_code: \"redacted\", ext_flags: 17, ticket_flags: 34, config_flags: 51 }"
    );
    assert_eq!(format!("{command:?}"), "Command(00 01 01 00, 52 bytes)");
}

#[test]
fn flag_bits() {
    let ext: Vec<u8> = ExtFlag::ALL.iter().map(|f| f.code()).collect();
    assert_eq!(ext, [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80]);
    let ticket: Vec<u8> = TicketFlag::ALL.iter().map(|f| f.code()).collect();
    assert_eq!(ticket, [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x80]);
    assert_eq!(
        ConfigFlag::ALL,
        [ConfigFlag::SendReference, ConfigFlag::ManualUpdate]
    );
    assert_eq!(ConfigFlag::ManualUpdate.code(), 0x80);
    assert_eq!(ConfigFlag::SendReference.code(), 0x01);
}

/// The page's own check: a passcode followed by its checksum leaves a fixed residual.
#[test]
fn a_checksum_appended_leaves_the_residual() {
    // The register starts at all ones, so over nothing the sum to be complemented is all ones.
    // The residual alone would hold for any starting value.
    assert_eq!(ybkit::otp::checksum(&[]), 0xffff);
    for data in [
        &[][..],
        &[0x00; 14],
        &[0x5a, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13],
    ] {
        let mut passcode = data.to_vec();
        passcode.extend((!ybkit::otp::checksum(data)).to_le_bytes());
        assert_eq!(
            ybkit::otp::checksum(&passcode),
            ybkit::otp::CHECKSUM_RESIDUAL
        );
    }
}

/// The data of the example in `yubico:otp-configure-slot§Examples`.
#[test]
fn the_crc_reproduces_the_vendor_example() {
    let mut data = [0; 52];
    for chunk in data[..16].chunks_mut(4) {
        chunk.copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    }
    data[44..50].copy_from_slice(&[0x10, 0x20, 0x20, 0xa0, 0x00, 0x00]);
    let input: &[u8; ybkit::otp::config::CRC_INPUT_LENGTH] = data[..50].try_into().unwrap();
    assert_eq!(ybkit::otp::config::crc(input), [0x2a, 0xac]);
}

#[test]
fn a_frame_is_payload_slot_crc_and_zero_filler() {
    let payload: [u8; 64] = std::array::from_fn(|i| u8::try_from(i).unwrap() + 1);
    let frame = ybkit::otp::frame(ybkit::otp::Slot::ChallengeHmac2, &payload, [0xaa, 0xbb]);
    assert_eq!(frame.len(), 70);
    assert_eq!(frame[..64], payload);
    assert_eq!(frame[64..], [0x38, 0xaa, 0xbb, 0, 0, 0]);
}

/// The example of `yubico:get-device-info§Examples`: `00 01 13 00`.
#[test]
fn the_device_information_read_is_the_request_for_slot_13() {
    let command = read_device_info();
    assert_eq!(
        (command.cla, command.ins, command.p1, command.p2),
        (0, 1, 0x13, 0)
    );
    assert_eq!(command.data, [] as [u8; 0]);
}
