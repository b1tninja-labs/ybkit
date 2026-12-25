//! The emulated device's `PIV` and `OTP` commands. All key bytes are invented.

use ybkit::Command;
use ybkit::emulated::{Emulated, PivAccess, Refusal, Response, Settings};
use ybkit::oath::Algorithm;
use ybkit::otp::config::{ConfigSlot, ExtFlag, SlotConfig, TicketFlag, configure};
use ybkit::otp::status::{Status, read_status};
use ybkit::piv::command::{self, PrivateKey};
use ybkit::piv::response::Retries;
use ybkit::piv::{KeyAlgorithm, ManagementKeyTouch, PinPolicy, TouchPolicy, response};

type Hmac = fn(Algorithm, &[u8], &[u8]) -> Vec<u8>;

const ALL_ACCESS: PivAccess = PivAccess {
    management_key: true,
    pin: true,
};
const EC: PrivateKey<'static> = PrivateKey::Ec { s: &[0xee; 32] };

fn with_firmware(firmware: [u8; 3]) -> Emulated<Hmac> {
    let settings = Settings {
        firmware,
        serial: Some(123_456),
        ..Settings::default()
    };
    let hmac: Hmac = |_, _, _| Vec::new();
    let mut device = Emulated::new(settings, hmac);
    device.set_piv_access(ALL_ACCESS);
    device
}

fn device() -> Emulated<Hmac> {
    with_firmware([5, 7, 1])
}

fn import(slot: u8) -> Command {
    command::import_key(slot, 0x42, &EC, None, None).unwrap()
}

fn piv(device: &mut Emulated<Hmac>, command: &Command) -> Vec<u8> {
    let Response { data, status } = device.piv(command).unwrap();
    assert_eq!(status, 0x9000);
    data
}

fn otp(device: &mut Emulated<Hmac>, command: &Command) -> Status {
    let Response { data, status } = device.otp(command).unwrap();
    assert_eq!(status, 0x9000);
    Status::parse(&data).unwrap()
}

fn config(access_code: u8) -> SlotConfig {
    SlotConfig {
        key: [0xe7; 16],
        access_code: [access_code; 6],
        ..SlotConfig::default()
    }
}

fn write(slot: ConfigSlot, config: &SlotConfig) -> Command {
    configure(slot, config, |_| [0; 2])
}

fn raw(ins: u8, p1: u8, p2: u8, data: &[u8]) -> Command {
    Command {
        cla: 0,
        ins,
        p1,
        p2,
        data: data.to_vec(),
    }
}

/// Every command that only asks, answered or refused, leaves the device as it was.
#[test]
fn piv_and_otp_reads_change_nothing() {
    let mut device = device();
    piv(&mut device, &import(0x9a));
    piv(&mut device, &import(0xf9));
    otp(&mut device, &write(ConfigSlot::One, &config(1)));
    device.block_pin_and_puk();
    let before = device.state().clone();

    piv(&mut device, &command::get_serial());
    otp(&mut device, &read_status());
    piv(&mut device, &command::get_version());
    assert_eq!(
        device.piv(&command::attest(0x9a)),
        Err(Refusal::Certificate)
    );
    for slot in [0x80, 0x81, 0x9b, 0x9a, 0x9c] {
        let ask = command::get_metadata(slot);
        assert_eq!(device.piv(&ask), Err(Refusal::Metadata));
    }

    assert_eq!(*device.state(), before);
}

#[test]
fn serial_is_answered_on_a_yubikey_5() {
    let data = piv(&mut device(), &command::get_serial());
    assert_eq!(response::parse_serial(&data), Ok(123_456));
    let mut old = with_firmware([4, 3, 0]);
    assert_eq!(old.piv(&command::get_serial()), Err(Refusal::Firmware));
    let hmac: Hmac = |_, _, _| Vec::new();
    let settings = Settings {
        firmware: [5, 0, 0],
        ..Settings::default()
    };
    let mut blank = Emulated::new(settings, hmac);
    assert_eq!(blank.piv(&command::get_serial()), Err(Refusal::Serial));
}

#[test]
fn keys_are_imported_moved_and_deleted() {
    let mut device = device();
    piv(&mut device, &import(0x9a));
    piv(&mut device, &import(0x9c));
    let onto = command::move_key(0x9a, 0x9c).unwrap();
    assert_eq!(device.piv(&onto), Err(Refusal::Occupied));
    piv(&mut device, &command::move_key(0x9a, 0x82).unwrap());
    assert_eq!(
        device.piv(&command::delete_key(0x9a)),
        Err(Refusal::EmptySlot)
    );
    piv(&mut device, &command::delete_key(0x82));
    assert_eq!(
        device.piv(&command::delete_key(0x82)),
        Err(Refusal::EmptySlot)
    );
    piv(&mut device, &command::delete_key(0x9c));
}

#[test]
fn a_reset_needs_both_blocked_and_keeps_the_attestation_key() {
    let mut device = device();
    piv(&mut device, &import(0x9a));
    piv(&mut device, &import(0xf9));
    assert_eq!(device.piv(&command::reset()).unwrap().status, 0x6985);
    device.block_pin_and_puk();
    piv(&mut device, &command::reset());
    assert_eq!(device.piv(&command::reset()).unwrap().status, 0x6985);
    assert_eq!(device.piv(&import(0x9a)), Err(Refusal::Authentication));
    device.set_piv_access(ALL_ACCESS);
    assert_eq!(
        device.piv(&command::delete_key(0x9a)),
        Err(Refusal::EmptySlot)
    );
    piv(&mut device, &command::delete_key(0xf9));
}

#[test]
fn pin_retries_and_the_management_key_change_state() {
    let mut device = device();
    let before = device.state().clone();
    piv(
        &mut device,
        &command::set_management_key(&[0xee; 24], ManagementKeyTouch::Always),
    );
    assert_ne!(*device.state(), before);

    piv(&mut device, &command::set_pin_retries(5, 6));
    // The `PIN` went back to its default, so it is no longer verified.
    let again = command::set_pin_retries(5, 6);
    assert_eq!(device.piv(&again), Err(Refusal::Authentication));
}

#[test]
fn a_blocked_pin_is_not_a_verified_one() {
    let mut device = device();
    device.block_pin_and_puk();
    let retries = command::set_pin_retries(3, 3);
    assert_eq!(device.piv(&retries), Err(Refusal::Authentication));
    device.set_piv_access(ALL_ACCESS);
    assert_eq!(device.piv(&retries), Err(Refusal::Authentication));
    piv(&mut device, &command::reset());
}

#[test]
fn the_attestation_key_is_there_from_the_start_and_stays_deleted() {
    let mut fresh = device();
    piv(&mut fresh, &command::delete_key(0xf9));
    fresh.block_pin_and_puk();
    piv(&mut fresh, &command::reset());
    fresh.set_piv_access(ALL_ACCESS);
    assert_eq!(
        fresh.piv(&command::delete_key(0xf9)),
        Err(Refusal::EmptySlot)
    );
}

#[test]
fn otp_flags_and_valid_bits_follow_the_hardware_version() {
    let flagged = |ext_flags, ticket_flags, config_flags| {
        let config = SlotConfig {
            ext_flags,
            ticket_flags,
            config_flags,
            ..config(0)
        };
        write(ConfigSlot::One, &config)
    };
    for (firmware, command) in [
        ([1, 0, 0], flagged(1, 0, 0)),
        ([1, 0, 0], flagged(0, 0, 0x80)),
        ([2, 0, 0], flagged(0, 0x40, 0)),
        ([2, 1, 0], flagged(0, 0x40, 0x22)),
    ] {
        let mut device = with_firmware(firmware);
        assert_eq!(device.otp(&command), Err(Refusal::Firmware), "{firmware:?}");
    }
    let mut first = with_firmware([1, 0, 0]);
    let status = otp(&mut first, &flagged(0, 0, 0));
    assert_eq!((status.sequence, status.touch_level), (1, [0, 0]));
    let mut later = with_firmware([2, 2, 0]);
    let status = otp(&mut later, &flagged(0, 0x40, 0x22));
    assert_eq!(status.touch_level, [1, 0]);
}

#[test]
fn every_length_form_of_an_rsa_import_is_read() {
    let (p, q, dp) = ([1; 127], [2; 128], [3; 256]);
    let key = PrivateKey::Rsa {
        p: &p,
        q: &q,
        dp: &dp,
        dq: &dp,
        qinv: &p,
    };
    let command = command::import_key(
        0x9d,
        0x42,
        &key,
        Some(PinPolicy::Once),
        Some(TouchPolicy::Cached),
    )
    .unwrap();
    piv(&mut device(), &command);
}

#[test]
fn piv_refusals_change_nothing() {
    let mut device = device();
    piv(&mut device, &import(0x9a));
    let before = device.state().clone();
    let touch = command::import_key(0x9c, 0x42, &EC, None, Some(TouchPolicy::Always)).unwrap();
    let cases = [
        (import(0x9b), Refusal::Slot),
        (raw(0xf6, 0xf9, 0x9a, &[]), Refusal::Slot),
        (raw(0xf6, 0x9a, 0x9a, &[]), Refusal::Slot),
        (raw(0xfe, 0x42, 0x9c, &[]), Refusal::Key),
        (raw(0xfe, 0x42, 0x9c, &[1, 1, 7]), Refusal::Key),
        (raw(0xfe, 0x42, 0x9c, &[6, 2, 7]), Refusal::Key),
        (raw(0xfe, 0x42, 0x9c, &[6, 1, 7, 6, 1, 7]), Refusal::Key),
        (raw(0xfe, 0x42, 0x9c, &[6, 1, 7, 7, 1, 7]), Refusal::Key),
        (raw(0xfe, 0x42, 0x9c, &[6, 1, 7, 0xaa, 1, 9]), Refusal::Key),
        (raw(0xfa, 0, 3, &[]), Refusal::Form),
        (raw(0xff, 0xff, 0xff, &[3, 0x9b, 24]), Refusal::Form),
        (raw(0x20, 0, 0x80, &[]), Refusal::Instruction(0x20)),
    ];
    for (command, refusal) in cases {
        assert_eq!(device.piv(&command), Err(refusal), "{command:?}");
    }

    device.set_piv_access(PivAccess::default());
    for command in [
        touch,
        command::set_pin_retries(3, 3),
        command::move_key(0x9a, 0x82).unwrap(),
        command::delete_key(0x9a),
    ] {
        assert_eq!(device.piv(&command), Err(Refusal::Authentication));
    }
    let key = command::set_management_key(&[0xee; 24], ManagementKeyTouch::Never);
    assert_eq!(device.piv(&key).unwrap().status, 0x6982);
    assert_eq!(*device.state(), before);
}

#[test]
fn piv_firmware_limits() {
    let cached = command::import_key(0x9a, 0x42, &EC, None, Some(TouchPolicy::Cached)).unwrap();
    for (firmware, command) in [
        ([5, 6, 9], command::delete_key(0x9a)),
        ([4, 2, 9], cached),
        (
            [3, 4, 0],
            command::import_key(0x9a, 0x42, &EC, Some(PinPolicy::Once), None).unwrap(),
        ),
        (
            [3, 4, 0],
            command::set_management_key(&[0xee; 24], ManagementKeyTouch::Always),
        ),
    ] {
        let mut device = with_firmware(firmware);
        assert_eq!(device.piv(&command), Err(Refusal::Firmware), "{firmware:?}");
    }
}

#[test]
fn configuring_a_slot_raises_the_sequence_and_marks_it_valid() {
    let mut device = device();
    let empty = otp(&mut device, &read_status());
    assert_eq!(
        (empty.major, empty.minor, empty.patch),
        (5, 7, 1),
        "firmware"
    );
    assert_eq!((empty.sequence, empty.touch_level), (0, [0, 0]));

    let two = otp(&mut device, &write(ConfigSlot::Two, &config(0)));
    assert_eq!((two.sequence, two.touch_level), (1, [2, 0]));
    let one = otp(&mut device, &write(ConfigSlot::One, &config(9)));
    assert_eq!((one.sequence, one.touch_level), (2, [3, 0]));
    // No access code, so it can be written again.
    let again = otp(&mut device, &write(ConfigSlot::Two, &config(0)));
    assert_eq!(again.sequence, 3);
    assert_eq!(otp(&mut device, &read_status()), again);
}

#[test]
fn otp_refusals_change_nothing() {
    let mut device = device();
    otp(&mut device, &write(ConfigSlot::One, &config(9)));
    let before = device.state().clone();

    let good = write(ConfigSlot::Two, &config(0));
    let changed = |at: usize, value: u8| {
        let mut command = good.clone();
        command.data[at] = value;
        command
    };
    let flagged = |ext_flags, ticket_flags| {
        let config = SlotConfig {
            ext_flags,
            ticket_flags,
            ..config(0)
        };
        write(ConfigSlot::Two, &config)
    };
    let cases = [
        (write(ConfigSlot::One, &config(9)), Refusal::AccessCode),
        (
            write(ConfigSlot::Two, &SlotConfig::default()),
            Refusal::Configuration,
        ),
        (changed(44, 17), Refusal::Configuration),
        (changed(48, 1), Refusal::Configuration),
        (
            flagged(ExtFlag::LedInverted.code(), 0),
            Refusal::Configuration,
        ),
        (
            flagged(0, TicketFlag::ProtectConfig2.code()),
            Refusal::Configuration,
        ),
        (raw(0x01, 0x01, 0, &[1; 51]), Refusal::Form),
        (raw(0x01, 0x04, 0, &good.data), Refusal::Form),
        (raw(0x03, 1, 0, &[]), Refusal::Form),
        (raw(0xa4, 4, 0, &[]), Refusal::Instruction(0xa4)),
    ];
    for (command, refusal) in cases {
        assert_eq!(device.otp(&command), Err(refusal), "{command:?}");
    }
    assert_eq!(*device.state(), before);
}

#[test]
fn otp_firmware_limits_and_sequence_end() {
    let slot_two = write(ConfigSlot::Two, &config(0));
    for firmware in [[1, 0, 0], [6, 0, 0]] {
        let mut device = with_firmware(firmware);
        assert_eq!(device.otp(&slot_two), Err(Refusal::Firmware));
    }
    let mut old = with_firmware([2, 0, 0]);
    assert_eq!(old.otp(&read_status()), Err(Refusal::Firmware));

    let mut device = device();
    for _ in 0..255 {
        otp(&mut device, &slot_two);
    }
    assert_eq!(device.otp(&slot_two), Err(Refusal::Sequence));
}

#[test]
fn nothing_secret_is_shown_or_kept() {
    let mut device = device();
    piv(&mut device, &import(0x9a));
    piv(
        &mut device,
        &command::set_management_key(&[0xee; 24], ManagementKeyTouch::Never),
    );
    otp(&mut device, &write(ConfigSlot::One, &config(0xe7)));
    let shown = format!("{device:?} {:?}", device.state());
    for secret in ["238", "231", "ee, ee", "e7, e7"] {
        assert!(!shown.contains(secret), "{shown}");
    }
}

#[test]
fn get_version_answers_with_the_firmware() {
    let mut device = with_firmware([5, 4, 3]);
    let data = piv(&mut device, &command::get_version());
    assert_eq!(response::parse_version(&data), Ok([5, 4, 3]));
    assert_eq!(device.piv(&raw(0xfd, 0, 1, &[])), Err(Refusal::Form));
}

#[test]
fn metadata_is_answered_only_for_what_was_set() {
    let mut device = device();
    for slot in [0x80, 0x81, 0x9b] {
        let ask = command::get_metadata(slot);
        assert_eq!(device.piv(&ask), Err(Refusal::Metadata), "{slot:02x}");
    }
    piv(&mut device, &command::set_pin_retries(5, 6));
    for (slot, total) in [(0x80, 5), (0x81, 6)] {
        let data = piv(&mut device, &command::get_metadata(slot));
        let metadata = response::parse_metadata(&data).unwrap();
        assert_eq!(metadata.algorithm, Some(KeyAlgorithm::PinOrPuk));
        assert_eq!(metadata.default_value, Some(true));
        let retries = Retries {
            total,
            remaining: total,
        };
        assert_eq!(metadata.retries, Some(retries));
    }
    for (touch, policy) in [
        (ManagementKeyTouch::Never, TouchPolicy::Never),
        (ManagementKeyTouch::Always, TouchPolicy::Always),
        (ManagementKeyTouch::Cached, TouchPolicy::Cached),
    ] {
        piv(
            &mut device,
            &command::set_management_key(&[0xee; 24], touch),
        );
        let data = piv(&mut device, &command::get_metadata(0x9b));
        let metadata = response::parse_metadata(&data).unwrap();
        assert_eq!(metadata.algorithm, Some(KeyAlgorithm::TripleDes));
        assert_eq!(metadata.policy, Some((PinPolicy::Default, policy)));
        assert_eq!(metadata.default_value, Some(false));
        assert_eq!((metadata.origin, metadata.retries), (None, None));
    }
    device.block_pin_and_puk();
    let data = piv(&mut device, &command::get_metadata(0x80));
    let retries = response::parse_metadata(&data).unwrap().retries;
    assert_eq!(retries.map(|r| (r.total, r.remaining)), Some((5, 0)));
}

#[test]
fn metadata_and_attest_keep_to_the_listed_slots_and_firmware() {
    let mut device = device();
    for slot in [0x82, 0x83, 0x95, 0x9a, 0x9e, 0xf9] {
        let ask = command::get_metadata(slot);
        assert_eq!(device.piv(&ask), Err(Refusal::Metadata), "{slot:02x}");
    }
    for slot in [0x00, 0x81, 0x96, 0x9b, 0xf9] {
        let attest = command::attest(slot);
        assert_eq!(device.piv(&attest), Err(Refusal::Slot), "{slot:02x}");
    }
    for slot in [0x82, 0x83, 0x93, 0x95, 0x9a, 0x9c, 0x9d, 0x9e] {
        let attest = command::attest(slot);
        assert_eq!(device.piv(&attest), Err(Refusal::Certificate), "{slot:02x}");
    }
    assert_eq!(device.piv(&command::get_metadata(0x96)), Err(Refusal::Slot));
    let mut old = with_firmware([5, 2, 9]);
    assert_eq!(
        old.piv(&command::get_metadata(0x9b)),
        Err(Refusal::Firmware)
    );
    let mut older = with_firmware([4, 2, 9]);
    assert_eq!(older.piv(&command::attest(0x9a)), Err(Refusal::Firmware));
}
