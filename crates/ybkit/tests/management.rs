//! Device information and configuration data, over invented messages.

use ybkit::Error;
use ybkit::management::read::{CapabilityBytes, DeviceInfo};
use ybkit::management::write::WriteRequest;

fn message(entries: &[u8]) -> Vec<u8> {
    let mut out = vec![u8::try_from(entries.len()).unwrap()];
    out.extend_from_slice(entries);
    out
}

#[test]
fn every_listed_entry_is_read() {
    let data = message(&[
        0x01, 2, 0x02, 0x3f, 0x02, 4, 0x00, 0x01, 0xe2, 0x40, 0x03, 2, 0x00, 0x3b, 0x04, 1, 0x03,
        0x05, 3, 5, 4, 3, 0x06, 2, 0x01, 0x2c, 0x07, 1, 15, 0x08, 1, 0x80, 0x0a, 1, 1, 0x0d, 2,
        0x02, 0x3b, 0x0e, 2, 0x00, 0x20, 0x7f, 1, 9,
    ]);
    let info = DeviceInfo::parse(&data).unwrap();
    assert_eq!(info.serial, Some(123_456));
    assert_eq!(info.supported_usb, Some(CapabilityBytes::Two([0x02, 0x3f])));
    assert_eq!(info.enabled_usb, Some(CapabilityBytes::Two([0x00, 0x3b])));
    assert_eq!(info.form_factor, Some(3));
    assert_eq!(info.firmware, Some([5, 4, 3]));
    assert_eq!(info.auto_eject_timeout, Some(300));
    assert_eq!(info.challenge_response_timeout, Some(15));
    assert_eq!(info.device_flags, Some(0x80));
    assert_eq!(info.locked, Some(true));
    assert_eq!(info.supported_nfc, Some([0x02, 0x3b]));
    assert_eq!(info.enabled_nfc, Some([0x00, 0x20]));
    assert_eq!(info.unknown, [(0x7f, vec![9])]);
}

#[test]
fn a_usb_capability_field_may_be_one_byte() {
    let data = message(&[
        0x01, 1, 0xfe, 0x02, 4, 0x00, 0x01, 0xe2, 0x40, 0x03, 1, 0x3b,
    ]);
    let info = DeviceInfo::parse(&data).unwrap();
    assert_eq!(info.supported_usb, Some(CapabilityBytes::One(0xfe)));
    assert_eq!(info.enabled_usb, Some(CapabilityBytes::One(0x3b)));
    assert_eq!(info.serial, Some(123_456));
}

#[test]
fn no_other_capability_width_is_accepted() {
    let parse = |d: &[u8]| DeviceInfo::parse(&message(d)).unwrap_err();
    for tag in [0x01, 0x03] {
        assert_eq!(parse(&[tag, 0]), Error::BadValue(tag));
        assert_eq!(parse(&[tag, 3, 0, 0, 0]), Error::BadValue(tag));
        assert_eq!(parse(&[tag, 1, 1, tag, 2, 0, 1]), Error::DuplicateTag(tag));
    }
    // Only the `USB` fields are shown one byte wide.
    for tag in [0x0d, 0x0e] {
        assert_eq!(parse(&[tag, 1, 1]), Error::BadValue(tag));
    }
}

#[test]
fn malformed_answers_are_refused() {
    let parse = |d: &[u8]| DeviceInfo::parse(d).unwrap_err();
    assert_eq!(parse(&[]), Error::Truncated);
    assert_eq!(
        parse(&[4, 0x04, 1, 1]),
        Error::WrongTotal {
            declared: 4,
            actual: 3
        }
    );
    assert_eq!(parse(&message(&[0x02, 4, 0, 0])), Error::Truncated);
    assert_eq!(parse(&message(&[0x02, 2, 0, 0])), Error::BadValue(0x02));
    assert_eq!(parse(&message(&[0x0a, 1, 2])), Error::BadValue(0x0a));
    assert_eq!(
        parse(&message(&[0x04, 1, 1, 0x04, 1, 1])),
        Error::DuplicateTag(0x04)
    );
}

#[test]
fn an_answer_need_not_carry_every_entry() {
    let info = DeviceInfo::parse(&message(&[0x04, 1, 1])).unwrap();
    assert_eq!(info.serial, None);
    assert_eq!(info.locked, None);
}

#[test]
fn a_write_sends_only_what_was_set() {
    let request = WriteRequest {
        auto_eject_timeout: Some(300),
        device_flags: Some(0x40),
        ..WriteRequest::default()
    };
    assert_eq!(
        request.payload().unwrap(),
        [7, 0x06, 2, 0x01, 0x2c, 0x08, 1, 0x40]
    );
    assert_eq!(WriteRequest::default().payload().unwrap(), [0]);
}

#[test]
fn the_nfc_applications_go_under_0e_after_the_other_settings() {
    let request = WriteRequest {
        enabled_nfc: Some([0x02, 0x1f]),
        unlock: Some([0x5a; 16]),
        ..WriteRequest::default()
    };
    let payload = request.payload().unwrap();
    assert_eq!(payload[..3], [22, 0x0b, 16]);
    assert_eq!(payload[19..], [0x0e, 2, 0x02, 0x1f]);
}

#[test]
fn lock_codes_are_sent_but_never_shown() {
    let request = WriteRequest {
        unlock: Some([0x5a; 16]),
        set_lock: Some([0xc3; 16]),
        ..WriteRequest::default()
    };
    let payload = request.payload().unwrap();
    assert_eq!(payload[..3], [36, 0x0b, 16]);
    assert_eq!(payload[19..21], [0x0a, 16]);
    let shown = format!("{request:?}");
    assert!(shown.contains("redacted"));
    assert!(!shown.contains("90") && !shown.contains("195"), "{shown}");
}

#[test]
fn an_entry_may_use_the_whole_length_byte() {
    let mut entry = vec![0x13, 0x80];
    entry.resize(130, 0);
    let info = DeviceInfo::parse(&message(&entry)).unwrap();
    assert_eq!(info.unknown[0].1.len(), 128);
}

#[test]
fn the_applet_identifier_is_the_one_the_example_selects() {
    assert_eq!(
        ybkit::management::AID,
        [0xa0, 0x00, 0x00, 0x05, 0x27, 0x47, 0x11, 0x17]
    );
}

/// The example of `yubico:u2f-commands`, "Get device info": a second statement of the read tags,
/// `0e` for enabled `NFC` among them, and of the total not counting itself.
#[test]
fn the_u2f_page_example_is_read() {
    let data = [
        0x2e, 1, 2, 2, 0x3f, 3, 2, 2, 0x3f, 2, 4, 0, 0xb5, 0xfe, 0x55, 4, 1, 1, 5, 3, 5, 4, 2, 6,
        2, 0, 0, 7, 1, 0x0f, 8, 1, 0, 0x0d, 2, 2, 0x3f, 0x0e, 2, 2, 0x3f, 0x0a, 1, 0, 0x0f, 1, 0,
    ];
    let info = DeviceInfo::parse(&data).unwrap();
    assert_eq!(info.supported_nfc, Some([2, 0x3f]));
    assert_eq!(info.enabled_nfc, Some([2, 0x3f]));
    assert_eq!(info.firmware, Some([5, 4, 2]));
    assert_eq!(info.locked, Some(false));
    assert_eq!(info.iap_detection, Some(0));
    assert_eq!(info.unknown, []);
}

/// `0f` is named from the `U2F` read. The other tags a key has sent stay raw.
#[test]
fn the_iap_byte_is_named_and_undocumented_tags_stay_raw() {
    let data = message(&[0x0f, 1, 7, 0x10, 1, 1, 0x20, 1, 2, 0x21, 1, 3]);
    let info = DeviceInfo::parse(&data).unwrap();
    assert_eq!(info.iap_detection, Some(7));
    assert_eq!(
        info.unknown,
        [(0x10, vec![1]), (0x20, vec![2]), (0x21, vec![3])]
    );
    assert_eq!(
        DeviceInfo::parse(&message(&[0x0f, 1, 0, 0x0f, 1, 0])),
        Err(Error::DuplicateTag(0x0f))
    );
}

#[test]
fn an_iap_entry_of_another_width_is_kept_raw() {
    let info = DeviceInfo::parse(&message(&[0x0f, 2, 1, 2, 0x0f, 0])).unwrap();
    assert_eq!(info.iap_detection, None);
    assert_eq!(info.unknown, [(0x0f, vec![1, 2]), (0x0f, vec![])]);
}

#[test]
fn a_payload_with_both_lock_codes_is_allocated_once() {
    let request = WriteRequest {
        enabled_usb: Some([2, 0x3f]),
        auto_eject_timeout: Some(1),
        challenge_response_timeout: Some(1),
        device_flags: Some(0),
        enabled_nfc: Some([2, 0x3f]),
        set_lock: Some([2; 16]),
        unlock: Some([1; 16]),
    };
    assert_eq!(request.payload().unwrap().capacity(), 64);
}
