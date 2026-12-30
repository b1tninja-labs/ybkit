//! The slot configurations of three modes and the challenge request, byte for byte. The secrets are
//! invented for these tests.

use ybkit::otp::config::ConfigSlot;
use ybkit::otp::program::{
    calculate, challenge_response, hotp, modhex_decode, modhex_scan_code, static_password,
    us_scan_code, yubico_otp,
};

/// The 50 bytes before the `CRC`: fixed, `uid`, key, access code, length and three flag bytes, two
/// reserved.
fn expected(fixed: &[u8], uid: [u8; 6], key: [u8; 16], flags: [u8; 3]) -> Vec<u8> {
    let mut out = vec![0; 50];
    out[..fixed.len()].copy_from_slice(fixed);
    out[16..22].copy_from_slice(&uid);
    out[22..38].copy_from_slice(&key);
    out[44] = u8::try_from(fixed.len()).unwrap();
    out[45..48].copy_from_slice(&flags);
    out
}

fn body(config: &ybkit::otp::config::SlotConfig) -> Vec<u8> {
    config.encode(|_| [0, 0])[..50].to_vec()
}

const SECRET: [u8; 20] = [
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
];
const FIRST_16: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

#[test]
fn a_twenty_byte_secret_is_split_into_key_and_uid() {
    let config = hotp(&SECRET, false, true).unwrap();
    assert_eq!(
        body(&config),
        expected(&[], [17, 18, 19, 20, 0, 0], FIRST_16, [0x04, 0x60, 0x00])
    );
    let config = hotp(&SECRET, true, false).unwrap();
    assert_eq!(body(&config)[45..48], [0x04, 0x40, 0x02]);
}

#[test]
fn challenge_response_flags() {
    for (touch, shorter, flags) in [
        (false, true, 0x26),
        (true, true, 0x2e),
        (false, false, 0x22),
        (true, false, 0x2a),
    ] {
        let config = challenge_response(&[0xaa, 0xbb], touch, shorter).unwrap();
        let mut key = [0; 16];
        key[..2].copy_from_slice(&[0xaa, 0xbb]);
        assert_eq!(
            body(&config),
            expected(&[], [0; 6], key, [0x04, 0x40, flags])
        );
    }
}

#[test]
fn yubico_otp_keeps_each_part_in_its_field() {
    let config = yubico_otp(&[0, 1, 2, 3, 4, 5], [9; 6], [7; 16], true).unwrap();
    assert_eq!(
        body(&config),
        expected(&[0, 1, 2, 3, 4, 5], [9; 6], [7; 16], [0x04, 0x20, 0x00])
    );
    assert!(yubico_otp(&[0; 17], [9; 6], [7; 16], true).is_none());
}

#[test]
fn a_secret_of_no_length_or_too_long_is_refused() {
    assert!(hotp(&[], false, true).is_none());
    assert!(hotp(&[1; 21], false, true).is_none());
    assert!(challenge_response(&[], false, true).is_none());
    assert!(challenge_response(&[1; 21], false, true).is_none());
}

#[test]
fn modhex() {
    assert_eq!(
        modhex_decode("cbdefghijklnrtuv"),
        Some(vec![0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef])
    );
    assert_eq!(modhex_decode("c"), None);
    assert_eq!(modhex_decode("aa"), None);
}

#[test]
fn the_challenge_request() {
    for (slot, p1) in [(ConfigSlot::One, 0x30), (ConfigSlot::Two, 0x38)] {
        let command = calculate(slot, &[1, 2, 3]).unwrap();
        assert_eq!(
            (command.cla, command.ins, command.p1, command.p2),
            (0, 1, p1, 0)
        );
        assert_eq!(command.data, [1, 2, 3]);
    }
    assert!(calculate(ConfigSlot::One, &[]).is_none());
    assert!(calculate(ConfigSlot::One, &[0; 65]).is_none());
    assert!(calculate(ConfigSlot::One, &[0; 64]).is_some());
}

#[test]
fn commands_on_a_slot_that_is_there() {
    use ybkit::otp::config::{SlotConfig, crc};
    use ybkit::otp::slot;

    let code = [1, 2, 3, 4, 5, 6];
    let config = SlotConfig::default();
    for (slot_, write, update) in [(ConfigSlot::One, 1, 4), (ConfigSlot::Two, 3, 5)] {
        // Without a code, the write is the one of `config::configure`.
        assert_eq!(
            slot::write(slot_, &config, crc, None),
            ybkit::otp::config::configure(slot_, &config, crc)
        );
        for (command, p1) in [
            (slot::write(slot_, &config, crc, Some(&code)), write),
            (slot::update(slot_, &config, crc, Some(&code)), update),
            (slot::delete(slot_, Some(&code)), write),
        ] {
            assert_eq!(
                (command.cla, command.ins, command.p1, command.p2),
                (0, 1, p1, 0)
            );
            assert_eq!(command.data.len(), 58);
            assert_eq!(command.data[52..], code);
        }
        assert_eq!(slot::delete(slot_, None).data, [0; 52]);
    }
    let swap = slot::swap();
    assert_eq!((swap.ins, swap.p1, swap.data.len()), (1, 6, 0));
    let ndef = slot::ndef(ConfigSlot::Two, "https://a").unwrap();
    assert_eq!((ndef.p1, ndef.data.len()), (9, 62));
    assert_eq!(ndef.data[..5], [2, 0x55, 4, b'a', 0]);
    assert!(slot::ndef(ConfigSlot::One, "a").is_none());
}

#[test]
fn the_manual_s_scan_code_example_is_reproduced() {
    // `yubico:ykpersonalize-manual`, "scan-code mode".
    let codes: Vec<u8> = "Hello World!"
        .chars()
        .map(|c| us_scan_code(c).unwrap())
        .collect();
    assert_eq!(
        codes,
        [
            0x8b, 0x08, 0x0f, 0x0f, 0x12, 0x2c, 0x9a, 0x12, 0x15, 0x0f, 0x07, 0x9e
        ]
    );
}

#[test]
fn every_printable_ascii_character_has_its_own_us_code() {
    let mut codes: Vec<u8> = (' '..='~').map(|c| us_scan_code(c).unwrap()).collect();
    codes.sort_unstable();
    codes.dedup();
    assert_eq!(codes.len(), 95);
    assert!(!codes.contains(&0) && !codes.contains(&0x32) && !codes.contains(&0xb2));
    for c in ['\0', '\t', '\n', '\u{7f}', 'é', '\u{161}'] {
        assert_eq!(us_scan_code(c), None, "{c:?}");
    }
    // The pairs, unshifted then shifted, keys 1E to 27 and 2D to 38.
    let pairs = "1!2@3#4$5%6^7&8*9(0)-_=+[{]}\\|;:'\"`~,<.>/?";
    let keys = (0x1e..=0x27).chain(0x2d..=0x31).chain(0x33..=0x38);
    let expected: Vec<u8> = keys.flat_map(|key| [key, key | 0x80]).collect();
    let found: Vec<u8> = pairs.chars().map(|c| us_scan_code(c).unwrap()).collect();
    assert_eq!(found, expected);
}

#[test]
fn modhex_scan_codes_are_those_of_the_default_scan_map() {
    // `yubico:otp-scan-code-map`, the first 32 bytes.
    let letters = "cbdefghijklnrtuvCBDEFGHIJKLNRTUV";
    let codes: Vec<u8> = letters
        .chars()
        .map(|c| modhex_scan_code(c).unwrap())
        .collect();
    let lower = [6, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 17, 21, 23, 24, 25];
    let upper = lower.map(|code| code | 0x80);
    assert_eq!(codes, [lower, upper].concat());
    assert_eq!(modhex_scan_code('a'), None);
    assert_eq!(modhex_scan_code('1'), None);
}

#[test]
fn a_static_password_has_1_to_38_codes_and_no_zero() {
    assert!(static_password(&[], true).is_none());
    assert!(static_password(&[4; 39], true).is_none());
    assert!(static_password(&[4, 0, 4], true).is_none());
    for length in [1, 16, 17, 22, 23, 38] {
        let codes: Vec<u8> = (1..=length).collect();
        let bytes = body(&static_password(&codes, false).unwrap());
        let mut whole = codes.clone();
        whole.resize(38, 0);
        assert_eq!(bytes[..38], whole, "{length}");
        assert_eq!(bytes[44], length.min(16), "{length}");
        assert_eq!(bytes[45..48], [0x04, 0x00, 0x02], "{length}");
    }
}
