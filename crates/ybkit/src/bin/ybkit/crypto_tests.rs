//! Known answers from the documents named at each test. Where a document gives none (the whole
//! shared secrets of the two protocols), the value was computed with Python's `cryptography` library
//! from the input of `RFC 5903` §8.1.

use super::{
    Hash, Protocol, Shared, encapsulate, hkdf32, hmac, hmac_matches, oath_key, pbkdf2_sha1, s2k,
};

/// Bytes from hexadecimal, spaces allowed.
pub fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| u8::try_from(c.to_digit(16).unwrap()).unwrap())
        .collect();
    digits.chunks(2).map(|d| d[0] * 16 + d[1]).collect()
}

fn hex32(text: &str) -> [u8; 32] {
    hex(text).try_into().unwrap()
}

/// `RFC 5903` §8.1: the initiator's private key and public point, the responder's point, `girx`.
pub const PLATFORM_PRIVATE: &str =
    "C88F01F5 10D9AC3F 70A292DA A2316DE5 44E9AAB8 AFE84049 C62A9C57 862D1433";
pub const PLATFORM_X: &str =
    "DAD0B653 94221CF9 B051E1FE CA5787D0 98DFE637 FC90B9EF 945D0C37 72581180";
pub const PLATFORM_Y: &str =
    "5271A046 1CDB8252 D61F1C45 6FA3E59A B1F45B33 ACCF5F58 389E0577 B8990BB3";
pub const DEVICE_X: &str =
    "D12DFB52 89C8D4F8 1208B702 70398C34 2296970A 0BCCB74C 736FC755 4494BF63";
pub const DEVICE_Y: &str =
    "56FBF3CA 366CC23E 8157854C 13C58D6A AC23F046 ADA30F83 53E74F33 039872AB";
const SHARED_X: &str = "D6840F6B 42F6EDAF D13116E0 E1256520 2FEF8E9E CE7DCE03 812464D0 4B9442DE";

#[test]
fn hmac_of_rfc_2202_case_2_and_rfc_4231_case_2() {
    let (key, data) = (&b"Jefe"[..], &b"what do ya want for nothing?"[..]);
    assert_eq!(
        *hmac(Hash::Sha1, key, data),
        hex("effcdf6ae5eb2fa2d27416d5f184df9c259a7c79")
    );
    assert_eq!(
        *hmac(Hash::Sha256, key, data),
        hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
    );
    let long = hex(
        "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554\
         9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
    );
    assert_eq!(*hmac(Hash::Sha512, key, data), long);
    assert!(hmac_matches(Hash::Sha512, key, data, &long));
    assert!(!hmac_matches(Hash::Sha512, key, data, &long[..63]));
    let mut wrong = long;
    wrong[63] ^= 1;
    assert!(!hmac_matches(Hash::Sha512, key, data, &wrong));
}

#[test]
fn pbkdf2_of_rfc_6070_and_the_oath_key() {
    for (rounds, expected) in [
        (1, "0c60c80f961f0e71f3a9b524af6012062fe037a6"),
        (2, "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"),
        (4096, "4b007901b765489abead49d926f721d065a429c1"),
    ] {
        let mut out = [0; 20];
        pbkdf2_sha1(b"password", b"salt", rounds, &mut out);
        assert_eq!(out.to_vec(), hex(expected), "{rounds}");
    }
    // 1000 rounds, 16 bytes; computed with Python's hashlib.
    assert_eq!(
        oath_key(b"password", b"salt").to_vec(),
        hex("6e88be8bad7eae9d9e10aa061224034f")
    );
}

#[test]
fn hkdf_of_rfc_5869_case_1_first_32_bytes() {
    let mut out = [0; 32];
    hkdf32(
        &hex("000102030405060708090a0b0c"),
        &[0x0b; 22],
        &hex("f0f1f2f3f4f5f6f7f8f9"),
        &mut out,
    );
    assert_eq!(
        out,
        hex32("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf")
    );
}

/// The example of `gnupg:openpgp-card` §4.3.2: `SHA-256` and a count of `0x000186A0`.
#[test]
fn s2k_of_the_card_specification_example() {
    let user = s2k(Hash::Sha256, 0x0001_86a0, b"01234567", b"123456");
    assert_eq!(
        *user,
        hex("773784A602B6C81E3F092F4D7D00E17CC822D88F7360FCF2D2EF2D9D901F44B6")
    );
    let admin = s2k(Hash::Sha256, 0x0001_86a0, b"ABCDEFGH", b"12345678");
    assert_eq!(
        *admin,
        hex("2675D6164A0D4827D1D00C7EEA620D015C00030A1CAB38B4D0DD600B27DC9630")
    );
    // A count under salt and password hashes both once; computed with Python's hashlib.
    assert_eq!(
        *s2k(Hash::Sha512, 0, b"01234567", b"123456")[..8].to_vec(),
        hex("1e07fd3e146cb613")[..]
    );
}

/// `RFC 5903` §8.1 through `encapsulate`: the public point, and what each protocol makes of `girx`.
#[test]
fn ecdh_of_rfc_5903_and_the_two_key_derivations() {
    for protocol in [Protocol::One, Protocol::Two] {
        let mut random = |out: &mut [u8]| {
            out.copy_from_slice(&hex(PLATFORM_PRIVATE));
            Ok(())
        };
        let made = encapsulate(protocol, &hex32(DEVICE_X), &hex32(DEVICE_Y), &mut random).unwrap();
        assert_eq!(made.x, hex32(PLATFORM_X));
        assert_eq!(made.y, hex32(PLATFORM_Y));
        let (mac_key, aes_key) = match protocol {
            Protocol::One => (
                "0519dc09b36efad1d00aef1d5b53b100202eb910b5de0dede75f190a357a367d",
                "0519dc09b36efad1d00aef1d5b53b100202eb910b5de0dede75f190a357a367d",
            ),
            Protocol::Two => (
                "b9111d382554aa6ba0a8704b14ba83e59260204b3ed2e08bf1c887602f9d4636",
                "41c8213da7d845552c23da07f946f6fe28951e81f62e2103043af94b29fe1b18",
            ),
        };
        assert_eq!(*made.shared.mac_key, hex32(mac_key));
        assert_eq!(*made.shared.aes_key, hex32(aes_key));
        let again = Shared::derive(protocol, &hex(SHARED_X));
        assert_eq!(*again.aes_key, hex32(aes_key));
    }
}

#[test]
fn a_point_off_the_curve_and_a_scalar_out_of_range_are_refused() {
    let mut y = hex32(DEVICE_Y);
    y[31] ^= 1;
    let mut never = |_: &mut [u8]| -> Result<(), String> { panic!("drawn for a bad point") };
    assert!(encapsulate(Protocol::Two, &hex32(DEVICE_X), &y, &mut never).is_err());
    let mut draws = 0;
    let mut zero = |out: &mut [u8]| {
        draws += 1;
        out.fill(0);
        Ok(())
    };
    let made = encapsulate(Protocol::Two, &hex32(DEVICE_X), &hex32(DEVICE_Y), &mut zero);
    assert!(made.is_err());
    assert_eq!(draws, 8);
}

/// `nist:sp800-38a§F.2.5`, `CBC-AES256`, the first two blocks: protocol two draws the `IV` and puts
/// it first.
#[test]
fn aes_256_cbc_of_sp_800_38a() {
    let mut shared = Shared::derive(Protocol::Two, &[1; 32]);
    shared.aes_key.copy_from_slice(&hex(
        "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
    ));
    let iv = hex("000102030405060708090a0b0c0d0e0f");
    let plain = hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
    let cipher = hex("f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d");
    let mut random = |out: &mut [u8]| {
        out.copy_from_slice(&iv);
        Ok(())
    };
    let sent = shared.encrypt(&plain, &mut random).unwrap();
    assert_eq!(sent, [iv.clone(), cipher].concat());
    assert_eq!(*shared.decrypt(&sent).unwrap(), plain);
    assert!(shared.decrypt(&sent[..15]).is_err());
    assert!(shared.decrypt(&sent[..17]).is_err());
    assert!(shared.encrypt(&plain[..15], &mut random).is_err());
}

/// Protocol one: a zero `IV`, nothing drawn, and 16 bytes of `HMAC` (`fido:ctap-2.3§6.5.6`).
#[test]
fn protocol_one_draws_nothing_and_truncates_the_mac() {
    let shared = Shared::derive(Protocol::One, &hex(SHARED_X));
    let mut never = |_: &mut [u8]| -> Result<(), String> { panic!("protocol one drew") };
    let sent = shared.encrypt(&[0; 16], &mut never).unwrap();
    assert_eq!(sent.len(), 16);
    assert_eq!(*shared.decrypt(&sent).unwrap(), vec![0; 16]);
    assert_eq!(shared.authenticate(b"x").len(), 16);
    let two = Shared::derive(Protocol::Two, &hex(SHARED_X));
    assert_eq!(two.authenticate(b"x").len(), 32);
    // Only 32 bytes of a longer key count for protocol two.
    assert_eq!(
        Protocol::Two.authenticate(&[7; 64], b"x"),
        Protocol::Two.authenticate(&[7; 32], b"x")
    );
}
