//! The two certificate walks and every value reader on damaged and random input. The input is
//! derived from a fixed seed, so a failure repeats. All certificate bytes are invented.

mod common;

use common::{certificate, extension};
use ybkit::openpgp::{self, attestation as pgp};
use ybkit::piv::attestation as piv;

/// The `xorshift64` generator: enough to scatter damage, and the same on every run.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, limit: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(limit).unwrap()).unwrap()
    }

    /// A byte, more often than by chance one that means something to the readers.
    fn byte(&mut self) -> u8 {
        const LIKELY: [u8; 14] = [
            0x00, 0x01, 0x02, 0x04, 0x06, 0x0c, 0x30, 0x7f, 0x80, 0x81, 0x82, 0x83, 0xa3, 0xff,
        ];
        match self.below(2) {
            0 => LIKELY[self.below(LIKELY.len())],
            _ => self.next().to_le_bytes()[0],
        }
    }
}

/// Give `data` to every reader. None may panic, and what a walk returns lies within `data`.
fn read_everything(data: &[u8]) {
    let within = |found: Option<&[u8]>| {
        if let Some(value) = found {
            assert!(data.as_ptr_range().start <= value.as_ptr_range().start);
            assert!(value.as_ptr_range().end <= data.as_ptr_range().end);
        }
    };
    for wanted in openpgp::AttestationExtension::ALL {
        within(pgp::find_extension(data, *wanted).ok().flatten());
    }
    for wanted in piv::AttestationExtension::ALL {
        within(piv::find_extension(data, *wanted).ok().flatten());
    }
    let _ = pgp::parse_cardholder_name(data);
    let _ = pgp::parse_key_source(data);
    let _ = pgp::parse_version(data);
    let _ = pgp::parse_fingerprint(data);
    let _ = pgp::parse_generation_date(data);
    let _ = pgp::parse_signature_counter(data);
    let _ = pgp::parse_serial_number(data);
    let _ = pgp::parse_touch_policy(data);
    let _ = pgp::parse_form_factor(data);
    let _ = piv::parse_firmware_version(data);
    let _ = piv::parse_serial_number(data);
    let _ = piv::parse_policy(data);
    let _ = piv::parse_form_factor(data);
}

fn sample() -> Vec<u8> {
    certificate(&[
        extension(&[3, 7], false, &[2, 1, 9]),
        extension(&[5, 1], false, &[0x0c, 1, b'a']),
        extension(&[5, 4], true, &[0x11; 20]),
    ])
}

#[test]
fn every_cut_of_a_certificate_is_refused() {
    let whole = sample();
    let wanted = openpgp::AttestationExtension::Fingerprint;
    assert!(pgp::find_extension(&whole, wanted).unwrap().is_some());
    for length in 0..whole.len() {
        let cut = &whole[..length];
        assert!(pgp::find_extension(cut, wanted).is_err(), "{length}");
        read_everything(cut);
    }
    let longer = [&whole[..], &[0]].concat();
    assert!(pgp::find_extension(&longer, wanted).is_err());
}

#[test]
fn damaged_and_random_input_does_not_panic() {
    let whole = sample();
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    for _ in 0..20_000 {
        let mut data = whole.clone();
        for _ in 0..=random.below(4) {
            // Half of the damage is near the front or in the extensions, where the walk looks.
            let at = match random.below(3) {
                0 => random.below(16),
                _ => random.below(data.len()),
            };
            data[at] = random.byte();
        }
        read_everything(&data);
    }
    for _ in 0..20_000 {
        let length = random.below(40);
        let data: Vec<u8> = (0..length).map(|_| random.byte()).collect();
        read_everything(&data);
    }
}
