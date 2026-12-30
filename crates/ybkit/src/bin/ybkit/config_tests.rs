//! `config` over a fake terminal and `HID` device. Nothing real is opened. The lock codes are
//! invented for these tests.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::rc::Rc;

use super::run;
use crate::admin::Host;
use crate::pcsc::Transmit;

#[derive(Default)]
struct Log {
    opened: Vec<String>,
    /// Every report written.
    sent: Vec<Vec<u8>>,
}

/// Answers `CTAPHID_INIT`, then each device-information read with the next of `infos`, and a
/// configuration write with an empty answer, or `CTAPHID_ERROR` when `refuse` is set.
struct FakeHid {
    log: Rc<RefCell<Log>>,
    infos: VecDeque<Vec<u8>>,
    refuse: bool,
    reports: VecDeque<[u8; 64]>,
}

impl Read for FakeHid {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let Some(report) = self.reports.pop_front() else {
            return Ok(0);
        };
        buffer[..64].copy_from_slice(&report);
        Ok(64)
    }
}

impl Write for FakeHid {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.log.borrow_mut().sent.push(buffer.to_vec());
        let mut answer = [0; 64];
        answer[..4].copy_from_slice(&[0, 0, 0, 3]);
        match buffer[5] {
            0x86 => {
                answer[..7].copy_from_slice(&[0xff, 0xff, 0xff, 0xff, 0x86, 0, 17]);
                answer[7..15].copy_from_slice(&buffer[8..16]);
                answer[15..19].copy_from_slice(&[0, 0, 0, 3]);
            }
            0xc2 => {
                let info = self.infos.pop_front().unwrap_or_default();
                answer[4] = 0xc2;
                answer[6] = u8::try_from(info.len()).unwrap();
                answer[7..7 + info.len()].copy_from_slice(&info);
            }
            0xc3 if self.refuse => answer[4..8].copy_from_slice(&[0xbf, 0, 1, 0x7f]),
            _ => answer[4] = buffer[5],
        }
        self.reports.push_back(answer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[derive(Default)]
struct Fake {
    log: Rc<RefCell<Log>>,
    said: Vec<String>,
    typed: VecDeque<String>,
    infos: VecDeque<Vec<u8>>,
    refuse: bool,
}

impl Host for Fake {
    type Hid = FakeHid;

    fn say(&mut self, line: &str) {
        self.said.push(line.to_owned());
    }

    fn input_visible(&self) -> bool {
        false
    }

    fn read_line(&mut self) -> Result<String, String> {
        assert!(
            self.log.borrow().opened.is_empty(),
            "asked after the device was opened"
        );
        self.typed.pop_front().ok_or_else(|| "ended".to_owned())
    }

    fn readers(&mut self) -> Result<Vec<String>, String> {
        panic!("config asks for no reader")
    }

    fn with_card(
        &mut self,
        _: &str,
        _: &mut dyn FnMut(&mut dyn Transmit) -> Result<String, String>,
    ) -> Result<String, String> {
        panic!("config opens no card")
    }

    fn now(&self) -> u64 {
        0
    }

    fn random(&mut self, _: &mut [u8]) -> Result<(), String> {
        panic!("config needs no random bytes")
    }

    fn open_hid(&mut self, path: &str) -> Result<FakeHid, String> {
        self.log.borrow_mut().opened.push(path.to_owned());
        Ok(FakeHid {
            log: Rc::clone(&self.log),
            infos: std::mem::take(&mut self.infos),
            refuse: self.refuse,
            reports: VecDeque::new(),
        })
    }
}

/// A device-information answer: everything supported, with `enabled`, firmware `major`.7.4, device
/// flags and lock as given.
fn info(enabled: u16, major: u8, flags: u8, locked: u8) -> Vec<u8> {
    let [high, low] = enabled.to_be_bytes();
    let entries = [
        0x01, 2, 0x02, 0x3f, 0x03, 2, high, low, 0x05, 3, major, 7, 4, 0x06, 2, 0, 0, 0x07, 1, 15,
        0x08, 1, flags, 0x0a, 1, locked,
    ];
    let mut data = vec![u8::try_from(entries.len()).unwrap()];
    data.extend(entries);
    data
}

fn usual(enabled: u16) -> Vec<u8> {
    info(enabled, 5, 0, 0)
}

fn fake(typed: &[&str], infos: &[Vec<u8>]) -> Fake {
    Fake {
        typed: typed.iter().map(|&line| line.to_owned()).collect(),
        infos: infos.iter().cloned().collect(),
        ..Fake::default()
    }
}

fn go(words: &str, fake: &mut Fake) -> Result<String, String> {
    let words: Vec<&str> = words.split(' ').collect();
    run(&words, fake)
}

/// An output report on channel 3: the report number, then the packet.
fn report(command: u8, data: &[u8]) -> Vec<u8> {
    let mut report = vec![0; 65];
    report[1..8].copy_from_slice(&[0, 0, 0, 3, command, 0, u8::try_from(data.len()).unwrap()]);
    report[8..8 + data.len()].copy_from_slice(data);
    report
}

/// What was sent after `CTAPHID_INIT`.
fn after_init(fake: &Fake) -> Vec<Vec<u8>> {
    let sent = &fake.log.borrow().sent;
    assert_eq!(sent.first().map(|report| report[5]), Some(0x86));
    sent[1..].to_vec()
}

/// The data of the one configuration write, between two reads.
fn written(fake: &Fake) -> Vec<u8> {
    let sent = after_init(fake);
    let length = usize::from(sent[1][7]);
    let data = sent[1][8..8 + length].to_vec();
    assert_eq!(
        sent,
        [report(0xc2, &[]), report(0xc3, &data), report(0xc2, &[])]
    );
    data
}

/// Nothing but `CTAPHID_INIT` and the read.
fn only_read(fake: &Fake) {
    assert_eq!(after_init(fake), [report(0xc2, &[])]);
}

const OLD: &str = "000102030405060708090a0b0c0d0e0f";
const NEW: &str = "101112131415161718191A1B1C1D1E1F";
const OLD_BYTES: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const NEW_BYTES: [u8; 16] = [
    16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
];

#[test]
fn disabling_writes_the_whole_set_once_and_warns() {
    let mut key = fake(&["DISABLE-APPLICATIONS"], &[usual(0x023f), usual(0x021f)]);
    let said = go("usb --device /dev/fake --disable oath", &mut key).unwrap();
    assert!(said.contains("new configuration"));
    assert_eq!(written(&key), [4, 0x03, 2, 0x02, 0x1f]);
    assert_eq!(key.log.borrow().opened, ["/dev/fake"]);
    assert!(key.said[0].contains("disables oath"));
}

#[test]
fn enabling_with_timeouts_and_flags_keeps_the_other_bits() {
    let after = {
        let mut data = info(0x023f, 5, 0xc0, 0);
        // Auto-eject 300 s and challenge-response 20 s.
        data[16..18].copy_from_slice(&[0x01, 0x2c]);
        data[20] = 20;
        data
    };
    let mut key = fake(&["WRITE-CONFIG"], &[info(0x021f, 5, 0x40, 0), after]);
    go(
        "usb --device d --enable oath --autoeject-timeout 300 --chalresp-timeout 20 --touch-eject",
        &mut key,
    )
    .unwrap();
    assert_eq!(
        written(&key),
        [
            14, 0x03, 2, 0x02, 0x3f, 0x06, 2, 0x01, 0x2c, 0x07, 1, 20, 0x08, 1, 0xc0
        ]
    );
}

#[test]
fn enable_all_sets_every_settable_supported_application() {
    let mut key = fake(&["WRITE-CONFIG"], &[usual(0x0204), usual(0x023f)]);
    go("usb --device d --enable-all", &mut key).unwrap();
    assert_eq!(written(&key), [4, 0x03, 2, 0x02, 0x3f]);
}

#[test]
fn a_change_that_cannot_be_undone_here_is_never_sent() {
    for words in [
        "usb --device d --disable u2f --disable fido2",
        "usb --device d --disable otp --disable u2f --disable openpgp --disable piv --disable \
         oath --disable fido2",
    ] {
        let mut key = fake(&["DISABLE-APPLICATIONS"], &[usual(0x023f)]);
        let error = go(words, &mut key).unwrap_err();
        assert!(error.contains("refused"), "{error}");
        only_read(&key);
    }
}

#[test]
fn refusals_after_the_read_send_no_write() {
    for (words, before, why) in [
        ("usb --device d --enable piv", usual(0x023f), "already has"),
        (
            "usb --device d --disable oath",
            info(0x023f, 4, 0, 0),
            "firmware 5",
        ),
        (
            "usb --device d --disable oath",
            info(0x023f, 5, 0, 1),
            "--lock-code",
        ),
    ] {
        let mut key = fake(&["DISABLE-APPLICATIONS", "WRITE-CONFIG"], &[before]);
        if words.contains("enable") {
            key.typed.pop_front();
        }
        let error = go(words, &mut key).unwrap_err();
        assert!(error.contains(why), "{words}: {error}");
        only_read(&key);
    }
    // OpenPGP is not supported by this key.
    let mut before = usual(0x0237);
    before[4] = 0x37;
    let mut key = fake(&["WRITE-CONFIG"], &[before]);
    let error = go("usb --device d --enable openpgp", &mut key).unwrap_err();
    assert!(error.contains("does not support openpgp"), "{error}");
    only_read(&key);
}

#[test]
fn refusals_before_the_device_is_opened() {
    for (words, typed) in [
        ("usb --device d", &[][..]),
        ("usb --disable oath", &[]),
        (
            "usb --device --lock-code --disable oath",
            &["DISABLE-APPLICATIONS"],
        ),
        (
            "set-lock-code --device --lock-code",
            &["SET-LOCK-CODE", NEW, NEW],
        ),
        ("usb --device d --disable ccid", &[]),
        ("usb --device d --enable oath --disable oath", &[]),
        ("usb --device d --enable-all --disable oath", &[]),
        ("usb --device d --disable oath", &["yes"]),
        ("usb --device d --disable oath", &["WRITE-CONFIG"]),
        ("usb --device d --chalresp-timeout 256", &["WRITE-CONFIG"]),
        (
            "usb --device d --disable oath --lock-code",
            &["DISABLE-APPLICATIONS", "0001"],
        ),
        ("set-lock-code --device d", &["SET-LOCK-CODE", OLD, NEW]),
        (
            "set-lock-code --device d",
            &[
                "SET-LOCK-CODE",
                "00000000000000000000000000000000",
                "00000000000000000000000000000000",
            ],
        ),
        ("set-lock-code --device d --clear", &["yes"]),
        ("set-lock-code --device d --new 00", &[]),
        ("nfc --device d", &[]),
        ("nfc --device d --disable oath", &["WRITE-CONFIG"]),
        (
            "nfc --device d --disable oath --touch-eject",
            &["DISABLE-APPLICATIONS"],
        ),
        (
            "nfc --device d --disable oath --no-remote-wakeup",
            &["DISABLE-APPLICATIONS"],
        ),
        (
            "nfc --device d --disable oath --autoeject-timeout 1",
            &["DISABLE-APPLICATIONS"],
        ),
        (
            "nfc --device d --disable oath --chalresp-timeout 1",
            &["DISABLE-APPLICATIONS"],
        ),
        (
            "nfc --device d --enable-all --disable-all",
            &["DISABLE-APPLICATIONS"],
        ),
        (
            "nfc --device d --disable-all --enable oath",
            &["DISABLE-APPLICATIONS"],
        ),
        ("usb --device d --disable-all", &["DISABLE-APPLICATIONS"]),
    ] {
        let mut key = fake(typed, &[usual(0x023f)]);
        let error = go(words, &mut key).unwrap_err();
        assert!(key.log.borrow().opened.is_empty(), "{words}: {error}");
        // Nothing typed is repeated.
        assert!(!error.contains(OLD) && !error.contains("0001"), "{error}");
    }
}

#[test]
fn the_current_lock_code_goes_first() {
    let mut key = fake(
        &["DISABLE-APPLICATIONS", OLD],
        &[info(0x023f, 5, 0, 1), info(0x021f, 5, 0, 1)],
    );
    go("usb --device d --disable oath --lock-code", &mut key).unwrap();
    let mut expected = vec![22, 0x0b, 16];
    expected.extend(OLD_BYTES);
    expected.extend([0x03, 2, 0x02, 0x1f]);
    assert_eq!(written(&key), expected);
    assert!(!key.said.iter().any(|line| line.contains(OLD)));
}

#[test]
fn a_lock_code_is_set_changed_and_cleared() {
    let mut key = fake(
        &["SET-LOCK-CODE", NEW, NEW],
        &[usual(0x023f), info(0x023f, 5, 0, 1)],
    );
    go("set-lock-code --device d", &mut key).unwrap();
    let mut expected = vec![18, 0x0a, 16];
    expected.extend(NEW_BYTES);
    assert_eq!(written(&key), expected);

    let locked = info(0x023f, 5, 0, 1);
    let mut key = fake(
        &["SET-LOCK-CODE", OLD, OLD, NEW, NEW],
        &[locked.clone(), locked.clone()],
    );
    // The key reports a lock before and after, so nothing shows that the change took.
    let error = go("set-lock-code --device d --lock-code", &mut key).unwrap_err();
    assert!(error.contains("NOT verified"), "{error}");
    assert!(error.contains("Keep both"), "{error}");
    let mut expected = vec![36, 0x0b, 16];
    expected.extend(OLD_BYTES);
    expected.extend([0x0a, 16]);
    expected.extend(NEW_BYTES);
    assert_eq!(written(&key), expected);

    let mut key = fake(&["CLEAR-LOCK-CODE", OLD], &[locked, usual(0x023f)]);
    go("set-lock-code --device d --lock-code --clear", &mut key).unwrap();
    let mut expected = vec![36, 0x0b, 16];
    expected.extend(OLD_BYTES);
    expected.extend([0x0a, 16]);
    expected.extend([0; 16]);
    assert_eq!(written(&key), expected);
}

#[test]
fn the_current_lock_code_of_a_change_is_typed_twice() {
    let locked = info(0x023f, 5, 0, 1);
    let typed = ["SET-LOCK-CODE", OLD, NEW, NEW, NEW];
    let mut key = fake(&typed, &[locked.clone(), locked]);
    let error = go("set-lock-code --device d --lock-code", &mut key).unwrap_err();
    assert!(error.contains("two current lock codes differ"), "{error}");
    assert_eq!(key.log.borrow().opened, Vec::<String>::new());
    assert!(!error.contains(OLD) && !error.contains(NEW), "{error}");
}

#[test]
fn a_key_that_does_not_take_the_change_is_reported_and_not_retried() {
    let locked = info(0x023f, 5, 0, 1);
    let mut key = fake(&["DISABLE-APPLICATIONS", OLD], &[locked.clone(), locked]);
    let error = go("usb --device d --disable oath --lock-code", &mut key).unwrap_err();
    assert!(error.contains("lock code may be wrong"), "{error}");
    written(&key);

    let mut key = fake(&["DISABLE-APPLICATIONS"], &[usual(0x023f)]);
    key.refuse = true;
    let error = go("usb --device d --disable oath", &mut key).unwrap_err();
    assert!(error.contains("unknown"), "{error}");
    assert_eq!(after_init(&key).len(), 2);
}

/// [`usual`] with the two `NFC` fields, everything supported there too.
fn with_nfc(usb: u16, nfc: u16) -> Vec<u8> {
    let mut data = usual(usb);
    let [high, low] = nfc.to_be_bytes();
    data.extend([0x0d, 2, 0x02, 0x3f, 0x0e, 2, high, low]);
    data[0] += 8;
    data
}

#[test]
fn an_nfc_application_is_disabled_under_tag_0e_and_usb_is_left_alone() {
    let mut key = fake(
        &["DISABLE-APPLICATIONS"],
        &[with_nfc(0x023f, 0x023f), with_nfc(0x023f, 0x021f)],
    );
    let said = go("nfc --device /dev/fake --disable oath", &mut key).unwrap();
    assert!(said.contains("new configuration"));
    assert_eq!(written(&key), [4, 0x0e, 2, 0x02, 0x1f]);
    assert!(key.said[0].contains("disables oath over NFC"));
}

#[test]
fn every_nfc_application_can_be_turned_off_and_on() {
    let mut key = fake(
        &["DISABLE-APPLICATIONS"],
        &[with_nfc(0x023f, 0x023f), with_nfc(0x023f, 0x0004)],
    );
    // The CCID bit has no name here, so it goes back as read.
    go("nfc --device d --disable-all", &mut key).unwrap();
    assert_eq!(written(&key), [4, 0x0e, 2, 0x00, 0x04]);

    let mut key = fake(
        &["WRITE-CONFIG"],
        &[with_nfc(0x023f, 0x0000), with_nfc(0x023f, 0x023b)],
    );
    go("nfc --device d --enable-all", &mut key).unwrap();
    assert_eq!(written(&key), [4, 0x0e, 2, 0x02, 0x3b]);
}

#[test]
fn an_nfc_change_takes_the_lock_code_first() {
    let lock = |mut data: Vec<u8>| {
        let at = data.windows(2).position(|pair| pair == [0x0a, 1]).unwrap();
        data[at + 2] = 1;
        data
    };
    let mut key = fake(
        &["DISABLE-APPLICATIONS", OLD],
        &[
            lock(with_nfc(0x023f, 0x023f)),
            lock(with_nfc(0x023f, 0x023d)),
        ],
    );
    go("nfc --device d --disable u2f --lock-code", &mut key).unwrap();
    let mut expected = vec![22, 0x0b, 16];
    expected.extend(OLD_BYTES);
    expected.extend([0x0e, 2, 0x02, 0x3d]);
    assert_eq!(written(&key), expected);
}

#[test]
fn an_nfc_change_the_key_does_not_report_is_not_called_done() {
    let same = with_nfc(0x023f, 0x023f);
    let mut key = fake(&["DISABLE-APPLICATIONS"], &[same.clone(), same]);
    let error = go("nfc --device d --disable oath", &mut key).unwrap_err();
    assert!(error.contains("does not report it"), "{error}");
    written(&key);
}

#[test]
fn nfc_refusals_after_the_read_send_no_write() {
    for (words, typed, before, why) in [
        (
            "nfc --device d --disable oath",
            "DISABLE-APPLICATIONS",
            usual(0x023f),
            "its NFC applications",
        ),
        (
            "nfc --device d --enable piv",
            "WRITE-CONFIG",
            with_nfc(0x023f, 0x023f),
            "already has",
        ),
    ] {
        let mut key = fake(&[typed], &[before]);
        let error = go(words, &mut key).unwrap_err();
        assert!(error.contains(why), "{words}: {error}");
        only_read(&key);
    }
}

#[test]
fn a_lock_code_is_held_in_a_buffer_that_is_wiped() {
    let code: zeroize::Zeroizing<[u8; 16]> = super::lock_code(OLD).unwrap();
    assert_eq!(code.len(), 16);
}

#[test]
fn a_mode_is_one_vendor_command_after_the_firmware_is_read() {
    for (words, data) in [
        ("mode u2f", [3, 15, 0, 0]),
        ("mode otp+u2f", [4, 15, 0, 0]),
        ("mode u2f+ccid", [5, 15, 0, 0]),
        ("mode otp+u2f+ccid", [6, 15, 0, 0]),
    ] {
        for major in [3, 4] {
            let mut key = fake(&["SWITCH-MODE"], &[info(0x023f, major, 0, 0)]);
            let said = go(&format!("{words} --device /dev/fake"), &mut key).unwrap();
            assert_eq!(after_init(&key), [report(0xc2, &[]), report(0xc0, &data)]);
            assert!(said.contains("NOT verified"), "{said}");
        }
    }
}

#[test]
fn a_mode_is_not_sent_to_the_5_series_or_a_key_of_unknown_firmware() {
    for answer in [usual(0x023f), info(0x023f, 2, 0, 0), vec![0]] {
        let mut key = fake(&["SWITCH-MODE"], &[answer]);
        let error = go("mode u2f --device /dev/fake", &mut key).unwrap_err();
        assert!(error.contains("nothing was written"), "{error}");
        only_read(&key);
    }
}
