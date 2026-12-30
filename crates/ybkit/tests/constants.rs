//! The code tables, restated from the documents so that an edit to either side fails.

use ybkit::{management, oath, otp, piv};

macro_rules! assert_codes {
    ($table:ty, [$($variant:ident = $code:literal),+ $(,)?]) => {{
        let expected = [$((<$table>::$variant, $code)),+];
        assert_eq!(<$table>::ALL.len(), expected.len(), "{}", stringify!($table));
        for (value, code) in expected {
            assert_eq!(value.code(), code);
            assert_eq!(<$table>::from_code(code), Some(value));
        }
    }};
}

#[test]
fn oath_tables() {
    assert_codes!(
        oath::Instruction,
        [
            Put = 0x01,
            Delete = 0x02,
            SetCode = 0x03,
            Reset = 0x04,
            List = 0xa1,
            Calculate = 0xa2,
            Validate = 0xa3,
            CalculateAll = 0xa4,
            SendRemaining = 0xa5,
        ]
    );
    assert_codes!(
        oath::Tag,
        [
            Name = 0x71,
            NameList = 0x72,
            Key = 0x73,
            Challenge = 0x74,
            Response = 0x75,
            TruncatedResponse = 0x76,
            NoResponse = 0x77,
            Property = 0x78,
            Version = 0x79,
            Imf = 0x7a,
            Algorithm = 0x7b,
            TouchRequired = 0x7c,
        ]
    );
    assert_codes!(
        oath::Algorithm,
        [HmacSha1 = 0x01, HmacSha256 = 0x02, HmacSha512 = 0x03]
    );
    assert_codes!(oath::Kind, [Hotp = 0x10, Totp = 0x20]);
    assert_codes!(oath::Property, [OnlyIncreasing = 0x01, RequireTouch = 0x02]);
    assert_eq!(oath::AID, [0xa0, 0x00, 0x00, 0x05, 0x27, 0x21, 0x01]);
    assert_eq!(oath::Instruction::from_code(0x99), None);
}

#[test]
fn only_reset_and_validate_skip_authentication() {
    let open: Vec<_> = oath::Instruction::ALL
        .iter()
        .filter(|i| !i.requires_auth())
        .collect();
    assert_eq!(
        open,
        [&oath::Instruction::Reset, &oath::Instruction::Validate]
    );
}

#[test]
fn a_status_word_means_what_its_instruction_says() {
    use oath::{Instruction as I, Status as S, status};
    assert_eq!(status(I::Delete, 0x6984), Some(S::NoSuchObject));
    assert_eq!(status(I::Calculate, 0x6984), Some(S::NoSuchObject));
    assert_eq!(status(I::SetCode, 0x6984), Some(S::ResponseMismatch));
    assert_eq!(status(I::Validate, 0x6984), Some(S::AuthNotEnabled));
    assert_eq!(status(I::Put, 0x6a84), Some(S::NoSpace));
    assert_eq!(status(I::List, 0x6110), Some(S::MoreData(0x10)));
    assert_eq!(status(I::CalculateAll, 0x61ff), Some(S::MoreData(0xff)));
    assert_eq!(status(I::Reset, 0x9000), Some(S::Success));
}

#[test]
fn a_word_the_table_does_not_list_has_no_meaning() {
    use oath::{Instruction as I, status};
    assert_eq!(status(I::Put, 0x6984), None);
    assert_eq!(status(I::Put, 0x6110), None);
    assert_eq!(status(I::Reset, 0x6982), None);
    assert_eq!(status(I::Validate, 0x6982), None);
    assert_eq!(status(I::List, 0x6a80), None);
    assert_eq!(status(I::SendRemaining, 0x9000), None);
}

#[test]
fn piv_tables() {
    assert_codes!(
        piv::Instruction,
        [
            SetManagementKey = 0xff,
            ImportAsymmetricKey = 0xfe,
            GetVersion = 0xfd,
            Reset = 0xfb,
            SetPinRetries = 0xfa,
            Attest = 0xf9,
            GetSerial = 0xf8,
            GetMetadata = 0xf7,
            MoveOrDeleteKey = 0xf6,
        ]
    );
    assert_codes!(
        piv::PinPolicy,
        [Default = 0x00, Never = 0x01, Once = 0x02, Always = 0x03]
    );
    assert_codes!(
        piv::TouchPolicy,
        [Default = 0x00, Never = 0x01, Always = 0x02, Cached = 0x03]
    );
    assert_codes!(
        piv::MetadataTag,
        [
            Algorithm = 0x01,
            Policy = 0x02,
            Origin = 0x03,
            PublicKey = 0x04,
            DefaultValue = 0x05,
            Retries = 0x06,
        ]
    );
    assert_codes!(
        piv::ImportTag,
        [
            P = 0x01,
            Q = 0x02,
            Dp = 0x03,
            Dq = 0x04,
            Qinv = 0x05,
            S = 0x06
        ]
    );
}

#[test]
fn management_tables() {
    assert_codes!(
        management::InfoTag,
        [
            SupportedUsb = 0x01,
            Serial = 0x02,
            EnabledUsb = 0x03,
            FormFactor = 0x04,
            FirmwareVersion = 0x05,
            AutoEjectTimeout = 0x06,
            ChallengeResponseTimeout = 0x07,
            DeviceFlags = 0x08,
            Locked = 0x0a,
            SupportedNfc = 0x0d,
            EnabledNfc = 0x0e,
            IapDetection = 0x0f,
        ]
    );
    assert_codes!(
        management::WriteTag,
        [
            EnabledUsb = 0x03,
            AutoEjectTimeout = 0x06,
            ChallengeResponseTimeout = 0x07,
            DeviceFlags = 0x08,
            SetLock = 0x0a,
            Unlock = 0x0b,
            EnabledNfc = 0x0e,
        ]
    );
    assert_codes!(management::DeviceFlag, [Eject = 0x80, RemoteWakeup = 0x40]);
    let bits: Vec<u16> = management::Capability::ALL
        .iter()
        .map(|c| c.bit())
        .collect();
    assert_eq!(
        bits,
        [0x0001, 0x0002, 0x0004, 0x0008, 0x0010, 0x0020, 0x0200]
    );
}

#[test]
fn the_tag_given_to_both_nfc_and_reboot_is_not_offered() {
    assert_eq!(management::WriteTag::from_code(0x0c), None);
    assert_eq!(
        management::WriteTag::from_code(0x0e),
        Some(management::WriteTag::EnabledNfc)
    );
}

#[test]
fn form_factors_follow_the_table() {
    use management::{FormFactor as F, Line, form_factor};
    assert_eq!(form_factor(0x00), None);
    assert_eq!(form_factor(0x42), None);
    assert_eq!(
        form_factor(0x43),
        Some((F::KeychainUsbC, Line::SecurityKey))
    );
    assert_eq!(
        form_factor(0x85),
        Some((F::KeychainLightningUsbC, Line::Fips))
    );
    let listed = (0..=u8::MAX).filter(|b| form_factor(*b).is_some()).count();
    assert_eq!(listed, 14);
}

#[test]
fn otp_slots_agree_with_the_management_guide() {
    assert_eq!(otp::AID, [0xa0, 0x00, 0x00, 0x05, 0x27, 0x20, 0x01, 0x01]);
    assert_eq!(otp::Slot::DeviceInfo.code(), management::OTP_READ_SLOT);
    assert_eq!(otp::Slot::SetDeviceInfo.code(), management::OTP_WRITE_SLOT);
    assert_codes!(
        otp::Slot,
        [
            Config1 = 0x01,
            Nav = 0x02,
            Config2 = 0x03,
            Update1 = 0x04,
            Update2 = 0x05,
            Swap = 0x06,
            Ndef1 = 0x08,
            Ndef2 = 0x09,
            DeviceSerial = 0x10,
            DeviceConfig = 0x11,
            ScanMap = 0x12,
            DeviceInfo = 0x13,
            SetDeviceInfo = 0x15,
            ChallengeOtp1 = 0x20,
            ChallengeOtp2 = 0x28,
            ChallengeHmac1 = 0x30,
            ChallengeHmac2 = 0x38,
        ]
    );
    assert_codes!(
        otp::StatusBit,
        [
            Config1Valid = 0x01,
            Config2Valid = 0x02,
            Config1Touch = 0x04,
            Config2Touch = 0x08,
            LedInverted = 0x10,
        ]
    );
}
