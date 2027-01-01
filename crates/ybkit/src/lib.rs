//! `YubiKey` device protocols (management, OTP, OATH, PIV management, FIDO) as typed, I/O-free Rust crates, built from Yubico's published documentation
//!
//! Today: the identifiers each interface uses, management device information and configuration data,
//! `OATH` commands and responses, `OTP` status and slot configuration,
//! the Security Domain's `GET DATA`,
//! `YubiHSM` Auth commands, Yubico's `PIV` commands and `OpenPGP` additions, the `U2F` `PIN` of the
//! `YubiKey` 4 `FIPS` series, and an emulated device.
//! No I/O. Every module names the `primarysource` pages its values were read from; `docs/sources.md` records them.

mod codes;
mod command;
pub mod ctaphid;
pub mod emulated;
mod error;
pub mod hsmauth;
pub mod management;
pub mod oath;
pub mod openpgp;
pub mod otp;
pub mod piv;
pub mod securitydomain;
mod tlv;
pub mod u2f;
mod x509;

pub use command::Command;
pub use error::Error;

/// The name of this crate, as Cargo knows it.
#[must_use]
pub const fn name() -> &'static str {
    env!("CARGO_PKG_NAME")
}

#[cfg(test)]
mod tests {
    #[test]
    fn name_is_the_package_name() {
        assert_eq!(super::name(), "ybkit");
    }
}
