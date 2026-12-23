//! `YubiKey` device protocols (management, OTP, OATH, PIV management, FIDO) as typed, I/O-free Rust crates, built from Yubico's published documentation
//!
//! Today: the identifiers each interface uses, as typed values. No framing and no I/O. Every module
//! names the `primarysource` pages its values were read from; `docs/sources.md` records them.

mod codes;
pub mod management;
pub mod oath;
pub mod otp;
pub mod piv;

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
