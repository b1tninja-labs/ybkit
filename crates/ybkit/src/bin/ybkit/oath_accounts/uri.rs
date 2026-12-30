//! An `otpauth://` URI as `yubico:oath-uri-format` lays it out. The whole URI holds the secret, so
//! no error here repeats any of it.

use ybkit::oath::Algorithm;
use zeroize::Zeroizing;

use super::{DEFAULT_PERIOD, base32};
use crate::names;

/// What the URI says of an account.
pub struct Account {
    pub totp: bool,
    pub issuer: Option<String>,
    pub name: String,
    pub algorithm: Algorithm,
    pub digits: u8,
    pub period: u32,
    pub key: Zeroizing<Vec<u8>>,
}

/// `RFC 3986` §2.1 percent-encoding. `None` for a broken escape or what is not `UTF-8`.
fn unescape(text: &str) -> Option<Zeroizing<String>> {
    // Room for all of it, so that no copy of a secret is left behind by growing.
    let mut bytes = Zeroizing::new(Vec::with_capacity(text.len()));
    let mut rest = text.bytes();
    while let Some(byte) = rest.next() {
        if byte != b'%' {
            bytes.push(byte);
            continue;
        }
        let mut digit = || char::from(rest.next()?).to_digit(16);
        let (high, low) = (digit()?, digit()?);
        bytes.push(u8::try_from(high * 16 + low).ok()?);
    }
    let text = std::str::from_utf8(&bytes).ok()?;
    Some(Zeroizing::new(text.to_owned()))
}

pub fn parse(uri: &str) -> Result<Account, String> {
    let bad = |why: &str| format!("the otpauth URI {why}; nothing was sent");
    let malformed = || bad("is not otpauth://totp|hotp/label?secret=...");
    let rest = uri.strip_prefix("otpauth://").ok_or_else(malformed)?;
    let (kind, rest) = rest.split_once('/').ok_or_else(malformed)?;
    let totp = match kind {
        "totp" => true,
        "hotp" => false,
        _ => return Err(malformed()),
    };
    let (label, query) = rest.split_once('?').ok_or_else(malformed)?;
    if query.contains('#') {
        return Err(malformed());
    }
    let label = unescape(label).ok_or_else(|| bad("has a label that cannot be decoded"))?;
    let (in_label, name) = match label.split_once(':') {
        Some((issuer, name)) => (Some(issuer), name.trim_start_matches(' ')),
        None => (None, label.as_str()),
    };
    if name.is_empty() || name.contains(':') || in_label == Some("") {
        return Err(bad("has a label that is not account or issuer:account"));
    }

    let mut given: [Option<Zeroizing<String>>; 6] = Default::default();
    for parameter in query.split('&') {
        let (key, value) = parameter.split_once('=').ok_or_else(malformed)?;
        let at = [
            "secret",
            "issuer",
            "algorithm",
            "digits",
            "period",
            "counter",
        ]
        .iter()
        .position(|&known| known == key)
        .ok_or_else(|| bad("has a parameter ybkit does not know"))?;
        let value = unescape(value).ok_or_else(|| bad("has a value that cannot be decoded"))?;
        if given[at].replace(value).is_some() {
            return Err(bad("gives a parameter twice"));
        }
    }
    let [secret, issuer, algorithm, digits, period, counter] = given;

    let issuer = match (in_label, issuer.as_deref()) {
        (Some(one), Some(other)) if one != other => {
            return Err(bad("names two different issuers"));
        }
        (one, other) => one.or(other.map(String::as_str)),
    };
    if issuer == Some("") {
        return Err(bad("has an empty issuer"));
    }
    let algorithm = match algorithm.as_deref().map(String::as_str) {
        None | Some("SHA1") => Algorithm::HmacSha1,
        Some("SHA256") => Algorithm::HmacSha256,
        Some("SHA512") => Algorithm::HmacSha512,
        _ => return Err(bad("has an algorithm other than SHA1, SHA256 or SHA512")),
    };
    let digits = match digits.as_deref().map(String::as_str) {
        None | Some("6") => 6,
        Some("7") => 7,
        Some("8") => 8,
        _ => return Err(bad("has digits other than 6, 7 or 8")),
    };
    let period = match (totp, period) {
        (_, None) => DEFAULT_PERIOD,
        (true, Some(text)) => text
            .parse()
            .ok()
            .filter(|&seconds| seconds > 0)
            .ok_or_else(|| bad("has a period that is not a number of seconds"))?,
        (false, Some(_)) => return Err(bad("gives a period to a HOTP account")),
    };
    // The order of the bytes of a starting counter is stated nowhere read; zero needs none.
    match (totp, counter.as_deref().map(String::as_str)) {
        (true, None) | (false, Some("0")) => {}
        (true, Some(_)) => return Err(bad("gives a counter to a TOTP account")),
        (false, None) => return Err(bad("lacks the counter a HOTP account needs")),
        (false, Some(_)) => {
            return Err(bad("starts the counter above 0, which ybkit cannot set"));
        }
    }
    let key = secret
        .and_then(|secret| base32(&secret))
        .filter(|key| !key.is_empty())
        .ok_or_else(|| bad("has no secret in Base32"))?;
    names::typed(name)?;
    issuer.map_or(Ok(()), names::typed)?;
    Ok(Account {
        totp,
        issuer: issuer.map(str::to_owned),
        name: name.to_owned(),
        algorithm,
        digits,
        period,
        key,
    })
}
