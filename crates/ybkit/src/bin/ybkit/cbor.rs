//! A reader and a writer of one `CBOR` item (`RFC 8949` §3), as far as `CTAP2` messages use it
//! (`fido:ctap-2.3§8`): definite lengths only, no tags, at most four levels of arrays and maps.
//!
//! Every item takes at least one byte, so what is built is bounded by the input's length. The
//! canonical form's shortest integers and key order are not checked when reading; writing makes
//! that form.

/// Levels of arrays and maps (`fido:ctap-2.3§8`).
const DEPTH: u8 = 4;

/// One item.
#[derive(Debug, PartialEq, Eq)]
pub enum Value<'a> {
    /// Major type 0.
    Unsigned(u64),
    /// Major type 1: the value is -1 minus this.
    Negative(u64),
    /// Major type 2.
    Bytes(&'a [u8]),
    /// Major type 3.
    Text(&'a str),
    /// Major type 4.
    Array(Vec<Value<'a>>),
    /// Major type 5, in the order sent.
    Map(Vec<(Value<'a>, Value<'a>)>),
    /// Simple values 20 and 21.
    Bool(bool),
    /// Any other simple value, or a float.
    Other,
}

impl<'a> Value<'a> {
    /// The value under an unsigned `key` of a map.
    pub fn member(&self, key: u64) -> Option<&Value<'a>> {
        self.lookup(&Value::Unsigned(key))
    }

    /// The value under a text `key` of a map.
    pub fn named(&self, key: &str) -> Option<&Value<'a>> {
        match self {
            Value::Map(pairs) => pairs
                .iter()
                .find(|(seen, _)| matches!(seen, Value::Text(text) if *text == key))
                .map(|(_, value)| value),
            _ => None,
        }
    }

    /// The value under `key` of a map.
    pub fn lookup(&self, key: &Value<'_>) -> Option<&Value<'a>> {
        match self {
            Value::Map(pairs) => pairs
                .iter()
                .find(|(seen, _)| seen == key)
                .map(|(_, value)| value),
            _ => None,
        }
    }
}

/// Write `value` in the `CTAP2` canonical form (`fido:ctap-2.3§8`): shortest heads, definite
/// lengths, map keys sorted by major type, then length, then bytes. [`Value::Other`], which is
/// never built here, is written as null.
pub fn encode(value: &Value<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    write(value, &mut out);
    out
}

fn head(major: u8, argument: u64, out: &mut Vec<u8>) {
    let bytes = argument.to_be_bytes();
    let (additional, length) = match argument {
        0..=23 => (bytes[7], 0),
        24..=0xff => (24, 1),
        0x100..=0xffff => (25, 2),
        0x1_0000..=0xffff_ffff => (26, 4),
        _ => (27, 8),
    };
    out.push(major << 5 | additional);
    out.extend_from_slice(&bytes[8 - length..]);
}

fn write(value: &Value<'_>, out: &mut Vec<u8>) {
    let length = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
    match value {
        Value::Unsigned(n) => head(0, *n, out),
        Value::Negative(n) => head(1, *n, out),
        Value::Bytes(bytes) => {
            head(2, length(bytes.len()), out);
            out.extend_from_slice(bytes);
        }
        Value::Text(text) => {
            head(3, length(text.len()), out);
            out.extend_from_slice(text.as_bytes());
        }
        Value::Array(items) => {
            head(4, length(items.len()), out);
            for item in items {
                write(item, out);
            }
        }
        Value::Map(pairs) => {
            head(5, length(pairs.len()), out);
            let mut written: Vec<(Vec<u8>, &Value<'_>)> = pairs
                .iter()
                .map(|(key, value)| (encode(key), value))
                .collect();
            written.sort_by(|(left, _), (right, _)| {
                (left[0] >> 5, left.len(), left).cmp(&(right[0] >> 5, right.len(), right))
            });
            for (key, value) in written {
                out.extend(key);
                write(value, out);
            }
        }
        Value::Bool(b) => out.push(if *b { 0xf5 } else { 0xf4 }),
        Value::Other => out.push(0xf6),
    }
}

/// Read `data` as exactly one item.
pub fn parse(mut data: &[u8]) -> Result<Value<'_>, &'static str> {
    let value = item(&mut data, DEPTH)?;
    if data.is_empty() {
        Ok(value)
    } else {
        Err("bytes follow the item")
    }
}

fn take<'a>(data: &mut &'a [u8], length: u64) -> Result<&'a [u8], &'static str> {
    let length = usize::try_from(length).map_err(|_| "it ends early")?;
    let (taken, rest) = data.split_at_checked(length).ok_or("it ends early")?;
    *data = rest;
    Ok(taken)
}

fn item<'a>(data: &mut &'a [u8], depth: u8) -> Result<Value<'a>, &'static str> {
    let first = take(data, 1)?[0];
    let (major, additional) = (first >> 5, first & 0x1f);
    let argument = match additional {
        0..=23 => u64::from(additional),
        24..=27 => take(data, 1 << (additional - 24))?
            .iter()
            .fold(0, |number, &byte| number << 8 | u64::from(byte)),
        31 => return Err("an indefinite length"),
        _ => return Err("a reserved byte"),
    };
    let deeper = || depth.checked_sub(1).ok_or("nested too deeply");
    Ok(match major {
        0 => Value::Unsigned(argument),
        1 => Value::Negative(argument),
        2 => Value::Bytes(take(data, argument)?),
        3 => Value::Text(
            std::str::from_utf8(take(data, argument)?).map_err(|_| "text that is not UTF-8")?,
        ),
        4 => {
            let depth = deeper()?;
            let mut items = Vec::new();
            for _ in 0..argument {
                items.push(item(data, depth)?);
            }
            Value::Array(items)
        }
        5 => {
            let depth = deeper()?;
            let mut pairs: Vec<(Value<'a>, Value<'a>)> = Vec::new();
            for _ in 0..argument {
                let key = item(data, depth)?;
                if pairs.iter().any(|(seen, _)| *seen == key) {
                    return Err("a repeated key");
                }
                pairs.push((key, item(data, depth)?));
            }
            Value::Map(pairs)
        }
        6 => return Err("a tag"),
        _ => match additional {
            20 => Value::Bool(false),
            21 => Value::Bool(true),
            _ => Value::Other,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::{Value, encode, parse};

    #[test]
    fn the_shapes_of_a_get_info_answer_are_read() {
        let data = [
            0xa2, 0x01, 0x81, 0x62, b'h', b'i', 0x04, 0xa1, 0x61, b'k', 0xf5,
        ];
        assert_eq!(
            parse(&data),
            Ok(Value::Map(vec![
                (Value::Unsigned(1), Value::Array(vec![Value::Text("hi")])),
                (
                    Value::Unsigned(4),
                    Value::Map(vec![(Value::Text("k"), Value::Bool(true))])
                ),
            ]))
        );
        assert_eq!(parse(&[0x39, 0x01, 0x00]), Ok(Value::Negative(256)));
    }

    #[test]
    fn writing_is_canonical() {
        for (number, bytes) in [
            (0, &[0x00][..]),
            (23, &[0x17]),
            (24, &[0x18, 24]),
            (255, &[0x18, 0xff]),
            (256, &[0x19, 1, 0]),
            (65_535, &[0x19, 0xff, 0xff]),
            (65_536, &[0x1a, 0, 1, 0, 0]),
            (4_294_967_296, &[0x1b, 0, 0, 0, 1, 0, 0, 0, 0]),
        ] {
            assert_eq!(encode(&Value::Unsigned(number)), bytes, "{number}");
        }
        // Keys given out of order: unsigned before negative before text, shorter text first.
        let map = Value::Map(vec![
            (Value::Text("aa"), Value::Bool(false)),
            (Value::Negative(1), Value::Bytes(&[9])),
            (Value::Text("b"), Value::Bool(true)),
            (Value::Negative(0), Value::Text("t")),
            (Value::Unsigned(24), Value::Array(vec![Value::Unsigned(1)])),
            (Value::Unsigned(3), Value::Negative(24)),
        ]);
        let written = [
            0xa6, 0x03, 0x38, 24, 0x18, 24, 0x81, 1, 0x20, 0x61, b't', 0x21, 0x41, 9, 0x61, b'b',
            0xf5, 0x62, b'a', b'a', 0xf4,
        ];
        assert_eq!(encode(&map), written);
        assert_eq!(encode(&parse(&written).unwrap()), written);
    }

    #[test]
    fn what_ctap_forbids_or_does_not_fit_is_refused() {
        for (data, why) in [
            (&[][..], "it ends early"),
            (&[0x42, 1][..], "it ends early"),
            (
                &[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff][..],
                "it ends early",
            ),
            (
                &[0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff][..],
                "it ends early",
            ),
            (&[0x9f, 0xff][..], "an indefinite length"),
            (&[0x1c][..], "a reserved byte"),
            (&[0xc0, 0x00][..], "a tag"),
            (&[0x00, 0x00][..], "bytes follow the item"),
            (&[0x61, 0xff][..], "text that is not UTF-8"),
            (&[0xa2, 1, 1, 1, 2][..], "a repeated key"),
            (
                &[0x81, 0x81, 0x81, 0x81, 0x81, 0x00][..],
                "nested too deeply",
            ),
        ] {
            assert_eq!(parse(data), Err(why), "{data:02x?}");
        }
        assert!(parse(&[0x81, 0x81, 0x81, 0x81, 0x00]).is_ok());
    }
}
