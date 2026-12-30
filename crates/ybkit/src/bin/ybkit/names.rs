//! `OATH` account names as text. Whoever added an account chose its name, and `delete` and
//! `rename` take it as typed, so a name is listed exactly as it is where that is safe: one that
//! holds a control or other unprintable character, or is not `UTF-8`, is listed escaped behind
//! [`MARK`], a form no command acts on.

/// What an escaped name starts with.
const MARK: &str = "(escaped) ";

/// Whether `c` is seen for what it is: not a control character, a space other than ` `, or one of
/// the invisible format, bidirectional and filler characters. Listed here, since what the standard
/// library escapes differs from one version to another.
fn visible(c: char) -> bool {
    let invisible = matches!(
        c,
        '\u{ad}'
            | '\u{34f}'
            | '\u{61c}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}'
            | '\u{e0000}'..='\u{e007f}'
    );
    !c.is_control() && (c == ' ' || !c.is_whitespace()) && !invisible
}

/// Whether `name` can be shown and typed as it is.
fn printable(name: &str) -> bool {
    !name.starts_with(MARK) && name.chars().all(visible)
}

/// A name as text on one line.
pub fn shown(name: &[u8]) -> String {
    match std::str::from_utf8(name) {
        Ok(name) if printable(name) => name.to_owned(),
        _ => format!("{MARK}{}", String::from_utf8_lossy(name).escape_debug()),
    }
}

/// Refuse a name on the command line that would not be listed as typed.
pub fn typed(name: &str) -> Result<(), String> {
    if printable(name) {
        Ok(())
    } else {
        Err(
            "ybkit does not write, delete or rename a name with unprintable characters, or one \
             listed as \"(escaped) ...\"; nothing was sent"
                .to_owned(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{printable, shown};

    #[test]
    fn only_what_cannot_be_typed_is_escaped() {
        for name in [
            "a b",
            "\"q\" 'r' \\s",
            "Zoë e\u{301} \u{301}",
            "नमस्ते",
            "30/x:y",
        ] {
            assert_eq!(shown(name.as_bytes()), name);
        }
        for name in [
            "a\tb",
            "a\u{1b}[2J",
            "a\u{202e}b",
            "a\u{200b}",
            "a\u{a0}",
            "(escaped) a",
        ] {
            assert!(!printable(name), "{name:?}");
            assert!(shown(name.as_bytes()).starts_with("(escaped) "));
        }
        assert!(shown(&[0xff]).starts_with("(escaped) "));
    }
}
