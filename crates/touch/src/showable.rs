//! What the app may show and sign: one charset for the daemon and the app.
//! A name is short lowercase ASCII. A text has at most 512 characters, is
//! NFC, and holds only printable ASCII, single inner spaces, Latin-1
//! letters (without the multiplication and division signs) and Latin
//! Extended-A.

use unicode_normalization::UnicodeNormalization as _;

const MAX_NAME: usize = 64;
const MAX_TEXT: usize = 512;

/// `^[a-z0-9_.:-]{1,64}$`: an action class or a field key.
pub fn showable_name(s: &str) -> bool {
    (1..=MAX_NAME).contains(&s.len())
        && s.bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b':' | b'-'))
}

fn shown(c: char) -> bool {
    matches!(c, '\u{21}'..='\u{7E}' | '\u{C0}'..='\u{D6}' | '\u{D8}'..='\u{F6}' | '\u{F8}'..='\u{17F}')
}

/// A summary or a field value (the empty text is allowed).
pub fn showable_text(s: &str) -> bool {
    if s.chars().count() > MAX_TEXT || s.starts_with(' ') || s.ends_with(' ') || s.contains("  ") {
        return false;
    }
    s.nfc().eq(s.chars()) && s.chars().all(|c| c == ' ' || shown(c))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn showable_table() {
        for ok in [
            "Land 12 files into main",
            "café",
            "Łódź",
            "ÀÿĀſ",
            "a-b_c/d:e",
            "",
        ] {
            assert!(showable_text(ok), "{ok:?}");
        }
        assert!(showable_text(&"a".repeat(512)));
        let long = "a".repeat(513);
        for bad in [
            " a",
            "a ",
            "a  b",
            "a×b",
            "a÷b",
            "main ← feature",
            "€5",
            "ƀ",
            "a\u{202E}b",
            "a\u{200D}b",
            "e\u{0301}",
            "a\u{00A0}b",
            "a\tb",
            "a\nb",
            "\u{7F}",
            "\u{FF21}",
            "\u{1D400}",
            "\u{05D0}",
            "Ж",
            "\u{FE0F}",
            long.as_str(),
        ] {
            assert!(!showable_text(bad), "{bad:?}");
        }
    }

    #[test]
    fn showable_names() {
        for ok in ["secret:sensitive", "body_sha256", "a.b-c", &"a".repeat(64)] {
            assert!(showable_name(ok), "{ok:?}");
        }
        for bad in ["Land", "", "é", "a b", &"a".repeat(65)] {
            assert!(!showable_name(bad), "{bad:?}");
        }
    }
}
