//! What the app may show and sign: one charset for the daemon and the app.
//! A name is short lowercase ASCII. A text has at most 512 characters, is
//! NFC, and holds only printable ASCII, single inner spaces, Latin-1
//! letters (without the multiplication and division signs) and Latin
//! Extended-A.

use unicode_normalization::UnicodeNormalization as _;

const MAX_NAME: usize = 64;
/// The most characters a showable text has.
pub const MAX_TEXT: usize = 512;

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

/// The field keys whose values may hold the Latin letters beyond ASCII
/// (L19): free text a person reads (`body`, `body_summary`, `param.*`) and
/// the user's own paths (`project`, `scope`, `repo`). Every other value
/// (ids, hashes, targets, headers, the bookkeeping fields) is printable
/// ASCII, so a look-alike letter cannot pass for another there. That
/// includes `input`, the exact command an agent asks to run: the agent
/// chooses it, and a command with a non-ASCII letter is approved on the
/// machine or the web Workspace, not the app.
pub fn wide_field(key: &str) -> bool {
    matches!(key, "body" | "body_summary" | "project" | "scope" | "repo")
        || key.starts_with("param.")
}

/// A field value the app may show and sign under `key`: a showable text,
/// and printable ASCII unless [`wide_field`] says the key is free text.
pub fn showable_field(key: &str, value: &str) -> bool {
    showable_name(key) && showable_text(value) && (wide_field(key) || value.is_ascii())
}

/// A showable stand-in for `s`, at most `max` characters (`max` >= 4,
/// clamped to [`MAX_TEXT`]): whitespace runs become one space, any other
/// char outside the set becomes `?`, and a cut ends in ASCII `...`. It
/// only summarises: whether it is faithful is the caller's to say.
pub fn showable_summary(s: &str, max: usize) -> String {
    let max = max.clamp(4, MAX_TEXT);
    let mut out = String::new();
    let mut space = false;
    for c in s.nfc() {
        if c.is_whitespace() {
            space = !out.is_empty();
            continue;
        }
        if space {
            out.push(' ');
            space = false;
        }
        out.push(if shown(c) { c } else { '?' });
    }
    if out.chars().count() > max {
        out = out.chars().take(max - 3).collect();
        out.truncate(out.trim_end().len());
        out.push_str("...");
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn showable_field_is_ascii_outside_wide_keys() {
        use super::showable_field as f;
        assert!(f("target", "POST https://api.example.com/v1"));
        assert!(!f("target", "POST https://api.exampl\u{0131}.com"));
        assert!(!f("header.host", "\u{0110}omain"));
        assert!(!f("diff_sha256", "\u{017F}"));
        assert!(!f("service", "caf\u{e9}"));
        assert!(!f("input", "caf\u{e9}"));
        assert!(!f("input", "rm -rf /tmp/\u{0131}"));
        assert!(f("input", "git commit -m 'fix: x'"));
        for k in [
            "body",
            "body_summary",
            "project",
            "scope",
            "repo",
            "param.memo",
        ] {
            assert!(f(k, "caf\u{e9}"), "{k}");
        }
        // still a showable text first
        assert!(!f("param.memo", "a\u{202E}b"));
        assert!(!f("Bad", "x"));
        assert!(!f("paramx", "caf\u{e9}"));
    }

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
    fn showable_summary_is_showable() {
        for (s, want) in [
            ("{\"a\": 1}", "{\"a\": 1}"),
            ("  a\n\tb  ", "a b"),
            ("main \u{2190} x", "main ? x"),
            ("e\u{0301}", "\u{e9}"),
            ("a\u{202E}b", "a?b"),
        ] {
            let got = showable_summary(s, 100);
            assert_eq!(got, want, "{s:?}");
            assert!(showable_text(&got), "{got:?}");
        }
        let long = "ab ".repeat(400);
        let cut = showable_summary(&long, 200);
        assert_eq!(cut.chars().count(), 200, "{cut:?}");
        assert!(cut.ends_with("b...") && showable_text(&cut), "{cut:?}");
        let cut = showable_summary(&"x".repeat(2000), 9999);
        assert_eq!(cut.chars().count(), MAX_TEXT);
        assert!(showable_text(&cut));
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
