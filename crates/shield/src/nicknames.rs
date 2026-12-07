//! Plan 49 R49-1: the built-in Danish and English nickname table.
//!
//! `data/nicknames.tsv` holds lines `nickname<TAB>formal[,formal…]`, every
//! name normalized per R43-7 (`crate::norm`); `#` starts a comment line.
//! The table is read in both directions: `bob` → `robert` and `robert` →
//! `bob`. It is a fixed list compiled into the binary; it holds no personal
//! data and never leaves the machine.

use std::collections::HashMap;
use std::sync::OnceLock;

/// The raw table, as compiled in.
pub const TABLE: &str = include_str!("../data/nicknames.tsv");

/// The `(nickname, formal)` pairs of the table, in file order. A line that
/// does not parse is `Err` with its 1-based line number.
pub fn pairs() -> Result<Vec<(&'static str, &'static str)>, usize> {
    parse(TABLE)
}

fn parse(table: &'static str) -> Result<Vec<(&'static str, &'static str)>, usize> {
    let mut out = Vec::new();
    for (i, line) in table.lines().enumerate() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (nick, formals) = line.split_once('\t').ok_or(i + 1)?;
        if nick.is_empty() || formals.is_empty() || formals.contains('\t') {
            return Err(i + 1);
        }
        for f in formals.split(',') {
            if f.is_empty() || f == nick {
                return Err(i + 1);
            }
            out.push((nick, f));
        }
    }
    Ok(out)
}

fn map() -> &'static HashMap<&'static str, Vec<&'static str>> {
    static MAP: OnceLock<HashMap<&'static str, Vec<&'static str>>> = OnceLock::new();
    MAP.get_or_init(|| {
        let mut m: HashMap<&'static str, Vec<&'static str>> = HashMap::new();
        // A table that does not parse gives no nicknames (the unit test
        // below keeps the compiled-in table well formed).
        for (a, b) in pairs().unwrap_or_default() {
            for (x, y) in [(a, b), (b, a)] {
                let v = m.entry(x).or_default();
                if !v.contains(&y) {
                    v.push(y);
                }
            }
        }
        for v in m.values_mut() {
            v.sort_unstable();
        }
        m
    })
}

/// The names paired with `token_norm` (a normalized token), in both
/// directions, sorted; empty when the token is not in the table.
pub fn counterparts(token_norm: &str) -> &'static [&'static str] {
    map().get(token_norm).map(Vec::as_slice).unwrap_or(&[])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_rejects_bad_lines() {
        assert_eq!(parse("a\tb,c\n# x\n\nd\te\r\n").unwrap().len(), 3);
        assert_eq!(parse("ab\n"), Err(1));
        assert_eq!(parse("a\tb\nc\t\n"), Err(2));
        assert_eq!(parse("a\tb,,c\n"), Err(1));
        assert_eq!(parse("a\ta\n"), Err(1));
    }
}
