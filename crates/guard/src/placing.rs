//! Commands that place, move, link or copy files, and where they put them.
//!
//! One rule (`Engine::placing_phase`): a target at, above or inside a folder of `PATH`
//! that is searched before saiife's, or saiife's own, is for a person. What the
//! source holds, which options are given and what is on disk play no part. When the
//! line does not clearly show the target, a word that points there is enough.

use crate::lexer::Word;

/// Where such a command puts things.
pub(crate) struct Placing<'a> {
    pub targets: Vec<&'a str>,
    /// The target may be another one than `targets`.
    pub unclear: bool,
}

/// `None`: `argv`, with its `words`, is no such command.
pub(crate) fn placing<'a>(argv: &'a [String], words: &[Word]) -> Option<Placing<'a>> {
    let at = match argv.first()?.as_str() {
        "cp" | "mv" | "ln" | "install" | "rsync" | "scp" => 0,
        "git" => argv.iter().position(|a| a == "mv")?,
        _ => return None,
    };
    // `git -C DIR mv`: from another folder.
    let mut unclear = at > 1;
    let mut operands = Vec::new();
    let mut redirect = false;
    for (text, word) in argv.iter().zip(words).skip(at + 1) {
        if std::mem::take(&mut redirect) {
            continue;
        }
        if word.redirect {
            redirect = true;
            continue;
        }
        unclear |= word.has_substitution || hides_a_value(text);
        if text.len() > 1 && text.starts_with('-') {
            // `-t DIR`, `--target-directory` and its short forms, and an option
            // after an operand, whose value may be the last word.
            let names_target = match text.strip_prefix("--") {
                Some(long) => long.starts_with('t'),
                None => text.contains('t'),
            };
            unclear |= names_target || !operands.is_empty();
            continue;
        }
        operands.push((text.as_str(), word));
    }
    let mut targets = Vec::new();
    if let Some((text, word)) = operands.last() {
        targets.push(*text);
        unclear |= word.glob || text.contains('{');
    }
    if operands.len() < 2 {
        // `ln -s DIR/x` makes `./x`.
        targets.push(".");
        unclear = true;
    }
    Some(Placing { targets, unclear })
}

/// Does `text` hold a variable other than those `canon` reads?
fn hides_a_value(text: &str) -> bool {
    text.contains('`')
        || text.split('$').skip(1).any(|rest| {
            !["HOME", "{HOME}", "PWD", "{PWD}"].iter().any(|v| {
                rest.strip_prefix(v)
                    .is_some_and(|r| r.is_empty() || r.starts_with('/'))
            })
        })
}

/// The paths a word of any command may point to: itself, what follows a `=`, and
/// the value of a one-letter option. For a pattern the folder it starts in.
pub(crate) fn pointed_to(text: &str) -> impl Iterator<Item = &str> {
    let value = text.split_once('=').map(|(_, v)| v);
    let attached = text
        .strip_prefix('-')
        .and_then(|t| t.find(['/', '~', '$', '.']).map(|at| &t[at..]));
    [Some(text), value, attached]
        .into_iter()
        .flatten()
        .filter(|t| !t.is_empty())
        .map(root)
}

/// Does `path` count from no working directory?
pub(crate) fn rooted(path: &str) -> bool {
    path.starts_with(['/', '\\', '~', '$']) || path.as_bytes().get(1) == Some(&b':')
}

/// What stands before the first wildcard part of `path`.
pub(crate) fn root(path: &str) -> &str {
    let Some(wild) = path.find(['*', '?', '[', '{']) else {
        return path;
    };
    match path[..wild].rfind(['/', '\\']) {
        Some(0) => &path[..1],
        Some(at) => &path[..at],
        None => ".",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lexer::split_segments;
    use crate::normalize::build_argv;

    #[test]
    fn the_target_is_the_last_operand_or_unclear() {
        for (line, want) in [
            ("cp a b", Some((vec!["b"], false))),
            ("cp -r a b dir/", Some((vec!["dir/"], false))),
            ("install -m 755 a ~/x", Some((vec!["~/x"], false))),
            ("ln -sfn a $HOME/x", Some((vec!["$HOME/x"], false))),
            ("cp a b > log", Some((vec!["b"], false))),
            ("git mv a b", Some((vec!["b"], false))),
            ("git -C x mv a b", Some((vec!["b"], true))),
            ("cp -t dir a", Some((vec!["a", "."], true))),
            ("ln --targ=dir a b", Some((vec!["b"], true))),
            ("cp a dir -S x", Some((vec!["x"], true))),
            ("cp a $D", Some((vec!["$D"], true))),
            ("mv $(f)/a b", Some((vec!["b"], true))),
            ("mv a d*", Some((vec!["d*"], true))),
            ("ln -s x/a", Some((vec!["x/a", "."], true))),
            ("cat a b", None),
            ("git status", None),
        ] {
            let words = split_segments(line).remove(0);
            let argv = build_argv(&words);
            let got = placing(&argv, &words).map(|p| (p.targets, p.unclear));
            assert_eq!(got, want, "{line}");
        }
    }

    #[test]
    fn a_word_points_to_its_path_its_value_or_the_folder_of_a_pattern() {
        for (text, want) in [
            ("~/a", vec!["~/a"]),
            ("D=~/a", vec!["D=~/a", "~/a"]),
            ("--to=~/a", vec!["--to=~/a", "~/a", "~/a"]),
            ("-t~/a", vec!["-t~/a", "~/a"]),
            ("~/a/b*/c", vec!["~/a"]),
            ("*.md", vec!["."]),
        ] {
            assert_eq!(pointed_to(text).collect::<Vec<_>>(), want, "{text}");
        }
    }
}
