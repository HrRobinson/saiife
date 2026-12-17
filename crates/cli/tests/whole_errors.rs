//! An error about a policy file or a user pack has two forms. Its text is safe
//! for an agent, a record and a log; `for_person` may quote the file, where a
//! secret may have landed. Only the commands that exist to show a person what
//! is wrong with such a file may use it.

use std::path::Path;

/// `saiife policy check`, `saiife rules` and `saiife doctor`, and the files
/// that define the two forms.
const ALLOWED: &[(&str, &str)] = &[
    ("cli/src/doctor_cmd.rs", "doctor"),
    ("cli/src/policy_cmd.rs", "policy check"),
    ("cli/src/rules_cmd.rs", "rules"),
    ("cli/src/rules_cmd/list.rs", "rules"),
    ("cli/src/rules_cmd/propose.rs", "rules"),
    ("cli/src/system_view.rs", "keeps both forms for doctor"),
    ("guard/src/userpack.rs", "defines it"),
    ("policy/src/environment.rs", "its unit test"),
    ("policy/src/load.rs", "defines it"),
    ("policy/src/scope.rs", "its unit test"),
    ("system/src/doctor/mod.rs", "doctor"),
];

#[test]
fn only_commands_for_a_person_quote_a_broken_file() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut dirs: Vec<_> = std::fs::read_dir(crates)
        .unwrap()
        .map(|d| d.unwrap().path().join("src"))
        .filter(|d| d.is_dir())
        .collect();
    let mut found = Vec::new();
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|x| x == "rs")
                && std::fs::read_to_string(&path)
                    .unwrap()
                    .contains("for_person")
            {
                let rel = path.strip_prefix(crates).unwrap();
                found.push(rel.display().to_string().replace('\\', "/"));
            }
        }
    }
    found.sort();
    let allowed: Vec<&str> = ALLOWED.iter().map(|a| a.0).collect();
    assert_eq!(found, allowed, "use the error's own text instead");
}
