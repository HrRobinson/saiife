//! `saiife setup`: the packs step (first-run spec, show before write).

mod common;

use common::{code, fake_exe, stderr, stdout, Env};

#[test]
fn setup_offers_pack_for_tool_on_path() {
    let env = Env::new(&["claude"]);
    fake_exe(env.bin.path(), "terraform", "exit 0");
    let out = env.saiife(&["setup", "--yes", "--no-demo"]);
    let text = stdout(&out);
    assert_eq!(code(&out), 0, "{text}{}", stderr(&out));
    let at = text
        .find("will add to .saiife/config.toml")
        .unwrap_or_else(|| panic!("no preview: {text}"));
    assert!(text[at..].contains("iac.terraform"), "{text}");
    assert!(env.read(".saiife/config.toml").contains("iac.terraform"));
}

#[test]
fn setup_without_matching_tools_skips_packs() {
    let env = Env::new(&["claude"]);
    let out = env.saiife(&["setup", "--yes", "--no-demo"]);
    let text = stdout(&out);
    assert!(
        text.contains("no extra packs match the tools on PATH"),
        "{text}"
    );
}

#[test]
fn setup_keeps_user_config_edits() {
    let env = Env::new(&["claude"]);
    fake_exe(env.bin.path(), "terraform", "exit 0");
    std::fs::create_dir_all(env.root().join(".saiife")).unwrap();
    std::fs::write(
        env.root().join(".saiife/config.toml"),
        "# my own note\nversion = 1\npacks = []\nlocked = false\n",
    )
    .unwrap();
    let out = env.saiife(&["setup", "--yes", "--no-demo"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let cfg = env.read(".saiife/config.toml");
    assert!(cfg.contains("# my own note"), "{cfg}");
    assert!(cfg.contains("locked = false"), "{cfg}");
    assert!(cfg.contains("iac.terraform"), "{cfg}");
}

#[test]
fn setup_json_puts_the_preview_in_the_step_line() {
    let env = Env::new(&["claude"]);
    fake_exe(env.bin.path(), "terraform", "exit 0");
    let out = env.saiife(&["setup", "--yes", "--no-demo", "--json"]);
    let v: serde_json::Value = serde_json::from_str(stdout(&out).trim()).expect("one json object");
    let line = v["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == "packs")
        .unwrap()["line"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(line.contains("will add to .saiife/config.toml"), "{line}");
}
