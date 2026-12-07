//! `saiife setup` offers the Data Shield demo only when `saiife blind
//! status` succeeds (Linux). The test environment has no daemon, so Data
//! Shield is not ready and setup says nothing about it. Hermetic: `blind
//! status` (a child of setup, same environment) resolves its target from a
//! system config that does not exist (debug builds honour
//! `SAIIFE_TEST_SYSTEM_CONFIG`) and no `XDG_CONFIG_HOME`, never the host's.

mod common;

use common::{code, stderr, stdout, Env};

#[test]
fn setup_mentions_blind_only_when_ready() {
    let env = Env::new(&["claude"]);
    let absent = common::absent_system_config(env.home.path());
    let out = env
        .command_in(env.root(), &["setup", "--yes", "--no-demo"])
        .env("SAIIFE_TEST_SYSTEM_CONFIG", &absent)
        .env_remove("XDG_CONFIG_HOME")
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    let text = stdout(&out);
    assert_eq!(code(&out), 0, "{text}{}", stderr(&out));
    assert!(!text.contains("Data Shield"), "{text}");
    assert!(!text.contains("blind-demo"), "{text}");
}
