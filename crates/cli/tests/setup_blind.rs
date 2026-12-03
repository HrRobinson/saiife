//! `saiife setup` offers the Data Shield demo only when `saiife blind
//! status` succeeds (Linux). The test environment has no daemon, so Data
//! Shield is not ready and setup says nothing about it.

mod common;

use common::{code, stderr, stdout, Env};

#[test]
fn setup_mentions_blind_only_when_ready() {
    let env = Env::new(&["claude"]);
    let out = env
        .command_in(env.root(), &["setup", "--yes", "--no-demo"])
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    let text = stdout(&out);
    assert_eq!(code(&out), 0, "{text}{}", stderr(&out));
    assert!(!text.contains("Data Shield"), "{text}");
    assert!(!text.contains("blind-demo"), "{text}");
}
