#![no_main]
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use saiifeguard::builtins::{builtin_packs, builtin_packs_for};
use saiifeguard::canon::{self, fs_calls_made, with_fs_view, FsView, PathStyle, PathVars};
use saiifeguard::engine::Engine;
use saiifeguard::pathrule::Access;
use saiifeguard::payload::{self, Dialects, ToolCall, MAX_PAYLOAD_BYTES};
use saiifeguard::wintable::Dialect::{Cmd, PowerShell, Posix};
use saiifeguard::{cmdexe, lexer, pwsh};

// Byte 0 selects: bits 0-2 the dialects (of `DIALECTS`), bit 3
// `evaluate_call` (else `evaluate_in`), bit 4 the Windows engine (else the
// host's POSIX one), bit 5 a Windows host for `payload::classify_for`. The
// rest (UTF-8) is both a command line and a hook payload: when it classifies
// as a shell call, its command and dialects are what the engine judges, as on
// the hook path; otherwise the text itself with the selected dialects.
//
// Everything runs under `FsView::Lexical`: the guard makes no file system
// call (`canon::fs_calls_made` does not move). The guard fails OPEN on its
// latency budget, so no assert looks at a decision.

const DIALECTS: [Dialects; 6] = [
    Dialects::One(Posix),
    Dialects::One(PowerShell),
    Dialects::One(Cmd),
    Dialects::Strictest(PowerShell, Posix),
    Dialects::Strictest(Posix, PowerShell),
    Dialects::Strictest(Posix, Cmd),
];

// Large, so every evaluation finishes the same way on a loaded runner and
// a crash replays; libFuzzer's own timeout still catches hangs.
const BUDGET: Duration = Duration::from_secs(5);

fn posix_engine() -> Engine {
    Engine::new(builtin_packs().0)
        .with_budget(BUDGET)
        .with_pattern_allowance(Duration::MAX)
}

/// Windows paths are pure text (`winpath`), so these vars touch no disk.
fn windows_engine() -> Engine {
    let vars = PathVars::new()
        .with_style(PathStyle::Windows)
        .with_var("USERPROFILE", r"C:\Users\a")
        .with_var("LOCALAPPDATA", r"C:\Users\a\AppData\Local")
        .with_var("APPDATA", r"C:\Users\a\AppData\Roaming")
        .with_cwd(r"C:\p");
    Engine::new(builtin_packs_for(PathStyle::Windows).0)
        .with_paths(vars)
        .with_budget(BUDGET)
        .with_pattern_allowance(Duration::MAX)
}

thread_local! {
    static POSIX: Engine = with_fs_view(FsView::Lexical, posix_engine);
    static WINDOWS: Engine = with_fs_view(FsView::Lexical, windows_engine);
}

fn lexers(text: &str) {
    let _ = lexer::split_segments_noted(text);
    let _ = lexer::split_substitution_noted(text);
    let _ = pwsh::split_segments_noted(text);
    let _ = pwsh::split_for_host(text, true);
    let _ = cmdexe::split_segments_noted(text);
    // Brace expansion of the first few words: documented caps hold.
    for word in text.split_ascii_whitespace().take(8) {
        if let Some(words) = canon::expand_braces(word) {
            assert!(words.len() <= canon::BRACE_LIMIT);
            let bytes: usize = words.iter().map(String::len).sum();
            assert!(bytes <= canon::BRACE_BYTES.max(word.len()));
        }
    }
}

fn judge(engine: &Engine, cmd: &str, dialects: Dialects, call: bool) {
    // A decision is never asserted on: a timed-out evaluation is an allow.
    let _ = if call {
        engine.evaluate_call(cmd, dialects)
    } else {
        engine.evaluate_in(cmd, dialects)
    };
    let _ = engine.evaluate_path(Access::Read, cmd);
    let _ = engine.evaluate_path(Access::Write, cmd);
}

fn run(data: &[u8]) {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    let dialects = DIALECTS[usize::from(sel & 7) % DIALECTS.len()];
    let call = sel & 8 != 0;
    let windows = sel & 16 != 0;
    let windows_host = sel & 32 != 0;

    with_fs_view(FsView::Lexical, || {
        let before = fs_calls_made();

        lexers(text);

        let _ = payload::command_from_hook_json(text, MAX_PAYLOAD_BYTES);
        // The cap is checked before parsing.
        if !text.is_empty() {
            assert!(matches!(
                payload::classify(text, text.len() - 1),
                Err(payload::PayloadError::TooLarge { .. })
            ));
        }
        let (cmd, dialects) =
            match payload::classify_for(text, MAX_PAYLOAD_BYTES, Some("claude"), windows_host) {
                Ok(ToolCall::Shell { command, dialects }) => (command, dialects),
                _ => (text.to_string(), dialects),
            };

        if windows {
            WINDOWS.with(|e| judge(e, &cmd, dialects, call));
        } else {
            POSIX.with(|e| judge(e, &cmd, dialects, call));
        }

        assert_eq!(fs_calls_made(), before, "file system call under FsView::Lexical");
    });
}

fuzz_target!(|data: &[u8]| run(data));
