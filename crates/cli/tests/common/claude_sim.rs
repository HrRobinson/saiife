//! How Claude Code runs a tool call's `PreToolUse` hooks, as
//! `scripts/claude-compat` sees the real one do it: every matching handler
//! starts at the same time with `sh -c` and the same input; a handler that is
//! in two files runs once; exit 2 blocks, whoever says it; a timeout or
//! another exit code blocks only under `"onFailure": "block"`, which versions
//! before 2.1.295 do not look at.
#![allow(dead_code)]

use super::phone::World;
use serde_json::Value;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

pub struct Outcome {
    /// Whether the tool runs.
    pub ran: bool,
    /// What the hooks wrote on stderr, one text each.
    pub texts: Vec<String>,
    pub took: Duration,
}

impl Outcome {
    pub fn text(&self) -> String {
        self.texts.join("\n---\n")
    }
}

/// A Claude Code session.
#[derive(Clone)]
pub struct Session {
    /// The settings files it loaded at its start.
    pub settings: Vec<PathBuf>,
    /// `CLAUDE_PROJECT_DIR`.
    pub project: PathBuf,
    pub id: String,
    /// `CLAUDE_CODE_SESSION_ID` and `AI_AGENT`.
    pub env_session: String,
    pub ai_agent: String,
    /// Whether it knows `onFailure`.
    pub on_failure: bool,
    /// Ends the runs of commands with this text after this time, in place of
    /// the handlers' own timeouts.
    pub cut: Option<(&'static str, Duration)>,
    /// Extra variables for every hook.
    pub env: Vec<(&'static str, String)>,
}

impl Session {
    /// Claude Code 2.1.346 started in `project` with both settings files.
    pub fn new(project: &Path) -> Session {
        Session {
            settings: [super::phone::SHARED, super::phone::LOCAL]
                .iter()
                .map(|f| project.join(f))
                .collect(),
            project: project.to_path_buf(),
            id: "s1".into(),
            env_session: "s1".into(),
            ai_agent: "claude-code_2-1-346_harness".into(),
            on_failure: true,
            cut: None,
            // About what is decided, not how fast: a loaded machine must
            // not turn a deadline into a deny.
            env: vec![("SAIIFE_TEST_DEADLINE_SCALE", "10".into())],
        }
    }

    /// The same, as Claude Code 2.1.294.
    pub fn old(project: &Path) -> Session {
        Session {
            ai_agent: "claude-code_2-1-294_harness".into(),
            on_failure: false,
            ..Session::new(project)
        }
    }

    /// The Bash tool with `command` in `cwd`, as the tool call `id`.
    pub fn bash(&self, w: &World, cwd: &Path, command: &str, id: &str) -> Outcome {
        let payload = serde_json::json!({
            "session_id": self.id,
            "cwd": cwd,
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": command },
            "tool_use_id": id,
        });
        self.run_call(w, &payload)
    }

    fn handlers(&self) -> Vec<Value> {
        let mut out: Vec<Value> = Vec::new();
        for f in &self.settings {
            let Ok(text) = std::fs::read(f) else {
                continue;
            };
            let v: Value = serde_json::from_slice(&text).unwrap();
            for g in v["hooks"]["PreToolUse"].as_array().into_iter().flatten() {
                let matcher = g["matcher"].as_str().unwrap_or("");
                if !matcher.is_empty() && !matcher.split('|').any(|m| m == "Bash") {
                    continue;
                }
                for h in g["hooks"].as_array().into_iter().flatten() {
                    out.retain(|o| o["command"] != h["command"]);
                    out.push(h.clone());
                }
            }
        }
        out
    }

    pub fn run_call(&self, w: &World, payload: &Value) -> Outcome {
        let t0 = Instant::now();
        let input = payload.to_string();
        let handlers = self.handlers();
        let results: Vec<(bool, String)> = std::thread::scope(|s| {
            let runs: Vec<_> = handlers
                .iter()
                .map(|h| s.spawn(|| self.hook(w, h, &input)))
                .collect();
            runs.into_iter().map(|r| r.join().unwrap()).collect()
        });
        Outcome {
            ran: results.iter().all(|(blocks, _)| !blocks),
            texts: results.into_iter().map(|(_, t)| t).collect(),
            took: t0.elapsed(),
        }
    }

    /// Whether `handler`'s run blocks the call, and its stderr.
    fn hook(&self, w: &World, handler: &Value, input: &str) -> (bool, String) {
        let command = handler["command"].as_str().unwrap();
        let cut = self.cut.filter(|(text, _)| command.contains(text));
        let limit = match cut {
            Some((_, limit)) => limit,
            None => Duration::from_secs(handler["timeout"].as_u64().unwrap_or(60)),
        };
        // The environment of a saiife command, for a shell.
        let like = w.cmd(&self.project, &[]);
        let mut sh = std::process::Command::new("/bin/sh");
        sh.env_clear();
        for (k, v) in like.get_envs() {
            if let Some(v) = v {
                sh.env(k, v);
            }
        }
        let mut child = sh
            .arg("-c")
            .arg(command)
            .current_dir(&self.project)
            .env("CLAUDE_PROJECT_DIR", &self.project)
            .env("CLAUDE_CODE_SESSION_ID", &self.env_session)
            .env("AI_AGENT", &self.ai_agent)
            .envs(self.env.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // A hook that is gone does not read its input.
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        let mut err = child.stderr.take().unwrap();
        let (tx, text) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = err.read_to_end(&mut b);
            let _ = tx.send(String::from_utf8_lossy(&b).into_owned());
        });
        let end = Instant::now() + limit;
        let status = loop {
            match child.try_wait().unwrap() {
                // On a busy machine the run may end before this looks: one that
                // is to be cut counts as killed all the same.
                Some(s) => break Some(s).filter(|_| cut.is_none()),
                None if Instant::now() >= end => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                None => std::thread::sleep(Duration::from_millis(20)),
            }
        };
        let on_failure = self.on_failure && handler["onFailure"] == "block";
        let blocks = match status.and_then(|s| s.code()) {
            Some(0) => false,
            Some(2) => true,
            _ => on_failure,
        };
        // After a timeout the hook's own child may still hold the pipe.
        let text = text.recv_timeout(Duration::from_secs(2));
        (blocks, text.unwrap_or_default())
    }
}
