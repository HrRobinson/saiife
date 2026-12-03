//! Setup step `platform`: the OS, the mode and security key support, on one line.

use crate::touch_cmd::KeySupport;

/// Whether a security key can be used here, as `saiife doctor` sees it:
/// in-process or a working helper is yes; a broken or missing helper is no.
pub fn key_support() -> bool {
    supported(&crate::touch_cmd::support())
}

fn supported(s: &KeySupport) -> bool {
    match s {
        KeySupport::Soft | KeySupport::InProcess | KeySupport::Helper { .. } => true,
        KeySupport::HelperBroken(_) | KeySupport::None => false,
    }
}

/// `linux · developer mode · security key support: yes`.
pub fn line(os: &str, locked: bool, key_support: bool) -> String {
    let mode = if locked {
        "locked mode"
    } else {
        "developer mode"
    };
    let keys = if key_support { "yes" } else { "no" };
    format!("{os} · {mode} · security key support: {keys}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_names_os_mode_and_keys() {
        assert_eq!(
            line("linux", false, true),
            "linux · developer mode · security key support: yes"
        );
        assert_eq!(
            line("macos", true, false),
            "macos · locked mode · security key support: no"
        );
    }

    #[test]
    fn only_working_support_counts() {
        assert!(supported(&KeySupport::InProcess));
        assert!(supported(&KeySupport::Helper {
            version: "1".into(),
            devices: 0
        }));
        assert!(!supported(&KeySupport::HelperBroken("old".into())));
        assert!(!supported(&KeySupport::None));
    }
}
