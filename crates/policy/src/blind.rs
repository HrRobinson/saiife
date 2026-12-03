//! `[blind]`: the Data Shield policy (plan 43). Left out of the serialised
//! form (and so the policy hash) while default. Error texts name keys and
//! datasets, never values.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

pub const LIST_CAP_RANGE: std::ops::RangeInclusive<u32> = 1..=10_000;
pub const SESSION_MINUTES_RANGE: std::ops::RangeInclusive<u32> = 5..=480;
pub const DEFAULT_K: u32 = 10;
pub const DEFAULT_LIST_CAP: u32 = 100;
pub const DEFAULT_SESSION_MINUTES: u32 = 30;
pub const DEFAULT_OUTBOX_DAYS: u32 = 365;
pub const DEFAULT_NER_MAX_BYTES: u64 = 1 << 30;
pub const DEFAULT_CLOUD_MODEL: &str = "claude-opus-5-5";
/// The five column classes.
pub const COLUMN_CLASSES: [&str; 5] = ["identifier", "quasi", "sensitive", "free_text", "public"];

pub const DEFAULT_CALC_VCPUS: u32 = 2;
pub const DEFAULT_CALC_MEM_MIB: u32 = 2048;
pub const DEFAULT_CALC_IDLE_MINUTES: u32 = 15;
pub const DEFAULT_CALC_MAX_BOXES: u32 = 4;
pub const CALC_VCPUS_RANGE: std::ops::RangeInclusive<u32> = 1..=2;
pub const CALC_MEM_MIB_RANGE: std::ops::RangeInclusive<u32> = 1024..=4096;
pub const CALC_IDLE_MINUTES_RANGE: std::ops::RangeInclusive<u32> = 1..=240;
pub const CALC_MAX_BOXES_RANGE: std::ops::RangeInclusive<u32> = 1..=16;

fn exact() -> String {
    "exact".to_string()
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BlindCfg {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub k: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list_cap: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_minutes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbox_days: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ner: Option<NerCfg>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud: Option<CloudModelCfg>,
    /// `[blind.calc]` (plan 53): the calculator box.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calc: Option<CalcCfg>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dataset: Vec<BlindDataset>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NerCfg {
    pub model_url: String,
    pub model_sha256: String,
    pub vocab_url: String,
    pub vocab_sha256: String,
    pub labels_url: String,
    pub labels_sha256: String,
    /// Default 1 GiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
}

/// `[blind.calc]` (plan 53): where checked methods run.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CalcCfg {
    /// "auto" (default), "box" or "process".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// An image id, `base-<64 hex>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Ed25519 public keys (64 hex each) that may sign images.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub image_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vcpus: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_mib: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_minutes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_boxes: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CalcMode {
    Auto,
    Box,
    Process,
}

impl CalcCfg {
    pub fn mode(&self) -> CalcMode {
        match self.mode.as_deref() {
            Some("box") => CalcMode::Box,
            Some("process") => CalcMode::Process,
            _ => CalcMode::Auto,
        }
    }

    pub fn vcpus(&self) -> u32 {
        self.vcpus.unwrap_or(DEFAULT_CALC_VCPUS)
    }

    pub fn mem_mib(&self) -> u32 {
        self.mem_mib.unwrap_or(DEFAULT_CALC_MEM_MIB)
    }

    pub fn idle(&self) -> Duration {
        Duration::from_secs(60 * u64::from(self.idle_minutes.unwrap_or(DEFAULT_CALC_IDLE_MINUTES)))
    }

    pub fn max_boxes(&self) -> u32 {
        self.max_boxes.unwrap_or(DEFAULT_CALC_MAX_BOXES)
    }

    /// The trusted image keys. Validation guarantees each is 64 hex digits;
    /// an entry that somehow is not is skipped.
    pub fn keys(&self) -> Vec<[u8; 32]> {
        self.image_keys
            .iter()
            .filter_map(|k| {
                let b = k.as_bytes();
                if !is_hex64(k) {
                    return None;
                }
                let mut out = [0u8; 32];
                for (i, o) in out.iter_mut().enumerate() {
                    let h = |c: u8| if c <= b'9' { c - b'0' } else { c - b'a' + 10 };
                    *o = (h(b[2 * i]) << 4) | h(b[2 * i + 1]);
                }
                Some(out)
            })
            .collect()
    }

    /// `Err` names the key at fault, never its value.
    fn validate(&self) -> Result<(), String> {
        if !matches!(
            self.mode.as_deref(),
            None | Some("auto" | "box" | "process")
        ) {
            return Err("[blind.calc] mode must be \"auto\", \"box\" or \"process\"".to_string());
        }
        if let Some(i) = &self.image {
            if !i.strip_prefix("base-").is_some_and(is_hex64) {
                return Err("[blind.calc] image must be base-<64 lowercase hex digits>".to_string());
            }
        }
        if self.image_keys.iter().any(|k| !is_hex64(k)) {
            return Err(
                "[blind.calc] image_keys has an entry that is not 64 lowercase hex digits"
                    .to_string(),
            );
        }
        for (key, v, r) in [
            ("vcpus", self.vcpus, &CALC_VCPUS_RANGE),
            ("mem_mib", self.mem_mib, &CALC_MEM_MIB_RANGE),
            ("idle_minutes", self.idle_minutes, &CALC_IDLE_MINUTES_RANGE),
            ("max_boxes", self.max_boxes, &CALC_MAX_BOXES_RANGE),
        ] {
            if v.is_some_and(|v| !r.contains(&v)) {
                return Err(format!(
                    "[blind.calc] {key} must be {}..={}",
                    r.start(),
                    r.end()
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CloudModelCfg {
    /// A vault token secret allowing service "blind-model".
    pub secret: String,
    /// Default "claude-opus-5-5".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BlindDataset {
    pub name: String,
    pub source: BlindSource,
    #[serde(default)]
    pub users: Vec<String>,
    #[serde(default)]
    pub approvers: Vec<String>,
    #[serde(default = "exact")]
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub k: Option<u32>,
    #[serde(default)]
    pub preview_required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list_cap: Option<u32>,
    #[serde(default)]
    pub tables: BTreeMap<String, TableCfg>,
    /// Keys are `table.column`.
    #[serde(default)]
    pub columns: BTreeMap<String, ColumnCfg>,
    #[serde(default)]
    pub entity: Vec<EntityCfg>,
    /// Key relations beyond the conventional `<word>_id` ones (plan 43
    /// follow-up): checked when the dataset is built.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub joins: Vec<JoinCfg>,
    /// Plan 51 R51-1: declared row keys, INTEGER columns that are not an
    /// entity's key but may be the key side of a `joins` entry (e.g.
    /// `invoices.id`). Checked unique and non-empty when the dataset is
    /// built (a repeated or empty key is refused by the existing
    /// `check_unique_keys` check, `ShieldError::RepeatedKey`). Example:
    /// `keys = [{ table = "invoices", column = "id" }]` together with a
    /// `joins` entry `{ entity = "invoices", key = "id", table = "payments",
    /// column = "invoice_id" }` lets the planner join payments to invoices.
    /// A declared key may not be on an entity table (make it a separate
    /// table). Declaring a join says the other table is the full record of
    /// that relation: a missing row there counts as none. Left out of the
    /// serialised form while empty (policy hash).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<KeyCfg>,
    /// Plan 49 R49-5: how an ambiguous grouping (`10.000`, `10,000`) in a
    /// question reads: `"da"` or `"en"`. Absent (the default), the user is
    /// asked. Left out of the serialised form while absent (policy hash).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub number_locale: Option<String>,
}

/// The values `number_locale` may take.
pub const NUMBER_LOCALES: [&str; 2] = ["da", "en"];

/// One declared row key (plan 51 R51-1): the INTEGER column `table.column`.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KeyCfg {
    pub table: String,
    pub column: String,
}

/// One declared key relation: the INTEGER column `table.column` holds keys
/// of the entity whose table is `entity` and key column is `key`, or of a
/// declared row key ([`KeyCfg`]) named the same way (plan 51 R51-1). A row
/// key may not be on an entity table.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct JoinCfg {
    pub entity: String,
    pub key: String,
    pub table: String,
    pub column: String,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum BlindSource {
    Csv {
        file_name: String,
    },
    Xlsx {
        file_name: String,
    },
    Sqlite {
        file_name: String,
    },
    Postgres {
        host: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        port: Option<u16>,
        dbname: String,
        user: String,
        password_secret: String,
        tables: Vec<String>,
        /// Plan 55: the CA a remote host's certificate must verify to.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tls: Option<PgTlsCfg>,
    },
}

/// Plan 55 R55-1: TLS for a remote Postgres source. The server verifies to
/// `ca_file` only (no system roots); `server_name` overrides the host name
/// checked against the certificate.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PgTlsCfg {
    pub ca_file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TableCfg {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ColumnCfg {
    pub class: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EntityCfg {
    pub table: String,
    pub key: String,
    pub names: Vec<String>,
    #[serde(default)]
    pub show: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub word: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub word_da: Option<String>,
}

impl BlindCfg {
    pub fn is_default(&self) -> bool {
        *self == BlindCfg::default()
    }

    /// The k for a dataset: its own, else the global, else 10.
    pub fn k_for(&self, d: &BlindDataset) -> u32 {
        d.k.or(self.k).unwrap_or(DEFAULT_K)
    }

    pub fn list_cap(&self) -> u32 {
        self.list_cap.unwrap_or(DEFAULT_LIST_CAP)
    }

    pub fn session(&self) -> Duration {
        Duration::from_secs(60 * u64::from(self.session_minutes.unwrap_or(DEFAULT_SESSION_MINUTES)))
    }

    pub fn outbox_days(&self) -> u32 {
        self.outbox_days.unwrap_or(DEFAULT_OUTBOX_DAYS)
    }

    /// `Err` names the key or dataset at fault, never a value.
    pub fn validate(&self) -> Result<(), String> {
        if self.k.is_some_and(|k| k < 2) {
            return Err("[blind] k must be at least 2".to_string());
        }
        if self.list_cap.is_some_and(|v| !LIST_CAP_RANGE.contains(&v)) {
            return Err("[blind] list_cap must be 1..=10000".to_string());
        }
        if self
            .session_minutes
            .is_some_and(|v| !SESSION_MINUTES_RANGE.contains(&v))
        {
            return Err("[blind] session_minutes must be 5..=480".to_string());
        }
        if self.outbox_days == Some(0) {
            return Err("[blind] outbox_days must be at least 1".to_string());
        }
        if let Some(n) = &self.ner {
            n.validate()?;
        }
        if let Some(c) = &self.cloud {
            if c.secret.is_empty() {
                return Err("[blind.cloud] secret is empty".to_string());
            }
            if c.model.as_deref() == Some("") {
                return Err("[blind.cloud] model is empty".to_string());
            }
        }
        if let Some(c) = &self.calc {
            c.validate()?;
        }
        let mut seen = BTreeSet::new();
        for d in &self.dataset {
            if !valid_dataset_name(&d.name) {
                return Err("[[blind.dataset]] name must match ^[a-z][a-z0-9-]{0,31}$".to_string());
            }
            if !seen.insert(d.name.as_str()) {
                return Err(format!("[[blind.dataset]] name {:?} is used twice", d.name));
            }
            d.validate()?;
        }
        Ok(())
    }
}

impl NerCfg {
    fn validate(&self) -> Result<(), String> {
        for (key, v) in [
            ("model_url", &self.model_url),
            ("vocab_url", &self.vocab_url),
            ("labels_url", &self.labels_url),
        ] {
            if !v.starts_with("https://") {
                return Err(format!("[blind.ner] {key} must start with https://"));
            }
        }
        for (key, v) in [
            ("model_sha256", &self.model_sha256),
            ("vocab_sha256", &self.vocab_sha256),
            ("labels_sha256", &self.labels_sha256),
        ] {
            if !is_hex64(v) {
                return Err(format!("[blind.ner] {key} must be 64 lowercase hex digits"));
            }
        }
        if self.max_bytes == Some(0) {
            return Err("[blind.ner] max_bytes must be at least 1".to_string());
        }
        Ok(())
    }
}

impl BlindDataset {
    fn validate(&self) -> Result<(), String> {
        let n = &self.name;
        if self.mode != "exact" {
            return Err(format!(
                "[[blind.dataset]] {n}: mode must be \"exact\" (judgment mode is a later stage)"
            ));
        }
        if self.k.is_some_and(|k| k < 2) {
            return Err(format!("[[blind.dataset]] {n}: k must be at least 2"));
        }
        if self.list_cap.is_some_and(|v| !LIST_CAP_RANGE.contains(&v)) {
            return Err(format!("[[blind.dataset]] {n}: list_cap must be 1..=10000"));
        }
        for (key, list) in [("users", &self.users), ("approvers", &self.approvers)] {
            for e in list {
                if !crate::system::valid_principal(e) {
                    return Err(format!(
                        "[[blind.dataset]] {n}: {key} has an entry that is not a user name or group:<name>"
                    ));
                }
            }
        }
        for (key, c) in &self.columns {
            match key.split_once('.') {
                Some((t, col)) if !t.is_empty() && !col.is_empty() => {}
                _ => {
                    return Err(format!(
                        "[[blind.dataset]] {n}: columns key {key:?} is not table.column"
                    ))
                }
            }
            if !COLUMN_CLASSES.contains(&c.class.as_str()) {
                return Err(format!(
                    "[[blind.dataset]] {n}: columns.{key} class must be one of {}",
                    COLUMN_CLASSES.join(", ")
                ));
            }
        }
        let mut tables = BTreeSet::new();
        for e in &self.entity {
            if e.table.is_empty() {
                return Err(format!("[[blind.dataset]] {n}: entity table is empty"));
            }
            let t = &e.table;
            if !tables.insert(t.as_str()) {
                return Err(format!("[[blind.dataset]] {n}: entity {t} is given twice"));
            }
            if e.key.is_empty() {
                return Err(format!("[[blind.dataset]] {n}: entity {t}: key is empty"));
            }
            if e.names.is_empty() {
                return Err(format!("[[blind.dataset]] {n}: entity {t}: names is empty"));
            }
            if e.names.iter().chain(&e.show).any(String::is_empty) {
                let key = if e.names.iter().any(String::is_empty) {
                    "names"
                } else {
                    "show"
                };
                return Err(format!(
                    "[[blind.dataset]] {n}: entity {t}: {key} has an empty entry"
                ));
            }
            for (key, w) in [("word", &e.word), ("word_da", &e.word_da)] {
                if w.as_deref() == Some("") {
                    return Err(format!("[[blind.dataset]] {n}: entity {t}: {key} is empty"));
                }
            }
        }
        for j in &self.joins {
            if [&j.entity, &j.key, &j.table, &j.column]
                .iter()
                .any(|v| v.is_empty())
            {
                return Err(format!(
                    "[[blind.dataset]] {n}: a join needs entity, key, table and column"
                ));
            }
        }
        for k in &self.keys {
            if k.table.is_empty() || k.column.is_empty() {
                return Err(format!(
                    "[[blind.dataset]] {n}: a key needs table and column"
                ));
            }
        }
        if let Some(l) = &self.number_locale {
            if !NUMBER_LOCALES.contains(&l.as_str()) {
                return Err(format!(
                    "[[blind.dataset]] {n}: number_locale must be \"da\" or \"en\""
                ));
            }
        }
        if let BlindSource::Postgres { host, tls, .. } = &self.source {
            let local =
                host.starts_with('/') || matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1");
            match tls {
                None if !local => {
                    return Err(format!(
                        "[[blind.dataset]] {n}: a remote Postgres host needs tls.ca_file"
                    ));
                }
                None => {}
                Some(_) if host.starts_with('/') => {
                    return Err(format!("[[blind.dataset]] {n}: tls needs a TCP host"));
                }
                Some(t) => {
                    if !t.ca_file.starts_with('/') {
                        return Err(format!(
                            "[[blind.dataset]] {n}: tls.ca_file must be an absolute path"
                        ));
                    }
                    if t.server_name
                        .as_deref()
                        .is_some_and(|s| s.trim().is_empty())
                    {
                        return Err(format!(
                            "[[blind.dataset]] {n}: tls.server_name must not be empty"
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

fn valid_dataset_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
