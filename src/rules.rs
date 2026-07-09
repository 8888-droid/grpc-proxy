// Per-token FilterRules loaded from TOML files in rules_dir.

use http::HeaderValue;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use toml::Value;

type TomlTable = toml::map::Map<String, Value>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountsLimits {
    /// Max number of named accounts filters in one SubscribeRequest. 0 = unlimited.
    pub max: i64,
    pub account_max: i64,
    pub owner_max: i64,
    pub data_slice_max: i64,
    pub account_reject: HashSet<String>,
    pub owner_reject: HashSet<String>,
    /// If false, reject accounts subscribe with empty account AND owner (firehose).
    pub any: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionsLimits {
    /// Max number of named transactions (or transactions_status) filters in one
    /// SubscribeRequest. 0 = unlimited.
    pub max: i64,
    pub account_include_max: i64,
    pub account_exclude_max: i64,
    pub account_required_max: i64,
    pub account_include_reject: HashSet<String>,
    /// If false, reject transactions subscribe with empty filter (firehose):
    /// no vote/failed and empty account_include/exclude/required.
    pub any: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlocksLimits {
    /// Max number of named blocks filters in one SubscribeRequest. 0 = unlimited.
    pub max: i64,
    pub account_include_max: i64,
    pub include_accounts: bool,
    pub include_entries: bool,
    pub include_transactions: bool,
    pub account_include_reject: HashSet<String>,
    /// If false, reject blocks subscribe with empty account_include (firehose).
    pub account_include_any: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterRules {
    pub max_connections: i64,
    pub accounts: AccountsLimits,
    pub transactions: TransactionsLimits,
    pub blocks: BlocksLimits,
    pub transactions_status: TransactionsLimits,
    /// Max number of named slots filters in one SubscribeRequest. 0 = unlimited.
    pub slots_max: i64,
    pub blocks_meta_max: i64,
    pub entry_max: i64,
    /// Maximum number of SubscribeRequest updates per stream within
    /// `churn_window_secs`. 0 = no limit.
    pub max_updates_per_window: i64,
    /// Fixed window (seconds) for churn protection — counter resets after
    /// window expires. Default 10s.
    pub churn_window_secs: i64,
}

fn get_sub_table<'a>(conf: &'a TomlTable, key: &str) -> Option<&'a TomlTable> {
    conf.get(key).and_then(|v| v.as_table())
}

fn sub_int(table: Option<&TomlTable>, key: &str, default: i64) -> i64 {
    table
        .and_then(|t| t.get(key))
        .and_then(|v| v.as_integer())
        .unwrap_or(default)
}

fn sub_bool(table: Option<&TomlTable>, key: &str, default: bool) -> bool {
    table
        .and_then(|t| t.get(key))
        .and_then(|v| v.as_bool())
        .unwrap_or(default)
}

fn sub_str_slice(table: Option<&TomlTable>, key: &str) -> HashSet<String> {
    table
        .and_then(|t| t.get(key))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.as_str())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

impl FilterRules {
    pub fn from_toml(conf: &TomlTable) -> Self {
        let acc = get_sub_table(conf, "accounts");
        let tx = get_sub_table(conf, "transactions");
        let blk = get_sub_table(conf, "blocks");
        let tx_st = get_sub_table(conf, "transactions_status");

        let max_conn = conf
            .get("max_connections")
            .and_then(|v| v.as_integer())
            .unwrap_or(0);

        Self {
            max_connections: max_conn,
            accounts: AccountsLimits {
                max: sub_int(acc, "max", 0),
                account_max: sub_int(acc, "account_max", 100),
                owner_max: sub_int(acc, "owner_max", 20),
                data_slice_max: sub_int(acc, "data_slice_max", 2),
                account_reject: sub_str_slice(acc, "account_reject"),
                owner_reject: sub_str_slice(acc, "owner_reject"),
                any: sub_bool(acc, "any", true),
            },
            transactions: TransactionsLimits {
                max: sub_int(tx, "max", 0),
                account_include_max: sub_int(tx, "account_include_max", 100),
                account_exclude_max: sub_int(tx, "account_exclude_max", 100),
                account_required_max: sub_int(tx, "account_required_max", 100),
                account_include_reject: sub_str_slice(tx, "account_include_reject"),
                any: sub_bool(tx, "any", true),
            },
            blocks: BlocksLimits {
                max: sub_int(blk, "max", 0),
                account_include_max: sub_int(blk, "account_include_max", 20),
                include_accounts: sub_bool(blk, "include_accounts", false),
                include_entries: sub_bool(blk, "include_entries", false),
                include_transactions: sub_bool(blk, "include_transactions", true),
                account_include_reject: sub_str_slice(blk, "account_include_reject"),
                account_include_any: sub_bool(blk, "account_include_any", true),
            },
            transactions_status: TransactionsLimits {
                max: sub_int(tx_st, "max", 0),
                account_include_max: sub_int(tx_st, "account_include_max", 20),
                account_exclude_max: sub_int(tx_st, "account_exclude_max", 20),
                account_required_max: sub_int(tx_st, "account_required_max", 20),
                account_include_reject: sub_str_slice(tx_st, "account_include_reject"),
                any: sub_bool(tx_st, "any", true),
            },
            slots_max: get_sub_table(conf, "slots")
                .map(|t| sub_int(Some(t), "max", 0))
                .unwrap_or(0),
            blocks_meta_max: get_sub_table(conf, "blocks_meta")
                .map(|t| sub_int(Some(t), "max", 0))
                .unwrap_or(0),
            entry_max: get_sub_table(conf, "entry")
                .map(|t| sub_int(Some(t), "max", 0))
                .unwrap_or(0),
            max_updates_per_window: get_sub_table(conf, "churn")
                .map(|t| sub_int(Some(t), "max_updates", 0))
                .unwrap_or(0),
            churn_window_secs: get_sub_table(conf, "churn")
                .map(|t| sub_int(Some(t), "window_secs", 10))
                .unwrap_or(10),
        }
    }
}

fn get_rules_token(conf: &TomlTable, path: &Path) -> Option<String> {
    let Some(raw_token) = conf.get("token").and_then(|v| v.as_str()) else {
        tracing::warn!(
            file = %path.display(),
            "skipping rules file (missing top-level token)"
        );
        return None;
    };

    let token = raw_token.trim();
    if token.is_empty() {
        tracing::warn!(
            file = %path.display(),
            "skipping rules file (empty top-level token)"
        );
        return None;
    }

    if let Err(e) = HeaderValue::from_bytes(token.as_bytes()) {
        tracing::warn!(
            file = %path.display(),
            error = %e,
            "skipping rules file (token is not a valid HTTP header value)"
        );
        return None;
    }

    Some(token.to_string())
}

/// Load all token-bearing TOML files from a directory into
/// HashMap<token, Arc<FilterRules>>.
///
/// Per-file fail-soft: a broken TOML file is logged as WARN and skipped —
/// it does NOT prevent the rest of the files from being loaded. This keeps
/// hot-reload usable even when one file has a syntax error.
///
/// Only a hard error on `read_dir` itself (directory missing / unreadable)
/// returns Err — in that case the caller keeps the old map.
pub fn load_rules_from_dir(dir: &Path) -> Result<HashMap<String, Arc<FilterRules>>, String> {
    let mut token_rules = HashMap::new();

    let entries = std::fs::read_dir(dir)
        .map_err(|e| format!("failed to read rules_dir {}: {e}", dir.display()))?;

    let mut paths = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else { continue };
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        paths.push(path);
    }
    paths.sort();

    for path in paths {
        let content = match std::fs::read_to_string(&path) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(
                    file = %path.display(),
                    error = %e,
                    "skipping rules file (read failed)"
                );
                continue;
            }
        };

        let table: TomlTable = match toml::from_str(&content) {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!(
                    file = %path.display(),
                    error = %e,
                    "skipping rules file (parse failed)"
                );
                continue;
            }
        };

        let Some(token) = get_rules_token(&table, &path) else {
            continue;
        };
        if token_rules.contains_key(&token) {
            tracing::warn!(
                file = %path.display(),
                token_len = token.len(),
                "skipping rules file (duplicate token)"
            );
            continue;
        }

        let rules = Arc::new(FilterRules::from_toml(&table));
        token_rules.insert(token, rules);
    }

    Ok(token_rules)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_rules_dir(test_name: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time before unix epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "solana-grpc-proxy-rules-{test_name}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp rules dir");
        dir
    }

    #[test]
    fn load_rules_uses_token_field_as_key() {
        let dir = temp_rules_dir("token");
        fs::write(
            dir.join("client-a.toml"),
            "token = \"client-a-token\"\nmax_connections = 2\n",
        )
        .expect("write rules file");

        let rules = load_rules_from_dir(&dir).expect("load rules");

        assert!(rules.contains_key("client-a-token"));
        assert_eq!(rules["client-a-token"].max_connections, 2);

        fs::remove_dir_all(dir).expect("remove temp rules dir");
    }

    #[test]
    fn load_rules_skips_files_without_token() {
        let dir = temp_rules_dir("missing-token");
        fs::write(dir.join("example.toml"), "max_connections = 2\n")
            .expect("write rules file without token");
        fs::write(
            dir.join("client-a.toml"),
            "token = \"client-a-token\"\nmax_connections = 1\n",
        )
        .expect("write valid rules file");

        let rules = load_rules_from_dir(&dir).expect("load rules");

        assert!(!rules.contains_key("example"));
        assert_eq!(rules.len(), 1);
        assert_eq!(rules["client-a-token"].max_connections, 1);

        fs::remove_dir_all(dir).expect("remove temp rules dir");
    }

    #[test]
    fn load_rules_skips_duplicate_tokens() {
        let dir = temp_rules_dir("duplicate-token");
        fs::write(
            dir.join("client-a.toml"),
            "token = \"shared-token\"\nmax_connections = 1\n",
        )
        .expect("write first rules file");
        fs::write(
            dir.join("client-b.toml"),
            "token = \"shared-token\"\nmax_connections = 2\n",
        )
        .expect("write second rules file");

        let rules = load_rules_from_dir(&dir).expect("load rules");

        assert_eq!(rules.len(), 1);
        assert_eq!(rules["shared-token"].max_connections, 1);

        fs::remove_dir_all(dir).expect("remove temp rules dir");
    }
}
