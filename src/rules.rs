// Versioned per-client access and SubscribeRequest filter rules.

use crate::access::{AccessMode, IpNetwork};
use http::HeaderValue;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;
#[cfg(test)]
use std::path::PathBuf;
use std::str::FromStr;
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
    /// If false, reject transactions subscribe with empty filter (firehose).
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
    /// Fixed window (seconds) for churn protection. Default 10s.
    pub churn_window_secs: i64,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ClientRule {
    pub client_id: String,
    pub access_mode: AccessMode,
    /// Plaintext credentials are held only in memory and the protected runtime
    /// rules file. They must never be formatted into logs or API responses.
    pub tokens: Vec<String>,
    pub allowed_networks: Vec<IpNetwork>,
    pub filters: FilterRules,
}

impl ClientRule {
    pub fn allows_ip(&self, ip: IpAddr) -> bool {
        self.allowed_networks
            .iter()
            .any(|network| network.contains(ip))
    }

    /// Policy/filter equality deliberately excludes token membership. Adding a
    /// token during rotation must not disconnect streams authenticated with an
    /// existing token; removed/reassigned tokens are handled separately.
    pub fn runtime_policy_eq(&self, other: &Self) -> bool {
        self.client_id == other.client_id
            && self.access_mode == other.access_mode
            && self.allowed_networks == other.allowed_networks
            && self.filters == other.filters
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct RulesCatalog {
    clients: HashMap<String, Arc<ClientRule>>,
    token_index: HashMap<String, String>,
}

impl RulesCatalog {
    pub fn len(&self) -> usize {
        self.clients.len()
    }

    pub fn client(&self, client_id: &str) -> Option<Arc<ClientRule>> {
        self.clients.get(client_id).cloned()
    }

    pub fn client_for_token(&self, token: &str) -> Option<Arc<ClientRule>> {
        let client_id = self.token_index.get(token)?;
        self.client(client_id)
    }

    pub fn token_owner(&self, token: &str) -> Option<&str> {
        self.token_index.get(token).map(String::as_str)
    }

    pub fn tokens(&self) -> impl Iterator<Item = (&String, &String)> {
        self.token_index.iter()
    }

    pub fn clients(&self) -> impl Iterator<Item = (&String, &Arc<ClientRule>)> {
        self.clients.iter()
    }

    /// Resolve an IP-authenticated legacy/shadow client. Overlapping legacy
    /// networks are denied instead of picking a HashMap-order-dependent rule.
    pub fn ip_boundary_client(&self, ip: IpAddr) -> Result<Option<Arc<ClientRule>>, &'static str> {
        let mut matched: Option<Arc<ClientRule>> = None;
        for rule in self.clients.values() {
            if !matches!(
                rule.access_mode,
                AccessMode::LegacyIpOnly | AccessMode::ShadowToken
            ) || !rule.allows_ip(ip)
            {
                continue;
            }
            if matched.is_some() {
                return Err("source IP matches multiple legacy/shadow clients");
            }
            matched = Some(rule.clone());
        }
        Ok(matched)
    }
}

fn get_sub_table<'a>(conf: &'a TomlTable, key: &str) -> Option<&'a TomlTable> {
    conf.get(key).and_then(Value::as_table)
}

fn sub_int(table: Option<&TomlTable>, key: &str, default: i64) -> i64 {
    table
        .and_then(|t| t.get(key))
        .and_then(Value::as_integer)
        .unwrap_or(default)
}

fn sub_bool(table: Option<&TomlTable>, key: &str, default: bool) -> bool {
    table
        .and_then(|t| t.get(key))
        .and_then(Value::as_bool)
        .unwrap_or(default)
}

fn sub_str_slice(table: Option<&TomlTable>, key: &str) -> HashSet<String> {
    table
        .and_then(|t| t.get(key))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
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

        Self {
            max_connections: conf
                .get("max_connections")
                .and_then(Value::as_integer)
                .unwrap_or(0),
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

/// Load both target-format client rules and untouched legacy `<IP>.toml`
/// files. A malformed individual file is skipped; a missing rules directory is
/// a hard error so the caller keeps the previous in-memory catalog.
pub fn load_rules_from_dir(dir: &Path) -> Result<RulesCatalog, String> {
    let entries = std::fs::read_dir(dir)
        .map_err(|e| format!("failed to read rules_dir {}: {e}", dir.display()))?;

    let mut paths = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) == Some("toml") {
            paths.push(path);
        }
    }
    paths.sort();

    let mut catalog = RulesCatalog::default();
    for path in paths {
        let Some(rule) = load_rule_file(&path) else {
            continue;
        };

        if catalog.clients.contains_key(&rule.client_id) {
            tracing::warn!(
                file = %path.display(),
                client_id = %rule.client_id,
                "skipping rules file (duplicate client_id)"
            );
            continue;
        }

        let duplicate_token = rule
            .tokens
            .iter()
            .any(|token| catalog.token_index.contains_key(token));
        if duplicate_token {
            tracing::warn!(
                file = %path.display(),
                client_id = %rule.client_id,
                "skipping rules file (one or more tokens already belong to another client)"
            );
            continue;
        }

        let client_id = rule.client_id.clone();
        for token in &rule.tokens {
            catalog.token_index.insert(token.clone(), client_id.clone());
        }
        catalog.clients.insert(client_id, Arc::new(rule));
    }

    Ok(catalog)
}

fn load_rule_file(path: &Path) -> Option<ClientRule> {
    let content = match std::fs::read_to_string(path) {
        Ok(content) => content,
        Err(error) => {
            tracing::warn!(file = %path.display(), %error, "skipping rules file (read failed)");
            return None;
        }
    };
    let conf: TomlTable = match toml::from_str(&content) {
        Ok(conf) => conf,
        Err(error) => {
            tracing::warn!(file = %path.display(), %error, "skipping rules file (parse failed)");
            return None;
        }
    };

    let stem = path
        .file_stem()
        .and_then(|value| value.to_str())
        .unwrap_or("");
    let has_target_fields = [
        "client_id",
        "access_mode",
        "tokens",
        "token",
        "allowed_networks",
    ]
    .iter()
    .any(|key| conf.contains_key(*key));

    let result = if has_target_fields {
        load_target_rule(&conf, stem)
    } else {
        load_legacy_ip_rule(&conf, stem)
    };
    match result {
        Ok(rule) => Some(rule),
        Err(error) => {
            tracing::warn!(file = %path.display(), %error, "skipping rules file (invalid access policy)");
            None
        }
    }
}

fn load_legacy_ip_rule(conf: &TomlTable, stem: &str) -> Result<ClientRule, String> {
    let ip = IpAddr::from_str(stem)
        .map_err(|e| format!("legacy filename '{stem}' is not a valid IP address: {e}"))?;
    let canonical = ip.to_string();
    Ok(ClientRule {
        client_id: format!("legacy-ip:{canonical}"),
        access_mode: AccessMode::LegacyIpOnly,
        tokens: Vec::new(),
        allowed_networks: vec![IpNetwork::host(ip)],
        filters: FilterRules::from_toml(conf),
    })
}

fn load_target_rule(conf: &TomlTable, stem: &str) -> Result<ClientRule, String> {
    let legacy_single_token = conf.get("token").and_then(Value::as_str);
    let access_mode = match conf.get("access_mode").and_then(Value::as_str) {
        Some(value) => AccessMode::parse(value)?,
        None if legacy_single_token.is_some() => AccessMode::TokenOnly,
        None => return Err("missing top-level access_mode".into()),
    };

    let client_id = conf
        .get("client_id")
        .and_then(Value::as_str)
        .unwrap_or(stem)
        .trim()
        .to_string();
    validate_client_id(&client_id)?;

    let mut tokens = string_array(conf, "tokens")?;
    if let Some(token) = legacy_single_token {
        tokens.push(token.to_string());
    }
    for token in &tokens {
        validate_token(token)?;
    }
    tokens.sort();
    tokens.dedup();

    let mut allowed_networks = string_array(conf, "allowed_networks")?
        .into_iter()
        .map(|value| IpNetwork::from_str(&value))
        .collect::<Result<Vec<_>, _>>()?;
    allowed_networks.sort();
    allowed_networks.dedup();

    if access_mode.requires_token() && tokens.is_empty() {
        return Err(format!("{access_mode:?} requires at least one token"));
    }
    if access_mode.uses_ip_boundary() && allowed_networks.is_empty() {
        return Err(format!("{access_mode:?} requires allowed_networks"));
    }
    if access_mode == AccessMode::TokenOnly && !allowed_networks.is_empty() {
        return Err("token_only must not define allowed_networks".into());
    }
    if access_mode == AccessMode::LegacyIpOnly && !tokens.is_empty() {
        return Err("legacy_ip_only must not define tokens".into());
    }

    Ok(ClientRule {
        client_id,
        access_mode,
        tokens,
        allowed_networks,
        filters: FilterRules::from_toml(conf),
    })
}

fn string_array(conf: &TomlTable, key: &str) -> Result<Vec<String>, String> {
    let Some(value) = conf.get(key) else {
        return Ok(Vec::new());
    };
    let array = value
        .as_array()
        .ok_or_else(|| format!("{key} must be an array of strings"))?;
    array
        .iter()
        .enumerate()
        .map(|(index, item)| {
            item.as_str()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(String::from)
                .ok_or_else(|| format!("{key}[{index}] must be a non-empty string"))
        })
        .collect()
}

fn validate_client_id(client_id: &str) -> Result<(), String> {
    if client_id.is_empty() || client_id.len() > 128 {
        return Err("client_id must contain 1..128 characters".into());
    }
    if !client_id
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:".contains(&byte))
    {
        return Err("client_id contains unsupported characters".into());
    }
    Ok(())
}

fn validate_token(token: &str) -> Result<(), String> {
    if token.is_empty() || token.len() > 512 {
        return Err("token must contain 1..512 characters".into());
    }
    if token.bytes().any(|byte| byte.is_ascii_whitespace()) {
        return Err("token must not contain whitespace".into());
    }
    HeaderValue::from_bytes(token.as_bytes())
        .map_err(|e| format!("token is not a valid authorization credential: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_rules_dir(test_name: &str) -> PathBuf {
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
    fn untouched_ip_filename_uses_legacy_adapter() {
        let dir = temp_rules_dir("legacy-ip");
        fs::write(dir.join("127.0.0.1.toml"), "max_connections = 2\n").unwrap();

        let catalog = load_rules_from_dir(&dir).unwrap();
        let rule = catalog
            .ip_boundary_client("127.0.0.1".parse().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(rule.client_id, "legacy-ip:127.0.0.1");
        assert_eq!(rule.access_mode, AccessMode::LegacyIpOnly);
        assert_eq!(rule.filters.max_connections, 2);

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn loads_stable_token_and_ip_client_rule() {
        let dir = temp_rules_dir("stable");
        fs::write(
            dir.join("subscription-a.toml"),
            r#"
client_id = "client-a"
access_mode = "token_and_ip"
tokens = ["sk_first", "sk_second"]
allowed_networks = ["203.0.113.42/24", "2001:db8::/64"]
max_connections = 3
"#,
        )
        .unwrap();

        let catalog = load_rules_from_dir(&dir).unwrap();
        let rule = catalog.client_for_token("sk_second").unwrap();
        assert_eq!(rule.client_id, "client-a");
        assert_eq!(rule.access_mode, AccessMode::TokenAndIp);
        assert!(rule.allows_ip("203.0.113.99".parse().unwrap()));
        assert!(rule.allows_ip("2001:db8::10".parse().unwrap()));
        assert!(!rule.allows_ip("203.0.114.1".parse().unwrap()));

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn shadow_rule_can_start_before_token_is_issued() {
        let dir = temp_rules_dir("shadow");
        fs::write(
            dir.join("client-a.toml"),
            r#"
client_id = "client-a"
access_mode = "shadow_token"
allowed_networks = ["192.0.2.10"]
"#,
        )
        .unwrap();

        let catalog = load_rules_from_dir(&dir).unwrap();
        assert_eq!(catalog.len(), 1);
        assert_eq!(
            catalog
                .ip_boundary_client("192.0.2.10".parse().unwrap())
                .unwrap()
                .unwrap()
                .access_mode,
            AccessMode::ShadowToken
        );

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn supports_old_single_token_rule_as_token_only() {
        let dir = temp_rules_dir("single-token");
        fs::write(
            dir.join("client-a.toml"),
            "token = \"client-a-token\"\nmax_connections = 1\n",
        )
        .unwrap();

        let catalog = load_rules_from_dir(&dir).unwrap();
        let rule = catalog.client_for_token("client-a-token").unwrap();
        assert_eq!(rule.client_id, "client-a");
        assert_eq!(rule.access_mode, AccessMode::TokenOnly);

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn skips_duplicate_token_owner_deterministically() {
        let dir = temp_rules_dir("duplicate-token");
        fs::write(
            dir.join("a.toml"),
            "client_id = \"a\"\naccess_mode = \"token_only\"\ntokens = [\"shared\"]\n",
        )
        .unwrap();
        fs::write(
            dir.join("b.toml"),
            "client_id = \"b\"\naccess_mode = \"token_only\"\ntokens = [\"shared\"]\n",
        )
        .unwrap();

        let catalog = load_rules_from_dir(&dir).unwrap();
        assert_eq!(catalog.len(), 1);
        assert_eq!(catalog.token_owner("shared"), Some("a"));

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rejects_ambiguous_legacy_networks() {
        let dir = temp_rules_dir("ambiguous");
        for client_id in ["a", "b"] {
            fs::write(
                dir.join(format!("{client_id}.toml")),
                format!(
                    "client_id = \"{client_id}\"\naccess_mode = \"shadow_token\"\nallowed_networks = [\"198.51.100.0/24\"]\n"
                ),
            )
            .unwrap();
        }

        let catalog = load_rules_from_dir(&dir).unwrap();
        assert!(catalog
            .ip_boundary_client("198.51.100.10".parse().unwrap())
            .is_err());

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn skips_token_and_ip_without_networks() {
        let dir = temp_rules_dir("invalid-policy");
        fs::write(
            dir.join("client-a.toml"),
            "client_id = \"client-a\"\naccess_mode = \"token_and_ip\"\ntokens = [\"sk_value\"]\n",
        )
        .unwrap();

        assert_eq!(load_rules_from_dir(&dir).unwrap().len(), 0);

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn shipped_rule_examples_parse_as_client_rules() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        for name in ["example.toml", "user-example.toml"] {
            let path = root.join("rules").join(name);
            assert!(load_rule_file(&path).is_some(), "{}", path.display());
        }
    }
}
