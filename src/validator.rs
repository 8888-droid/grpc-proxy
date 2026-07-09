// SubscribeRequest validation against FilterRules.
//
// SubscribeRequest protobuf field numbers (from Yellowstone geyser.proto):
//   1  = accounts         (map<string, SubscribeRequestFilterAccounts>)
//   2  = slots            (map<string, SubscribeRequestFilterSlots>)
//   3  = transactions     (map<string, SubscribeRequestFilterTransactions>)
//   4  = blocks           (map<string, SubscribeRequestFilterBlocks>)
//   5  = blocks_meta      (map<string, SubscribeRequestFilterBlocksMeta>)
//   7  = accounts_data_slice (repeated)
//   8  = entry            (map<string, SubscribeRequestFilterEntry>)
//   10 = transactions_status (map<string, SubscribeRequestFilterTransactions>)

use crate::protobuf::{
    count_repeated_strings_strict, extract_len_fields_strict,
    extract_map_values_strict, has_rejected, read_bool_field_strict,
    validate_message_strict,
};
use crate::rules::{FilterRules, TransactionsLimits};

pub fn validate_subscribe_request(
    rules: &FilterRules,
    proto_buf: &[u8],
) -> Result<(), String> {
    // Map-count checks first — cheaper than per-filter iteration and stop
    // abuse via many named filters before we dive into each filter body.
    validate_map_count(proto_buf, 1, rules.accounts.max, "accounts")?;
    validate_map_count(proto_buf, 2, rules.slots_max, "slots")?;
    validate_map_count(proto_buf, 3, rules.transactions.max, "transactions")?;
    validate_map_count(proto_buf, 4, rules.blocks.max, "blocks")?;
    validate_map_count(proto_buf, 5, rules.blocks_meta_max, "blocks_meta")?;
    validate_map_count(proto_buf, 8, rules.entry_max, "entry")?;
    validate_map_count(
        proto_buf,
        10,
        rules.transactions_status.max,
        "transactions_status",
    )?;

    validate_accounts(rules, proto_buf)?;
    validate_tx_filters(proto_buf, 3, &rules.transactions, "transactions")?;
    validate_blocks(rules, proto_buf)?;
    validate_tx_filters(
        proto_buf,
        10,
        &rules.transactions_status,
        "transactions_status",
    )?;
    validate_data_slices(rules, proto_buf)?;
    Ok(())
}

fn validate_accounts(rules: &FilterRules, proto_buf: &[u8]) -> Result<(), String> {
    for filter_buf in &extract_map_values_strict(proto_buf, 1)? {
        let accounts = count_repeated_strings_strict(filter_buf, 2)?;
        let owners = count_repeated_strings_strict(filter_buf, 3)?;
        if accounts.is_empty() && owners.is_empty() && !rules.accounts.any {
            return Err(
                "accounts filter: subscription with empty account and owner (any) is not allowed"
                    .to_string(),
            );
        }
        if accounts.len() as i64 > rules.accounts.account_max {
            return Err(format!(
                "accounts filter: too many accounts ({} > {})",
                accounts.len(),
                rules.accounts.account_max
            ));
        }
        if let Some(rejected) = has_rejected(&accounts, &rules.accounts.account_reject) {
            return Err(format!(
                "accounts filter: account {rejected} is not allowed"
            ));
        }
        if owners.len() as i64 > rules.accounts.owner_max {
            return Err(format!(
                "accounts filter: too many owners ({} > {})",
                owners.len(),
                rules.accounts.owner_max
            ));
        }
        if let Some(rejected) = has_rejected(&owners, &rules.accounts.owner_reject) {
            return Err(format!(
                "accounts filter: owner {rejected} is not allowed"
            ));
        }
    }
    Ok(())
}

fn validate_tx_filters(
    proto_buf: &[u8],
    map_field: u32,
    limits: &TransactionsLimits,
    label: &str,
) -> Result<(), String> {
    for filter_buf in &extract_map_values_strict(proto_buf, map_field)? {
        let includes = count_repeated_strings_strict(filter_buf, 3)?;
        let excludes = count_repeated_strings_strict(filter_buf, 4)?;
        let required = count_repeated_strings_strict(filter_buf, 6)?;
        // Firehose guard: empty filter = no vote/failed and no account lists.
        // Matches Yellowstone's check_any (signature is intentionally ignored).
        if !limits.any
            && includes.is_empty()
            && excludes.is_empty()
            && required.is_empty()
            && read_bool_field_strict(filter_buf, 1)?.is_none() // vote absent
            && read_bool_field_strict(filter_buf, 2)?.is_none() // failed absent
        {
            return Err(format!(
                "{label} filter: subscription with empty filter (any) is not allowed"
            ));
        }
        if includes.len() as i64 > limits.account_include_max {
            return Err(format!(
                "{label} filter: too many account_include ({} > {})",
                includes.len(),
                limits.account_include_max
            ));
        }
        if let Some(rejected) = has_rejected(&includes, &limits.account_include_reject) {
            return Err(format!(
                "{label} filter: account {rejected} is not allowed in account_include"
            ));
        }
        if excludes.len() as i64 > limits.account_exclude_max {
            return Err(format!(
                "{label} filter: too many account_exclude ({} > {})",
                excludes.len(),
                limits.account_exclude_max
            ));
        }
        if required.len() as i64 > limits.account_required_max {
            return Err(format!(
                "{label} filter: too many account_required ({} > {})",
                required.len(),
                limits.account_required_max
            ));
        }
    }
    Ok(())
}

fn validate_blocks(rules: &FilterRules, proto_buf: &[u8]) -> Result<(), String> {
    for filter_buf in &extract_map_values_strict(proto_buf, 4)? {
        let includes = count_repeated_strings_strict(filter_buf, 1)?;
        if includes.is_empty() && !rules.blocks.account_include_any {
            return Err(
                "blocks filter: subscription with empty account_include is not allowed".to_string(),
            );
        }
        if includes.len() as i64 > rules.blocks.account_include_max {
            return Err(format!(
                "blocks filter: too many account_include ({} > {})",
                includes.len(),
                rules.blocks.account_include_max
            ));
        }
        if let Some(rejected) = has_rejected(&includes, &rules.blocks.account_include_reject) {
            return Err(format!(
                "blocks filter: account {rejected} is not allowed in account_include"
            ));
        }
        if let Some(true) = read_bool_field_strict(filter_buf, 2)? {
            if !rules.blocks.include_transactions {
                return Err("blocks filter: include_transactions is not allowed".to_string());
            }
        }
        if let Some(true) = read_bool_field_strict(filter_buf, 3)? {
            if !rules.blocks.include_accounts {
                return Err("blocks filter: include_accounts is not allowed".to_string());
            }
        }
        if let Some(true) = read_bool_field_strict(filter_buf, 4)? {
            if !rules.blocks.include_entries {
                return Err("blocks filter: include_entries is not allowed".to_string());
            }
        }
    }
    Ok(())
}

fn validate_map_count(
    proto_buf: &[u8],
    map_field: u32,
    max: i64,
    label: &str,
) -> Result<(), String> {
    let count = extract_map_values_strict(proto_buf, map_field)?.len();
    if max > 0 && count as i64 > max {
        return Err(format!("{label}: too many filters ({count} > {max})"));
    }
    Ok(())
}

fn validate_data_slices(rules: &FilterRules, proto_buf: &[u8]) -> Result<(), String> {
    let slices = extract_len_fields_strict(proto_buf, 7)?;
    if slices.len() as i64 > rules.accounts.data_slice_max {
        return Err(format!(
            "accounts_data_slice: too many slices ({} > {})",
            slices.len(),
            rules.accounts.data_slice_max
        ));
    }
    for slice in slices {
        validate_message_strict(slice)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{
        AccountsLimits, BlocksLimits, FilterRules, TransactionsLimits,
    };
    use std::collections::HashSet;

    fn default_rules() -> FilterRules {
        FilterRules {
            max_connections: 0,
            accounts: AccountsLimits {
                max: 10,
                account_max: 10,
                owner_max: 10,
                data_slice_max: 10,
                account_reject: HashSet::new(),
                owner_reject: HashSet::new(),
                any: true,
            },
            transactions: TransactionsLimits {
                max: 10,
                account_include_max: 10,
                account_exclude_max: 10,
                account_required_max: 10,
                account_include_reject: HashSet::new(),
                any: true,
            },
            blocks: BlocksLimits {
                max: 10,
                account_include_max: 10,
                include_accounts: false,
                include_entries: false,
                include_transactions: true,
                account_include_reject: HashSet::new(),
                account_include_any: true,
            },
            transactions_status: TransactionsLimits {
                max: 10,
                account_include_max: 10,
                account_exclude_max: 10,
                account_required_max: 10,
                account_include_reject: HashSet::new(),
                any: true,
            },
            slots_max: 10,
            blocks_meta_max: 10,
            entry_max: 10,
            max_updates_per_window: 0,
            churn_window_secs: 10,
        }
    }

    fn len_field(field: u8, value: &[u8]) -> Vec<u8> {
        assert!(field < 16);
        assert!(value.len() < 128);
        let mut out = vec![(field << 3) | 2, value.len() as u8];
        out.extend_from_slice(value);
        out
    }

    fn varint_field(field: u8, value: u8) -> Vec<u8> {
        assert!(field < 16);
        assert!(value < 128);
        vec![(field << 3), value]
    }

    fn map_entry(key: &str, values: &[Vec<u8>]) -> Vec<u8> {
        let mut entry = len_field(1, key.as_bytes());
        for value in values {
            entry.extend_from_slice(&len_field(2, value));
        }
        entry
    }

    #[test]
    fn rejects_duplicate_map_value_fields() {
        let rules = default_rules();
        let first_value = Vec::new();
        let second_value = len_field(3, b"forbidden-account");
        let entry = map_entry("tx", &[first_value, second_value]);
        let request = len_field(3, &entry);

        let err = validate_subscribe_request(&rules, &request).unwrap_err();

        assert!(err.contains("duplicate values"), "{err}");
    }

    #[test]
    fn rejects_duplicate_bool_fields() {
        let rules = default_rules();
        let mut block_filter = varint_field(3, 0);
        block_filter.extend_from_slice(&varint_field(3, 1));
        let entry = map_entry("block", &[block_filter]);
        let request = len_field(4, &entry);

        let err = validate_subscribe_request(&rules, &request).unwrap_err();

        assert!(err.contains("duplicate bool field 3"), "{err}");
    }

    #[test]
    fn rejects_malformed_varint() {
        let rules = default_rules();
        let request = vec![0x80];

        let err = validate_subscribe_request(&rules, &request).unwrap_err();

        assert!(err.contains("truncated varint"), "{err}");
    }

    #[test]
    fn rejects_empty_accounts_filter_when_any_false() {
        let mut rules = default_rules();
        rules.accounts.any = false;
        // accounts map (field 1) with a single filter that has no account
        // (field 2) and no owner (field 3) — the firehose / all-accounts case.
        let entry = map_entry("acc", &[Vec::new()]);
        let request = len_field(1, &entry);

        let err = validate_subscribe_request(&rules, &request).unwrap_err();

        assert!(err.contains("empty account and owner"), "{err}");
    }

    #[test]
    fn allows_empty_accounts_filter_when_any_true() {
        // default_rules() has accounts.any == true, so an empty accounts
        // filter (firehose) must be accepted.
        let rules = default_rules();
        let entry = map_entry("acc", &[Vec::new()]);
        let request = len_field(1, &entry);

        assert!(validate_subscribe_request(&rules, &request).is_ok());
    }

    #[test]
    fn rejects_empty_transactions_filter_when_any_false() {
        let mut rules = default_rules();
        rules.transactions.any = false;
        // transactions map (field 3) with a filter that has no vote/failed
        // and no account lists — the full-stream firehose case.
        let entry = map_entry("tx", &[Vec::new()]);
        let request = len_field(3, &entry);

        let err = validate_subscribe_request(&rules, &request).unwrap_err();

        assert!(err.contains("empty filter"), "{err}");
    }

    #[test]
    fn allows_vote_only_transactions_filter_when_any_false() {
        // A vote filter counts as a narrowing criterion, so even with
        // any == false the subscription is allowed (matches Yellowstone).
        let mut rules = default_rules();
        rules.transactions.any = false;
        let entry = map_entry("tx", &[varint_field(1, 0)]); // vote = false
        let request = len_field(3, &entry);

        assert!(validate_subscribe_request(&rules, &request).is_ok());
    }

    #[test]
    fn allows_empty_transactions_filter_when_any_true() {
        // default_rules() has transactions.any == true, so the full-stream
        // filter must be accepted.
        let rules = default_rules();
        let entry = map_entry("tx", &[Vec::new()]);
        let request = len_field(3, &entry);

        assert!(validate_subscribe_request(&rules, &request).is_ok());
    }
}
