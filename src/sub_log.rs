// Best-effort audit log of successfully accepted SubscribeRequests.
//
// Hot path (called from request_body_filter): only CPU work — parse a
// summary out of the protobuf bytes, serialize to one JSON line, and
// try_send() it into a bounded channel. Never blocks the client.
//
// I/O lives in a dedicated OS thread (not a tokio task). It reads from
// the channel, buffers writes, and flushes once per second. On channel
// disconnect (proxy shutdown) it drains+flushes and exits.
//
// On backpressure (channel full) we drop the record and emit a warning;
// audit logs must never slow the proxy under load.

use crate::protobuf::{
    count_repeated_strings, extract_len_fields, extract_map_values, read_bool_field,
};
use serde::Serialize;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::Path;
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::time::{Duration, Instant, SystemTime};

const CHANNEL_CAPACITY: usize = 8192;
const FLUSH_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Serialize)]
struct AccountsFilter {
    accounts: usize,
    owners: usize,
}

#[derive(Serialize)]
struct TxFilter {
    account_include: usize,
    account_exclude: usize,
    account_required: usize,
}

#[derive(Serialize)]
struct BlocksFilter {
    account_include: usize,
    include_transactions: bool,
    include_accounts: bool,
    include_entries: bool,
}

#[derive(Serialize)]
struct Record<'a> {
    ts: String,
    client_id: &'a str,
    accounts: Vec<AccountsFilter>,
    transactions: Vec<TxFilter>,
    blocks: Vec<BlocksFilter>,
    transactions_status: Vec<TxFilter>,
    blocks_meta: usize,
    entry: usize,
    accounts_data_slice: usize,
}

pub struct SubscriptionWriter {
    tx: SyncSender<String>,
}

impl SubscriptionWriter {
    pub fn spawn(path: &Path) -> std::io::Result<Self> {
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        let (tx, rx) = sync_channel::<String>(CHANNEL_CAPACITY);
        std::thread::Builder::new()
            .name("sub-log-writer".to_string())
            .spawn(move || writer_loop(file, rx))?;
        Ok(Self { tx })
    }

    pub fn log(&self, client_id: &str, proto_buf: &[u8]) {
        let record = build_record(client_id, proto_buf);
        let Ok(mut line) = serde_json::to_string(&record) else {
            return;
        };
        line.push('\n');
        match self.tx.try_send(line) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                tracing::warn!("subscription log queue full, dropped record");
            }
            Err(TrySendError::Disconnected(_)) => {
                tracing::warn!("subscription log writer disconnected");
            }
        }
    }
}

fn writer_loop(file: File, rx: Receiver<String>) {
    let mut buf = BufWriter::new(file);
    let mut last_flush = Instant::now();
    while let Ok(line) = rx.recv() {
        let _ = buf.write_all(line.as_bytes());
        if last_flush.elapsed() >= FLUSH_INTERVAL {
            let _ = buf.flush();
            last_flush = Instant::now();
        }
    }
    let _ = buf.flush();
}

fn build_record<'a>(client_id: &'a str, proto_buf: &[u8]) -> Record<'a> {
    // Field numbers documented in src/validator.rs:3-10
    let accounts = extract_map_values(proto_buf, 1)
        .iter()
        .map(|f| AccountsFilter {
            accounts: count_repeated_strings(f, 2).len(),
            owners: count_repeated_strings(f, 3).len(),
        })
        .collect();

    let transactions = extract_map_values(proto_buf, 3)
        .iter()
        .map(|f| TxFilter {
            account_include: count_repeated_strings(f, 3).len(),
            account_exclude: count_repeated_strings(f, 4).len(),
            account_required: count_repeated_strings(f, 6).len(),
        })
        .collect();

    let blocks = extract_map_values(proto_buf, 4)
        .iter()
        .map(|f| BlocksFilter {
            account_include: count_repeated_strings(f, 1).len(),
            include_transactions: read_bool_field(f, 2).unwrap_or(false),
            include_accounts: read_bool_field(f, 3).unwrap_or(false),
            include_entries: read_bool_field(f, 4).unwrap_or(false),
        })
        .collect();

    let transactions_status = extract_map_values(proto_buf, 10)
        .iter()
        .map(|f| TxFilter {
            account_include: count_repeated_strings(f, 3).len(),
            account_exclude: count_repeated_strings(f, 4).len(),
            account_required: count_repeated_strings(f, 6).len(),
        })
        .collect();

    Record {
        ts: humantime::format_rfc3339_seconds(SystemTime::now()).to_string(),
        client_id,
        accounts,
        transactions,
        blocks,
        transactions_status,
        blocks_meta: extract_map_values(proto_buf, 5).len(),
        entry: extract_map_values(proto_buf, 8).len(),
        accounts_data_slice: extract_len_fields(proto_buf, 7).len(),
    }
}
