//! txwatch-poller runs the Horizon polling loop, enriches transactions, evaluates rules,
//! and sends webhook alerts through `txwatch-notifier`.

use std::{
    collections::HashMap,
    sync::atomic::{AtomicU64, Ordering},
    sync::{Arc, Mutex},
    time::Duration,
};
//! txwatch-rules evaluates `AlertRule` conditions against enriched Stellar transactions
//! and constructs structured `AlertPayload` webhook bodies.
//!
//! The crate is split into concern-based submodules:
//!
//! - [`scval`] — `ScVal` decoding, JSON-pointer matching and topic comparison
//! - [`payload`] — `AlertPayload` / `AlertBatch` construction and serialisation
//! - [`evaluate`] — rule evaluation against enriched transactions
//! - [`trackers`] — stateful cooldown and rate trackers
//! - [`template`] — webhook body templating
//!
//! All public items are re-exported from this crate root, so the public API is
//! unchanged.

mod evaluate;
mod payload;
mod scval;
mod template;
mod trackers;

pub use evaluate::*;
pub use payload::*;
pub use scval::*;
pub use template::*;
pub use trackers::*;

use anyhow::{anyhow, Context, Result};
use chrono::{DateTime, Utc};
use reqwest::Client;
use serde::Deserialize;
#[cfg(test)]
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tracing::{debug, error, info, warn};
use txwatch_config::{AppConfig, WatchedContract, WebhookDestination};
use txwatch_notifier::{send_to_destination, send_webhook_batch, MAX_BATCH_SIZE};
use txwatch_rules::{
    check_no_activity, evaluate, ContractEvent, CooldownTracker, EnrichedTransaction, EvalContext,
    HorizonTransaction, NoActivityState, RateTracker, WarningSuppressor,
};

pub mod db_snapshot;
pub use db_snapshot::{PostgresSnapshotRoutine, SnapshotMetadata};
pub mod event_stream;
pub use event_stream::{EventFilter, GetEventsParams, SorobanEvent};
pub mod persistence;
pub use persistence::{
    acquire_state_lock, load_state, save_state, spawn_state_writer, state_lock_path, state_path,
    write_state_blocking, StateDocument, StateHandle, StateLock, StateLockHeld, StateWriter,
};
mod poll_health;
use poll_health::{jitter_percent_from_env, jittered, poll_ticker, start_offset, PollHealth};

/// Helper to compute jittered backoff delay for an attempt number.
pub fn backoff_delay(attempt: u32) -> Duration {
    let mut health = PollHealth::default();
    for _ in 0..=attempt {
        health.record_failure();
    }
    health.backoff_delay(Duration::from_secs(10))
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::cmp::Ordering;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use txwatch_config::{AlertRule, FunctionMatchMode, RuleConfig, Severity, EVENT_TOPIC_WILDCARD};

// ── Constants ──────────────────────────────────────────────────────────────────

/// Maximum XLM supply in stroops: 50 billion XLM × 10^7 stroops/XLM
/// = 5 × 10^17 (500 quadrillion) stroops, well below u64::MAX (~1.8 × 10^19).
/// Parsed amounts and fees above this value cannot exist on the network, so
/// [`EnrichedTransaction::from_horizon`] discards them as malformed.
pub const MAX_XLM_SUPPLY_STROOPS: u64 = 500_000_000_000_000_000;

/// Known ScVal type names accepted as `type:` prefixes in `EventEmitted`
/// topic patterns (issue #568). Matches the table in `docs/alert-rules.md`'s
/// "Topic patterns" section.
pub const KNOWN_SCVAL_TYPES: &[&str] = &[
    "address",
    "symbol",
    "string",
    "bytes",
    "bool",
    "u32",
    "i32",
    "u64",
    "i64",
    "u128",
    "i128",
];

/// Returns `value` if it is a possible on-chain stroop amount, logging and
/// discarding anything above [`MAX_XLM_SUPPLY_STROOPS`].
fn sanitize_stroops(value: Option<u64>, field: &str, tx_hash: &str) -> Option<u64> {
    match value {
        Some(v) if v > MAX_XLM_SUPPLY_STROOPS => {
            tracing::warn!(
                tx = %tx_hash,
                field,
                value = v,
                max = MAX_XLM_SUPPLY_STROOPS,
                "parsed amount exceeds the total XLM supply — ignoring it"
            );
            None
        }
        other => other,
    }
}

// ── Optional Prometheus metrics ───────────────────────────────────────────────

#[cfg(feature = "metrics")]
pub mod metrics;

/// Starts the optional `/metrics`, `/healthz` and `/readyz` HTTP endpoint.
#[cfg(feature = "metrics")]
pub use metrics::serve_metrics;

// ── Horizon response shapes ───────────────────────────────────────────────────

/// Horizon operation record — we only need the fields relevant to Soroban.
#[derive(Default, Deserialize, Clone)]
struct HorizonOperation {
    #[serde(rename = "type")]
    op_type: String,
    #[serde(rename = "function")]
    host_function_type: Option<String>,
    #[serde(default)]
    parameters: Vec<HorizonParameter>,
    amount: Option<String>,
    from: Option<String>,
    to: Option<String>,
    funder: Option<String>,
    account: Option<String>,
    starting_balance: Option<String>,
    source_account: Option<String>,
    destination: Option<String>,
    trustor: Option<String>,
    claimant: Option<String>,
    seller: Option<String>,
    buyer: Option<String>,
    source_amount: Option<String>,
    asset_type: Option<String>,
    source_asset_type: Option<String>,
    asset_balance_changes: Option<Vec<AssetBalanceChange>>,
    address: Option<String>,
    contract_id: Option<String>,
// `DataMatcher` and the `ScVal` matching helpers live in the `scval` submodule
// and are re-exported from the crate root.
/// A single `data` matcher for an `EventEmitted` rule (issue #262).
///
/// `pointer` is an RFC 6901 JSON pointer into the event's decoded `data`
/// (e.g. `"/amount"` or `""` for the whole value). `op` selects the
/// comparison and `value` is the expected value as a string.
pub use txwatch_config::DataMatcher;

/// Deserialize a [`DataMatcher`], accepting both the canonical
/// `{"pointer": …, "op": …, "value": …}` form and the documented shorthand
/// `{"pointer": …, "eq"|"gte"|"lte": …}` form (issue #591).
///
/// The shorthand is normalized into the canonical `op`/`value` fields. The
/// `Exists` operator takes no value. Unknown keys, duplicate/conflicting
/// forms, and missing fields are rejected with a clear error.
fn deserialize_data_matcher<'de, D>(deserializer: D) -> Result<DataMatcher, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::Error as _;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RawDataMatcher {
        #[serde(default)]
        pointer: Option<String>,
        #[serde(default)]
        op: Option<String>,
        #[serde(default)]
        value: Option<String>,
        #[serde(default)]
        eq: Option<String>,
        #[serde(default)]
        gte: Option<String>,
        #[serde(default)]
        lte: Option<String>,
    }

    let raw = RawDataMatcher::deserialize(deserializer)?;

    let mut shorthand: Vec<(&str, String)> = Vec::new();
    if let Some(v) = raw.eq {
        shorthand.push(("eq", v));
    }
    if let Some(v) = raw.gte {
        shorthand.push(("gte", v));
    }
    if let Some(v) = raw.lte {
        shorthand.push(("lte", v));
    }

    if shorthand.len() > 1 {
        return Err(D::Error::custom(
            "data matcher: specify at most one of `eq`, `gte` or `lte`",
        ));
    }

    let (op, value) = match (raw.op, raw.value, shorthand.pop()) {
        // Canonical form.
        (Some(op), value, None) => (op, value),
        // Shorthand form: `eq`/`gte`/`lte` implies `op` and `value`.
        (None, None, Some((op, value))) => (op.to_owned(), Some(value)),
        // Conflicting or incomplete combinations.
        (Some(_), _, Some(_)) => {
            return Err(D::Error::custom(
                "data matcher: `op`/`value` cannot be combined with `eq`, `gte` or `lte`",
            ));
        }
        (None, Some(_), Some(_)) => {
            return Err(D::Error::custom(
                "data matcher: `value` cannot be combined with `eq`, `gte` or `lte`",
            ));
        }
        (None, Some(_), None) => {
            return Err(D::Error::custom(
                "data matcher: `value` requires `op`",
            ));
        }
        (None, None, None) => {
            return Err(D::Error::custom(
                "data matcher: missing `op` (or one of `eq`, `gte`, `lte`)",
            ));
        }
    };

    let pointer = raw.pointer.unwrap_or_default();

    if op == "exists" {
        if value.is_some() {
            return Err(D::Error::custom(
                "data matcher: `exists` operator does not take a value",
            ));
        }
        return Ok(DataMatcher {
            pointer,
            op,
            value: String::new(),
        });
    }

    let Some(value) = value else {
        return Err(D::Error::custom(format!(
            "data matcher: operator `{op}` requires a `value`"
        )));
    };

    Ok(DataMatcher {
        pointer,
        op,
        value,
    })
}

/// Internal helper trait adding a `matches` method to [`DataMatcher`].
///
/// This exists only to attach the method to the re-exported config type, so
/// it is deliberately private to this crate.
trait DataMatcherExt {
    /// Does `data` satisfy this matcher?
    fn matches(&self, data: &Value) -> bool;
}

#[derive(Debug, Deserialize, Clone)]
struct HorizonParameter {
    #[serde(rename = "type")]
    scv_type: String,
    value: String,
}

fn contract_function_name(parameters: &[HorizonParameter]) -> Option<String> {
    let sym = parameters.iter().find(|p| p.scv_type == "Sym")?;
    let raw = base64_decode(&sym.value)?;
    if raw.len() < 8 {
        return None;
    }
    if u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) != 15 {
        return None;
/// The scalar text of an ScVal map *key*, so `/amount` can match a map entry
/// whose key is `{"symbol": "amount"}` (issue #567). Also accepts the key as
/// a plain `{"string": …}` scalar or a bare JSON scalar.
fn scval_key_matches(key: &Value, segment: &str) -> bool {
    match scval_inner_text(key) {
        Some(text) => text == segment,
        None => key.to_string() == segment,
    }
}

/// Resolve one segment against an ScVal-shaped `{"map": [...]}` wrapper,
/// returning the `val` of the entry whose `key` matches `segment` (issue #567).
fn map_get_by_key<'v>(entries: &'v [Value], segment: &str) -> Option<&'v Value> {
    entries.iter().find_map(|entry| {
        let obj = entry.as_object()?;
        let key = obj.get("key")?;
        if scval_key_matches(key, segment) {
            obj.get("val")
        } else {
            None
        }
    })
}

/// Resolve an RFC 6901 JSON pointer against `value`. An empty pointer returns
/// the whole value. Returns `None` when any segment is missing.
///
/// Issue #567: additionally understands ScVal map entries and vec elements, so
/// `/amount` matches a map entry whose key is `{"symbol": "amount"}` (the
/// natural way to write a pointer into a SEP-41 event or a custom event whose
/// data is `{"map":[{"key":{"symbol":"amount"},"val":{"i128":"100"}}, …]}`).
/// Raw pointer navigation into the same shapes — `/map/0/val/i128`,
/// `/2` for a vec index, `/0/val` for a map entry by position — keeps working.
fn resolve_pointer<'v>(value: &'v Value, pointer: &str) -> Option<&'v Value> {
    if pointer.is_empty() {
        return Some(value);
    }
    let mut current = value;
    for raw in pointer.trim_start_matches('/').split('/') {
        // Unescape RFC 6901: `~1` → `/`, `~0` → `~`.
        let segment = raw.replace("~1", "/").replace("~0", "~");
        current = step(current, &segment)?;
    }
    let len = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
    let end = 8usize.checked_add(len)?;
    let bytes = raw.get(8..end)?;
    std::str::from_utf8(bytes).ok().map(str::to_owned)
}

#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing {
    pub fn parse_stroops(amount: &str) -> Option<u64> {
        super::parse_stroops(amount).ok()
    }
    pub fn base64_decode(input: &str) -> Option<Vec<u8>> {
        super::base64_decode(input)
    }
    pub fn contract_function_name(value: &str) -> Option<String> {
        super::contract_function_name(&[super::HorizonParameter {
            scv_type: "Sym".to_owned(),
            value: value.to_owned(),
        }])
/// One step of [`resolve_pointer`], with ScVal map/vec support (issue #567).
///
/// Precedence for a segment when `current` is an object:
///
/// 1. If the object is an ScVal `{"map": [...]}` wrapper, look the segment up
///    as a map key. A hit returns the entry's `val` (so `/amount` reaches the
///    value directly, not the `{"key":…,"val":…}` pair).
/// 2. If the object is an ScVal `{"vec": [...]}` wrapper, treat the segment
///    as an index into the vec.
/// 3. Otherwise treat the segment as an object key (raw pointer navigation —
///    `/map/0/val/i128`, `/0/val`, and plain JSON objects).
///
/// For arrays, the segment is an index.
fn step<'v>(current: &'v Value, segment: &str) -> Option<&'v Value> {
    match current {
        Value::Object(map) => {
            // ScVal map wrapper: try key lookup first.
            if map.len() == 1 {
                if let Some(entries) = map.get("map").and_then(Value::as_array) {
                    if let Some(val) = map_get_by_key(entries, segment) {
                        return Some(val);
                    }
                }
                // ScVal vec wrapper: treat as an index.
                if let Some(elements) = map.get("vec").and_then(Value::as_array) {
                    if let Ok(index) = segment.parse::<usize>() {
                        return elements.get(index);
                    }
                }
            }
            // Raw object key navigation (also covers `/map/0/val/i128`,
            // `/0/val` and any plain JSON).
            map.get(segment)
        }
        Value::Array(arr) => arr.get(segment.parse::<usize>().ok()?),
        _ => None,
    }
}

/// Extract the inner scalar text of an `ScVal` JSON value, if it is one.
fn scval_inner_text(value: &Value) -> Option<String> {
    let scalar = |v: &Value| match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    };
    match value {
        Value::Object(map) if map.len() == 1 => map.values().next().and_then(scalar),
        other => scalar(other),
    }
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    fn value(b: u8) -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a') as u32 + 26),
            b'0'..=b'9' => Some((b - b'0') as u32 + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for b in input.bytes() {
        if b == b'=' || b == b'\n' || b == b'\r' {
            continue;
        }
        acc = (acc << 6) | value(b)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

#[derive(Deserialize, Clone)]
struct AssetBalanceChange {
    #[serde(rename = "type")]
    change_type: String,
    amount: Option<String>,
    asset_type: Option<String>,
    from: Option<String>,
    to: Option<String>,
}

#[derive(Deserialize)]
struct HorizonTransactionWithOps {
    #[serde(flatten)]
    tx: HorizonTransaction,
    #[serde(default)]
    operations: Vec<HorizonOperation>,
}

#[derive(Deserialize)]
struct HorizonPage {
    _embedded: Embedded,
}

#[derive(Deserialize)]
struct Embedded {
    records: Vec<HorizonTransactionWithOps>,
}

#[derive(Deserialize)]
struct OperationsPage {
    _embedded: OpsEmbedded,
    #[serde(default)]
    _links: Option<PageLinks>,
// ── Issue #568: topic pattern type-prefix validation ─────────────────────────

/// Edit distance between `a` and `b` for short strings, used to suggest the
/// closest known ScVal type name when a typo'd prefix is rejected (issue #568).
fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut curr = vec![0usize; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        curr[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b.len()]
}

/// The known ScVal type name closest to `typo`, if one is close enough to be
/// a plausible suggestion (within edit distance 2).
fn closest_type_name(typo: &str) -> Option<&'static str> {
    KNOWN_SCVAL_TYPES
        .iter()
        .map(|t| (*t, levenshtein(typo, t)))
        .filter(|(_, d)| *d <= 2)
        .min_by_key(|(_, d)| *d)
        .map(|(t, _)| t)
}

/// Validate a `EventEmitted` topic pattern's `type:` prefix (issue #568).
///
/// Returns `Ok(())` for a bare pattern (no `:`), for the `string:` escape, or
/// for a prefix in [`KNOWN_SCVAL_TYPES`]. Returns `Err(message)` with a
/// "did you mean …?" suggestion for an unknown prefix. `txwatch validate` calls
/// this at config-load time so a typo fails fast instead of silently never
/// firing.
pub fn check_topic_pattern(pattern: &str) -> std::result::Result<(), String> {
    let Some((ty, _rest)) = pattern.split_once(':') else {
        return Ok(());
    };
    if KNOWN_SCVAL_TYPES.contains(&ty) {
        return Ok(());
    }
    Err(match closest_type_name(ty) {
        Some(suggestion) => format!(
            "topic pattern {:?} uses unknown ScVal type {:?}; did you mean {:?}? \
             Escape a literal ':' in the topic text with the `string:` prefix \
             (e.g. `string:vault:deposit`)",
            pattern, ty, suggestion
        ),
        None => format!(
            "topic pattern {:?} uses unknown ScVal type {:?}; known types: {}. \
             Escape a literal ':' in the topic text with the `string:` prefix \
             (e.g. `string:vault:deposit`)",
            pattern,
            ty,
            KNOWN_SCVAL_TYPES.join(", ")
        ),
    })
}

/// The `string:` escape for topic patterns (issue #568): a pattern of the
/// form `string:<text>` matches a scalar topic whose text is `<text>` even
/// if `<text>` itself contains `:`. Returns `Some(rest)` when `pattern`
/// starts with the `string:` prefix, `None` otherwise.
fn string_escape_rest(pattern: &str) -> Option<&str> {
    pattern.strip_prefix("string:")
}

// Compare one `ScVal` topic against a config pattern (issue #263, #568).
//
// A pattern may be typed with a `type:` prefix (`address:`, `u32:`, `i128:`,
// `symbol:`, `string:`, `bytes:`, `bool:`, …) to constrain the ScVal variant,
// or bare to match any scalar's inner text. Non-scalar topics match their
// compact JSON rendering.
//
// Issue #568: `string:` is also the escape for a bare pattern that contains a
// colon — `string:vault:deposit` matches a topic whose scalar text is
// `vault:deposit`, while `vault:deposit` is rejected by
// [`check_topic_pattern`] as an unknown type prefix `vault`.
fn topic_value_matches(value: &Value, pattern: &str) -> bool {
    // Typed pattern: `type:rest`. Only a leading `type:` prefix constrains
    // the ScVal variant; everything after the first `:` is the literal text.
    // `string:vault:deposit` therefore matches a `string`/`symbol` ScVal whose
    // text is `vault:deposit` — the escape for a bare pattern containing `:`.
    if let Some((ty, rest)) = pattern.split_once(':') {
        if let Value::Object(map) = value {
            if map.len() == 1 {
                if let Some((k, v)) = map.iter().next() {
                    if k == ty {
                        return scval_inner_text(v).is_some_and(|text| text == rest);
                    }
                }
                return false;
            }
        }
        // Typed pattern against a bare scalar: compare inner text.
        return scval_inner_text(value).is_some_and(|text| text == rest);
    }
    match scval_inner_text(value) {
        Some(text) => text == pattern,
        // A non-scalar topic matches its own compact JSON rendering.
        None => cmp_rendered(value, pattern),
    }
}

#[derive(Deserialize)]
struct PageLinks {
    next: Option<PageLink>,
}
// `AlertBatch` lives in the `payload` submodule and is re-exported from the
// crate root.

#[derive(Deserialize)]
struct PageLink {
    href: String,
}

#[derive(Deserialize)]
struct OpsEmbedded {
    records: Vec<HorizonOperation>,
}

// ── Soroban RPC response shapes ───────────────────────────────────────────────

#[derive(Deserialize)]
struct RpcResponse<T> {
    result: Option<T>,
    error: Option<RpcError>,
/// A single decoded invocation argument.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedArg {
    /// Zero-based position in the invocation's argument list.
    pub index: usize,
    /// Decoded textual value.
    pub value: String,
}

/// A Soroban contract function invocation with its decoded arguments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionInvocation {
    pub function_name: String,
    /// Decoded arguments in order.
    pub args: Vec<DecodedArg>,
}

#[derive(Deserialize)]
struct RpcError {
    code: i64,
    message: String,
}

#[derive(Deserialize)]
struct GetEventsResult {
    #[serde(default)]
    events: Vec<RpcEvent>,
    cursor: Option<String>,
}

#[derive(Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
struct RpcEvent {
    ledger: u32,
    contract_id: String,
    tx_hash: String,
    #[serde(default)]
    topic_json: Vec<serde_json::Value>,
    #[serde(default)]
    value_json: serde_json::Value,
// ── Enriched transaction ──────────────────────────────────────────────────────

/// A transaction enriched with Soroban-specific fields extracted from the
/// Horizon `operations` sub-resource JSON (returned inline via `join=operations`
/// or fetched separately). We keep this as a plain struct so rule evaluation
/// stays pure and testable without network calls.
#[derive(Debug, Clone)]
pub struct EnrichedTransaction {
    /// Transaction hash.
    pub hash: String,
    /// Ledger close time of the transaction.
    pub timestamp: DateTime<Utc>,
    /// Whether the transaction succeeded.
    pub successful: bool,
    /// Horizon paging token for this record.
    pub paging_token: String,
    /// All Soroban contract functions invoked in this transaction (may be multiple).
    pub function_names: Vec<String>,
    /// Decoded invocations (function name + arguments) for this transaction.
    /// Populated from the operation `parameters` array (issue #266).
    pub invocations: Vec<FunctionInvocation>,
    /// Transfer amount in stroops (1 XLM = 10_000_000 stroops), if detected.
    /// Uses u64 because the total XLM supply is ~50 billion XLM = 5 × 10^17
    /// (500 quadrillion) stroops ([`MAX_XLM_SUPPLY_STROOPS`]), well within
    /// u64::MAX (~1.8 × 10^19).
    pub amount_stroops: Option<u64>,
    /// Fee charged for this transaction in stroops.
    pub fee_charged_stroops: Option<u64>,
    /// The Stellar account that submitted the transaction (G-address).
    pub source_account: Option<String>,
    /// For fee-bump transactions, the inner source account.
    pub fee_account: Option<String>,
    // ── Issue #56: additional metadata fields ─────────────────────────────────
    /// Ledger sequence number in which this transaction was included.
    pub ledger: Option<u32>,
    /// Memo content (absent for `MemoNone`).
    pub memo: Option<String>,
    /// Memo type: `"none"`, `"text"`, `"id"`, `"hash"`, `"return"`.
    pub memo_type: Option<String>,
    /// Total number of operations in the transaction.
    pub operation_count: Option<u32>,
    /// The contract this transaction is being evaluated for. Used by
    /// `LargeTransfer` (issue #264) and `ContractUpgraded` (issue #265).
    pub watched_contract_id: String,
    /// Contract events emitted by this transaction. Only populated when the
    /// contract has an `EventEmitted` rule (fetched from Soroban RPC).
    pub events: Vec<ContractEvent>,
    /// Per-contract native balance changes observed in this transaction
    /// (issue #264). Used by `LargeTransfer` so unrelated transfers in the
    /// same transaction do not count toward the watched contract.
    pub contract_transfers: Vec<ContractTransfer>,
    /// Executable (WASM) change for the watched contract, if any (issue #265).
    pub wasm_upgrade: Option<WasmUpgrade>,
    /// `true` when the operations fetch failed, so `function_names` and
    /// `amount_stroops` may be incomplete. Alerts that still fire carry this
    /// flag so receivers know the evaluation was degraded.
    pub enrichment_incomplete: bool,
}

const RPC_EVENTS_PAGE_LIMIT: usize = 1000;
const HORIZON_PAGE_LIMIT: usize = 200;

// ── Summary counters ──────────────────────────────────────────────────────────

#[derive(Default)]
struct Counters {
    contracts: AtomicU64,
    transactions: AtomicU64,
    alerts: AtomicU64,
    skipped: AtomicU64,
    interval_transactions: AtomicU64,
    interval_alerts: AtomicU64,
    interval_skipped: AtomicU64,
    interval_suppressed: AtomicU64,
}

impl Counters {
    fn record_poll(&self, txs: u64, alerts: u64, skipped: u64, suppressed: u64) {
        self.transactions.fetch_add(txs, Ordering::Relaxed);
        self.alerts.fetch_add(alerts, Ordering::Relaxed);
        self.skipped.fetch_add(skipped, Ordering::Relaxed);
        self.interval_transactions.fetch_add(txs, Ordering::Relaxed);
        self.interval_alerts.fetch_add(alerts, Ordering::Relaxed);
        self.interval_skipped.fetch_add(skipped, Ordering::Relaxed);
        self.interval_suppressed
            .fetch_add(suppressed, Ordering::Relaxed);
    }
}

// ── Public entry points ───────────────────────────────────────────────────────

/// Backwards-compatible wrapper: default (non-dry) run.
pub async fn run(cfg: AppConfig) -> Result<()> {
    run_with(cfg, false).await
}

/// Run the polling loop forever.
pub async fn run_with(cfg: AppConfig, dry_run: bool) -> Result<()> {
    let (_tx, rx) = watch::channel(false);
    run_with_shutdown(cfg, dry_run, rx).await
}
        Ok(Self {
            amount_stroops: sanitize_stroops(amount_stroops, "amount_stroops", &tx.hash),
            fee_charged_stroops: sanitize_stroops(
                fee_charged_stroops,
                "fee_charged_stroops",
                &tx.hash,
            ),
            hash: tx.hash,
            timestamp,
            successful: tx.successful,
            paging_token: tx.paging_token,
            function_names,
            invocations: Vec::new(),
            // The sanitized values set above are authoritative; the raw ones
            // are deliberately not repeated here.
            source_account: tx.source_account,
            fee_account: tx.fee_account,
            ledger: tx.ledger,
            memo: tx.memo,
            memo_type: tx.memo_type,
            operation_count: tx.operation_count,
            watched_contract_id: String::new(),
            events: Vec::new(),
            contract_transfers: Vec::new(),
            wasm_upgrade: None,
            enrichment_incomplete: false,
        })
    }

/// Run the polling loop until `shutdown` reports `true`.
pub async fn run_with_shutdown(
    cfg: AppConfig,
    dry_run: bool,
    shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let (_reload_tx, reload_rx) = mpsc::channel(1);
    run_with_reload(cfg, dry_run, shutdown, reload_rx).await
}

/// Like [`run_with_shutdown`], but also applies every validated config received
/// on `reload`.
pub async fn run_with_reload(
    mut cfg: AppConfig,
    dry_run: bool,
    mut shutdown: watch::Receiver<bool>,
    mut reload: mpsc::Receiver<AppConfig>,
) -> Result<()> {
    let client = build_poll_client(&cfg)?;
    let _state_lock = acquire_state_lock(cfg.state_path())?;
    let loaded = load_start_state(&cfg);
    let cursors = Arc::new(Mutex::new(loaded.cursors.clone()));
    let cooldown_state = Arc::new(Mutex::new(loaded.cooldowns.clone()));
    let no_activity_state = Arc::new(Mutex::new(loaded.no_activity.clone()));
    let mut state_writer = spawn_state_writer(
        state_path(&cfg),
        StateDocument::from_parts(
            lock(&cursors).clone(),
            loaded.cooldowns.clone(),
            loaded.no_activity.clone(),
        ),
    );
    let mut state_handle = state_writer.handle();
    let runtime_states: Arc<Mutex<HashMap<String, ContractRuntimeState>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut state_file = state_path(&cfg).map(PathBuf::from);

    #[cfg(feature = "metrics")]
    {
        metrics::set_readiness_policy(cfg.readiness_policy);
    }
    let summary_every = Duration::from_secs(60);
    let counters = Arc::new(Counters::default());
    let n_contracts = cfg.contracts.len();
    counters
        .contracts
        .store(n_contracts as u64, Ordering::Relaxed);

    let contracts_list = cfg
        .contracts
        .iter()
        .map(|c| c.label.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let mut networks: Vec<&str> = cfg.contracts.iter().map(|c| c.network.as_str()).collect();
    networks.sort();
    networks.dedup();
    let networks_str = networks.join(", ");

    let mut horizon_urls: Vec<(&str, &str)> = cfg
        .contracts
        .iter()
        .map(|c| (c.network.as_str(), c.network.horizon_base_url()))
        .collect();
    horizon_urls.sort();
    horizon_urls.dedup();
    let horizon_urls_str = horizon_urls
        .iter()
        .map(|(net, url)| format!("{}={}", net, url))
        .collect::<Vec<_>>()
        .join(", ");

    info!(
        version        = env!("CARGO_PKG_VERSION"),
        contracts      = n_contracts,
        contracts_list = %contracts_list,
        networks       = %networks_str,
        horizon_urls   = %horizon_urls_str,
        interval_secs  = cfg.poll_interval_seconds,
        "TxWatch polling engine started"
    );

    for load in horizon_poll_load(&cfg) {
        if load.requests_per_second > HORIZON_RATE_WARN_RPS {
            warn!(
                horizon_host = %load.host,
                estimated_requests_per_second = format!("{:.2}", load.requests_per_second),
                fast_contracts = %load.fast_contracts.join(", "),
                "estimated polling rate may exceed Horizon rate limits; \
                 raise the poll interval of the listed contracts"
            );
        }
    }

    let counters_for_summary = Arc::clone(&counters);
    let _summary_guard = tokio::spawn(async move {
        loop {
            let c = Arc::clone(&counters_for_summary);
            let handle = tokio::spawn(async move {
                loop {
                    tokio::time::sleep(summary_every).await;
                    let interval_txs = c.interval_transactions.swap(0, Ordering::Relaxed);
                    let interval_alerts = c.interval_alerts.swap(0, Ordering::Relaxed);
                    let interval_skipped = c.interval_skipped.swap(0, Ordering::Relaxed);
                    let interval_suppressed = c.interval_suppressed.swap(0, Ordering::Relaxed);
                    info!(
                        contracts = c.contracts.load(Ordering::Relaxed),
                        transactions_total = c.transactions.load(Ordering::Relaxed),
                        alerts_total = c.alerts.load(Ordering::Relaxed),
                        skipped_total = c.skipped.load(Ordering::Relaxed),
                        transactions_interval = interval_txs,
                        alerts_interval = interval_alerts,
                        skipped_interval = interval_skipped,
                        suppressed_interval = interval_suppressed,
                        "60-second summary"
                    );
                }
            });
            if let Err(e) = handle.await {
                error!(error = ?e, "summary logger panicked — restarting");
            }
        }
    });

    loop {
        let (stop_tx, stop_rx) = watch::channel(false);
        let mut tasks = JoinSet::new();
        let max_pages = cfg.effective_max_pages_per_cycle();
        for contract in &cfg.contracts {
            if !contract.enabled {
                info!(contract = %contract.label, "contract is disabled — skipping");
                continue;
            }
            let interval =
                Duration::from_secs(contract.effective_poll_interval(cfg.poll_interval_seconds));
            #[cfg(feature = "metrics")]
            metrics::register_contract(
                &contract.label,
                contract.network.as_str(),
                interval.as_secs(),
            );
            let state = select_runtime_state(
                &mut lock(&runtime_states),
                &lock(&cooldown_state),
                &lock(&no_activity_state),
                contract,
            );
            tasks.spawn(poll_contract_forever(
                client.clone(),
                contract.clone(),
                interval,
                max_pages,
                dry_run,
                Arc::clone(&counters),
                stop_rx.clone(),
                CursorPersistence {
                    cursors: Arc::clone(&cursors),
                    path: state_file.clone(),
                    writer: state_handle.clone(),
                    cooldowns: Arc::clone(&cooldown_state),
                    no_activity: Arc::clone(&no_activity_state),
                },
                state,
            ));
        }

        let new_cfg = tokio::select! {
            () = wait_for_shutdown(&mut shutdown) => None,
            Some(new_cfg) = reload.recv() => Some(new_cfg),
        };
    /// Total stroops moved **into** `contract_id` across all transfers in this
    /// transaction (issue #565). `None` when no inflow exists.
    pub fn contract_inflow_stroops(&self, contract_id: &str) -> Option<u64> {
        let mut total: u64 = 0;
        let mut matched = false;
        for t in &self.contract_transfers {
            if t.to == contract_id {
                matched = true;
                total = total.saturating_add(t.amount_stroops);
            }
        }
        matched.then_some(total)
    }

    /// Total stroops moved **out of** `contract_id` across all transfers in
    /// this transaction (issue #565). `None` when no outflow exists.
    pub fn contract_outflow_stroops(&self, contract_id: &str) -> Option<u64> {
        let mut total: u64 = 0;
        let mut matched = false;
        for t in &self.contract_transfers {
            if t.from == contract_id {
                matched = true;
                total = total.saturating_add(t.amount_stroops);
            }
        }
        matched.then_some(total)
    }

    /// Mark this transaction as evaluated with incomplete enrichment (the
    /// operations fetch failed after retries).
    pub fn with_enrichment_incomplete(mut self, incomplete: bool) -> Self {
        self.enrichment_incomplete = incomplete;
        self
    }

        let _ = stop_tx.send(true);
        while let Some(result) = tasks.join_next().await {
            match result {
                Ok((key, cursor, state)) => {
                    lock(&cursors).insert(key.clone(), cursor);
                    lock(&runtime_states).insert(key, state);
                }
                Err(e) => error!(error = ?e, "contract polling task panicked"),
            }
        }
        state_handle.replace(full_state_document(
            &lock(&cursors),
            &lock(&runtime_states),
            &cooldown_state,
            &no_activity_state,
        ));
        state_handle.flush().await;

        let Some(new_cfg) = new_cfg else { break };
        let start = load_start_state(&new_cfg).cursors;
        let mut merged: HashMap<String, String> = lock(&cursors).clone();
        for (key, cursor) in start {
            merged.entry(key).or_insert(cursor);
        }
        for c in &new_cfg.contracts {
            merged
                .entry(c.cursor_key())
                .or_insert_with(|| "now".to_string());
        }
        *lock(&cursors) = merged;

        let new_state_file = state_path(&new_cfg).map(PathBuf::from);
        if new_state_file != state_file {
            let doc = full_state_document(
                &lock(&cursors),
                &lock(&runtime_states),
                &cooldown_state,
                &no_activity_state,
            );
            state_writer.shutdown().await;
            state_writer = spawn_state_writer(state_path(&new_cfg), doc.clone());
            state_handle = state_writer.handle();
            match (&state_file, &new_state_file) {
                (Some(old), Some(new)) => {
                    warn!(
                        old_path = %old.display(),
                        new_path = %new.display(),
                        "cursor_file changed on reload — migrating saved state"
                    );
                    state_handle.replace(doc);
                    state_handle.flush().await;
                }
                (Some(old), None) => warn!(
                    old_path = %old.display(),
                    "cursor_file removed on reload — cursors will no longer be persisted"
                ),
                (None, Some(new)) => info!(
                    new_path = %new.display(),
                    "cursor_file added on reload — cursors will now be persisted"
                ),
                (None, None) => {}
            }
            state_file = new_state_file;
        }

        counters
            .contracts
            .store(new_cfg.contracts.len() as u64, Ordering::Relaxed);
        #[cfg(feature = "metrics")]
        {
            metrics::set_readiness_policy(new_cfg.readiness_policy);
            for old in cfg.contracts.iter().filter(|c| c.enabled) {
                let network = old.network.as_str();
                let still_polled = new_cfg
                    .contracts
                    .iter()
                    .any(|c| c.enabled && c.label == old.label && c.network.as_str() == network);
                if !still_polled {
                    metrics::remove_contract(&old.label, network);
                }
            }
        }
        info!(
            contracts = new_cfg.contracts.len(),
            interval_secs = new_cfg.poll_interval_seconds,
            "configuration reloaded"
        );
        cfg = new_cfg;
    }

    state_writer.shutdown().await;

    info!("TxWatch polling engine stopped cleanly");
    Ok(())
}

async fn wait_for_shutdown(shutdown: &mut watch::Receiver<bool>) {
    while !*shutdown.borrow_and_update() {
        if shutdown.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

fn log_poll_failure(contract: &WatchedContract, consecutive_failures: u32, error: &anyhow::Error) {
    error!(
        contract = %contract.label,
        network = %contract.network.as_str(),
        contract_id = %contract.contract_id,
        consecutive_failures,
        error = %error,
        "contract polling task failed"
    );
}

#[derive(Clone)]
struct ContractRuntimeState {
    rules: Vec<txwatch_config::RuleConfig>,
    state: ContractPollState,
    cooldowns: CooldownTracker,
    health: PollHealth,
}

impl ContractRuntimeState {
    fn new(contract: &WatchedContract) -> Self {
// ── AlertPayload ──────────────────────────────────────────────────────────────

/// The JSON body POSTed to the webhook URL when a rule fires.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, JsonSchema)]
pub struct AlertPayload {
    /// Schema version for this payload shape (issue #58).
    /// Receivers should use this to detect breaking changes.
    /// Additive changes (new optional fields) keep the same version;
    /// breaking changes (field removals or renames) bump it.
    pub schema_version: u32,
    /// Stable, deterministic alert identifier derived from
    /// (network cursor ID, contract_id, tx hash, rule_type, rule_triggered,
    /// rule index) via SHA-256 (issues #57, #252). Receivers should
    /// deduplicate on this value.
    /// Used as the PagerDuty `dedup_key`.
    #[serde(default)]
    pub alert_id: String,
    /// Human-readable label of the watched contract.
    pub label: String,
    /// Contract ID the alert is about.
    pub contract_id: String,
    /// Network the contract lives on (`"mainnet"`, `"testnet"`, …).
    pub network: String,
    /// Stable machine-readable rule variant (e.g. `"LargeTransfer"`).
    pub rule_type: String,
    /// Human-readable description of the rule that fired.
    pub rule_triggered: String,
    /// Transaction hash (empty string `""` for synthetic alerts such as `NoActivity`).
    pub transaction_hash: String,
    /// First invoked function name (backward-compat singular field).
    pub function_name: Option<String>,
    /// All invoked function names in this transaction.
    pub function_names: Vec<String>,
    /// Decoded function invocations (name + arguments) for this transaction.
    /// Empty when the operation parameters were not available (issue #266).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub function_args: Vec<FunctionInvocation>,
    /// Amount in whole XLM (truncated, stroops / 10_000_000), present for
    /// LargeTransfer. Kept for backward compatibility — use `amount_xlm_decimal`
    /// for precise accounting (e.g. 9,999.99 XLM appears here as `9999`).
    #[serde(rename = "amount_xlm")]
    pub amount_xlm: Option<u64>,
    /// Transfer amount in stroops (1 XLM = 10_000_000 stroops).
    pub amount_stroops: Option<u64>,
    /// Transfer amount as a decimal string with 7 fractional digits
    /// (e.g. `"9999.9900000"`), or `null` when no amount is present.
    pub amount_xlm_decimal: Option<String>,
    /// Total stroops moved **into** the watched contract in this transaction,
    /// across every `LargeTransfer` match in the rule tree (issue #565).
    /// `None` when no `LargeTransfer` matched or no inflow exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount_in_stroops: Option<u64>,
    /// Total stroops moved **out of** the watched contract in this transaction,
    /// across every `LargeTransfer` match in the rule tree (issue #565).
    /// `None` when no `LargeTransfer` matched or no outflow exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount_out_stroops: Option<u64>,
    /// Fee charged in stroops.
    pub fee_charged_stroops: Option<u64>,
    /// The account that signed the inner transaction (G-address).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_account: Option<String>,
    /// The account that paid the transaction's fee (G-address). Only
    /// included when it differs from `source_account` — i.e. for
    /// fee-bump transactions, where this is the fee-bump source account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee_account: Option<String>,
    /// Optional severity level from the rule definition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
    /// Unix timestamp (seconds).
    pub timestamp: i64,
    /// ISO 8601 timestamp string.
    pub timestamp_iso: String,
    /// Horizon link to the transaction (or account for synthetic alerts).
    pub horizon_link: String,
    /// Stellar Expert explorer link for the transaction.
    pub explorer_link: String,
    /// Effective webhook URL for this alert (may be rule-level override).
    #[serde(skip)]
    pub effective_webhook_url: Option<String>,
    /// Effective webhook secret for this alert (may be rule-level override).
    #[serde(skip)]
    pub effective_webhook_secret: Option<String>,
    // ── Issue #56: additional metadata fields ─────────────────────────────────
    /// Ledger sequence number in which this transaction was included.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ledger: Option<u32>,
    /// Memo content (absent for `MemoNone`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memo: Option<String>,
    /// Memo type: `"none"`, `"text"`, `"id"`, `"hash"`, `"return"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memo_type: Option<String>,
    /// Total number of operations in the transaction.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation_count: Option<u32>,
    /// `true` for a recovery alert (e.g. activity resumed after `NoActivity`).
    /// `false` (the default) for an incident alert.
    #[serde(default)]
    pub resolved: bool,
    /// Contract events that matched an `EventEmitted` rule (topics and data);
    /// empty for every other rule type.
    #[serde(default)]
    pub matched_events: Vec<ContractEvent>,
    /// Number of matches of this rule that were suppressed by its
    /// `cooldown_seconds` since the previous alert was sent. 0 when the rule
    /// has no cooldown or nothing was suppressed.
    #[serde(default)]
    pub suppressed_count: u64,
    /// Observed match count for a `Rate` rule breach (issue #267). `None` for
    /// every other rule type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_count: Option<u64>,
    /// `true` only for synthetic payloads sent by `txwatch test-webhook`;
    /// omitted from the JSON otherwise.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub test: bool,
    /// Previous WASM hash for a `ContractUpgraded` alert (issue #265).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_wasm_hash: Option<String>,
    /// New WASM hash for a `ContractUpgraded` alert (issue #265).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_wasm_hash: Option<String>,
    /// `true` when the transaction's operations could not be fetched, so
    /// `function_names` / `amount_stroops` may be incomplete and rules such as
    /// `FunctionCalled`, `AdminFunctionCalled` and `LargeTransfer` may have
    /// missed this transaction. Omitted from the JSON when `false`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enrichment_incomplete: bool,
}

/// Issue #374: a baseline payload (current schema version, every other field
/// empty) so tests and synthetic payloads can use `..Default::default()` and
/// keep compiling when new fields are added.
impl Default for AlertPayload {
    fn default() -> Self {
        Self {
            schema_version: 1,
            alert_id: String::new(),
            label: String::new(),
            contract_id: String::new(),
            network: String::new(),
            rule_type: String::new(),
            rule_triggered: String::new(),
            transaction_hash: String::new(),
            function_name: None,
            function_names: Vec::new(),
            function_args: Vec::new(),
            amount_xlm: None,
            amount_stroops: None,
            amount_xlm_decimal: None,
            amount_in_stroops: None,
            amount_out_stroops: None,
            fee_charged_stroops: None,
            source_account: None,
            fee_account: None,
            severity: None,
            timestamp: 0,
            timestamp_iso: String::new(),
            horizon_link: String::new(),
            explorer_link: String::new(),
            effective_webhook_url: None,
            effective_webhook_secret: None,
            ledger: None,
            memo: None,
            memo_type: None,
            operation_count: None,
            resolved: false,
            matched_events: Vec::new(),
            suppressed_count: 0,
            observed_count: None,
            test: false,
            old_wasm_hash: None,
            new_wasm_hash: None,
            enrichment_incomplete: false,
        }
    }
}

/// Deterministic alert ID: the first 32 hex characters (128 bits) of
/// SHA-256 over the network cursor ID, `contract_id`, `transaction_hash`,
/// `rule_type`, `rule_triggered` and the rule's index within its contract's
/// rule list.
pub fn alert_id(
    network: &str,
    contract_id: &str,
    transaction_hash: &str,
    rule_type: &str,
    rule_triggered: &str,
    rule_index: usize,
) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    for part in [
        network,
        contract_id,
        transaction_hash,
        rule_type,
        rule_triggered,
    ] {
        hasher.update(part.as_bytes());
        // Separator so ("ab", "c") and ("a", "bc") differ.
        hasher.update([0u8]);
    }
    hasher.update(rule_index.to_le_bytes());
    let mut id = hex::encode(hasher.finalize());
    id.truncate(32);
    id
}

// ── Rule evaluation ───────────────────────────────────────────────────────────

/// Context passed to [`evaluate`] to identify the contract being evaluated
/// and provide the link base URLs needed to build webhook payloads.
#[derive(Debug, Clone)]
pub struct EvalContext<'a> {
    /// Human-readable label of the watched contract.
    pub label: &'a str,
    /// Contract ID being evaluated.
    pub contract_id: &'a str,
    /// Network the contract lives on (`"mainnet"`, `"testnet"`, …).
    pub network: &'a str,
    /// Network cursor ID ([`txwatch_config::Network::cursor_id`]): the stable
    /// per-network identity used in `alert_id` (#252).
    pub network_id: String,
    /// Horizon base URL used to build transaction links.
    pub horizon_base: &'a str,
    /// Explorer base URL for the network; `None` for custom networks that
    /// have no configured explorer (links will fall back to `horizon_link`).
    pub explorer_base: Option<&'a str>,
}

impl<'a> EvalContext<'a> {
    /// Convenience constructor: derive all fields from a [`WatchedContract`].
    pub fn from_contract(contract: &'a txwatch_config::WatchedContract) -> Self {
        let horizon_base = contract
            .horizon_base_url_override
            .as_deref()
            .unwrap_or_else(|| contract.network.horizon_base_url());
        Self {
            rules: contract.rules.clone(),
            state: ContractPollState::default(),
            cooldowns: CooldownTracker::new(),
            health: PollHealth::default(),
        }
    }

    fn restored(
        contract: &WatchedContract,
        cooldowns: Option<CooldownTracker>,
        no_activity: Option<&HashMap<String, NoActivityState>>,
    ) -> Self {
        let mut runtime = Self::new(contract);
        if let Some(cooldowns) = cooldowns {
            runtime.cooldowns = cooldowns;
        }
        if let Some(no_activity) = no_activity {
            runtime.state.no_activity_states = no_activity_by_index(&contract.rules, no_activity);
        }
        runtime
    }
}

fn select_runtime_state(
    runtime_states: &mut HashMap<String, ContractRuntimeState>,
    persisted_cooldowns: &HashMap<String, CooldownTracker>,
    persisted_no_activity: &HashMap<String, HashMap<String, NoActivityState>>,
    contract: &WatchedContract,
) -> ContractRuntimeState {
    let key = contract.cursor_key();
    let selected = match runtime_states.get(&key) {
        Some(existing) if existing.rules == contract.rules => return existing.clone(),
        Some(_) => {
            info!(
                contract = %contract.label,
                "rules changed on reload — resetting cooldowns and poll state"
            );
            ContractRuntimeState::new(contract)
        }
        None => ContractRuntimeState::restored(
            contract,
            persisted_cooldowns.get(&key).cloned(),
            persisted_no_activity.get(&key),
        ),
    };
    runtime_states.insert(key, selected.clone());
    selected
}

fn no_activity_by_rule(
    rules: &[txwatch_config::RuleConfig],
    states: &[NoActivityState],
) -> HashMap<String, NoActivityState> {
    rules
        .iter()
        .zip(states)
        .map(|(rule, state)| (txwatch_rules::rule_identity(rule), state.clone()))
    // #564: derive `amount_stroops` (and therefore `amount_xlm` and
    // `amount_xlm_decimal`) from the same value for every rule:
    //
    // - `LargeTransfer` uses the per-direction, per-contract amount it fired
    //   on (`tx.contract_amount_stroops(...)`) — using the transaction total
    //   here would let one payload report 1,000 XLM in one field and 1,900 in
    //   another when a transaction moves funds both in and out.
    // - Every other rule keeps the transaction total (`tx.amount_stroops`),
    //   which is what `AnyTransaction` / `TransactionFailed` payloads have
    //   always carried.
    let amount_fields = |rule: &AlertRule| -> (Option<u64>, Option<u64>, Option<String>) {
        let stroops = match rule {
            AlertRule::LargeTransfer { direction, .. } => {
                tx.contract_amount_stroops(&tx.watched_contract_id, direction)
            }
            _ => tx.amount_stroops,
        };
        let xlm = stroops.map(|s| s / 10_000_000);
        let decimal = stroops.map(|s| {
            let whole = s / 10_000_000;
            let frac = s % 10_000_000;
            format!("{}.{:07}", whole, frac)
        });
        (stroops, xlm, decimal)
    };

    rules
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry.enabled())
        .filter_map(|(rule_index, entry)| {
            let rule: &AlertRule = entry.as_ref();
            match eval_rule(rule, tx) {
                Ok(true) => {
                    let (amount_stroops, amount_xlm, amount_xlm_decimal) =
                        amount_fields(rule);
                    let (amount_in_stroops, amount_out_stroops) =
                        amount_breakdown(rule, tx);
                    let rule_type = rule.rule_type().to_string();
                    let rule_triggered = rule.label();
                    Some(AlertPayload {
                        schema_version: 1,
                        alert_id: alert_id(
                            &ctx.network_id,
                            contract_id,
                            &tx.hash,
                            &rule_type,
                            &rule_triggered,
                            rule_index,
                        ),
                        label: label.to_string(),
                        contract_id: contract_id.to_string(),
                        network: network.to_string(),
                        // #44: Use the single canonical implementations from txwatch-config.
                        rule_type,
                        rule_triggered,
                        transaction_hash: tx.hash.clone(),
                        function_name: tx.function_names.first().cloned(),
                        function_names: tx.function_names.clone(),
                        function_args: tx.invocations.clone(),
                        amount_xlm,
                        amount_stroops,
                        amount_xlm_decimal,
                        amount_in_stroops,
                        amount_out_stroops,
                        fee_charged_stroops: tx.fee_charged_stroops,
                        source_account: tx.source_account.clone(),
                        // Only surface the fee payer when it differs from the
                        // source account (fee-bump transactions, issue #251).
                        fee_account: tx
                            .fee_account
                            .clone()
                            .filter(|f| tx.source_account.as_deref() != Some(f.as_str())),
                        // Per-rule delivery overrides, absent unless the rule sets them.
                        severity: entry.severity().cloned(),
                        effective_webhook_url: entry.webhook_url().map(str::to_owned),
                        effective_webhook_secret: entry.webhook_secret().map(str::to_owned),
                        timestamp,
                        timestamp_iso: timestamp_iso.clone(),
                        horizon_link: horizon_link.clone(),
                        explorer_link: explorer_link.clone(),
                        ledger: tx.ledger,
                        memo: tx.memo.clone(),
                        memo_type: tx.memo_type.clone(),
                        operation_count: tx.operation_count,
                        resolved: false,
                        matched_events: matched_events(rule, tx),
                        suppressed_count: 0,
                        observed_count: None,
                        test: false,
                        old_wasm_hash: upgrade_hashes(rule, tx).and_then(|(o, _)| o),
                        new_wasm_hash: upgrade_hashes(rule, tx).and_then(|(_, n)| n),
                        enrichment_incomplete: tx.enrichment_incomplete,
                    })
                }
                Ok(false) => None,
                Err(e) => {
                    // A broken rule would otherwise warn on every poll cycle.
                    let key = format!("{}:{}", ctx.contract_id, rule.label());
                    if suppressor.should_warn(&key) {
                        tracing::warn!(
                            tx = %tx.hash,
                            rule = %rule.label(),
                            error = %e,
                            "rule evaluation error — skipping"
                        );
                    }
                    None
                }
            }
        })
        .collect()
}

fn no_activity_by_index(
    rules: &[txwatch_config::RuleConfig],
    saved: &HashMap<String, NoActivityState>,
) -> Vec<NoActivityState> {
    rules
        .iter()
        .map(|rule| {
            saved
                .get(&txwatch_rules::rule_identity(rule))
                .cloned()
                .unwrap_or_default()
        })
        .collect()
}

fn full_state_document(
    cursors: &HashMap<String, String>,
    runtime_states: &HashMap<String, ContractRuntimeState>,
    persisted_cooldowns: &Mutex<HashMap<String, CooldownTracker>>,
    persisted_no_activity: &Mutex<HashMap<String, HashMap<String, NoActivityState>>>,
) -> StateDocument {
    let mut cooldowns = lock(persisted_cooldowns).clone();
    let mut no_activity = lock(persisted_no_activity).clone();
    for (key, runtime) in runtime_states {
        cooldowns.insert(key.clone(), runtime.cooldowns.clone());
        no_activity.insert(
            key.clone(),
            no_activity_by_rule(&runtime.rules, &runtime.state.no_activity_states),
        );
    }
    StateDocument::from_parts(cursors.clone(), cooldowns, no_activity)
}

fn persist_cursor_advance(
    persist: &CursorPersistence,
    rules: &[txwatch_config::RuleConfig],
    key: &str,
    latest: &str,
    cooldowns: &CooldownTracker,
    state: &ContractPollState,
    alerting_changed: bool,
) {
    if persist.path.is_none() {
        return;
    }
    let changed = {
        let mut guard = lock(&persist.cursors);
        if guard.get(key).map(String::as_str) == Some(latest) {
            false
        } else {
            guard.insert(key.to_string(), latest.to_string());
            true
        }
    };
    if changed || alerting_changed {
        persist.writer.send(persistence::StateUpdate {
            cursor_key: key.to_string(),
            cursor: latest.to_string(),
            cooldowns: cooldowns.clone(),
            no_activity: no_activity_by_rule(rules, &state.no_activity_states),
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn poll_contract_forever(
    client: Client,
    contract: WatchedContract,
    interval: Duration,
    max_pages: usize,
    dry_run: bool,
    counters: Arc<Counters>,
    mut stop: watch::Receiver<bool>,
    persist: CursorPersistence,
    runtime: ContractRuntimeState,
) -> (String, String, ContractRuntimeState) {
    let key = contract.cursor_key();
    let cursor = lock(&persist.cursors)
        .get(&key)
        .cloned()
        .unwrap_or_else(|| "now".to_string());
    let mut cursors = HashMap::from([(key.clone(), cursor)]);
    let ContractRuntimeState {
        rules,
        mut state,
        mut cooldowns,
        mut health,
    } = runtime;
    let lag_threshold = ledger_lag_warn_threshold_from_env();
    let offset = start_offset(&contract.contract_id, interval, jitter_percent_from_env());
    let mut ticker = poll_ticker(interval, offset);
    loop {
        let cycle_started = std::time::Instant::now();
        let no_activity_before = state.no_activity_states.clone();
        let cooldowns_before = cooldowns.clone();
        match poll_contract(
            &client,
            &HorizonSource::new(&client, poll_base_url(&contract)),
            &contract,
            &mut cursors,
            &mut state,
            &mut cooldowns,
            max_pages,
            dry_run,
        )
        .await
        {
            Ok((txs, alerts, _webhook_failures, skipped)) => {
                if let Some(failures) = health.record_success() {
                    info!(
                        contract = %contract.label,
                        network = %contract.network.as_str(),
                        contract_id = %contract.contract_id,
                        previous_consecutive_failures = failures,
                        "contract recovered"
                    );
                }
                counters.record_poll(txs, alerts, skipped, state.suppressed);
                if let Some(lag) = ledger_lag(&client, &contract, &state).await {
                    if lag > lag_threshold {
                        warn!(
                            contract = %contract.label,
                            network = %contract.network.as_str(),
                            ledger_lag = lag,
                            threshold = lag_threshold,
                            "contract is falling behind the network tip"
                        );
/// Every `AlertRule` variant, in declaration order.
///
/// This list is exhaustive: adding a new variant to [`AlertRule`] breaks the
/// match in [`all_rule_types`] until it is listed here, so the canonical set of
/// rule-type names can never go stale.
const ALL_RULE_VARIANTS: &[AlertRule] = &[
    AlertRule::AnyTransaction,
    AlertRule::TransactionFailed,
    AlertRule::LargeTransfer {
        threshold_stroops: 0,
        threshold_xlm: None,
        direction: "any",
    },
    AlertRule::FunctionCalled {
        function_name: String::new(),
        match_mode: FunctionMatchMode::Exact,
        args: Vec::new(),
    },
    AlertRule::AdminFunctionCalled {
        function_names: Vec::new(),
    },
    AlertRule::HighFee {
        threshold_stroops: 0,
        threshold_xlm: None,
        computed_threshold_stroops: 0,
    },
    AlertRule::SourceAccount {
        mode: txwatch_config::SourceAccountMode::In,
        field: txwatch_config::SourceAccountField::Source,
        accounts: Vec::new(),
        alert_unless: Vec::new(),
        allow: Vec::new(),
        deny: Vec::new(),
    },
    AlertRule::Memo {
        memo_type: None,
        equals: None,
        prefix: None,
    },
    AlertRule::All { rules: Vec::new() },
    AlertRule::Any { rules: Vec::new() },
    AlertRule::Not {
        rule: Box::new(RuleEntry {
            rule: AlertRule::AnyTransaction,
            enabled: true,
            webhook_url: None,
            webhook_secret: None,
            severity: None,
        }),
    },
    AlertRule::NoActivity { minutes: 0 },
    AlertRule::EventEmitted {
        topic: String::new(),
        topics: Vec::new(),
        data: Vec::new(),
    },
    AlertRule::ContractUpgraded,
    AlertRule::Rate {
        count: 0,
        window_seconds: 0,
        rule: Box::new(RuleEntry {
            rule: AlertRule::AnyTransaction,
            enabled: true,
            webhook_url: None,
            webhook_secret: None,
            severity: None,
        }),
    },
];

/// The canonical list of rule-type names accepted in `rule_types` filters.
///
/// Generated from [`AlertRule`] so it cannot drift from the enum: the
/// exhaustive match below fails to compile when a new variant is added.
pub fn all_rule_types() -> Vec<&'static str> {
    ALL_RULE_VARIANTS
        .iter()
        .map(|rule| match rule {
            AlertRule::AnyTransaction => rule.rule_type(),
            AlertRule::TransactionFailed => rule.rule_type(),
            AlertRule::LargeTransfer { .. } => rule.rule_type(),
            AlertRule::FunctionCalled { .. } => rule.rule_type(),
            AlertRule::AdminFunctionCalled { .. } => rule.rule_type(),
            AlertRule::HighFee { .. } => rule.rule_type(),
            AlertRule::SourceAccount { .. } => rule.rule_type(),
            AlertRule::Memo { .. } => rule.rule_type(),
            AlertRule::All { .. } => rule.rule_type(),
            AlertRule::Any { .. } => rule.rule_type(),
            AlertRule::Not { .. } => rule.rule_type(),
            AlertRule::NoActivity { .. } => rule.rule_type(),
            AlertRule::EventEmitted { .. } => rule.rule_type(),
            AlertRule::ContractUpgraded => rule.rule_type(),
            AlertRule::Rate { .. } => rule.rule_type(),
        })
        .collect()
}

/// Is `name` a valid rule-type name (as accepted in `rule_types` filters)?
pub fn is_valid_rule_type(name: &str) -> bool {
    all_rule_types().iter().any(|t| *t == name)
}

/// Suggest the closest valid rule-type name to `name`, if one is close enough.
///
/// Used to turn a misspelled `rule_types` entry into an actionable warning
/// instead of silently dropping alerts.
pub fn suggest_rule_type(name: &str) -> Option<&'static str> {
    let candidates = all_rule_types();
    let lower = name.to_ascii_lowercase();
    // Exact case-insensitive match first.
    if let Some(exact) = candidates
        .iter()
        .copied()
        .find(|c| c.to_ascii_lowercase() == lower)
    {
        return Some(exact);
    }
    let mut best: Option<(usize, &'static str)> = None;
    for candidate in candidates {
        let dist = levenshtein(&lower, &candidate.to_ascii_lowercase());
        let threshold = (candidate.len() / 2).max(2);
        if dist <= threshold && best.is_none_or(|(b, _)| dist < b) {
            best = Some((dist, candidate));
        }
    }
    best.map(|(_, c)| c)
}

/// Levenshtein edit distance between two strings (by `char`).
fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut curr = vec![0usize; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        curr[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b.len()]
}

// NOTE: When adding a new AlertRule variant, update both `eval_rule()` in this
// file and `AlertRule::label()` / `AlertRule::rule_type()` in txwatch-config together.
// Rust's exhaustive matching catches missing arms in eval_rule automatically.
fn eval_rule(rule: &AlertRule, tx: &EnrichedTransaction) -> Result<bool> {
    Ok(match rule {
        AlertRule::AnyTransaction => true,

        AlertRule::TransactionFailed => !tx.successful,

        // #43: threshold_stroops is pre-computed once during validation; no
        // per-evaluation multiplication or overflow path needed.
        // #264: only count balance changes involving the watched contract,
        // filtered by direction, rather than every transfer in the transaction.
        AlertRule::LargeTransfer {
            threshold_stroops,
            direction,
            ..
        } => tx
            .contract_amount_stroops(&tx.watched_contract_id, direction)
            .map(|s| s >= *threshold_stroops)
            .unwrap_or(false),

        AlertRule::FunctionCalled {
            function_name,
            match_mode,
            args,
        } => {
            // #266: A function matches when its name matches the mode AND every
            // configured argument constraint holds. When `args` is empty this
            // reduces to the original name-only behaviour.
            let name_matches = |f: &str| match match_mode {
                FunctionMatchMode::Exact => f == function_name.as_str(),
                FunctionMatchMode::Prefix => f.starts_with(function_name.as_str()),
                FunctionMatchMode::Glob => glob_match(function_name, f),
            };
            if args.is_empty() {
                tx.function_names.iter().any(|f| name_matches(f))
            } else {
                // Argument constraints require decoded invocations.
                tx.invocations.iter().any(|inv| {
                    name_matches(&inv.function_name)
                        && args.iter().all(|constraint| {
                            inv.arg(constraint.index as usize)
                                .is_some_and(|v| v == constraint.eq.as_str())
                        })
                })
            }
        }

        AlertRule::AdminFunctionCalled { function_names } => tx.function_names.iter().any(|f| {
            let f_lower = f.to_lowercase();
            function_names.iter().any(|n| n.to_lowercase() == f_lower)
        }),

        AlertRule::HighFee {
            threshold_stroops, ..
        } => tx
            .fee_charged_stroops
            .map(|f| f >= *threshold_stroops)
            .unwrap_or(false),

        AlertRule::SourceAccount {
            mode,
            field,
            accounts,
            alert_unless,
            allow,
            deny,
        } => {
            // `source_account` holds the inner source; `fee_account` holds the
            // fee payer (the fee-bump source for fee-bump transactions).
            let matched_account = match field {
                txwatch_config::SourceAccountField::Source => tx.source_account.as_deref(),
                txwatch_config::SourceAccountField::FeeAccount => {
                    tx.fee_account.as_deref().or(tx.source_account.as_deref())
                }
            };
            match matched_account {
                None => false,
                Some(src) => {
                    let list = if !accounts.is_empty() {
                        accounts
                    } else if !alert_unless.is_empty() {
                        alert_unless
                    } else {
                        &Vec::new()
                    };
                    if !list.is_empty() {
                        let is_member = list.iter().any(|a| a == src);
                        match mode {
                            txwatch_config::SourceAccountMode::In => is_member,
                            txwatch_config::SourceAccountMode::NotIn => !is_member,
                        }
                    } else {
                        let in_allow = allow.iter().any(|a| a == src);
                        let in_deny = deny.iter().any(|d| d == src);
                        if !allow.is_empty() {
                            // `allow` gates the rule; an address on the `deny`
                            // fire-list still fires, so it can carve out exceptions.
                            in_allow || in_deny
                        } else if !deny.is_empty() {
                            // With no gate, `deny` alone decides.
                            in_deny
                        } else {
                            true
                        }
                    }
                    #[cfg(feature = "metrics")]
                    metrics::set_ledger_lag(&contract.label, contract.network.as_str(), lag);
                }
                #[cfg(feature = "metrics")]
                {
                    let network = contract.network.as_str();
                    metrics::inc_transactions(&contract.label, network, txs);
                    metrics::inc_alerts(&contract.label, network, alerts);
                    metrics::inc_transactions_skipped(&contract.label, network, skipped);
                    metrics::record_poll_success(&contract.label, network);
                    metrics::mark_poll_success(&contract.label, network, interval.as_secs());
                }
                let alerting_changed = state.no_activity_states != no_activity_before
                    || cooldowns != cooldowns_before;
                if let Some(latest) = cursors.get(&key) {
                    persist_cursor_advance(
                        &persist,
                        &contract.rules,
                        &key,
                        latest,
                        &cooldowns,
                        &state,
                        alerting_changed,
                    );
                }
            }
            Err(e) => {
                let became_unhealthy = health.record_failure();
                log_poll_failure(&contract, health.consecutive_failures(), &e);
                if became_unhealthy {
                    warn!(
                        contract = %contract.label,
                        network = %contract.network.as_str(),
                        contract_id = %contract.contract_id,
                        consecutive_failures = health.consecutive_failures(),
                        seconds_since_last_success = ?health.since_last_success().map(|d| d.as_secs()),
                        "contract unhealthy: polling keeps failing, backing off"
                    );
                }
                #[cfg(feature = "metrics")]
                metrics::record_poll_failure(&contract.label, contract.network.as_str());
                ticker.reset_after(health.backoff_delay(interval));
            }
        }
        let cycle = cycle_started.elapsed();
        if cycle > interval {
            warn!(
                contract = %contract.label,
                network = %contract.network.as_str(),
                contract_id = %contract.contract_id,
                cycle_ms = cycle.as_millis() as u64,
                interval_ms = interval.as_millis() as u64,
                "poll cycle took longer than the configured interval"
            );
        }
        if *stop.borrow() {
            break;
        }

        tokio::select! {
            _ = ticker.tick() => {}
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    break;
                }
            }
        }
    }

    {
        let mut guard = lock(&persist.cooldowns);
        guard.insert(key.clone(), cooldowns.clone());
    }
    {
        let mut guard = lock(&persist.no_activity);
        guard.insert(
            key.clone(),
            no_activity_by_rule(&contract.rules, &state.no_activity_states),
        );
        AlertRule::Not { rule: inner } => !eval_rule(&inner.rule, tx)?,
        // NoActivity is a poll-cycle-level rule evaluated by `check_no_activity`,
        // not a per-transaction rule.  It never fires here.
        AlertRule::NoActivity { .. } => false,
        AlertRule::EventEmitted {
            topic,
            topics,
            data,
        } => tx
            .events
            .iter()
            .any(|e| e.matches(topic, topics, data.as_slice())),

        // #265: fire when the watched contract's executable changed.
        AlertRule::ContractUpgraded => tx
            .wasm_upgrade
            .as_ref()
            .is_some_and(|u| u.contract_id == tx.watched_contract_id),

        // #267: Rate is a stateful, windowed rule evaluated by `RateTracker`,
        // not a per-transaction rule. It never fires here.
        AlertRule::Rate { .. } => false,
    })
}

/// The (old, new) WASM hashes for a `ContractUpgraded` rule that fired.
///
/// Issue #565: walks composite rules (`All`/`Any`/`Not`) so wrapping
/// `ContractUpgraded` in `All(ContractUpgraded, SourceAccount(...))` still
/// carries the hashes on the payload. The recursion mirrors
/// [`matched_events`] and only descends into rules that actually matched.
fn upgrade_hashes(
    rule: &AlertRule,
    tx: &EnrichedTransaction,
) -> Option<(Option<String>, Option<String>)> {
    match rule {
        AlertRule::ContractUpgraded => tx
            .wasm_upgrade
            .as_ref()
            .filter(|u| u.contract_id == tx.watched_contract_id)
            .map(|u| (u.old_wasm_hash.clone(), u.new_wasm_hash.clone())),
        AlertRule::All { rules } | AlertRule::Any { rules } => {
            for entry in rules {
                if !entry.enabled {
                    continue;
                }
                if let Some(hashes) = upgrade_hashes(&entry.rule, tx) {
                    return Some(hashes);
                }
            }
            None
        }
        AlertRule::Not { rule: inner } => upgrade_hashes(&inner.rule, tx),
        _ => None,
    }

    let cursor = cursors.remove(&key).unwrap_or_else(|| "now".to_string());
    (
        key,
        cursor,
        ContractRuntimeState {
            rules,
            state,
            cooldowns,
            health,
        },
    )
}

fn migrate_saved_cursors(
    saved: HashMap<String, String>,
    configured: &[(String, String)],
) -> HashMap<String, String> {
    let mut cursors: HashMap<String, String> = saved
        .iter()
        .filter(|(key, _)| key.contains(':'))
        .map(|(key, cursor)| (key.clone(), cursor.clone()))
        .collect();

    for (key, contract_id) in configured {
        if cursors.contains_key(key) {
            continue;
        }
        let Some(legacy) = saved.get(contract_id) else {
            continue;
        };
        let owners = configured
            .iter()
            .filter(|(_, id)| id == contract_id)
            .count();
        if owners == 1 {
            info!(contract_id = %contract_id, "migrating legacy cursor to the per-network key");
            cursors.insert(key.clone(), legacy.clone());
        } else {
            warn!(
                contract_id = %contract_id,
                "cursor_file has a legacy cursor for a contract watched on several networks; \
                 starting those contracts from 'now'"
            );
        }
            .filter(|e| e.matches(topic, topics, data.as_slice()))
            .cloned()
            .collect(),
        AlertRule::All { rules } | AlertRule::Any { rules } => {
            let mut events = Vec::new();
            for entry in rules {
                if !entry.enabled {
                    continue;
                }
                events.extend(matched_events(&entry.rule, tx));
            }
            events
        }
        AlertRule::Not { rule: inner } => matched_events(&inner.rule, tx),
        _ => Vec::new(),
    }
    cursors
}

fn load_start_state(cfg: &AppConfig) -> StateDocument {
    let mut doc = load_state(cfg);
    let saved = std::mem::take(&mut doc.cursors);
    doc.cursors = resolve_cursors(cfg, saved);
    doc
}

fn resolve_cursors(cfg: &AppConfig, saved: HashMap<String, String>) -> HashMap<String, String> {
    let configured: Vec<(String, String)> = cfg
        .contracts
        .iter()
        .map(|c| (c.cursor_key(), c.contract_id.clone()))
        .collect();
    let mut cursors = migrate_saved_cursors(saved, &configured);
    for (key, _) in configured {
        cursors.entry(key).or_insert_with(|| "now".to_string());
/// `(amount_in_stroops, amount_out_stroops)` for a rule that matched (issue
/// #565). Collected from every `LargeTransfer` in the rule tree, so wrapping a
/// `LargeTransfer` in `All`/`Any` does not lose the in/out breakdown.
///
/// Only populates the totals when at least one `LargeTransfer` is present in
/// the rule tree; every other rule leaves both fields `None`.
fn amount_breakdown(rule: &AlertRule, tx: &EnrichedTransaction) -> (Option<u64>, Option<u64>) {
    if !tree_contains_large_transfer(rule) {
        return (None, None);
    }
    let inflow = tx.contract_inflow_stroops(&tx.watched_contract_id);
    let outflow = tx.contract_outflow_stroops(&tx.watched_contract_id);
    (inflow, outflow)
}

/// Whether `rule` is or contains a `LargeTransfer` (recursing into composite
/// rules). Used by [`amount_breakdown`] to avoid attaching `0`-valued in/out
/// fields to rules that have nothing to do with transfers.
fn tree_contains_large_transfer(rule: &AlertRule) -> bool {
    match rule {
        AlertRule::LargeTransfer { .. } => true,
        AlertRule::All { rules } | AlertRule::Any { rules } => {
            rules.iter().any(|e| e.enabled && tree_contains_large_transfer(&e.rule))
        }
        AlertRule::Not { rule: inner } => tree_contains_large_transfer(&inner.rule),
        AlertRule::Rate { rule: inner, .. } => tree_contains_large_transfer(&inner.rule),
        _ => false,
    }
}

// NOTE: When adding a new AlertRule variant, update both `eval_rule()` and
// `rule_label()` together. Rust's exhaustive matching catches missing arms,
// but this convention should be preserved for new rule variants.
/// The label a rule fires under (`rule_triggered` in alert payloads), e.g.
/// `LargeTransfer(>=100XLM)`.
pub fn rule_label(rule: &AlertRule) -> String {
    match rule {
        AlertRule::AnyTransaction => "AnyTransaction".into(),
        AlertRule::TransactionFailed => "TransactionFailed".into(),
        AlertRule::LargeTransfer {
            threshold_xlm,
            direction,
            ..
        } => {
            if direction == "any" {
                format!("LargeTransfer(>={}XLM)", threshold_xlm)
            } else {
                format!("LargeTransfer({}>={}XLM)", direction, threshold_xlm)
            }
        }
        // #266: argument matchers are part of the label (see AlertRule::label).
        AlertRule::FunctionCalled { args, .. } if !args.is_empty() => rule.label(),
        AlertRule::FunctionCalled {
            function_name,
            match_mode,
            ..
        } => match match_mode {
            FunctionMatchMode::Exact => format!("FunctionCalled({})", function_name),
            FunctionMatchMode::Prefix => format!("FunctionCalled(prefix:{})", function_name),
            FunctionMatchMode::Glob => format!("FunctionCalled(glob:{})", function_name),
        },
        AlertRule::AdminFunctionCalled { function_names } => {
            format!("AdminFunctionCalled([{}])", function_names.join(", "))
        }
        AlertRule::HighFee {
            threshold_stroops,
            threshold_xlm,
        } => {
            if let Some(xlm) = threshold_xlm {
                format!("HighFee(>={} XLM)", xlm)
            } else {
                format!("HighFee(>={} stroops)", threshold_stroops)
            }
        }
        AlertRule::SourceAccount {
            mode,
            field,
            accounts,
            alert_unless,
            allow,
            deny,
        } => {
            // Only mention `field` when it is non-default so existing alert
            // IDs (derived from the label) stay stable.
            let field_str = match field {
                txwatch_config::SourceAccountField::Source => "",
                txwatch_config::SourceAccountField::FeeAccount => "field=fee_account, ",
            };
            let list = if !accounts.is_empty() {
                accounts
            } else if !alert_unless.is_empty() {
                alert_unless
            } else {
                &Vec::new()
            };
            if !list.is_empty() {
                let mode_str = match mode {
                    txwatch_config::SourceAccountMode::In => "in",
                    txwatch_config::SourceAccountMode::NotIn => "not_in",
                };
                format!(
                    "SourceAccount({}{}: [{}])",
                    field_str,
                    mode_str,
                    list.join(", ")
                )
            } else {
                let mut parts = Vec::new();
                if !allow.is_empty() {
                    parts.push(format!("allow=[{}]", allow.join(", ")));
                }
                if !deny.is_empty() {
                    parts.push(format!("deny=[{}]", deny.join(", ")));
                }
                format!("SourceAccount({}{})", field_str, parts.join(", "))
            }
        }
        AlertRule::All { rules } => {
            let inner: Vec<String> = rules.iter().map(|e| rule_label(&e.rule)).collect();
            format!("All({})", inner.join(", "))
        }
        AlertRule::Any { rules } => {
            let inner: Vec<String> = rules.iter().map(|e| rule_label(&e.rule)).collect();
            format!("Any({})", inner.join(", "))
        }
        AlertRule::Not { rule: inner } => format!("Not({})", rule_label(&inner.rule)),
        AlertRule::NoActivity { minutes } => format!("NoActivity({}min)", minutes),
        AlertRule::EventEmitted { topic, topics, .. } => {
            txwatch_config::event_emitted_label(topic, topics)
        }
        AlertRule::ContractUpgraded => "ContractUpgraded".into(),
        AlertRule::Rate { .. } | AlertRule::Memo { .. } => rule.label(),
    }
    cursors
}

struct CursorPersistence {
    cursors: Arc<Mutex<HashMap<String, String>>>,
    path: Option<PathBuf>,
    writer: StateHandle,
    cooldowns: Arc<Mutex<HashMap<String, CooldownTracker>>>,
    no_activity: Arc<Mutex<HashMap<String, HashMap<String, NoActivityState>>>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
// ── Synthetic payloads ────────────────────────────────────────────────────────

/// Builds an alert payload that is not tied to a transaction (NoActivity
/// incidents and recoveries, cooldown summaries). Every transaction-derived
/// field is empty; callers set `suppressed_count` etc. on the result.
#[allow(clippy::too_many_arguments)]
fn synthetic_payload(
    ctx: &EvalContext<'_>,
    rule_type: &str,
    rule_triggered: String,
    alert_id: String,
    now: DateTime<Utc>,
    horizon_link: String,
    explorer_link: String,
    resolved: bool,
) -> AlertPayload {
    AlertPayload {
        schema_version: 1,
        alert_id,
        label: ctx.label.to_string(),
        contract_id: ctx.contract_id.to_string(),
        network: ctx.network.to_string(),
        rule_type: rule_type.to_string(),
        rule_triggered,
        transaction_hash: String::new(),
        function_name: None,
        function_names: vec![],
        function_args: vec![],
        amount_xlm: None,
        amount_stroops: None,
        amount_xlm_decimal: None,
        amount_in_stroops: None,
        amount_out_stroops: None,
        fee_charged_stroops: None,
        source_account: None,
        fee_account: None,
        severity: None,
        timestamp: now.timestamp(),
        timestamp_iso: now.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        horizon_link,
        explorer_link,
        effective_webhook_url: None,
        effective_webhook_secret: None,
        ledger: None,
        memo: None,
        memo_type: None,
        operation_count: None,
        resolved,
        matched_events: vec![],
        suppressed_count: 0,
        observed_count: None,
        test: false,
        old_wasm_hash: None,
        new_wasm_hash: None,
        enrichment_incomplete: false,
    }
}

// ── NoActivity poll-cycle evaluation ─────────────────────────────────────────

/// State machine for a single `NoActivity` rule instance on one contract.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum NoActivityState {
    /// The contract is active (or we haven't yet exceeded the threshold).
    #[default]
    Active,
    /// The threshold was exceeded and an alert was fired.  We're in the quiet
    /// window; we will fire a recovery alert the next time a transaction arrives.
    Alerting {
        /// `alert_id` of the incident alert that opened this quiet window;
        /// reused as the `alert_id` of the recovery alert.
        #[serde(default)]
        incident_alert_id: String,
    },
}

/// Check the `NoActivity` rule for a single contract after one poll cycle.
pub fn check_no_activity(
    rule: &AlertRule,
    rule_index: usize,
    last_seen: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
    state: &mut NoActivityState,
    ctx: &EvalContext<'_>,
) -> Option<AlertPayload> {
    let AlertRule::NoActivity { minutes } = rule else {
        return None;
    };

    let horizon_base = ctx.horizon_base.trim_end_matches('/');
    let explorer_base = ctx.explorer_base.map(|b| b.trim_end_matches('/'));

    let threshold = chrono::Duration::minutes(*minutes as i64);
    let quiet_since = last_seen
        .map(|t| now - t)
        .unwrap_or_else(|| chrono::Duration::MAX);
    let is_quiet = quiet_since >= threshold;

    let ts = now.timestamp();

    // Synthetic payloads have no transaction — link to the Horizon account
    // page rather than a specific transaction.
    let synthetic_horizon_link = format!("{}/accounts/{}", horizon_base, ctx.contract_id);
    let synthetic_explorer_link = match explorer_base {
        Some(base) => format!("{}/contract/{}", base, ctx.contract_id),
        None => synthetic_horizon_link.clone(),
    };

    match (&*state, is_quiet) {
        // Threshold just exceeded for the first time → fire incident.
        (NoActivityState::Active, true) => {
            let rule_triggered = format!("NoActivity({}min)", minutes);
            let incident_id = alert_id(
                &ctx.network_id,
                ctx.contract_id,
                &ts.to_string(),
                "NoActivity",
                &rule_triggered,
                rule_index,
            );
            *state = NoActivityState::Alerting {
                incident_alert_id: incident_id.clone(),
            };
            Some(synthetic_payload(
                ctx,
                "NoActivity",
                rule_triggered,
                incident_id,
                now,
                synthetic_horizon_link,
                synthetic_explorer_link,
                false,
            ))
        }
        // Already alerting and activity has resumed → fire recovery.
        (NoActivityState::Alerting { incident_alert_id }, false) => {
            let recovery_alert_id = if incident_alert_id.is_empty() {
                alert_id(
                    &ctx.network_id,
                    ctx.contract_id,
                    &ts.to_string(),
                    "NoActivity",
                    &format!("NoActivity({}min) resolved", minutes),
                    rule_index,
                )
            } else {
                incident_alert_id.clone()
            };
            *state = NoActivityState::Active;
            let last_horizon_link = match last_seen {
                Some(_) => format!("{}/accounts/{}", horizon_base, ctx.contract_id),
                None => synthetic_horizon_link,
            };
            let last_explorer_link = match (explorer_base, last_seen) {
                (Some(base), _) => format!("{}/contract/{}", base, ctx.contract_id),
                _ => last_horizon_link.clone(),
            };
            let rule_triggered = format!("NoActivity({}min) resolved", minutes);
            Some(synthetic_payload(
                ctx,
                "NoActivity",
                rule_triggered,
                recovery_alert_id,
                now,
                last_horizon_link,
                last_explorer_link,
                true,
            ))
        }
        _ => None,
    }
}

fn build_poll_client(cfg: &AppConfig) -> Result<Client> {
    let keepalive =
        (cfg.http_tcp_keepalive_secs > 0).then(|| Duration::from_secs(cfg.http_tcp_keepalive_secs));

    Client::builder()
        .timeout(Duration::from_secs(15))
        .pool_max_idle_per_host(cfg.http_pool_max_idle_per_host)
        .tcp_keepalive(keepalive)
        .build()
        .context("failed to build HTTP client")
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CycleReport {
    pub transactions: u64,
    pub alerts: u64,
    pub poll_failures: u64,
    pub webhook_failures: u64,
    pub skipped: u64,
    pub suppressed: u64,
/// Enforces per-rule `cooldown_seconds`: after a rule fires for a contract,
/// further matches of the same (contract, rule) within the window are dropped
/// and counted, and the next alert that goes out carries that count in
/// `suppressed_count`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(
    from = "Vec<((String, String), CooldownState)>",
    into = "Vec<((String, String), CooldownState)>"
)]
pub struct CooldownTracker {
    state: HashMap<(String, String), CooldownState>,
}

impl CycleReport {
    pub fn is_success(&self) -> bool {
        self.poll_failures == 0 && self.webhook_failures == 0
    }
}

pub async fn run_once(cfg: AppConfig, dry_run: bool) -> Result<CycleReport> {
    let concurrency = cfg.effective_concurrency();
    run_once_with_concurrency(cfg, dry_run, concurrency).await
}

pub async fn run_once_with_concurrency(
    cfg: AppConfig,
    dry_run: bool,
    concurrency: usize,
) -> Result<CycleReport> {
    let client = build_poll_client(&cfg)?;
    let _state_lock = acquire_state_lock(cfg.state_path())?;
    let loaded = load_state(&cfg);
    let mut cursors = loaded.cursors;
    let max_pages = cfg.effective_max_pages_per_cycle();
    let concurrency = concurrency.max(1);

    let mut cooldowns: HashMap<String, CooldownTracker> = loaded.cooldowns;
    let mut no_activity: HashMap<String, HashMap<String, NoActivityState>> = loaded.no_activity;

    let semaphore = Arc::new(tokio::sync::Semaphore::new(concurrency));
    let mut tasks = JoinSet::new();
    for contract in cfg.contracts.iter().filter(|c| c.enabled).cloned() {
        let client = client.clone();
        let permit = Arc::clone(&semaphore);
        let key = contract.cursor_key();
        let cursor = cursors
            .get(&key)
            .cloned()
            .unwrap_or_else(|| "now".to_string());
        let mut contract_cursors = HashMap::from([(key.clone(), cursor)]);
        let mut state = ContractPollState::default();
        state.no_activity_states =
            no_activity_by_index(&contract.rules, &no_activity.remove(&key).unwrap_or_default());
        let mut tracker = cooldowns.remove(&key).unwrap_or_default();
        tasks.spawn(async move {
            let _permit = permit.acquire_owned().await;
            let result = poll_contract(
                &client,
                &HorizonSource::new(&client, poll_base_url(&contract)),
                &contract,
                &mut contract_cursors,
                &mut state,
                &mut tracker,
                max_pages,
                dry_run,
            )
            .await;
            (key, contract, contract_cursors, state, tracker, result)
        });
    }

    let mut report = CycleReport::default();
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok((key, contract, contract_cursors, state, tracker, result)) => {
                if let Some(cursor) = contract_cursors.get(&key) {
                    cursors.insert(key.clone(), cursor.clone());
                }
                cooldowns.insert(key.clone(), tracker);
                let suppressed = state.suppressed;
                no_activity.insert(
                    key.clone(),
                    no_activity_by_rule(&contract.rules, &state.no_activity_states),
                );
                match result {
                    Ok((txs, alerts, webhook_failures, skipped)) => {
                        report.transactions += txs;
                        report.alerts += alerts;
                        report.webhook_failures += webhook_failures;
                        report.skipped += skipped;
                        report.suppressed += suppressed;
/// A rule that is inside its cooldown window, as reported by
/// [`CooldownTracker::active_windows`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ActiveCooldown {
    /// The rule's label (`rule_triggered` in alert payloads).
    pub rule: String,
    /// Seconds until the window closes.
    pub remaining_seconds: u64,
    /// Matches suppressed so far in this window.
    pub suppressed: u64,
}

impl CooldownTracker {
    /// An empty tracker with no recorded cooldown state.
    pub fn new() -> Self {
        Self::default()
    }

    /// The rules of `rules` that are still inside their cooldown window at
    /// `now`, sorted by rule label. Read-only: used by `txwatch status`.
    pub fn active_windows(&self, rules: &[RuleConfig], now: DateTime<Utc>) -> Vec<ActiveCooldown> {
        let mut active: Vec<ActiveCooldown> = self
            .state
            .iter()
            .filter_map(|((_contract, rule), state)| {
                let cooldown = rules
                    .iter()
                    .find(|r| rule_label(&r.rule) == *rule)
                    .and_then(|r| r.cooldown_seconds)?;
                let elapsed = now.signed_duration_since(state.last_fired).num_seconds();
                let remaining = i64::try_from(cooldown)
                    .unwrap_or(i64::MAX)
                    .saturating_sub(elapsed.max(0));
                (remaining > 0).then(|| ActiveCooldown {
                    rule: rule.clone(),
                    remaining_seconds: remaining as u64,
                    suppressed: state.suppressed,
                })
            })
            .collect();
        active.sort_by(|a, b| a.rule.cmp(&b.rule));
        active
    }

    /// Filter `payloads` (as returned by [`evaluate`] for `rules`) through each
    /// rule's cooldown at time `now`. Payloads whose rule has no cooldown pass
    /// through unchanged.
    pub fn apply(
        &mut self,
        rules: &[RuleConfig],
        payloads: Vec<AlertPayload>,
        now: DateTime<Utc>,
    ) -> Vec<AlertPayload> {
        payloads
            .into_iter()
            .filter_map(|mut payload| {
                let cooldown = rules
                    .iter()
                    .find(|r| rule_label(&r.rule) == payload.rule_triggered)
                    .and_then(|r| r.cooldown_seconds)
                    .unwrap_or(0);
                match self.check(&payload.contract_id, &payload.rule_triggered, cooldown, now) {
                    Some(suppressed) => {
                        payload.suppressed_count = suppressed;
                        Some(payload)
                    }
                    Err(e) => {
                        log_poll_failure(&contract, 1, &e);
                        report.poll_failures += 1;
                    }
                }
            }
            Err(e) => {
                error!(error = ?e, "contract polling task panicked");
                report.poll_failures += 1;
            }
        }
    }

    let doc = StateDocument::from_parts(cursors, cooldowns, no_activity);
    save_state(&cfg, &doc)?;
    Ok(report)
}

// ── Transaction sources ───────────────────────────────────────────────────────
    /// Drop every entry whose `(contract, rule)` key is not present in
    /// `keys` (issue #401).
    pub fn prune(&mut self, keys: &std::collections::HashSet<(String, String)>) {
        self.state.retain(|k, _| keys.contains(k));
    }

    /// Check for any rules where the cooldown window has expired and
    /// `suppressed > 0` with `cooldown_summary = true`.
    pub fn check_summaries(
        &mut self,
        rules: &[RuleConfig],
        ctx: &EvalContext<'_>,
        now: DateTime<Utc>,
    ) -> Vec<AlertPayload> {
        let horizon_base = ctx.horizon_base.trim_end_matches('/');
        let explorer_base = ctx.explorer_base.map(|b| b.trim_end_matches('/'));
        let synthetic_horizon_link = format!("{}/accounts/{}", horizon_base, ctx.contract_id);
        let synthetic_explorer_link = match explorer_base {
            Some(base) => format!("{}/contract/{}", base, ctx.contract_id),
            None => synthetic_horizon_link.clone(),
        };

const HORIZON_RATE_WARN_RPS: f64 = 1.0;
const FAST_POLL_SECONDS: u64 = 10;

#[derive(Debug, Clone, PartialEq)]
struct HorizonPollLoad {
    host: String,
    requests_per_second: f64,
    fast_contracts: Vec<String>,
}

fn horizon_poll_load(cfg: &AppConfig) -> Vec<HorizonPollLoad> {
    let mut loads: Vec<HorizonPollLoad> = Vec::new();
    for contract in cfg.contracts.iter().filter(|c| c.enabled) {
        let base = poll_base_url(contract);
        let host = reqwest::Url::parse(base)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            .unwrap_or_else(|| base.to_owned());
        let interval = contract
            .effective_poll_interval(cfg.poll_interval_seconds)
            .max(1);
        let idx = match loads.iter().position(|l| l.host == host) {
            Some(i) => i,
            None => {
                loads.push(HorizonPollLoad {
                    host,
                    requests_per_second: 0.0,
                    fast_contracts: Vec::new(),
                });
                loads.len() - 1
            }
        };
        loads[idx].requests_per_second += 1.0 / interval as f64;
        if interval < FAST_POLL_SECONDS {
            loads[idx].fast_contracts.push(contract.label.clone());
        }
    }
    loads
}

pub(crate) fn poll_base_url(contract: &WatchedContract) -> &str {
    contract
        .horizon_base_url_override
        .as_deref()
        .unwrap_or_else(|| contract.network.horizon_base_url())
// ── Rate rules (issue #267) ───────────────────────────────────────────────────

/// Evaluates `Rate` rules, which fire when their nested rule matches at least
/// `count` times within a sliding `window_seconds` window.
#[derive(Debug, Default)]
pub struct RateTracker {
    hits: HashMap<(String, String), VecDeque<DateTime<Utc>>>,
}

pub(crate) struct TransactionPage {
    pub(crate) records: Vec<HorizonTransactionWithOps>,
    pub(crate) next_cursor: Option<String>,
}

pub(crate) enum FetchOutcome {
    Page(TransactionPage),
    Unsupported,
    RateLimited { retry_after: Duration },
}

pub(crate) trait TransactionSource {
    async fn fetch_page(
        &self,
        contract: &WatchedContract,
        cursor: &str,
    ) -> Result<FetchOutcome>;
}
    /// Record `tx` against every `Rate` rule in `rules` at time `now` and
    /// return one payload per rule whose threshold was breached.
    pub fn evaluate<R: AsRef<AlertRule> + RuleOverrides>(
        &mut self,
        ctx: &EvalContext<'_>,
        rules: &[R],
        tx: &EnrichedTransaction,
        now: DateTime<Utc>,
    ) -> Vec<AlertPayload> {
        let mut out = Vec::new();
        for (rule_index, entry) in rules.iter().enumerate().filter(|(_, e)| e.enabled()) {
            let rule: &AlertRule = entry.as_ref();
            let AlertRule::Rate {
                rule: inner,
                count,
                window_seconds,
            } = rule
            else {
                continue;
            };
            if !inner.enabled {
                continue;
            }
            match eval_rule(&inner.rule, tx) {
                Ok(true) => {}
                Ok(false) => continue,
                Err(e) => {
                    tracing::warn!(
                        tx = %tx.hash,
                        rule = %rule.label(),
                        error = %e,
                        "rate rule evaluation error — skipping"
                    );
                    continue;
                }
            }

            let label = rule.label();
            let window = i64::try_from(*window_seconds)
                .ok()
                .and_then(chrono::TimeDelta::try_seconds)
                .unwrap_or(chrono::TimeDelta::MAX);
            let hits = self
                .hits
                .entry((ctx.contract_id.to_owned(), label.clone()))
                .or_default();
            hits.push_back(now);
            while hits
                .front()
                .is_some_and(|t| now.signed_duration_since(*t) >= window)
            {
                hits.pop_front();
            }
            // #401: never keep more than `count` timestamps per rule.
            let cap = usize::try_from(*count).unwrap_or(usize::MAX).max(1);
            while hits.len() > cap {
                hits.pop_front();
            }
            let observed = hits.len() as u64;
            if observed < *count {
                continue;
            }
            hits.clear();

pub(crate) struct HorizonSource<'a> {
    client: &'a Client,
    base_url: &'a str,
    limit: usize,
}

fn horizon_http_error(status: reqwest::StatusCode, url: &str, body: &str) -> anyhow::Error {
    let explanation = serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .map(|v| {
            let field = v
                .pointer("/extras/invalid_field")
                .and_then(serde_json::Value::as_str);
            let reason = v
                .pointer("/extras/reason")
                .and_then(serde_json::Value::as_str);
            match (field, reason) {
                (Some(field), Some(reason)) => format!("{field}: {reason}"),
                (Some(field), None) => field.to_owned(),
                (None, Some(reason)) => reason.to_owned(),
                (None, None) => v
                    .get("detail")
                    .and_then(serde_json::Value::as_str)
                    .map_or_else(String::new, str::to_owned),
            }
        })
        .filter(|explanation| !explanation.is_empty());
    match explanation {
        Some(explanation) => {
            anyhow::anyhow!("Horizon returned HTTP {status} for {url}: {explanation}")
        }
        None => anyhow::anyhow!("Horizon returned HTTP {status} for {url}"),
    }
}

impl<'a> HorizonSource<'a> {
    pub(crate) fn new(client: &'a Client, base_url: &'a str) -> Self {
        Self {
            client,
            base_url,
            limit: HORIZON_PAGE_LIMIT,
        }
    }
}

const DEFAULT_RETRY_AFTER_SECS: u64 = 5;
const MAX_RETRY_AFTER_SECS: u64 = 5 * 60;

fn retry_after_delay(value: Option<&str>, now: DateTime<Utc>) -> (Option<Duration>, Duration) {
    let requested = value.and_then(|value| {
        let value = value.trim();
        value
            .parse::<u64>()
            .ok()
            .map(Duration::from_secs)
            .or_else(|| {
                DateTime::parse_from_rfc2822(value).ok().map(|date| {
                    date.with_timezone(&Utc)
                        .signed_duration_since(now)
                        .to_std()
                        .unwrap_or(Duration::ZERO)
                })
            })
    });
    let applied = requested
        .unwrap_or_else(|| Duration::from_secs(DEFAULT_RETRY_AFTER_SECS))
        .min(Duration::from_secs(MAX_RETRY_AFTER_SECS));

    (requested, applied)
    /// Drop every entry whose `(contract, rule)` key is not present in
    /// `keys` (issue #401).
    pub fn prune(&mut self, keys: &std::collections::HashSet<(String, String)>) {
        self.hits.retain(|k, _| keys.contains(k));
    }
}

impl TransactionSource for HorizonSource<'_> {
    async fn fetch_page(
        &self,
        contract: &WatchedContract,
        cursor: &str,
    ) -> Result<FetchOutcome> {
        let url = format!(
            "{}/accounts/{}/transactions?cursor={}&order=asc&limit={}&include_failed=true",
            self.base_url, contract.contract_id, cursor, self.limit
        );

        #[cfg(feature = "metrics")]
        let started = std::time::Instant::now();
        let response = self.client.get(&url).send().await;
        #[cfg(feature = "metrics")]
        metrics::observe_horizon_request(
            contract.network.as_str(),
            started.elapsed().as_secs_f64(),
        );
        let response = response.with_context(|| format!("GET {} failed", url))?;

        if response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            let retry_after = response
                .headers()
                .get("Retry-After")
                .and_then(|value| value.to_str().ok());
            let (requested_delay, applied_delay) = retry_after_delay(retry_after, Utc::now());
            warn!(
                contract = %contract.label,
                retry_after = ?retry_after,
                requested_delay = ?requested_delay,
                applied_delay_secs = applied_delay.as_secs(),
                "Horizon returned 429 — rate limited"
            );
            #[cfg(feature = "metrics")]
            metrics::inc_horizon_rate_limited(&contract.label, contract.network.as_str());
            return Ok(FetchOutcome::RateLimited {
                retry_after: applied_delay,
            });
        }

        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(horizon_http_error(status, &url, &body));
        }

        let page: HorizonPage = response
            .json()
            .await
            .with_context(|| format!("failed to parse Horizon response from {}", url))?;
/// Match `text` against a `pattern` that may contain `*` (any sequence of
/// characters) and `?` (exactly one character). All other characters are
/// matched literally, case-sensitively.
fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    glob_match_inner(&p, &t)
}

        let records = page._embedded.records;
        if records.is_empty() {
            return Ok(FetchOutcome::Page(TransactionPage {
                records,
                next_cursor: None,
            }));
        }
        let next_cursor = if records.len() < self.limit {
            None
        } else {
            records.last().map(|r| r.tx.paging_token.clone())
        };
        Ok(FetchOutcome::Page(TransactionPage {
            records,
            next_cursor,
        }))
    }
}

// ── Per-contract poll ─────────────────────────────────────────────────────────

#[derive(Default, Clone)]
pub struct ContractPollState {
    pub last_seen: Option<chrono::DateTime<chrono::Utc>>,
    pub no_activity_states: Vec<NoActivityState>,
    pub suppressor: WarningSuppressor,
    pub rates: RateTracker,
    pub suppressed: u64,
    pub last_ledger: Option<u32>,
    pub backlogged: bool,
}

const LEDGER_LAG_WARN_ENV: &str = "TXWATCH_LEDGER_LAG_WARN_THRESHOLD";
const DEFAULT_LEDGER_LAG_WARN_THRESHOLD: u64 = 720;

fn ledger_lag_warn_threshold_from_env() -> u64 {
    std::env::var(LEDGER_LAG_WARN_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_LEDGER_LAG_WARN_THRESHOLD)
}
// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use chrono::Datelike;
    use txwatch_config::{AlertRule, RuleEntry, Severity};

    fn make_tx(
        successful: bool,
        function_names: &[&str],
        amount_stroops: Option<u64>,
    ) -> EnrichedTransaction {
        let function_names: Vec<String> = function_names.iter().map(|s| s.to_string()).collect();

        EnrichedTransaction {
            hash: "abc123".into(),
            timestamp: "2024-01-15T12:00:00Z".parse().unwrap(),
            successful,
            paging_token: "100".into(),
            function_names: function_names.iter().map(|s| s.to_string()).collect(),
            invocations: Vec::new(),
            amount_stroops,
            fee_charged_stroops: None,
            source_account: None,
            fee_account: None,
            ledger: None,
            memo: None,
            memo_type: None,
            operation_count: None,
            watched_contract_id: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4".into(),
            events: vec![],
            contract_transfers: vec![],
            wasm_upgrade: None,
            enrichment_incomplete: false,
        }
    }

async fn ledger_lag(
    client: &Client,
    contract: &WatchedContract,
    state: &ContractPollState,
) -> Option<u64> {
    if !state.backlogged {
        return Some(0);
    }
    let last = state.last_ledger?;
    let url = format!("{}/", poll_base_url(contract));
    let latest = async {
        let root: serde_json::Value = client
            .get(&url)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        anyhow::Ok(root["history_latest_ledger"].as_u64())
    }
    .await;
    match latest {
        Ok(Some(latest)) => Some(latest.saturating_sub(u64::from(last))),
        Ok(None) => None,
        Err(error) => {
            debug!(contract = %contract.label, error = %error, "could not fetch Horizon's latest ledger");
            None
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[tracing::instrument(skip(client, source, contract, cursors, state, cooldowns), fields(
    contract    = %contract.label,
    contract_id = %contract.contract_id,
    network     = %contract.network.as_str()
))]
async fn poll_contract<S: TransactionSource + ?Sized>(
    client: &Client,
    source: &S,
    contract: &WatchedContract,
    cursors: &mut HashMap<String, String>,
    state: &mut ContractPollState,
    cooldowns: &mut CooldownTracker,
    max_pages: usize,
    dry_run: bool,
) -> Result<(u64, u64, u64, u64)> {
    let cursor_key = contract.cursor_key();
    let cursor = cursors
        .get(&cursor_key)
        .cloned()
        .unwrap_or_else(|| "now".to_string());

    let poll_base = poll_base_url(contract);
    let canonical_base = contract.network.horizon_base_url();

    let mut tx_count = 0u64;
    let mut alert_count = 0u64;
    let mut webhook_failures = 0u64;
    let mut skipped = 0u64;
    state.suppressed = 0;
    state.backlogged = false;
    let mut events_by_ledger: HashMap<u32, Vec<RpcEvent>> = HashMap::new();
    let mut batch: Vec<txwatch_rules::AlertPayload> = Vec::new();

    let eval_ctx = EvalContext {
        label: &contract.label,
        contract_id: &contract.contract_id,
        network: contract.network.as_str(),
        network_id: contract.network.cursor_id(),
        horizon_base: canonical_base,
        explorer_base: contract.network.explorer_base_url(),
    };

    let mut page_cursor = cursor.clone();
    let mut pages_fetched = 0usize;
    loop {
        if pages_fetched >= max_pages {
            warn!(
                contract = %contract.label,
                max_pages_per_cycle = max_pages,
                "reached max_pages_per_cycle; more transactions may be pending — continuing \
                 from the saved cursor next cycle"
            );
            state.backlogged = true;
            break;
        }

        let page = match source.fetch_page(contract, &page_cursor).await {
            Ok(FetchOutcome::Page(page)) => page,
            Ok(FetchOutcome::Unsupported) => {
                warn!(
                    contract = %contract.label,
                    "no transaction source can serve this contract; see issue #4"
                );
                break;
    /// #44: rule_triggered in the payload and rule.label() must agree for every variant.
    #[test]
    fn rule_label_formats_are_stable() {
        assert_eq!(AlertRule::AnyTransaction.label(), "AnyTransaction");
        assert_eq!(AlertRule::TransactionFailed.label(), "TransactionFailed");
        assert_eq!(
            AlertRule::LargeTransfer {
                threshold_xlm: 10_000,
                threshold_stroops: 10_000 * 10_000_000,
                direction: "any".into(),
            }
            Ok(FetchOutcome::RateLimited { retry_after }) => {
                let error = anyhow::anyhow!(
                    "Horizon rate limited the poll (429); retry after {}s",
                    retry_after.as_secs()
                );
                if pages_fetched == 0 {
                    return Err(error);
                }
                warn!(
                    contract = %contract.label,
                    error = %error,
                    "failed to fetch a later page; continuing from the saved cursor next cycle"
                );
                state.backlogged = true;
                break;
            }
            Err(error) if pages_fetched == 0 => return Err(error),
            Err(error) => {
                warn!(
                    contract = %contract.label,
                    error = %error,
                    "failed to fetch a later page; continuing from the saved cursor next cycle"
                );
                state.backlogged = true;
                break;
            }
        };
        let records = page.records;
        let next_cursor = page.next_cursor;
        pages_fetched += 1;

        if records.is_empty() {
            if pages_fetched == 1 {
                debug!(contract = %contract.label, cursor = %cursor, "no new transactions");
            .label(),
            "AdminFunctionCalled([set_admin, upgrade])"
        );
        assert_eq!(
            AlertRule::HighFee {
                threshold_stroops: 10_000,
                threshold_xlm: None
            }
            break;
        }
        let page_len = records.len();
        info!(contract = %contract.label, count = page_len, "fetched new transactions");

        for record in records {
            let paging_token = record.tx.paging_token.clone();
            let tx_hash = record.tx.hash.clone();

            cursors.insert(cursor_key.clone(), paging_token.clone());

            let details = if !record.operations.is_empty() {
                debug!(contract = %contract.label, tx = %tx_hash, "using inline operations (join=operations)");
                extract_soroban_details(record.operations.clone(), &contract.contract_id).map(
                    |mut details| {
                        details.wasm_upgrade =
                            detect_wasm_upgrade(&record.operations, &contract.contract_id);
                        details
                    },
                )
            } else {
                fetch_soroban_details(client, poll_base, &tx_hash, &contract.contract_id).await
            };
            let details = match details {
                Ok(details) => details,
                Err(error) => {
                    warn!(
                        contract = %contract.label,
                        tx = %tx_hash,
                        error = %error,
                        "could not fetch operation details — evaluating rules without them"
                    );
                    #[cfg(feature = "metrics")]
                    metrics::inc_transactions_degraded(&contract.label, contract.network.as_str());
                    SorobanDetails::default()
                }
            };
            let amount_stroops = details
                .contract_transfers
                .iter()
                .map(|t| t.stroops)
                .reduce(|a, b| a.saturating_add(b));

            let ledger = record.tx.ledger;
            if ledger.is_some() {
                state.last_ledger = ledger;
            }
            let mut enriched = match EnrichedTransaction::from_horizon(
                record.tx,
                details.function_names,
                amount_stroops,
                None,
            ) {
                Ok(t) => t,
                Err(e) => {
                    warn!(contract = %contract.label, tx = %tx_hash, error = %e,
                        "skipping transaction due to enrichment error");
                    skipped += 1;
                    continue;
                }
            };
            enriched.contract_transfers = details
                .contract_transfers
                .into_iter()
                .map(|t| txwatch_rules::ContractTransfer {
                    from: if t.direction == "out" {
                        contract.contract_id.clone()
                    } else {
                        String::new()
                    },
                    to: if t.direction == "in" {
                        contract.contract_id.clone()
                    } else {
                        String::new()
                    },
                    amount_stroops: t.stroops,
                })
                .collect();
            enriched.wasm_upgrade = details.wasm_upgrade.map(|u| txwatch_rules::WasmUpgrade {
                contract_id: contract.contract_id.clone(),
                old_wasm_hash: u.old_wasm_hash,
                new_wasm_hash: u.new_wasm_hash,
            });
            enriched.watched_contract_id = contract.contract_id.clone();

            state.last_seen = Some(
                state
                    .last_seen
                    .map(|prev| prev.max(enriched.timestamp))
                    .unwrap_or(enriched.timestamp),
            );

            tx_count += 1;

            let enriched = if contract.needs_events() {
                let events =
                    transaction_events(client, contract, &tx_hash, ledger, &mut events_by_ledger)
                        .await;
                enriched.with_events(events)
            } else {
                enriched
            };
            let mut payloads = evaluate(
                &eval_ctx,
                &contract.rules,
                &enriched,
                Some(&state.suppressor),
            );
            payloads.extend(state.rates.evaluate(
                &eval_ctx,
                &contract.rules,
                &enriched,
                chrono::Utc::now(),
            ));

            if payloads.is_empty() {
                debug!(contract = %contract.label, tx = %tx_hash,
                    "transaction evaluated but no rules matched");
            }
            let mut matched: Vec<(String, String)> = payloads
                .iter()
                .map(|p| (p.rule_triggered.clone(), p.rule_type.clone()))
                .collect();
            let payloads = cooldowns.apply(&contract.rules, payloads, chrono::Utc::now());
            for payload in &payloads {
                if let Some(i) = matched
                    .iter()
                    .position(|(rule, _)| *rule == payload.rule_triggered)
                {
                    matched.swap_remove(i);
                }
            }
            state.suppressed += matched.len() as u64;
            #[cfg(feature = "metrics")]
            for (_, rule_type) in &matched {
                metrics::inc_alerts_suppressed(
                    &contract.label,
                    contract.network.as_str(),
                    rule_type,
                );
            .rule_type(),
            "AdminFunctionCalled"
        );
        assert_eq!(
            AlertRule::HighFee {
                threshold_stroops: 1,
                threshold_xlm: None
            }

            for payload in payloads {
                alert_count += 1;
                if contract.batch_alerts {
                    batch.push(payload);
                } else {
                    deliver_payload(client, contract, &payload, dry_run, &mut webhook_failures)
                        .await;
                }
            }
    /// #44: payload rule_triggered must equal AlertRule::label() for every variant.
    #[test]
    fn payload_rule_triggered_matches_alert_rule_label_for_every_variant() {
        let rules: &[AlertRule] = &[
            AlertRule::AnyTransaction,
            AlertRule::TransactionFailed,
            AlertRule::LargeTransfer {
                threshold_xlm: 10_000,
                threshold_stroops: 10_000 * 10_000_000,
                direction: "any".into(),
            },
            AlertRule::FunctionCalled {
                function_name: "withdraw".into(),
                match_mode: FunctionMatchMode::default(),
                args: vec![],
            },
            AlertRule::AdminFunctionCalled {
                function_names: vec!["set_admin".into(), "upgrade".into()],
            },
            AlertRule::HighFee {
                threshold_stroops: 50_000,
                threshold_xlm: None,
            },
        ];
        // A transaction that will satisfy every rule.
        let mut tx = EnrichedTransaction {
            hash: "abc123".into(),
            timestamp: "2024-01-15T12:00:00Z".parse().unwrap(),
            successful: false,
            paging_token: "1".into(),
            function_names: vec!["withdraw".into(), "set_admin".into()],
            invocations: Vec::new(),
            amount_stroops: Some(100_000_000_000_000),
            fee_charged_stroops: Some(50_000),
            source_account: None,
            fee_account: None,
            ledger: None,
            memo: None,
            memo_type: None,
            operation_count: None,
            watched_contract_id: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            events: vec![],
            contract_transfers: vec![],
            wasm_upgrade: None,
            enrichment_incomplete: false,
        };
        tx.successful = false; // satisfies TransactionFailed

        let ctx = EvalContext {
            label: "L",
            contract_id: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            network: "testnet",
            network_id: "testnet".into(),
            horizon_base: "https://horizon-testnet.stellar.org",
            explorer_base: Some("https://stellar.expert/explorer/testnet"),
        };
        for rule in rules {
            let payloads = evaluate(&ctx, std::slice::from_ref(&rule), &tx, None);
            assert_eq!(
                payloads.len(),
                1,
                "rule {:?} should fire on the test transaction",
                rule.rule_type()
            );
            assert_eq!(
                payloads[0].rule_triggered,
                rule.label(),
                "payload rule_triggered must equal AlertRule::label() for {:?}",
                rule.rule_type()
            );
            assert_eq!(
                payloads[0].rule_type,
                rule.rule_type(),
                "payload rule_type must equal AlertRule::rule_type() for {:?}",
                rule.rule_type()
            );
        }

        if page_len < HORIZON_PAGE_LIMIT {
            break;
        }
        match next_cursor {
            Some(next) => page_cursor = next,
            None => break,
        }
    }

    // ── NoActivity poll-cycle check ───────────────────────────────────────────
    let now = chrono::Utc::now();
    // Ensure we have enough slots for all rules.
    if state.no_activity_states.len() < contract.rules.len() {
        state
            .no_activity_states
            .resize_with(contract.rules.len(), Default::default);
    }
    for (idx, rule) in contract.rules.iter().enumerate() {
        if !matches!(rule.rule, txwatch_config::AlertRule::NoActivity { .. }) {
            continue;
        }
        // Issue #556: a disabled NoActivity rule must not fire — the
        // documented way of silencing a rule is `enabled = false`, and
        // skipping the check here is what makes that work for this rule
        // type. Also clear any stored incident state so that a rule which
        // was alerting and then disabled does not fire a spurious recovery
        // if it is re-enabled later: the state must start from Active.
        if !rule.enabled {
            state.no_activity_states[idx] = txwatch_rules::NoActivityState::default();
            continue;
        }
        if let Some(payload) = check_no_activity(
            &rule.rule,
            idx,
            state.last_seen,
            now,
            &mut state.no_activity_states[idx],
            &eval_ctx,
        ) {
            let resolved = payload.resolved;
            if resolved {
                info!(contract = %contract.label, rule = %payload.rule_triggered,
                    "NoActivity resolved — activity resumed");
            } else {
                info!(contract = %contract.label, rule = %payload.rule_triggered,
                    "NoActivity threshold exceeded — firing alert");
            }
            alert_count += 1;
            if contract.batch_alerts {
                batch.push(payload);
            } else {
                deliver_payload(client, contract, &payload, dry_run, &mut webhook_failures).await;
            }
        }
    }

    let summaries = cooldowns.check_summaries(&contract.rules, &eval_ctx, now);
    for summary in summaries {
        info!(
            contract = %contract.label,
            rule = %summary.rule_triggered,
            suppressed = summary.suppressed_count,
            "cooldown expired with suppressed matches — firing summary alert"
        );
        alert_count += 1;
        if contract.batch_alerts {
            batch.push(summary);
        } else {
            deliver_payload(client, contract, &summary, dry_run, &mut webhook_failures).await;
        }
    }

    for chunk in batch.chunks(MAX_BATCH_SIZE) {
        if dry_run {
            info!(contract = %contract.label, alerts = chunk.len(),
                "dry-run enabled: not sending batched webhook");
            continue;
        }
        info!(contract = %contract.label, alerts = chunk.len(), "sending batched webhook");
        let (_shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        #[cfg(feature = "metrics")]
        let started = std::time::Instant::now();
        let Some(url) = contract.webhook_url.as_deref() else {
            warn!(contract = %contract.label, "batch_alerts is set but no webhook_url is configured");
            continue;
        };
        let delivery = send_webhook_batch(
            client,
            url,
            chunk,
            contract.webhook_secret.as_deref(),
            shutdown_rx,
        )
        .await;
        #[cfg(feature = "metrics")]
        metrics::record_webhook_delivery(
            &contract.label,
            "txwatch",
            "0",
            delivery.is_ok(),
            started.elapsed().as_secs_f64(),
        );
        if let Err(e) = delivery {
            error!(contract = %contract.label, alerts = chunk.len(), error = %e,
                "batched webhook delivery failed");
            webhook_failures += 1;
            #[cfg(feature = "metrics")]
            metrics::inc_webhook_failures(&contract.label, contract.network.as_str());
        }
    }

    if tx_count > 0 {
        info!(contract = %contract.label, transactions = tx_count, alerts = alert_count,
            "poll cycle complete");
    #[test]
    fn large_transfer_overflow_is_handled_gracefully() {
        let tx = make_tx(true, &[], Some(1_000_000_000_000_000));
        let payloads = run(
            &[entry(AlertRule::LargeTransfer {
                threshold_xlm: u64::MAX,
                threshold_stroops: u64::MAX,
                direction: "any".into(),
            })],
            &tx,
        );
        assert!(payloads.is_empty());
    }

    Ok((tx_count, alert_count, webhook_failures, skipped))
}

pub async fn deliver_alert(
    client: &Client,
    contract: &WatchedContract,
    payload: &txwatch_rules::AlertPayload,
) -> u64 {
    let mut failures = 0u64;
    deliver_payload(client, contract, payload, false, &mut failures).await;
    failures
}

async fn deliver_payload(
    client: &Client,
    contract: &WatchedContract,
    payload: &txwatch_rules::AlertPayload,
    dry_run: bool,
    webhook_failures: &mut u64,
) {
    info!(contract = %contract.label, rule = %payload.rule_triggered,
        tx = %payload.transaction_hash, "rule matched");

    if dry_run {
        info!(contract = %contract.label, rule = %payload.rule_triggered,
            tx = %payload.transaction_hash, "dry-run enabled: not sending webhook");
        return;
    }
    info!(contract = %contract.label, rule = %payload.rule_triggered,
        tx = %payload.transaction_hash, "rule fired — sending webhook");

    let destinations: Vec<WebhookDestination> = match (
        &payload.effective_webhook_url,
        &payload.effective_webhook_secret,
    ) {
        (Some(url), secret) => {
            let mut d = contract.destinations();
            if let Some(first) = d.first_mut() {
                first.url = url.clone();
                if let Some(secret) = secret {
                    first.secret = Some(secret.clone());
                }
            }
            d
        }
        (None, _) => contract.destinations(),
    };
    if destinations.is_empty() {
        warn!(contract = %contract.label, "no webhook destination configured — dropping alert");
        return;
    }
    let destinations: Vec<WebhookDestination> = destinations
        .into_iter()
        .filter(|d| d.accepts(payload.severity.as_ref(), &payload.rule_type))
        .collect();

    *webhook_failures += deliver_to_all(client, contract, &destinations, payload).await;
}

async fn deliver_to_all(
    client: &Client,
    contract: &WatchedContract,
    destinations: &[WebhookDestination],
    payload: &txwatch_rules::AlertPayload,
) -> u64 {
    let deliveries = destinations
        .iter()
        .enumerate()
        .map(|(index, destination)| async move {
            let (_shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
            #[cfg(feature = "metrics")]
            let started = std::time::Instant::now();
            let delivery = send_to_destination(client, destination, payload, shutdown_rx).await;
            #[cfg(feature = "metrics")]
            metrics::record_webhook_delivery(
                &contract.label,
                &destination.format.to_string(),
                &index.to_string(),
                delivery.is_ok(),
                started.elapsed().as_secs_f64(),
            );
            #[cfg(not(feature = "metrics"))]
            let _ = index;
            (destination, delivery)
        });

    let mut failures = 0;
    for (destination, delivery) in futures::future::join_all(deliveries).await {
        if let Err(e) = delivery {
            error!(contract = %contract.label, rule = %payload.rule_triggered,
                tx = %payload.transaction_hash, url = %destination.url,
                format = %destination.format, error = %e, "webhook delivery failed");
            failures += 1;
            #[cfg(feature = "metrics")]
            metrics::inc_webhook_failures(&contract.label, contract.network.as_str());
        }
    }
    failures
}

// ── Replay ────────────────────────────────────────────────────────────────────

pub async fn replay_transaction(
    client: &Client,
    contract: &WatchedContract,
    tx_hash: &str,
    force: bool,
) -> Result<Vec<txwatch_rules::AlertPayload>> {
    let base = contract
        .horizon_base_url_override
        .as_deref()
        .unwrap_or_else(|| contract.network.horizon_base_url());
    let url = format!("{}/transactions/{}", base, tx_hash);

    let response = client
        .get(&url)
        .send()
        .await
        .with_context(|| format!("GET {} failed", url))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        anyhow::bail!(
            "transaction {} not found on {}",
            tx_hash,
            contract.network.as_str()
        );
    }
    let tx: HorizonTransaction = response
        .error_for_status()
        .with_context(|| format!("GET {} failed", url))?
        .json()
        .await
        .with_context(|| format!("failed to parse Horizon transaction from {}", url))?;

    let details = fetch_soroban_details(client, base, tx_hash, &contract.contract_id).await?;
    if !details.involves_contract && !force {
        anyhow::bail!(
            "transaction {} does not appear to involve contract '{}' ({}); pass --force to replay anyway",
            tx_hash,
            contract.label,
            contract.contract_id
        );
    }
    let amount_stroops = details
        .contract_transfers
        .iter()
        .map(|t| t.stroops)
        .reduce(|a, b| a.saturating_add(b));
    let ledger = tx.ledger;
    let mut enriched =
        EnrichedTransaction::from_horizon(tx, details.function_names, amount_stroops, None)?;
    enriched.contract_transfers = details
        .contract_transfers
        .into_iter()
        .map(|t| txwatch_rules::ContractTransfer {
            from: if t.direction == "out" {
                contract.contract_id.clone()
            } else {
                String::new()
            },
            to: if t.direction == "in" {
                contract.contract_id.clone()
            } else {
                String::new()
            },
            amount_stroops: t.stroops,
        })
        .collect();
    enriched.wasm_upgrade = details.wasm_upgrade.map(|u| txwatch_rules::WasmUpgrade {
        contract_id: contract.contract_id.clone(),
        old_wasm_hash: u.old_wasm_hash,
        new_wasm_hash: u.new_wasm_hash,
    });
    enriched.watched_contract_id = contract.contract_id.clone();
    if contract.needs_events() {
        let events =
            transaction_events(client, contract, tx_hash, ledger, &mut HashMap::new()).await;
        enriched = enriched.with_events(events);
    }

    Ok(evaluate_contract(
        contract,
        contract.network.horizon_base_url(),
        &enriched,
    ))
}

fn evaluate_contract(
    contract: &WatchedContract,
    horizon_base: &str,
    tx: &EnrichedTransaction,
) -> Vec<txwatch_rules::AlertPayload> {
    let ctx = EvalContext {
        label: &contract.label,
        contract_id: &contract.contract_id,
        network: contract.network.as_str(),
        network_id: contract.network.cursor_id(),
        horizon_base,
        explorer_base: contract.network.explorer_base_url(),
    };
    let mut payloads = evaluate(&ctx, &contract.rules, tx, None);
    if contract.network.explorer_base_url().is_none() {
        for payload in &mut payloads {
            payload.explorer_link = payload.horizon_link.clone();
        }
    }
    payloads
}

// ── Soroban operation enrichment ──────────────────────────────────────────────

fn is_native(asset_type: &Option<String>) -> bool {
    asset_type.as_deref() == Some("native")
}
    #[test]
    fn url_fields_have_no_trailing_slash_and_exact_format() {
        // Verify both link fields are normalised even when base URLs have trailing slashes.
        fn run_with_bases(horizon_base: &str, explorer_base: Option<&str>) -> AlertPayload {
            let tx = EnrichedTransaction {
                hash: "deadbeef".into(),
                timestamp: "2024-01-15T12:00:00Z".parse().unwrap(),
                successful: true,
                paging_token: "1".into(),
                function_names: vec![],
                invocations: Vec::new(),
                amount_stroops: None,
                fee_charged_stroops: None,
                source_account: None,
                fee_account: None,
                ledger: None,
                memo: None,
                memo_type: None,
                operation_count: None,
                watched_contract_id: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
                    .into(),
                events: vec![],
                contract_transfers: vec![],
                wasm_upgrade: None,
                enrichment_incomplete: false,
            };
            let rules = vec![entry(AlertRule::AnyTransaction)];
            let ctx = EvalContext {
                label: "L",
                contract_id: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4",
                network: "testnet",
                network_id: "testnet".into(),
                horizon_base,
                explorer_base,
            };
            let mut payloads = evaluate(&ctx, &rules, &tx, None);
            payloads.remove(0)
        }

#[derive(Debug, Clone, PartialEq, Eq)]
struct NativeTransfer {
    from: Option<String>,
    to: Option<String>,
    stroops: u64,
}

fn native_transfers_moved(op: &HorizonOperation) -> Result<Vec<NativeTransfer>> {
    let mut transfers = Vec::new();
    match op.op_type.as_str() {
        "payment" => {
            if op.asset_type.as_deref() == Some("native") {
                if let Some(stroops) = op.amount.as_deref().map(parse_stroops).transpose()? {
                    transfers.push(NativeTransfer {
                        from: op.from.clone(),
                        to: op.to.clone(),
                        stroops,
                    });
                }
            }
        }
        "create_account" => {
            if let Some(stroops) = op
                .starting_balance
                .as_deref()
                .map(parse_stroops)
                .transpose()?
            {
                transfers.push(NativeTransfer {
                    from: op.funder.clone(),
                    to: op.account.clone(),
                    stroops,
                });
        // With trailing slash — must produce identical output
        let p2 = run_with_bases(
            "https://horizon-testnet.stellar.org/",
            Some("https://stellar.expert/explorer/testnet/"),
        );
        assert_eq!(p.horizon_link, p2.horizon_link);
        assert_eq!(p.explorer_link, p2.explorer_link);
    }

    #[test]
    fn high_fee_fires_at_threshold() {
        let mut tx = make_tx(true, &[], None);
        tx.fee_charged_stroops = Some(10_000);
        let payloads = run(
            &[entry(AlertRule::HighFee {
                threshold_stroops: 10_000,
                threshold_xlm: None,
            })],
            &tx,
        );
        assert_eq!(payloads.len(), 1);
        assert!(payloads[0].rule_triggered.contains("HighFee"));
    }

    #[test]
    fn high_fee_does_not_fire_below_threshold() {
        let mut tx = make_tx(true, &[], None);
        tx.fee_charged_stroops = Some(9_999);
        let payloads = run(
            &[entry(AlertRule::HighFee {
                threshold_stroops: 10_000,
                threshold_xlm: None,
            })],
            &tx,
        );
        assert!(payloads.is_empty());
    }

    #[test]
    fn high_fee_no_fee_does_not_fire() {
        let tx = make_tx(true, &[], None);
        let payloads = run(
            &[entry(AlertRule::HighFee {
                threshold_stroops: 1,
                threshold_xlm: None,
            })],
            &tx,
        );
        assert!(payloads.is_empty());
    }

    #[test]
    fn enriched_transaction_parses_timestamp() {
        let raw = HorizonTransaction {
            hash: "h1".into(),
            created_at: "2024-06-01T00:00:00Z".into(),
            successful: true,
            paging_token: "1".into(),
            fee_charged: Some("100".into()),
            source_account: Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into()),
            fee_account: None,
            envelope_xdr: None,
            result_xdr: None,
            ledger: None,
            ..Default::default()
        };
        let enriched = EnrichedTransaction::from_horizon(raw, vec![], None, None).unwrap();
        assert_eq!(enriched.timestamp.year(), 2024);
        assert!(enriched.source_account.is_some());
    }

    /// Issue #65: from_horizon must return Err when created_at is not a valid RFC 3339 timestamp.
    #[test]
    fn from_horizon_rejects_invalid_timestamp() {
        let raw = HorizonTransaction {
            hash: "badhash".into(),
            created_at: "not-a-timestamp".into(),
            successful: true,
            paging_token: "1".into(),
            fee_charged: None,
            source_account: None,
            fee_account: None,
            envelope_xdr: None,
            result_xdr: None,
            ledger: None,
            ..Default::default()
        };
        let result = EnrichedTransaction::from_horizon(raw, vec![], None, None);
        assert!(result.is_err(), "expected Err for invalid timestamp");
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("cannot parse timestamp"),
            "error message should mention 'cannot parse timestamp', got: {}",
            msg
        );
    }

    // ── Issue #77: multiple invoke_host_function ops ──────────────────────────

    #[test]
    fn function_called_fires_when_matching_name_is_second_in_list() {
        // Transaction has two Soroban invocations; rule should match the second
        let tx = make_tx(true, &["deposit", "withdraw"], None);
        let payloads = run(
            &[entry(AlertRule::FunctionCalled {
                function_name: "withdraw".into(),
                match_mode: FunctionMatchMode::default(),
                args: vec![],
            })],
            &tx,
        );
        assert_eq!(payloads.len(), 1);
        assert_eq!(payloads[0].function_names, vec!["deposit", "withdraw"]);
    }

    #[test]
    fn function_called_does_not_fire_when_no_names_match() {
        let tx = make_tx(true, &["deposit", "transfer"], None);
        let payloads = run(
            &[entry(AlertRule::FunctionCalled {
                function_name: "withdraw".into(),
                match_mode: FunctionMatchMode::default(),
                args: vec![],
            })],
            &tx,
        );
        assert!(payloads.is_empty());
    }

    #[test]
    fn admin_function_called_fires_on_any_of_multiple_invocations() {
        // Two invocations; only the second is an admin function
        let tx = make_tx(true, &["transfer", "set_admin"], None);
        let payloads = run(
            &[entry(AlertRule::AdminFunctionCalled {
                function_names: vec!["set_admin".into(), "upgrade".into()],
            })],
            &tx,
        );
        assert_eq!(payloads.len(), 1);
    }

    #[test]
    fn payload_function_names_contains_all_invocations() {
        let tx = make_tx(true, &["foo", "bar", "baz"], None);
        let payloads = run(&[entry(AlertRule::AnyTransaction)], &tx);
        assert_eq!(payloads[0].function_names, vec!["foo", "bar", "baz"]);
        // function_name (singular) is the first for backward compat
        assert_eq!(payloads[0].function_name.as_deref(), Some("foo"));
    }

    // ── Issue #46: amount_xlm_decimal and amount_stroops fields ──────────────

    #[test]
    fn amount_xlm_decimal_is_formatted_with_7_decimal_places() {
        // 9,999 XLM + 9,900,000 stroops = 9999.9900000
        let tx = make_tx(true, &[], Some(99_999_900_000));
        let payloads = run(
            &[AlertRule::LargeTransfer {
                threshold_xlm: 1,
                threshold_stroops: 10_000_000,
                direction: "any".into(),
            }],
            &tx,
        );
        assert_eq!(payloads.len(), 1);
        // amount_xlm truncates the fractional part
        assert_eq!(payloads[0].amount_xlm, Some(9_999));
        // amount_xlm_decimal is precise
        assert_eq!(
            payloads[0].amount_xlm_decimal.as_deref(),
            Some("9999.9900000")
        );
        // amount_stroops is the raw value
        assert_eq!(payloads[0].amount_stroops, Some(99_999_900_000));
    }

    #[test]
    fn amount_xlm_decimal_is_none_when_no_amount() {
        let tx = make_tx(true, &[], None);
        let payloads = run(&[AlertRule::AnyTransaction], &tx);
        assert_eq!(payloads.len(), 1);
        assert_eq!(payloads[0].amount_xlm, None);
        assert_eq!(payloads[0].amount_xlm_decimal, None);
        assert_eq!(payloads[0].amount_stroops, None);
    }

    #[test]
    fn sub_xlm_amount_is_not_zero_in_decimal_field() {
        // Less than 1 XLM — amount_xlm truncates to 0 but decimal is correct
        let tx = make_tx(true, &[], Some(5_000_000)); // 0.5 XLM
        let payloads = run(&[AlertRule::AnyTransaction], &tx);
        assert_eq!(payloads[0].amount_xlm, Some(0));
        assert_eq!(payloads[0].amount_xlm_decimal.as_deref(), Some("0.5000000"));
    }

    /// Issue #564: `amount_stroops`, `amount_xlm` and `amount_xlm_decimal`
    /// must all describe the same value — the per-direction amount the
    /// `LargeTransfer` rule fired on, not the transaction total.
    #[test]
    fn amount_fields_agree_for_mixed_direction_transfers() {
        let mut tx = make_tx(true, &[], None);
        tx.watched_contract_id = "CWATCHED".into();
        tx.contract_transfers = vec![
            ContractTransfer {
                from: "GUSER".into(),
                to: "CWATCHED".into(),
                amount_stroops: 10_000_000_000, // 1,000 XLM in
            },
            ContractTransfer {
                from: "CWATCHED".into(),
                to: "GOTHER".into(),
                amount_stroops: 9_000_000_000, // 900 XLM out
            },
        ];
        // The transaction total (1,900 XLM) must NOT appear in any field.
        let rule = |direction: &str| {
            entry(AlertRule::LargeTransfer {
                threshold_xlm: 100,
                threshold_stroops: 1_000_000_000,
                direction: direction.into(),
            })
        };

        // Direction = "in": all three fields must be the inflow only.
        let inbound = run(&[rule("in")], &tx);
        assert_eq!(inbound.len(), 1);
        assert_eq!(inbound[0].amount_stroops, Some(10_000_000_000));
        assert_eq!(inbound[0].amount_xlm, Some(1_000));
        assert_eq!(
            inbound[0].amount_xlm_decimal.as_deref(),
            Some("1000.0000000")
        );

        // Direction = "out": all three fields must be the outflow only.
        let outbound = run(&[rule("out")], &tx);
        assert_eq!(outbound.len(), 1);
        assert_eq!(outbound[0].amount_stroops, Some(9_000_000_000));
        assert_eq!(outbound[0].amount_xlm, Some(900));
        assert_eq!(
            outbound[0].amount_xlm_decimal.as_deref(),
            Some("900.0000000")
        );

        // Direction = "any": the sum of both legs, still internally consistent.
        let any = run(&[rule("any")], &tx);
        assert_eq!(any.len(), 1);
        assert_eq!(any[0].amount_stroops, Some(19_000_000_000));
        assert_eq!(any[0].amount_xlm, Some(1_900));
        assert_eq!(
            any[0].amount_xlm_decimal.as_deref(),
            Some("1900.0000000")
        );

        // Cross-check: for every payload, amount_stroops / 10^7 == amount_xlm
        // and the decimal string is the exact representation of stroops.
        for payloads in [&inbound, &outbound, &any] {
            let p = &payloads[0];
            let s = p.amount_stroops.unwrap();
            assert_eq!(p.amount_xlm, Some(s / 10_000_000));
            assert_eq!(
                p.amount_xlm_decimal.as_deref(),
                Some(format!("{}.{:07}", s / 10_000_000, s % 10_000_000).as_str()),
            );
        }

        // A non-LargeTransfer rule must still report the transaction total
        // (the old behaviour is preserved for other rules).
        let any_tx = run(&[entry(AlertRule::AnyTransaction)], &tx);
        assert_eq!(any_tx.len(), 1);
        // `tx.amount_stroops` was never set, so the payload carries None —
        // this documents that the total-based fields keep working as before.
        assert_eq!(any_tx[0].amount_stroops, None);
    }

    #[test]
    fn alert_payload_serialises_to_valid_json_with_all_fields_present() {
        let mut payload = AlertPayload::default();
        payload.schema_version = 1;
        payload.alert_id = "0123456789abcdef0123456789abcdef".into();
        payload.label = "My Contract".into();
        payload.contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4".into();
        payload.network = "testnet".into();
        payload.rule_type = "LargeTransfer".into();
        payload.rule_triggered = "LargeTransfer(>=10000XLM)".into();
        payload.transaction_hash = "abc123".into();
        payload.function_name = Some("transfer".into());
        payload.function_names = vec!["transfer".into()];
        payload.amount_xlm = Some(15000);
        payload.amount_stroops = Some(150_000_000_000_000);
        payload.amount_xlm_decimal = Some("15000.0000000".into());
        payload.fee_charged_stroops = Some(50000);
        payload.source_account =
            Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into());
        payload.timestamp = 1705316096;
        payload.timestamp_iso = "2024-01-15T12:00:00Z".into();
        payload.horizon_link =
            "https://horizon-testnet.stellar.org/transactions/abc123".into();
        payload.explorer_link = "https://stellar.expert/explorer/testnet/tx/abc123".into();

        let json = serde_json::to_value(payload).expect("serialize AlertPayload to JSON");
        let obj = json
            .as_object()
            .expect("AlertPayload should serialize to a JSON object");

        assert_eq!(obj["schema_version"].as_u64(), Some(1));
        assert!(
            obj["alert_id"].as_str().is_some(),
            "alert_id must be present"
        );
        assert_eq!(obj["label"].as_str(), Some("My Contract"));
        assert_eq!(
            obj["contract_id"].as_str(),
            Some("CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4")
        );
        assert_eq!(obj["network"].as_str(), Some("testnet"));
        assert_eq!(obj["rule_type"].as_str(), Some("LargeTransfer"));
        assert_eq!(
            obj["rule_triggered"].as_str(),
            Some("LargeTransfer(>=10000XLM)")
        );
        assert_eq!(obj["transaction_hash"].as_str(), Some("abc123"));
        assert_eq!(obj["function_name"].as_str(), Some("transfer"));
        assert_eq!(obj["function_names"].as_array().map(|a| a.len()), Some(1));
        assert_eq!(obj["amount_xlm"].as_u64(), Some(15000));
        assert_eq!(obj["amount_stroops"].as_u64(), Some(150_000_000_000_000));
        assert_eq!(obj["amount_xlm_decimal"].as_str(), Some("15000.0000000"));
        assert_eq!(obj["fee_charged_stroops"].as_u64(), Some(50000));
        assert_eq!(obj["timestamp"].as_i64(), Some(1705316096));
        assert_eq!(obj["timestamp_iso"].as_str(), Some("2024-01-15T12:00:00Z"));
        assert_eq!(
            obj["horizon_link"].as_str(),
            Some("https://horizon-testnet.stellar.org/transactions/abc123")
        );
        assert_eq!(
            obj["explorer_link"].as_str(),
            Some("https://stellar.expert/explorer/testnet/tx/abc123")
        );
        // source_account should be present when set
        assert_eq!(
            obj["source_account"].as_str(),
            Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN")
        );
        // effective_webhook_url/secret are skipped in serialization
        assert!(!obj.contains_key("effective_webhook_url"));
        assert!(!obj.contains_key("effective_webhook_secret"));
    }

    // ── Issue #54: disabled rules are skipped ────────────────────────────────

    #[test]
    fn disabled_rule_is_skipped() {
        let tx = make_tx(true, &[], None);
        let rules = vec![RuleEntry {
            enabled: false,
            webhook_url: None,
            webhook_secret: None,
            severity: None,
            rule: AlertRule::AnyTransaction,
        }];
        let payloads = run(&rules, &tx);
        assert!(payloads.is_empty(), "disabled rule must not fire");
    }

    #[test]
    fn enabled_rule_fires() {
        let tx = make_tx(true, &[], None);
        let rules = vec![RuleEntry {
            enabled: true,
            webhook_url: None,
            webhook_secret: None,
            severity: None,
            rule: AlertRule::AnyTransaction,
        }];
        let payloads = run(&rules, &tx);
        assert_eq!(payloads.len(), 1);
    }

    // ── Issue #53: per-rule webhook overrides and severity ───────────────────

    #[test]
    fn per_rule_webhook_url_override_is_propagated() {
        let tx = make_tx(true, &[], None);
        let rules = vec![RuleEntry {
            enabled: true,
            webhook_url: Some("https://override.example.com/hook".into()),
            webhook_secret: Some("mysecret".into()),
            severity: Some(Severity::Critical),
            rule: AlertRule::AnyTransaction,
        }];
        let payloads = run(&rules, &tx);
        assert_eq!(payloads.len(), 1);
        assert_eq!(
            payloads[0].effective_webhook_url.as_deref(),
            Some("https://override.example.com/hook")
        );
        assert_eq!(
            payloads[0].effective_webhook_secret.as_deref(),
            Some("mysecret")
        );
        assert_eq!(payloads[0].severity, Some(Severity::Critical));
    }

    #[test]
    fn severity_is_serialized_in_payload() {
        let tx = make_tx(true, &[], None);
        let rules = vec![RuleEntry {
            enabled: true,
            webhook_url: None,
            webhook_secret: None,
            severity: Some(Severity::Warning),
            rule: AlertRule::AnyTransaction,
        }];
        let payloads = run(&rules, &tx);
        let json = serde_json::to_value(&payloads[0]).unwrap();
        assert_eq!(json["severity"].as_str(), Some("warning"));
    }

    // ── Issue #52: composite rules ─────────────────────────────────────────

    #[test]
    fn all_rule_fires_when_all_conditions_match() {
        let tx = make_tx(false, &["withdraw"], Some(200_000_000_000));
        let all_rule = AlertRule::All {
            rules: vec![
                RuleEntry {
                    enabled: true,
                    webhook_url: None,
                    webhook_secret: None,
                    severity: None,
                    rule: AlertRule::FunctionCalled {
                        function_name: "withdraw".into(),
                        match_mode: FunctionMatchMode::default(),
                        args: vec![],
                    },
                },
                RuleEntry {
                    enabled: true,
                    webhook_url: None,
                    webhook_secret: None,
                    severity: None,
                    rule: AlertRule::LargeTransfer {
                        threshold_xlm: 10_000,
                        threshold_stroops: 100000000000,
                        direction: "any".into(),
                    },
                },
            ],
        };
        let payloads = run(&[entry(all_rule)], &tx);
        assert_eq!(payloads.len(), 1);
        assert_eq!(payloads[0].rule_type, "All");
        assert_eq!(
            payloads[0].rule_triggered,
            "All(FunctionCalled(withdraw), LargeTransfer(>=10000XLM))"
        );
    }

    #[test]
    fn all_rule_does_not_fire_when_one_condition_fails() {
        let tx = make_tx(false, &["withdraw"], Some(50_000_000)); // 5 XLM, below threshold
        let all_rule = AlertRule::All {
            rules: vec![
                RuleEntry {
                    enabled: true,
                    webhook_url: None,
                    webhook_secret: None,
                    severity: None,
                    rule: AlertRule::FunctionCalled {
                        function_name: "withdraw".into(),
                        match_mode: FunctionMatchMode::default(),
                        args: vec![],
                    },
                },
                RuleEntry {
                    enabled: true,
                    webhook_url: None,
                    webhook_secret: None,
                    severity: None,
                    rule: AlertRule::LargeTransfer {
                        threshold_xlm: 10_000,
                        threshold_stroops: 100000000000,
                        direction: "any".into(),
                    },
                },
            ],
        };
        let payloads = run(&[entry(all_rule)], &tx);
        assert!(
            payloads.is_empty(),
            "All rule must not fire unless all sub-rules match"
        );
    }

    #[test]
    fn all_rule_does_not_fire_when_all_subrules_are_disabled() {
        let tx = make_tx(true, &[], None);
        let all_rule = AlertRule::All {
            rules: vec![RuleEntry {
                enabled: false,
                webhook_url: None,
                webhook_secret: None,
                severity: None,
                rule: AlertRule::AnyTransaction,
            }],
        };

        let payloads = run(&[entry(all_rule)], &tx);
        assert!(
            payloads.is_empty(),
            "All must not match when it has no enabled sub-rules"
        );
    }

    #[test]
    fn any_rule_fires_when_one_condition_matches() {
        let tx = make_tx(true, &["upgrade"], None);
        let any_rule = AlertRule::Any {
            rules: vec![
                RuleEntry {
                    enabled: true,
                    webhook_url: None,
                    webhook_secret: None,
                    severity: None,
                    rule: AlertRule::FunctionCalled {
                        function_name: "withdraw".into(),
                        match_mode: FunctionMatchMode::default(),
                        args: vec![],
                    },
                },
                RuleEntry {
                    enabled: true,
                    webhook_url: None,
                    webhook_secret: None,
                    severity: None,
                    rule: AlertRule::FunctionCalled {
                        function_name: "upgrade".into(),
                        match_mode: FunctionMatchMode::default(),
                        args: vec![],
                    },
                },
            ],
        };
        let payloads = run(&[entry(any_rule)], &tx);
        assert_eq!(payloads.len(), 1);
        assert_eq!(payloads[0].rule_type, "Any");
    }

    #[test]
    fn any_rule_does_not_fire_when_all_subrules_are_disabled() {
        let tx = make_tx(true, &[], None);
        let any_rule = AlertRule::Any {
            rules: vec![RuleEntry {
                enabled: false,
                webhook_url: None,
                webhook_secret: None,
                severity: None,
                rule: AlertRule::AnyTransaction,
            }],
        };

        let payloads = run(&[entry(any_rule)], &tx);
        assert!(
            payloads.is_empty(),
            "Any must not match when it has no enabled sub-rules"
        );
    }

    #[test]
    fn not_rule_inverts_match() {
        let tx_success = make_tx(true, &[], None);
        let tx_failed = make_tx(false, &[], None);
        let not_rule = AlertRule::Not {
            rule: Box::new(RuleEntry {
                enabled: true,
                webhook_url: None,
                webhook_secret: None,
                severity: None,
                rule: AlertRule::TransactionFailed,
            }),
        };
        // Successful tx should match Not(TransactionFailed)
        let payloads = run(&[entry(not_rule.clone())], &tx_success);
        assert_eq!(payloads.len(), 1);
        assert_eq!(payloads[0].rule_type, "Not");

        // Failed tx should not match Not(TransactionFailed)
        let payloads = run(&[entry(not_rule)], &tx_failed);
        assert!(payloads.is_empty());
    }

    #[test]
    fn composite_disabled_subrule_is_skipped_in_all() {
        // All with one enabled passing and one disabled sub-rule; should still fire
        // because the disabled sub-rule is skipped (treated as trivially true for All).
        let tx = make_tx(true, &["withdraw"], None);
        let all_rule = AlertRule::All {
            rules: vec![
                RuleEntry {
                    enabled: true,
                    webhook_url: None,
                    webhook_secret: None,
                    severity: None,
                    rule: AlertRule::FunctionCalled {
                        function_name: "withdraw".into(),
                        match_mode: FunctionMatchMode::default(),
                        args: vec![],
                    },
                },
                RuleEntry {
                    enabled: false, // disabled — skip this sub-rule
                    webhook_url: None,
                    webhook_secret: None,
                    severity: None,
                    rule: AlertRule::TransactionFailed, // would fail if evaluated
                },
            ],
        };
        let payloads = run(&[entry(all_rule)], &tx);
        assert_eq!(
            payloads.len(),
            1,
            "disabled sub-rules in All should be skipped"
        );
    }

    // ── Issue #565: composite rules keep wasm hashes and in/out breakdown ────

    #[test]
    fn composite_all_collects_wasm_hashes() {
        let mut tx = make_tx(true, &["withdraw"], None);
        tx.watched_contract_id = "CWATCHED".into();
        tx.wasm_upgrade = Some(WasmUpgrade {
            contract_id: "CWATCHED".into(),
            old_wasm_hash: Some("aa".into()),
            new_wasm_hash: Some("bb".into()),
        });
        let rule = entry(AlertRule::All {
            rules: vec![
                entry(AlertRule::ContractUpgraded),
                entry(AlertRule::FunctionCalled {
                    function_name: "withdraw".into(),
                    match_mode: FunctionMatchMode::Exact,
                    args: vec![],
                }),
            ],
        });
        let payloads = run(&[rule], &tx);
        assert_eq!(payloads.len(), 1);
        assert_eq!(payloads[0].rule_type, "All");
        assert_eq!(
            payloads[0].old_wasm_hash.as_deref(),
            Some("aa"),
            "wrapping ContractUpgraded in All must not drop old_wasm_hash"
        );
        assert_eq!(payloads[0].new_wasm_hash.as_deref(), Some("bb"));
    }

    #[test]
    fn composite_any_collects_amount_breakdown() {
        let mut tx = make_tx(true, &[], None);
        tx.watched_contract_id = "CWATCHED".into();
        tx.contract_transfers = vec![
            ContractTransfer {
                from: "GUSER".into(),
                to: "CWATCHED".into(),
                amount_stroops: 10_000_000_000,
            },
            ContractTransfer {
                from: "CWATCHED".into(),
                to: "GOTHER".into(),
                amount_stroops: 9_000_000_000,
            },
        ];
        let rule = entry(AlertRule::Any {
            rules: vec![
                entry(AlertRule::TransactionFailed),
                entry(AlertRule::LargeTransfer {
                    threshold_xlm: 100,
                    threshold_stroops: 1_000_000_000,
                    direction: "any".into(),
                }),
            ],
        });
        let payloads = run(&[rule], &tx);
        assert_eq!(payloads.len(), 1);
        assert_eq!(payloads[0].rule_type, "Any");
        assert_eq!(payloads[0].amount_in_stroops, Some(10_000_000_000));
        assert_eq!(payloads[0].amount_out_stroops, Some(9_000_000_000));
    }

    #[test]
    fn composite_all_collects_amount_breakdown() {
        let mut tx = make_tx(true, &["withdraw"], None);
        tx.watched_contract_id = "CWATCHED".into();
        tx.contract_transfers = vec![ContractTransfer {
            from: "GUSER".into(),
            to: "CWATCHED".into(),
            amount_stroops: 10_000_000_000,
        }];
        let rule = entry(AlertRule::All {
            rules: vec![
                entry(AlertRule::LargeTransfer {
                    threshold_xlm: 100,
                    threshold_stroops: 1_000_000_000,
                    direction: "in".into(),
                }),
                entry(AlertRule::FunctionCalled {
                    function_name: "withdraw".into(),
                    match_mode: FunctionMatchMode::Exact,
                    args: vec![],
                }),
            ],
        });
        let payloads = run(&[rule], &tx);
        assert_eq!(payloads.len(), 1);
        assert_eq!(payloads[0].amount_in_stroops, Some(10_000_000_000));
        assert_eq!(payloads[0].amount_out_stroops, None);
    }

    #[test]
    fn top_level_large_transfer_populates_amount_breakdown() {
        let mut tx = make_tx(true, &[], None);
        tx.watched_contract_id = "CWATCHED".into();
        tx.contract_transfers = vec![
            ContractTransfer {
                from: "GUSER".into(),
                to: "CWATCHED".into(),
                amount_stroops: 10_000_000_000,
            },
            ContractTransfer {
                from: "CWATCHED".into(),
                to: "GOTHER".into(),
                amount_stroops: 9_000_000_000,
            },
        ];
        let payloads = run(
            &[entry(AlertRule::LargeTransfer {
                threshold_xlm: 100,
                threshold_stroops: 1_000_000_000,
                direction: "any".into(),
            })],
            &tx,
        );
        assert_eq!(payloads.len(), 1);
        assert_eq!(payloads[0].amount_in_stroops, Some(10_000_000_000));
        assert_eq!(payloads[0].amount_out_stroops, Some(9_000_000_000));
    }

    #[test]
    fn top_level_contract_upgraded_populates_wasm_hashes() {
        let mut tx = make_tx(true, &[], None);
        tx.watched_contract_id = "CWATCHED".into();
        tx.wasm_upgrade = Some(WasmUpgrade {
            contract_id: "CWATCHED".into(),
            old_wasm_hash: Some("aa".into()),
            new_wasm_hash: Some("bb".into()),
        });
        let payloads = run(&[entry(AlertRule::ContractUpgraded)], &tx);
        assert_eq!(payloads.len(), 1);
        assert_eq!(payloads[0].old_wasm_hash.as_deref(), Some("aa"));
        assert_eq!(payloads[0].new_wasm_hash.as_deref(), Some("bb"));
    }

    #[test]
    fn non_large_transfer_rule_does_not_populate_amount_breakdown() {
        let mut tx = make_tx(true, &[], None);
        tx.watched_contract_id = "CWATCHED".into();
        tx.contract_transfers = vec![ContractTransfer {
            from: "GUSER".into(),
            to: "CWATCHED".into(),
            amount_stroops: 10_000_000_000,
        }];
        let payloads = run(&[entry(AlertRule::AnyTransaction)], &tx);
        assert_eq!(payloads.len(), 1);
        assert_eq!(payloads[0].amount_in_stroops, None);
        assert_eq!(payloads[0].amount_out_stroops, None);
    }

    // ── Issue #51: SourceAccount rule ─────────────────────────────────────────

    #[test]
    fn source_account_allow_fires_on_match() {
        let mut tx = make_tx(true, &[], None);
        tx.source_account = Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into());
        let payloads = run(
            &[entry(AlertRule::SourceAccount {
                mode: txwatch_config::SourceAccountMode::In,
                field: txwatch_config::SourceAccountField::Source,
                accounts: vec![],
                alert_unless: vec![],
                allow: vec!["GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into()],
                deny: vec![],
            })],
            &tx,
        );
        assert_eq!(payloads.len(), 1);
        assert_eq!(payloads[0].rule_type, "SourceAccount");
    }

    #[test]
    fn source_account_allow_does_not_fire_on_mismatch() {
        let mut tx = make_tx(true, &[], None);
        tx.source_account = Some("GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".into());
        let payloads = run(
            &[entry(AlertRule::SourceAccount {
                mode: txwatch_config::SourceAccountMode::In,
                field: txwatch_config::SourceAccountField::Source,
                accounts: vec![],
                alert_unless: vec![],
                allow: vec!["GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into()],
                deny: vec![],
            })],
            &tx,
        );
        assert!(payloads.is_empty());
    }

    #[test]
    fn source_account_deny_fires_on_blocked_address() {
        let mut tx = make_tx(true, &[], None);
        tx.source_account = Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into());
        let payloads = run(
            &[entry(AlertRule::SourceAccount {
                mode: txwatch_config::SourceAccountMode::In,
                field: txwatch_config::SourceAccountField::Source,
                accounts: vec![],
                alert_unless: vec![],
                allow: vec![],
                deny: vec!["GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into()],
            })],
            &tx,
        );
        assert_eq!(payloads.len(), 1);
    }

    #[test]
    fn source_account_deny_does_not_fire_on_allowed_address() {
        let mut tx = make_tx(true, &[], None);
        tx.source_account = Some("GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".into());
        let payloads = run(
            &[entry(AlertRule::SourceAccount {
                mode: txwatch_config::SourceAccountMode::In,
                field: txwatch_config::SourceAccountField::Source,
                accounts: vec![],
                alert_unless: vec![],
                allow: vec![],
                deny: vec!["GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into()],
            })],
            &tx,
        );
        assert!(payloads.is_empty());
    }

    #[test]
    fn source_account_does_not_fire_when_source_is_missing() {
        let tx = make_tx(true, &[], None); // source_account = None
        let payloads = run(
            &[entry(AlertRule::SourceAccount {
                mode: txwatch_config::SourceAccountMode::In,
                field: txwatch_config::SourceAccountField::Source,
                accounts: vec![],
                alert_unless: vec![],
                allow: vec!["GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into()],
                deny: vec![],
            })],
            &tx,
        );
        assert!(
            payloads.is_empty(),
            "SourceAccount must not fire when source_account is None"
        );
    }

    // ── Issue #250: SourceAccount mode="not_in" and alert_unless ─────────────

    #[test]
    fn source_account_mode_not_in_fires_on_unknown_caller() {
        let mut tx = make_tx(true, &[], None);
        tx.source_account = Some("GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".into());
        let payloads = run(
            &[entry(AlertRule::SourceAccount {
                mode: txwatch_config::SourceAccountMode::NotIn,
                field: txwatch_config::SourceAccountField::Source,
                accounts: vec!["GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into()],
                alert_unless: vec![],
                allow: vec![],
                deny: vec![],
            })],
            &tx,
        );
        assert_eq!(payloads.len(), 1);
        assert_eq!(payloads[0].rule_type, "SourceAccount");
    }

    #[test]
    fn source_account_mode_not_in_does_not_fire_on_known_caller() {
        let mut tx = make_tx(true, &[], None);
        tx.source_account = Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into());
        let payloads = run(
            &[entry(AlertRule::SourceAccount {
                mode: txwatch_config::SourceAccountMode::NotIn,
                field: txwatch_config::SourceAccountField::Source,
                accounts: vec!["GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into()],
                alert_unless: vec![],
                allow: vec![],
                deny: vec![],
            })],
            &tx,
        );
        assert!(payloads.is_empty());
    }

    #[test]
    fn source_account_mode_not_in_does_not_fire_when_source_is_missing() {
        let tx = make_tx(true, &[], None); // source_account = None
        let payloads = run(
            &[entry(AlertRule::SourceAccount {
                mode: txwatch_config::SourceAccountMode::NotIn,
                field: txwatch_config::SourceAccountField::Source,
                accounts: vec!["GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into()],
                alert_unless: vec![],
                allow: vec![],
                deny: vec![],
            })],
            &tx,
        );
        assert!(
            payloads.is_empty(),
            "SourceAccount with mode=not_in must not fire when source_account is None"
        );
    }

    #[test]
    fn source_account_alert_unless_fires_on_unknown_caller() {
        let mut tx = make_tx(true, &[], None);
        tx.source_account = Some("GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".into());
        let payloads = run(
            &[entry(AlertRule::SourceAccount {
                mode: txwatch_config::SourceAccountMode::NotIn,
                field: txwatch_config::SourceAccountField::Source,
                accounts: vec![],
                alert_unless: vec!["GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into()],
                allow: vec![],
                deny: vec![],
            })],
            &tx,
        );
        assert_eq!(payloads.len(), 1);
    }

    #[test]
    fn source_account_alert_unless_does_not_fire_on_known_caller() {
        let mut tx = make_tx(true, &[], None);
        tx.source_account = Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into());
        let payloads = run(
            &[entry(AlertRule::SourceAccount {
                mode: txwatch_config::SourceAccountMode::NotIn,
                field: txwatch_config::SourceAccountField::Source,
                accounts: vec![],
                alert_unless: vec!["GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into()],
                allow: vec![],
                deny: vec![],
            })],
            &tx,
        );
        assert!(payloads.is_empty());
    }

    #[test]
    fn source_account_included_in_payload() {
        let mut tx = make_tx(true, &[], None);
        tx.source_account = Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into());
        let payloads = run(&[entry(AlertRule::AnyTransaction)], &tx);
        assert_eq!(
            payloads[0].source_account.as_deref(),
            Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN")
        );
    }

    #[test]
    fn real_alerts_do_not_carry_the_test_marker() {
        let tx = make_tx(true, &[], None);
        let payloads = run(&[entry(AlertRule::AnyTransaction)], &tx);
        let obj = serde_json::to_value(&payloads[0]).unwrap();
        let obj = obj.as_object().unwrap();
        assert!(
            !obj.contains_key("test"),
            "real alerts must not carry the test marker"
        );
    }

    // ── Issue #251: SourceAccount field="fee_account" and fee-bump payload ────

    #[test]
    fn source_account_field_fee_account_fires_on_fee_payer() {
        let mut tx = make_tx(true, &[], None);
        // Horizon fee-bump shape: inner source differs from the fee payer.
        tx.source_account = Some("GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".into());
        tx.fee_account = Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into());
        let payloads = run(
            &[entry(AlertRule::SourceAccount {
                mode: txwatch_config::SourceAccountMode::In,
                field: txwatch_config::SourceAccountField::FeeAccount,
                accounts: vec!["GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into()],
                alert_unless: vec![],
                allow: vec![],
                deny: vec![],
            })],
            &tx,
        );
        assert_eq!(
            payloads.len(),
            1,
            "field=fee_account must match the fee payer of a fee-bump"
        );
    }

    #[test]
    fn source_account_field_fee_account_falls_back_to_source() {
        let mut tx = make_tx(true, &[], None);
        // Non-fee-bump: no fee_account, so fall back to source_account.
        tx.source_account = Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into());
        let payloads = run(
            &[entry(AlertRule::SourceAccount {
                mode: txwatch_config::SourceAccountMode::In,
                field: txwatch_config::SourceAccountField::FeeAccount,
                accounts: vec!["GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into()],
                alert_unless: vec![],
                allow: vec![],
                deny: vec![],
            })],
            &tx,
        );
        assert_eq!(payloads.len(), 1);
    }

    #[test]
    fn fee_account_included_in_payload_when_different_from_source() {
        let mut tx = make_tx(true, &[], None);
        tx.source_account = Some("GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".into());
        tx.fee_account = Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into());
        let payloads = run(&[entry(AlertRule::AnyTransaction)], &tx);
        assert_eq!(
            payloads[0].fee_account.as_deref(),
            Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN"),
            "fee_account must ride along when it differs from source_account"
        );
        let obj = serde_json::to_value(&payloads[0]).unwrap();
        let obj = obj.as_object().unwrap();
        assert!(
            obj.contains_key("fee_account"),
            "fee_account present in JSON when it differs"
        );
    }

    #[test]
    fn fee_account_omitted_from_payload_when_same_as_source() {
        let mut tx = make_tx(true, &[], None);
        tx.source_account = Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into());
        tx.fee_account = tx.source_account.clone();
        let payloads = run(&[entry(AlertRule::AnyTransaction)], &tx);
        assert_eq!(
            payloads[0].fee_account, None,
            "fee_account must be omitted when it equals source_account"
        );
        let obj = serde_json::to_value(&payloads[0]).unwrap();
        let obj = obj.as_object().unwrap();
        assert!(
            !obj.contains_key("fee_account"),
            "fee_account absent in JSON when it equals source_account"
        );
    }

    // ── Issue #398: muxed source accounts ─────────────────────────────────────

    #[test]
    fn source_account_muxed_entry_matches_muxed_source() {
        let mut tx = make_tx(true, &[], None);
        tx.source_account = Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into());
        tx.source_account_muxed =
            Some("MAAAAAAAAAAAACXQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQ".into());
        let payloads = run(
            &[entry(AlertRule::SourceAccount {
                mode: txwatch_config::SourceAccountMode::In,
                field: txwatch_config::SourceAccountField::Source,
                accounts: vec![
                    "MAAAAAAAAAAAACXQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQ".into(),
                ],
                alert_unless: vec![],
                allow: vec![],
                deny: vec![],
            })],
            &tx,
        );
        assert_eq!(
            payloads.len(),
            1,
            "M… entries must match source_account_muxed"
        );
    }

    #[test]
    fn source_account_muxed_entry_does_not_match_base_account() {
        let mut tx = make_tx(true, &[], None);
        tx.source_account = Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into());
        tx.source_account_muxed =
            Some("MAAAAAAAAAAAACXQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQ".into());
        let payloads = run(
            &[entry(AlertRule::SourceAccount {
                mode: txwatch_config::SourceAccountMode::In,
                field: txwatch_config::SourceAccountField::Source,
                accounts: vec![
                    "MBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".into(),
                ],
                alert_unless: vec![],
                allow: vec![],
                deny: vec![],
            })],
            &tx,
        );
        assert!(
            payloads.is_empty(),
            "a different M… entry must not match"
        );
    }

    #[test]
    fn source_account_g_entry_does_not_match_muxed_source() {
        let mut tx = make_tx(true, &[], None);
        tx.source_account = Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into());
        tx.source_account_muxed =
            Some("MAAAAAAAAAAAACXQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQ".into());
        let payloads = run(
            &[entry(AlertRule::SourceAccount {
                mode: txwatch_config::SourceAccountMode::In,
                field: txwatch_config::SourceAccountField::Source,
                accounts: vec![
                    "GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".into(),
                ],
                alert_unless: vec![],
                allow: vec![],
                deny: vec![],
            })],
            &tx,
        );
        assert!(
            payloads.is_empty(),
            "G… entries must not match the muxed source"
        );
    }

    #[test]
    fn source_account_muxed_fee_account_entry_matches() {
        let mut tx = make_tx(true, &[], None);
        tx.source_account = Some("GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".into());
        tx.fee_account = Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into());
        tx.fee_account_muxed =
            Some("MAAAAAAAAAAAACXQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQ".into());
        let payloads = run(
            &[entry(AlertRule::SourceAccount {
                mode: txwatch_config::SourceAccountMode::In,
                field: txwatch_config::SourceAccountField::FeeAccount,
                accounts: vec![
                    "MAAAAAAAAAAAACXQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQ".into(),
                ],
                alert_unless: vec![],
                allow: vec![],
                deny: vec![],
            })],
            &tx,
        );
        assert_eq!(
            payloads.len(),
            1,
            "M… entries must match fee_account_muxed for field=fee_account"
        );
    }

    #[test]
    fn source_account_field_fee_account_label_mentions_field() {
        use txwatch_config::{SourceAccountField, SourceAccountMode};
        let label = rule_label(&AlertRule::SourceAccount {
            mode: SourceAccountMode::In,
            field: SourceAccountField::FeeAccount,
            accounts: vec!["GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into()],
            alert_unless: vec![],
            allow: vec![],
            deny: vec![],
        });
        assert!(
            label.contains("field=fee_account"),
            "label must distinguish fee_account rules, got: {}",
            label
        );
    }

    // ── Issue #371: fee_account only when it differs ─────────────────────────

    #[test]
    fn non_fee_bump_transaction_serialises_without_fee_account() {
        let mut tx = make_tx(true, &[], None);
        // Horizon reports fee_account == source_account for regular transactions.
        tx.source_account = Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into());
        tx.fee_account = tx.source_account.clone();
        let payloads = run(&[entry(AlertRule::AnyTransaction)], &tx);
        assert_eq!(payloads.len(), 1);
        let json = serde_json::to_value(&payloads[0]).unwrap();
        assert!(json.get("fee_account").is_none(), "got: {json}");
        assert_eq!(
            json.get("source_account").and_then(|v| v.as_str()),
            Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN")
        );
    }

    // ── Issue #372: SourceAccount `field` on regular and fee-bump txs ────────

    #[test]
    fn source_account_field_matrix_regular_and_fee_bump() {
        use txwatch_config::{SourceAccountField, SourceAccountMode};
        const INNER: &str = "GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
        const PAYER: &str = "GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN";
        let rule = |field, account: &str| {
            entry(AlertRule::SourceAccount {
                mode: SourceAccountMode::In,
                field,
                accounts: vec![account.into()],
                alert_unless: vec![],
                allow: vec![],
                deny: vec![],
            })
        };

        // Regular transaction: source and fee payer are the same account.
        let mut regular = make_tx(true, &[], None);
        regular.source_account = Some(PAYER.into());
        regular.fee_account = Some(PAYER.into());
        // Fee-bump transaction: the fee payer differs from the inner source.
        let mut fee_bump = make_tx(true, &[], None);
        fee_bump.source_account = Some(INNER.into());
        fee_bump.fee_account = Some(PAYER.into());

        let cases = [
            (&regular, SourceAccountField::Source, PAYER, true),
            (&regular, SourceAccountField::FeeAccount, PAYER, true),
            (&regular, SourceAccountField::Source, INNER, false),
            (&regular, SourceAccountField::FeeAccount, INNER, false),
            (&fee_bump, SourceAccountField::Source, INNER, true),
            (&fee_bump, SourceAccountField::Source, PAYER, false),
            (&fee_bump, SourceAccountField::FeeAccount, PAYER, true),
            (&fee_bump, SourceAccountField::FeeAccount, INNER, false),
        ];
        for (tx, field, account, fires) in cases {
            let payloads = run(&[rule(field, account)], tx);
            assert_eq!(
                payloads.len(),
                usize::from(fires),
                "field={:?} account={} source={:?} fee={:?}",
                field,
                account,
                tx.source_account,
                tx.fee_account
            );
        }
    }

    #[test]
    fn source_account_rule_label_matches_config_label() {
        use txwatch_config::{SourceAccountField, SourceAccountMode};
        for field in [SourceAccountField::Source, SourceAccountField::FeeAccount] {
            for (accounts, allow) in [
                (vec!["GA".to_string()], vec![]),
                (vec![], vec!["GA".to_string()]),
            ] {
                let rule = AlertRule::SourceAccount {
                    mode: SourceAccountMode::NotIn,
                    field,
                    accounts,
                    alert_unless: vec![],
                    allow,
                    deny: vec![],
                };
                assert_eq!(rule_label(&rule), rule.label());
            }
        }
    }

    // ── Issue #373: Rate alert IDs use the six-argument alert_id ─────────────

    #[test]
    fn rate_alert_id_includes_network_and_rule_index() {
        let ctx = EvalContext {
            label: "Label",
            contract_id: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4",
            network: "testnet",
            network_id: "testnet".into(),
            horizon_base: "https://horizon-testnet.stellar.org",
            explorer_base: None,
        };
        let rate = AlertRule::Rate {
            rule: Box::new(entry(AlertRule::AnyTransaction)),
            count: 1,
            window_seconds: 60,
        };
        let rules = [entry(AlertRule::TransactionFailed), entry(rate.clone())];
        let tx = make_tx(true, &[], None);
        let now: DateTime<Utc> = "2024-01-15T12:00:00Z".parse().unwrap();

        let payloads = RateTracker::new().evaluate(&ctx, &rules, &tx, now);
        assert_eq!(payloads.len(), 1);
        let p = &payloads[0];
        assert_eq!(p.rule_type, "Rate");
        assert_eq!(p.observed_count, Some(1));
        assert_eq!(
            p.alert_id,
            alert_id("testnet", ctx.contract_id, &tx.hash, "Rate", &rate.label(), 1)
        );
        assert_ne!(
            p.alert_id,
            alert_id("testnet", ctx.contract_id, &tx.hash, "Rate", &rate.label(), 0)
        );
    }

    #[test]
    fn synthetic_payload_has_no_transaction_fields() {
        let ctx = EvalContext {
            label: "Label",
            contract_id: "CA",
            network: "testnet",
            network_id: "testnet".into(),
            horizon_base: "https://h",
            explorer_base: None,
        };
        let now: DateTime<Utc> = "2024-01-15T12:00:00Z".parse().unwrap();
        let p = synthetic_payload(
            &ctx,
            "NoActivity",
            "NoActivity(5min)".into(),
            "id".into(),
            now,
            "h".into(),
            "e".into(),
            true,
        );
        assert!(p.function_args.is_empty());
        assert_eq!(p.observed_count, None);
        assert_eq!(p.transaction_hash, "");
        assert_eq!(p.timestamp, now.timestamp());
        assert_eq!(p.timestamp_iso, "2024-01-15T12:00:00Z");
        assert!(p.resolved);
    }

    #[test]
    fn optional_fields_are_omitted_when_none() {
        let tx = make_tx(true, &[], None);
        let payloads = run(&[entry(AlertRule::AnyTransaction)], &tx);
        let value = serde_json::to_value(&payloads[0]).unwrap();
        let obj = value.as_object().unwrap();
        assert!(!obj.contains_key("ledger"), "ledger absent when None");
        assert!(
            !obj.contains_key("source_account"),
            "source_account absent when None"
        );
        assert_eq!(obj["resolved"].as_bool(), Some(false));
    }

    // ── Issue #274: enrichment_incomplete flag ───────────────────────────────

    #[test]
    fn enrichment_incomplete_is_omitted_when_false() {
        let tx = make_tx(true, &[], None);
        let payloads = run(&[entry(AlertRule::AnyTransaction)], &tx);
        let value = serde_json::to_value(&payloads[0]).unwrap();
        assert!(
            !value
                .as_object()
                .unwrap()
                .contains_key("enrichment_incomplete"),
            "enrichment_incomplete must be omitted when false"
        );
    }

    #[test]
    fn enrichment_incomplete_is_propagated_to_payload() {
        let tx = make_tx(true, &[], None).with_enrichment_incomplete(true);
        let payloads = run(&[entry(AlertRule::AnyTransaction)], &tx);
        assert_eq!(payloads.len(), 1);
        assert!(payloads[0].enrichment_incomplete);
        let value = serde_json::to_value(&payloads[0]).unwrap();
        assert_eq!(value["enrichment_incomplete"].as_bool(), Some(true));
    }

    #[test]
    fn from_horizon_defaults_enrichment_incomplete_to_false() {
        let raw = HorizonTransaction {
            hash: "h1".into(),
            created_at: "2024-06-01T00:00:00Z".into(),
            successful: true,
            paging_token: "1".into(),
            ..Default::default()
        };
        let enriched = EnrichedTransaction::from_horizon(raw, vec![], None, None).unwrap();
        assert!(!enriched.enrichment_incomplete);
    }

    #[test]
    fn from_horizon_deserialises_muxed_account_fields() {
        let raw: HorizonTransaction = serde_json::from_value(serde_json::json!({
            "hash": "h1",
            "created_at": "2024-06-01T00:00:00Z",
            "successful": true,
            "paging_token": "1",
            "source_account": "GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN",
            "source_account_muxed": "MAAAAAAAAAAAACXQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQ",
            "source_account_muxed_id": "1234",
            "fee_account_muxed": "MBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
        }))
        .unwrap();
        assert_eq!(
            raw.source_account_muxed.as_deref(),
            Some("MAAAAAAAAAAAACXQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQ")
        );
        assert_eq!(raw.source_account_muxed_id.as_deref(), Some("1234"));
        assert_eq!(
            raw.fee_account_muxed.as_deref(),
            Some("MBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")
        );
    }

    #[test]
    fn from_horizon_muxed_fields_default_to_none() {
        let raw: HorizonTransaction = serde_json::from_value(serde_json::json!({
            "hash": "h1",
            "created_at": "2024-06-01T00:00:00Z",
            "successful": true,
            "paging_token": "1",
            "source_account": "GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN"
        }))
        .unwrap();
        assert!(raw.source_account_muxed.is_none());
        assert!(raw.source_account_muxed_id.is_none());
        assert!(raw.fee_account_muxed.is_none());
    }

    // ── Issue #567: map-key pointers ─────────────────────────────────────────

    /// A realistic SEP-41 `transfer` event body, in the shape Soroban RPC's
    /// `xdrFormat: "json"` produces: a `map` of named fields.
    fn sep41_transfer_event() -> ContractEvent {
        ContractEvent {
            contract_id: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            topics: vec![
                serde_json::json!({"symbol": "transfer"}),
                serde_json::json!({"address": "GFROM"}),
                serde_json::json!({"address": "GTO"}),
            ],
            data: serde_json::json!({
                "map": [
                    {"key": {"symbol": "amount"}, "val": {"i128": "1000000000"}},
                    {"key": {"symbol": "memo"},   "val": {"string": "monthly payout"}}
                ]
            }),
        }
    }

    /// A custom event whose data is a `map` with an enum-ish key and a vec
    /// value.
    fn custom_amount_event() -> ContractEvent {
        ContractEvent {
            contract_id: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            topics: vec![serde_json::json!({"symbol": "vault_deposit"})],
            data: serde_json::json!({
                "map": [
                    {"key": {"symbol": "amount"}, "val": {"i128": "500"}},
                    {"key": {"symbol": "recipients"}, "val": {"vec": [
                        {"address": "GALICE"},
                        {"address": "GBOB"}
                    ]}}
                ]
            }),
        }
    }

    #[test]
    fn map_key_pointer_resolves_sep41_transfer_amount() {
        // The documented pointer `/amount` must resolve to the entry whose
        // key is `{"symbol": "amount"}` — not require `/map/0/val/i128`.
        let ev = sep41_transfer_event();
        let matcher = DataMatcher {
            pointer: "/amount".into(),
            op: "gte".into(),
            value: "1000000000".into(),
        };
        assert!(matcher.matches(&ev.data));
        let matcher_lt = DataMatcher {
            pointer: "/amount".into(),
            op: "lte".into(),
            value: "1".into(),
        };
        assert!(!matcher_lt.matches(&ev.data));

        // A `string` value on a map entry matches by key too.
        let memo = DataMatcher {
            pointer: "/memo".into(),
            op: "eq".into(),
            value: "monthly payout".into(),
        };
        assert!(memo.matches(&ev.data));
    }

    #[test]
    fn map_key_pointer_resolves_custom_event() {
        let ev = custom_amount_event();
        let amount = DataMatcher {
            pointer: "/amount".into(),
            op: "eq".into(),
            value: "500".into(),
        };
        assert!(amount.matches(&ev.data));
    }

    #[test]
    fn raw_pointer_still_works_through_map_array() {
        // Existing configs that wrote `/map/0/val/i128` keep working.
        let ev = sep41_transfer_event();
        let raw_amount = DataMatcher {
            pointer: "/map/0/val/i128".into(),
            op: "eq".into(),
            value: "1000000000".into(),
        };
        assert!(raw_amount.matches(&ev.data));
        // And `/map/1/val/string` still hits the memo entry.
        let raw_memo = DataMatcher {
            pointer: "/map/1/val/string".into(),
            op: "eq".into(),
            value: "monthly payout".into(),
        };
        assert!(raw_memo.matches(&ev.data));
    }

    #[test]
    fn vec_index_pointer_still_works() {
        // `/recipients/0` resolves through a map key into a vec index.
        let ev = custom_amount_event();
        let first = DataMatcher {
            pointer: "/recipients/0".into(),
            op: "eq".into(),
            value: "GALICE".into(),
        };
        assert!(first.matches(&ev.data));
        // And raw navigation `/map/1/val/vec/1/address` still works.
        let raw_second = DataMatcher {
            pointer: "/map/1/val/vec/1/address".into(),
            op: "eq".into(),
            value: "GBOB".into(),
        };
        assert!(raw_second.matches(&ev.data));
    }

    #[test]
    fn missing_map_key_returns_false() {
        let ev = sep41_transfer_event();
        let m = DataMatcher {
            pointer: "/does_not_exist".into(),
            op: "eq".into(),
            value: "anything".into(),
        };
        assert!(!m.matches(&ev.data));
    }

    // ── Issue #568: topic pattern validation and `string:` escape ─────────────

    #[test]
    fn string_escape_prefix_allows_colon_in_topic_text() {
        let ev = ContractEvent {
            contract_id: "C".into(),
            topics: vec![serde_json::json!({"symbol": "vault:deposit"})],
            data: serde_json::Value::Null,
        };
        // `string:vault:deposit` matches the scalar text `vault:deposit`.
        assert!(ev.matches("string:vault:deposit", &[], &[]));
        // A bare `vault:deposit` is rejected by the validator (unknown type
        // prefix `vault`), so it must NOT match.
        assert!(check_topic_pattern("vault:deposit").is_err());
        // Sanity: the escape form passes validation.
        assert!(check_topic_pattern("string:vault:deposit").is_ok());
    }

    #[test]
    fn unknown_type_prefix_is_rejected_by_validator() {
        assert!(check_topic_pattern("adress:GABC").is_err());
        // Known prefixes pass.
        for known in KNOWN_SCVAL_TYPES {
            let pattern = format!("{}:whatever", known);
            assert!(
                check_topic_pattern(&pattern).is_ok(),
                "known prefix {} must validate",
                known
            );
        }
        // Bare patterns pass.
        assert!(check_topic_pattern("transfer").is_ok());
        assert!(check_topic_pattern("transfer").is_ok());
    }

    #[test]
    fn closest_type_name_suggestion() {
        // `adress` → `address` (edit distance 1).
        let err = check_topic_pattern("adress:GABC").unwrap_err();
        assert!(
            err.contains("did you mean \"address\""),
            "expected suggestion, got: {err}"
        );
        // `symbo` → `symbol` (edit distance 1).
        let err = check_topic_pattern("symbo:transfer").unwrap_err();
        assert!(
            err.contains("did you mean \"symbol\""),
            "expected suggestion, got: {err}"
        );
        // A wildly different prefix produces no suggestion but still errors.
        let err = check_topic_pattern("totallymadeup:x").unwrap_err();
        assert!(
            !err.contains("did you mean"),
            "far-off prefix should not suggest, got: {err}"
        );
        assert!(err.contains("known types"), "got: {err}");
    }
}

// ── Property-based tests (#61) ────────────────────────────────────────────────

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod prop_tests {
    // Moved next to the code under test in `evaluate`; kept here as a thin
    // re-export so the test module name stays stable.
    use super::*;
    use super::*;
    use proptest::prelude::*;
    use txwatch_config::AlertRule;

    /// Minimal valid `EnrichedTransaction` for property tests.
    fn arb_tx(
        amount_stroops: Option<u64>,
        fee_stroops: Option<u64>,
        function_names: Vec<String>,
        successful: bool,
    ) -> EnrichedTransaction {
        EnrichedTransaction {
            hash: "proptesthash".into(),
            timestamp: "2024-01-01T00:00:00Z".parse().unwrap(),
            successful,
            paging_token: "1".into(),
            function_names,
            invocations: Vec::new(),
            amount_stroops,
            fee_charged_stroops: fee_stroops,
            source_account: None,
            fee_account: None,
            ledger: None,
            memo: None,
            memo_type: None,
            operation_count: None,
            watched_contract_id: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            events: vec![],
            contract_transfers: vec![],
            wasm_upgrade: None,
            enrichment_incomplete: false,
        }
    }

    fn eval_one(rule: AlertRule, tx: &EnrichedTransaction) -> Vec<AlertPayload> {
        let ctx = EvalContext {
            label: "PropTest",
            contract_id: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            network: "testnet",
            network_id: "testnet".into(),
            horizon_base: "https://horizon-testnet.stellar.org",
            explorer_base: Some("https://stellar.expert/explorer/testnet"),
        };
        evaluate(&ctx, &[rule], tx, None)
    }

    proptest! {
        /// LargeTransfer fires iff amount_stroops >= threshold_xlm × 10^7,
        /// for all valid (non-zero, non-overflowing) threshold values.
        #[test]
        fn large_transfer_fires_iff_at_or_above_threshold(
            amount_stroops in 0u64..=u64::MAX / 2,
            threshold_xlm in 1u64..=1_000_000_000u64,
        ) {
            let tx = arb_tx(Some(amount_stroops), None, vec![], true);
            let rule = AlertRule::LargeTransfer {
                threshold_xlm,
                threshold_stroops: threshold_xlm.saturating_mul(10_000_000),
                direction: "any".into(),
            };
            let payloads = eval_one(rule, &tx);
            let threshold_stroops = threshold_xlm.saturating_mul(10_000_000);
            let should_fire = amount_stroops >= threshold_stroops;
            prop_assert_eq!(payloads.len() == 1, should_fire,
                "amount={} threshold_xlm={} threshold_stroops={} should_fire={}",
                amount_stroops, threshold_xlm, threshold_stroops, should_fire);
        }

        /// LargeTransfer never panics for any u64 threshold and amount combination.
        #[test]
        fn large_transfer_never_panics(
            amount_stroops in 0u64..=u64::MAX,
            threshold_xlm in 0u64..=u64::MAX,
        ) {
            let tx = arb_tx(Some(amount_stroops), None, vec![], true);
            let rule = AlertRule::LargeTransfer {
                threshold_xlm,
                threshold_stroops: threshold_xlm.saturating_mul(10_000_000),
                direction: "any".into(),
            };
            let _ = eval_one(rule, &tx);
        }

        /// HighFee fires iff fee_charged_stroops >= threshold_stroops, for all u64 values.
        #[test]
        fn high_fee_fires_iff_at_or_above_threshold(
            fee in 0u64..=u64::MAX,
            threshold in 1u64..=u64::MAX,
        ) {
            let tx = arb_tx(None, Some(fee), vec![], true);
            let rule = AlertRule::HighFee { threshold_stroops: threshold, threshold_xlm: None };
            let payloads = eval_one(rule, &tx);
            let should_fire = fee >= threshold;
            prop_assert_eq!(payloads.len() == 1, should_fire,
                "fee={} threshold={} should_fire={}", fee, threshold, should_fire);
        }

        /// evaluate never panics for arbitrary EnrichedTransaction inputs.
        #[test]
        fn evaluate_never_panics(
            amount_stroops in proptest::option::of(0u64..=u64::MAX),
            fee_stroops in proptest::option::of(0u64..=u64::MAX),
            successful in proptest::bool::ANY,
        ) {
            let tx = arb_tx(amount_stroops, fee_stroops, vec![], successful);
            let rules = vec![
                AlertRule::AnyTransaction,
                AlertRule::TransactionFailed,
                AlertRule::LargeTransfer { threshold_xlm: 1, threshold_stroops: 0, direction: "any".into() },
                AlertRule::HighFee { threshold_stroops: 1, threshold_xlm: None },
            ];
            let ctx = EvalContext {
                label: "PropTest",
                contract_id: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                network: "testnet",
                network_id: "testnet".into(),
                horizon_base: "https://horizon-testnet.stellar.org",
                explorer_base: Some("https://stellar.expert/explorer/testnet"),
            };
            let _ = evaluate(&ctx, &rules, &tx, None);
        }
    }
}

// ── NoActivity tests (#62) ────────────────────────────────────────────────────

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod no_activity_tests {
    use super::*;
    use chrono::TimeZone;
    use txwatch_config::AlertRule;

    fn ctx() -> EvalContext<'static> {
        EvalContext {
            label: "Oracle",
            contract_id: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            network: "testnet",
            network_id: "testnet".into(),
            horizon_base: "https://horizon-testnet.stellar.org",
            explorer_base: Some("https://stellar.expert/explorer/testnet"),
        }
    }

    fn ts(h: i32, m: i32) -> chrono::DateTime<chrono::Utc> {
        chrono::Utc
            .with_ymd_and_hms(2024, 1, 15, h as u32, m as u32, 0)
            .unwrap()
    }

    #[test]
    fn no_activity_fires_when_threshold_exceeded() {
        let contract = ctx();
        let eval_ctx = contract;
        let rule = AlertRule::NoActivity { minutes: 5 };
        let mut state = NoActivityState::default();

        let last_seen = ts(12, 0);
        let now = ts(12, 6);
        let payload = check_no_activity(&rule, 0, Some(last_seen), now, &mut state, &eval_ctx);

        assert!(payload.is_some(), "should fire when quiet for > threshold");
        let p = payload.unwrap();
        assert_eq!(p.rule_type, "NoActivity");
        assert!(!p.resolved, "incident payload must have resolved=false");
        assert!(
            p.transaction_hash.is_empty(),
            "synthetic payload has empty hash"
        );
        match &state {
            NoActivityState::Alerting { incident_alert_id } => {
                assert_eq!(incident_alert_id, &p.alert_id);
            }
        }
        "path_payment_strict_send" | "path_payment_strict_receive" => {
            let stroops = if is_native(&op.asset_type) {
                op.amount.as_deref().map(parse_stroops).transpose()?
            } else if is_native(&op.source_asset_type) {
                op.source_amount.as_deref().map(parse_stroops).transpose()?
            } else {
                None
            };
            if let Some(stroops) = stroops {
                transfers.push(NativeTransfer {
                    from: op.source_account.clone(),
                    to: op.to.clone(),
                    stroops,
                });
            }
    }

    #[test]
    fn no_activity_does_not_fire_below_threshold() {
        let contract = ctx();
        let eval_ctx = contract;
        let rule = AlertRule::NoActivity { minutes: 5 };
        let mut state = NoActivityState::default();

        let last_seen = ts(12, 0);
        let now = ts(12, 4);
        let payload = check_no_activity(&rule, 0, Some(last_seen), now, &mut state, &eval_ctx);

        assert!(payload.is_none());
        assert_eq!(state, NoActivityState::Active);
    }

    #[test]
    fn no_activity_fires_exactly_at_threshold() {
        let contract = ctx();
        let eval_ctx = contract;
        let rule = AlertRule::NoActivity { minutes: 5 };
        let mut state = NoActivityState::default();

        let last_seen = ts(12, 0);
        let now = ts(12, 5);
        let payload = check_no_activity(&rule, 0, Some(last_seen), now, &mut state, &eval_ctx);

        assert!(payload.is_some(), "should fire at exactly threshold");
    }

    #[test]
    fn no_activity_does_not_repeat_while_alerting() {
        let contract = ctx();
        let eval_ctx = contract;
        let rule = AlertRule::NoActivity { minutes: 5 };
        let mut state = NoActivityState::Alerting {
            incident_alert_id: "prev_incident".into(),
        };

        let last_seen = ts(12, 0);
        let now = ts(12, 20);
        let payload = check_no_activity(&rule, 0, Some(last_seen), now, &mut state, &eval_ctx);

        assert!(
            payload.is_none(),
            "should not re-fire while already alerting"
        );
        assert_eq!(
            state,
            NoActivityState::Alerting {
                incident_alert_id: "prev_incident".into()
            }
        );
    }

    #[test]
    fn no_activity_fires_recovery_when_activity_resumes() {
        let contract = ctx();
        let eval_ctx = contract;
        let rule = AlertRule::NoActivity { minutes: 5 };
        let incident_id = alert_id(
            &eval_ctx.network_id,
            eval_ctx.contract_id,
            &ts(12, 0).timestamp().to_string(),
            "NoActivity",
            "NoActivity(5min)",
            0,
        );
        let mut state = NoActivityState::Alerting {
            incident_alert_id: incident_id.clone(),
        };

        let last_seen = ts(12, 10);
        let now = ts(12, 11);
        let payload = check_no_activity(&rule, 0, Some(last_seen), now, &mut state, &eval_ctx);

        assert!(
            payload.is_some(),
            "should fire recovery when activity resumes"
        );
        let p = payload.unwrap();
        assert!(p.resolved, "recovery payload must have resolved=true");
        assert_eq!(p.rule_type, "NoActivity");
        assert_eq!(
            p.alert_id, incident_id,
            "recovery alert_id must match incident alert_id"
        );
        assert_eq!(state, NoActivityState::Active);
    }

    #[test]
    fn no_activity_consecutive_incidents_have_different_alert_ids() {
        let contract = ctx();
        let eval_ctx = contract;
        let rule = AlertRule::NoActivity { minutes: 5 };
        let mut state = NoActivityState::default();

        let last_seen_1 = ts(12, 0);
        let now_1 = ts(12, 6);
        let payload_1 =
            check_no_activity(&rule, 0, Some(last_seen_1), now_1, &mut state, &eval_ctx).unwrap();
        assert!(!payload_1.resolved);
        let incident_id_1 = payload_1.alert_id.clone();
        assert_eq!(
            state,
            NoActivityState::Alerting {
                incident_alert_id: incident_id_1.clone(),
            }
        );

        let last_seen_2 = ts(12, 10);
        let now_2 = ts(12, 11);
        let recovery_1 =
            check_no_activity(&rule, 0, Some(last_seen_2), now_2, &mut state, &eval_ctx).unwrap();
        assert!(recovery_1.resolved);
        assert_eq!(
            recovery_1.alert_id, incident_id_1,
            "recovery alert_id matches incident alert_id"
        );
        assert_eq!(state, NoActivityState::Active);

        let now_3 = ts(12, 20);
        let payload_2 =
            check_no_activity(&rule, 0, Some(last_seen_2), now_3, &mut state, &eval_ctx).unwrap();
        assert!(!payload_2.resolved);
        let incident_id_2 = payload_2.alert_id.clone();
        assert_eq!(
            state,
            NoActivityState::Alerting {
                incident_alert_id: incident_id_2.clone(),
            }
        );

        assert_ne!(
            incident_id_1, incident_id_2,
            "consecutive incidents must have different alert IDs"
        );

        let last_seen_3 = ts(12, 25);
        let now_4 = ts(12, 26);
        let recovery_2 =
            check_no_activity(&rule, 0, Some(last_seen_3), now_4, &mut state, &eval_ctx).unwrap();
        assert!(recovery_2.resolved);
        assert_eq!(
            recovery_2.alert_id, incident_id_2,
            "recovery 2 alert_id matches incident 2 alert_id"
        );
        assert_eq!(state, NoActivityState::Active);
    }

    #[test]
    fn no_activity_no_last_seen_fires_immediately() {
        let contract = ctx();
        let eval_ctx = contract;
        let rule = AlertRule::NoActivity { minutes: 5 };
        let mut state = NoActivityState::default();

        let now = ts(12, 0);
        let payload = check_no_activity(&rule, 0, None, now, &mut state, &eval_ctx);

        assert!(
            payload.is_some(),
            "should fire when no transactions ever seen"
        );
        assert!(!payload.unwrap().resolved);
    }
}

// ── WarningSuppressor tests (#60) ─────────────────────────────────────────────

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod suppressor_tests {
    use super::*;
    use txwatch_config::RuleEntry;

    #[test]
    fn first_warning_is_always_emitted() {
        let s = WarningSuppressor::default();
        assert!(s.should_warn("contract:rule"), "first occurrence must warn");
    }

    #[test]
    fn second_through_99th_are_suppressed() {
        let s = WarningSuppressor::default();
        s.should_warn("k");
        for _ in 2..100 {
            assert!(!s.should_warn("k"), "occurrences 2-99 must be suppressed");
        }
        "invoke_host_function" => {
            for change in op.asset_balance_changes.iter().flatten() {
                if change.change_type != "transfer" || !is_native(&change.asset_type) {
                    continue;
                }
                if let Some(stroops) = change.amount.as_deref().map(parse_stroops).transpose()? {
                    transfers.push(NativeTransfer {
                        from: change.from.clone(),
                        to: change.to.clone(),
                        stroops,
                    });
                }
            }
        }
        _ => {}
    }
    Ok(transfers)
}

const STROOP_DECIMALS: usize = 7;
const OPERATIONS_PAGE_LIMIT: usize = 200;
const MAX_OPERATION_PAGES: usize = 10;
static OPERATION_FETCHES: AtomicU64 = AtomicU64::new(0);

fn parse_stroops(amount: &str) -> Result<u64> {
    let (int_part, frac_part) = match amount.split_once('.') {
        Some((i, f)) => (i, f),
        None => (amount, ""),
    };
    if (!int_part.is_empty() && !int_part.bytes().all(|b| b.is_ascii_digit()))
        || (int_part.is_empty() && frac_part.is_empty())
    {
        anyhow::bail!("malformed amount {:?}: invalid integer part", amount);
    }
    if amount.contains('.') && frac_part.is_empty() {
        anyhow::bail!("malformed amount {:?}: empty fractional part", amount);
    }
    if frac_part.len() > STROOP_DECIMALS || !frac_part.bytes().all(|b| b.is_ascii_digit()) {
        anyhow::bail!(
            "malformed amount {:?}: fractional part must be at most {} digits",
            amount,
            STROOP_DECIMALS
        );
    }

    let whole: u64 = if int_part.is_empty() {
        0
    } else {
        int_part
            .parse()
            .with_context(|| format!("malformed amount {:?}: integer part out of range", amount))?
    };
    let padded = format!("{:0<width$}", frac_part, width = STROOP_DECIMALS);
    let frac: u64 = padded
        .parse()
        .with_context(|| format!("malformed amount {:?}: invalid fractional part", amount))?;

    whole
        .checked_mul(10u64.pow(STROOP_DECIMALS as u32))
        .and_then(|w| w.checked_add(frac))
        .with_context(|| format!("malformed amount {:?}: overflows u64 stroops", amount))
}

    /// Two rules with identical labels on one contract must get distinct
    /// `alert_id`s, otherwise receivers deduplicate one of them away (#252).
    #[test]
    fn identical_rules_on_one_contract_do_not_collide() {
        let tx = EnrichedTransaction {
            hash: "deadbeef".into(),
            timestamp: "2024-01-15T12:00:00Z".parse().unwrap(),
            successful: true,
            paging_token: "1".into(),
            function_names: vec![],
            invocations: Vec::new(),
            amount_stroops: Some(500_000_000_000),
            fee_charged_stroops: None,
            source_account: None,
            fee_account: None,
            ledger: None,
            memo: None,
            memo_type: None,
            operation_count: None,
            watched_contract_id: "CAAA".into(),
            events: vec![],
            contract_transfers: vec![ContractTransfer {
                from: "CAAA".into(),
                to: "GBUYER".into(),
                amount_stroops: 500_000_000_000,
            }],
            wasm_upgrade: None,
            enrichment_incomplete: false,
        };
        let ctx = EvalContext {
            label: "L",
            contract_id: "CAAA",
            network: "testnet",
            network_id: "testnet".into(),
            horizon_base: "https://h",
            explorer_base: Some("https://e"),
        };
        let same_rule = || AlertRule::LargeTransfer {
            threshold_xlm: 100,
            direction: "any".into(),
            threshold_stroops: 1_000_000_000,
        };
        let payloads = evaluate(&ctx, &[same_rule(), same_rule()], &tx, None);
        assert_eq!(payloads.len(), 2, "both duplicate rules must fire");
        assert_eq!(payloads[0].rule_triggered, payloads[1].rule_triggered);
        assert_eq!(payloads[0].alert_id, alert_id(
            "testnet", "CAAA", "deadbeef", "LargeTransfer",
            &payloads[0].rule_triggered, 0,
        ));
        assert_ne!(
            payloads[0].alert_id, payloads[1].alert_id,
            "identical rules at different indexes must not share an alert_id"
        );

        let mut other = ctx.clone();
        other.network_id = "mainnet".into();
        let other_payloads = evaluate(&other, &[same_rule()], &tx, None);
        assert_ne!(payloads[0].alert_id, other_payloads[0].alert_id);
    }

    #[test]
    fn evaluate_sets_alert_id_per_rule() {
        let tx = EnrichedTransaction {
            hash: "deadbeef".into(),
            timestamp: "2024-01-15T12:00:00Z".parse().unwrap(),
            successful: false,
            paging_token: "1".into(),
            function_names: vec![],
            invocations: Vec::new(),
            amount_stroops: None,
            fee_charged_stroops: None,
            source_account: None,
            fee_account: None,
            ledger: None,
            memo: None,
            memo_type: None,
            operation_count: None,
            watched_contract_id: "CAAA".into(),
            events: vec![],
            contract_transfers: vec![],
            wasm_upgrade: None,
            enrichment_incomplete: false,
        };
        let ctx = EvalContext {
            label: "L",
            contract_id: "CAAA",
            network: "testnet",
            network_id: "testnet".into(),
            horizon_base: "https://h",
            explorer_base: Some("https://e"),
        };
        let payloads = evaluate(
            &ctx,
            &[AlertRule::AnyTransaction, AlertRule::TransactionFailed],
            &tx,
            None,
        );
        assert_eq!(payloads.len(), 2);
        assert_eq!(
            payloads[0].alert_id,
            alert_id(
                "testnet",
                "CAAA",
                "deadbeef",
                "AnyTransaction",
                "AnyTransaction",
                0,
            )
        );
        assert_ne!(payloads[0].alert_id, payloads[1].alert_id);
    }

    // ── Issue #48: MAX_XLM_SUPPLY_STROOPS sanity check ────────────────────────

    fn raw_tx(fee_charged: Option<&str>) -> HorizonTransaction {
        HorizonTransaction {
            hash: "h1".into(),
            created_at: "2024-06-01T00:00:00Z".into(),
            successful: true,
            paging_token: "1".into(),
            fee_charged: fee_charged.map(Into::into),
            envelope_xdr: None,
            result_xdr: None,
            source_account: None,
            fee_account: None,
            ledger: None,
            memo: None,
            memo_type: None,
            operation_count: None,
        }
    }

    #[test]
    fn from_horizon_discards_amount_above_total_supply() {
        let enriched = EnrichedTransaction::from_horizon(
            raw_tx(None),
            vec![],
            Some(MAX_XLM_SUPPLY_STROOPS + 1),
            None,
        )
        .unwrap();
        assert_eq!(enriched.amount_stroops, None);
    }

    #[test]
    fn from_horizon_keeps_amount_at_total_supply() {
        let enriched = EnrichedTransaction::from_horizon(
            raw_tx(None),
            vec![],
            Some(MAX_XLM_SUPPLY_STROOPS),
            None,
        )
        .unwrap();
        assert_eq!(enriched.amount_stroops, Some(MAX_XLM_SUPPLY_STROOPS));
    }

    #[test]
    fn from_horizon_discards_fee_above_total_supply() {
        let fee = (MAX_XLM_SUPPLY_STROOPS + 1).to_string();
        let enriched =
            EnrichedTransaction::from_horizon(raw_tx(Some(&fee)), vec![], None, None).unwrap();
        assert_eq!(enriched.fee_charged_stroops, None);
    }

    // ── Issue #50: EventEmitted ───────────────────────────────────────────────

    fn make_tx(
        successful: bool,
        function_names: &[&str],
        amount: Option<u64>,
    ) -> EnrichedTransaction {
        let function_names: Vec<String> = function_names.iter().map(|s| s.to_string()).collect();
        EnrichedTransaction {
            hash: "abc123".into(),
            timestamp: "2024-01-15T12:00:00Z".parse().unwrap(),
            successful,
            paging_token: "100".into(),
            function_names: function_names.iter().map(|s| s.to_string()).collect(),
            invocations: Vec::new(),
            amount_stroops: amount,
            fee_charged_stroops: None,
            source_account: None,
            fee_account: None,
            ledger: None,
            memo: None,
            memo_type: None,
            operation_count: None,
            watched_contract_id: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4".into(),
            events: vec![],
            contract_transfers: vec![],
            wasm_upgrade: None,
            enrichment_incomplete: false,
        }
    }

#[derive(Debug, Default, Clone)]
struct SorobanDetails {
    involves_contract: bool,
    function_names: Vec<String>,
    contract_transfers: Vec<ContractTransfer>,
    wasm_upgrade: Option<WasmUpgrade>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ContractTransfer {
    direction: &'static str,
    stroops: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WasmUpgrade {
    old_wasm_hash: Option<String>,
    new_wasm_hash: Option<String>,
}

fn extract_soroban_details(
    ops: Vec<HorizonOperation>,
    contract_id: &str,
) -> Result<SorobanDetails> {
    let mut details = SorobanDetails::default();

    for op in ops {
        details.involves_contract |= operation_involves_contract(&op, contract_id);
        for transfer in native_transfers_moved(&op)? {
            let direction = match (transfer.from.as_deref(), transfer.to.as_deref()) {
                (Some(from), _) if from == contract_id => "out",
                (_, Some(to)) if to == contract_id => "in",
                _ => continue,
            };
            details.contract_transfers.push(ContractTransfer {
                direction,
                stroops: transfer.stroops,
            });
        }
        if op.op_type == "invoke_host_function" {
            if let Some(name) = contract_function_name(&op.parameters) {
                details.function_names.push(name);
            } else {
                debug!(
                    host_function_type = ?op.host_function_type,
                    "invoke_host_function operation carried no Sym parameter; \
                     contract function name unavailable"
                );
            }
        }
    }

    Ok(details)
}

fn operation_involves_contract(op: &HorizonOperation, contract_id: &str) -> bool {
    if op.address.as_deref() == Some(contract_id) || op.contract_id.as_deref() == Some(contract_id) {
        return true;
    }
    if [
        op.from.as_deref(),
        op.to.as_deref(),
        op.funder.as_deref(),
        op.account.as_deref(),
        op.source_account.as_deref(),
        op.destination.as_deref(),
        op.trustor.as_deref(),
        op.claimant.as_deref(),
        op.seller.as_deref(),
        op.buyer.as_deref(),
    ]
    .into_iter()
    .flatten()
    .any(|participant| participant == contract_id)
    {
        return true;
    }
    if op
        .asset_balance_changes
        .iter()
        .flatten()
        .any(|change| {
            change.from.as_deref() == Some(contract_id)
                || change.to.as_deref() == Some(contract_id)
        })
    {
        return true;
    }
    if op.op_type != "invoke_host_function"
        || !op
            .host_function_type
            .as_deref()
            .is_some_and(|function| function.contains("InvokeContract"))
    {
        return false;
    }

    let Some(address) = op.parameters.iter().find(|p| p.scv_type == "Address") else {
        return false;
    };
    let Some(raw) = base64_decode(&address.value) else {
        return false;
    };
    let Ok(expected_hash) = txwatch_config::validate_contract_id(contract_id) else {
        return false;
    };
    raw.len() == 40
        && u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) == 18
        && u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]) == 1
        && raw[8..] == expected_hash
}

fn detect_wasm_upgrade(ops: &[HorizonOperation], contract_id: &str) -> Option<WasmUpgrade> {
    let mut upgrade: Option<WasmUpgrade> = None;
    for op in ops {
        if op.op_type != "invoke_host_function" {
            continue;
        }
        let host_fn = op.host_function_type.as_deref().unwrap_or_default();
        let is_upgrade = host_fn.contains("UpdateCurrentContractWasm")
            || host_fn.contains("update_current_contract_wasm")
            || contract_function_name(&op.parameters).as_deref() == Some("upgrade");
        if !is_upgrade {
            continue;
        }
        let mentions_contract = op
            .parameters
            .iter()
            .any(|p| p.value.contains(contract_id) || p.value == contract_id);
        if !mentions_contract && !host_fn.contains("UpdateCurrentContractWasm") {
            continue;
        }
        let new_wasm_hash = op
            .parameters
            .iter()
            .find(|p| p.scv_type == "Bytes")
            .map(|p| p.value.clone());
        upgrade = Some(WasmUpgrade {
    #[test]
    fn event_emitted_data_matcher_documented_shorthand() {
        // Issue #591: the documented `eq`/`gte`/`lte` form must parse and match.
        let tx = make_tx(true, &[], None).with_events(vec![transfer_event()]);
        let rule = |json: &str| {
            let m: DataMatcher = serde_json::from_str(json).unwrap();
            AlertRule::EventEmitted {
                topic: "transfer".into(),
                topics: vec![],
                data: vec![m],
            }
        };
        assert_eq!(run(&[rule(r#"{"pointer": "", "gte": "1000"}"#)], &tx).len(), 1);
        assert!(run(&[rule(r#"{"pointer": "", "gte": "1001"}"#)], &tx).is_empty());
        assert_eq!(run(&[rule(r#"{"pointer": "", "eq": "1000"}"#)], &tx).len(), 1);
        assert!(run(&[rule(r#"{"pointer": "", "lte": "999"}"#)], &tx).is_empty());
    }

    #[test]
    fn data_matcher_pointer_and_integer_compare() {
        let data = serde_json::json!({"amount": {"i128": "10000000000"}});
        assert!(DataMatcher {
            pointer: "/amount".into(),
            op: "gte".into(),
            value: "9999999999".into(),
        }
        .matches(&data));
        assert!(!DataMatcher {
            pointer: "/amount".into(),
            op: "lte".into(),
            value: "9999999999".into(),
        }
        .matches(&data));
        assert!(!DataMatcher {
            pointer: "/missing".into(),
            op: "eq".into(),
            value: "1".into(),
        }
        .matches(&data));
    }

    // ── Issue #591: documented `eq`/`gte`/`lte` data matcher syntax ──────────

    #[test]
    fn data_matcher_accepts_documented_shorthand() {
        let eq: DataMatcher =
            serde_json::from_str(r#"{"pointer": "/amount", "eq": "1000"}"#).unwrap();
        assert_eq!(eq.pointer, "/amount");
        assert_eq!(eq.op, "eq");
        assert_eq!(eq.value, "1000");

        let gte: DataMatcher =
            serde_json::from_str(r#"{"pointer": "/amount", "gte": "1000"}"#).unwrap();
        assert_eq!(gte.op, "gte");
        assert_eq!(gte.value, "1000");

        let lte: DataMatcher =
            serde_json::from_str(r#"{"pointer": "/amount", "lte": "1000"}"#).unwrap();
        assert_eq!(lte.op, "lte");
        assert_eq!(lte.value, "1000");
    }

    #[test]
    fn data_matcher_accepts_canonical_form_and_exists() {
        let canonical: DataMatcher =
            serde_json::from_str(r#"{"pointer": "/amount", "op": "gte", "value": "1000"}"#)
                .unwrap();
        assert_eq!(canonical.op, "gte");
        assert_eq!(canonical.value, "1000");

        let exists: DataMatcher =
            serde_json::from_str(r#"{"pointer": "/amount", "op": "exists"}"#).unwrap();
        assert_eq!(exists.op, "exists");
        assert_eq!(exists.value, "");
    }

    #[test]
    fn data_matcher_rejects_conflicting_and_unknown_forms() {
        // Both canonical and shorthand.
        assert!(serde_json::from_str::<DataMatcher>(
            r#"{"pointer": "/a", "op": "eq", "value": "1", "eq": "1"}"#
        )
        .is_err());
        // Two shorthands.
        assert!(serde_json::from_str::<DataMatcher>(
            r#"{"pointer": "/a", "eq": "1", "gte": "1"}"#
        )
        .is_err());
        // Unknown key.
        assert!(serde_json::from_str::<DataMatcher>(
            r#"{"pointer": "/a", "gt": "1"}"#
        )
        .is_err());
        // Missing operator.
        assert!(serde_json::from_str::<DataMatcher>(r#"{"pointer": "/a"}"#).is_err());
        // `exists` with a value.
        assert!(serde_json::from_str::<DataMatcher>(
            r#"{"pointer": "/a", "op": "exists", "value": "1"}"#
        )
        .is_err());
    }

    #[test]
    fn large_transfer_payload_amount_follows_direction() {
        // #400: amount_stroops must reflect the direction that fired, not the
        // sum of every in and out transfer.
        let mut tx = make_tx(true, &[], None);
        tx.watched_contract_id = "CWATCHED".into();
        tx.contract_transfers = vec![
            ContractTransfer {
                from: "GUSER".into(),
                to: "CWATCHED".into(),
                amount_stroops: 10_000_000_000,
            },
            ContractTransfer {
                from: "CWATCHED".into(),
                to: "GOTHER".into(),
                amount_stroops: 9_000_000_000,
            },
        ];
        let rule = |direction: &str| {
            entry(AlertRule::LargeTransfer {
                threshold_xlm: 1000,
                threshold_stroops: 10_000_000_000,
                direction: direction.into(),
            })
        };

        let inbound = run(&[rule("in")], &tx);
        assert_eq!(inbound.len(), 1);
        assert_eq!(inbound[0].amount_stroops, Some(10_000_000_000));
        assert_eq!(inbound[0].amount_in_stroops, Some(10_000_000_000));
        assert_eq!(inbound[0].amount_out_stroops, Some(9_000_000_000));

        let outbound = run(&[rule("out")], &tx);
        assert_eq!(outbound.len(), 1);
        assert_eq!(outbound[0].amount_stroops, Some(9_000_000_000));
        assert_eq!(outbound[0].amount_in_stroops, Some(10_000_000_000));
        assert_eq!(outbound[0].amount_out_stroops, Some(9_000_000_000));

        let any = run(&[rule("any")], &tx);
        assert_eq!(any.len(), 1);
        assert_eq!(any[0].amount_stroops, Some(19_000_000_000));
        assert_eq!(any[0].amount_in_stroops, Some(10_000_000_000));
        assert_eq!(any[0].amount_out_stroops, Some(9_000_000_000));
    }

    #[test]
    fn large_transfer_filters_by_contract_and_direction() {
        let mut tx = make_tx(true, &[], None);
        tx.watched_contract_id = "CWATCHED".into();
        tx.contract_transfers = vec![
            ContractTransfer {
                from: "GUNRELATED".into(),
                to: "GOTHER".into(),
                amount_stroops: 1_000_000_000_000,
            },
            ContractTransfer {
                from: "GUSER".into(),
                to: "CWATCHED".into(),
                amount_stroops: 50_000_000,
            },
        ];
        let rule = |direction: &str| {
            entry(AlertRule::LargeTransfer {
                threshold_xlm: 1,
                threshold_stroops: 10_000_000,
                direction: direction.into(),
            })
        };
        assert_eq!(run(&[rule("any")], &tx).len(), 1);
        assert_eq!(run(&[rule("in")], &tx).len(), 1);
        assert!(run(&[rule("out")], &tx).is_empty());
    }

    #[test]
    fn contract_upgraded_fires_and_reports_hashes() {
        let mut tx = make_tx(true, &[], None);
        tx.watched_contract_id = "CWATCHED".into();
        tx.wasm_upgrade = Some(WasmUpgrade {
            contract_id: "CWATCHED".into(),
            old_wasm_hash: Some("aa".into()),
            new_wasm_hash: Some("bb".into()),
        });
        let payloads = run(&[entry(AlertRule::ContractUpgraded)], &tx);
        assert_eq!(payloads.len(), 1);
        assert_eq!(payloads[0].rule_type, "ContractUpgraded");
        assert_eq!(payloads[0].old_wasm_hash.as_deref(), Some("aa"));
        assert_eq!(payloads[0].new_wasm_hash.as_deref(), Some("bb"));
    }

    #[test]
    fn contract_upgraded_ignores_other_contracts() {
        let mut tx = make_tx(true, &[], None);
        tx.watched_contract_id = "CWATCHED".into();
        tx.wasm_upgrade = Some(WasmUpgrade {
            contract_id: "COTHER".into(),
            old_wasm_hash: None,
            new_wasm_hash,
        });
    }
    upgrade
}

fn truncate_response_body(body: &str) -> String {
    body.chars().take(200).collect()
}

#[cfg(test)]
#[test]
fn horizon_error_body_is_truncated() {
    assert_eq!(truncate_response_body(&"x".repeat(201)).len(), 200);
}
    // ── Issue #244: EventEmitted nested inside composite rules ─────────────────

    #[test]
    fn event_emitted_nested_in_composite_all_fires_when_both_match() {
        let all_rule = AlertRule::All {
            rules: vec![
                RuleEntry {
                    rule: AlertRule::FunctionCalled {
                        function_name: "deposit".into(),
                        match_mode: FunctionMatchMode::Exact,
                        args: vec![],
                    },
                    enabled: true,
                    webhook_url: None,
                    webhook_secret: None,
                    severity: None,
                },
                RuleEntry {
                    rule: event_rule("transfer", &[]),
                    enabled: true,
                    webhook_url: None,
                    webhook_secret: None,
                    severity: None,
                },
            ],
        };

        let matching_tx = make_tx(true, &["deposit"], None).with_events(vec![transfer_event()]);
        let payloads = run(std::slice::from_ref(&all_rule), &matching_tx);
        assert_eq!(
            payloads.len(),
            1,
            "composite All with nested EventEmitted must fire when both match"
        );
        assert_eq!(payloads[0].matched_events.len(), 1);

        let no_event_tx = make_tx(true, &["deposit"], None);
        let payloads = run(std::slice::from_ref(&all_rule), &no_event_tx);
        assert!(
            payloads.is_empty(),
            "composite All must not fire when nested EventEmitted has no events"
        );

        let no_fn_tx = make_tx(true, &["withdraw"], None).with_events(vec![transfer_event()]);
        let payloads = run(&[all_rule], &no_fn_tx);
        assert!(
            payloads.is_empty(),
            "composite All must not fire when function does not match"
        );
    }

async fn horizon_response_error(response: reqwest::Response, url: &str) -> anyhow::Error {
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    anyhow::anyhow!(
        "Horizon returned HTTP {} for {}: {}",
        status,
        url,
        truncate_response_body(&body)
    )
}

const OPERATION_FETCH_ATTEMPTS: u32 = 3;
const OPERATION_RETRY_BASE: Duration = Duration::from_millis(200);
const OPERATION_MAX_RETRY_AFTER: Duration = Duration::from_secs(10);

async fn fetch_operations_page(client: &Client, url: &str) -> Result<OperationsPage> {
    let mut attempt = 1;
    loop {
        let wait = match client.get(url).send().await {
            Ok(response) if response.status().is_success() => {
                return response
                    .json()
                    .await
                    .with_context(|| format!("failed to parse operations from {}", url));
            }
            Ok(response) if response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS => {
                let header = response
                    .headers()
                    .get(reqwest::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let (_, applied) = retry_after_delay(header.as_deref(), Utc::now());
                if attempt >= OPERATION_FETCH_ATTEMPTS || applied > OPERATION_MAX_RETRY_AFTER {
                    return Err(horizon_response_error(response, url).await);
                }
                applied
            }
            Ok(response) if response.status().is_server_error() => {
                if attempt >= OPERATION_FETCH_ATTEMPTS {
                    return Err(horizon_response_error(response, url).await);
                }
                jittered(
                    OPERATION_RETRY_BASE * 2u32.pow(attempt - 1),
                    OPERATION_MAX_RETRY_AFTER,
                )
            }
            Ok(response) => return Err(horizon_response_error(response, url).await),
            Err(e) => {
                if attempt >= OPERATION_FETCH_ATTEMPTS {
                    return Err(e).with_context(|| format!("GET {} failed", url));
                }
                jittered(
                    OPERATION_RETRY_BASE * 2u32.pow(attempt - 1),
                    OPERATION_MAX_RETRY_AFTER,
                )
            }
        };
        debug!(url = %url, attempt, wait_ms = wait.as_millis() as u64, "retrying operations fetch");
        tokio::time::sleep(wait).await;
        attempt += 1;
        let tx = make_tx(true, &[], None).with_events(vec![transfer_event()]);
        let payloads = run(&[any_rule], &tx);
        assert_eq!(payloads.len(), 1);

        let not_rule = AlertRule::Not {
            rule: Box::new(RuleEntry {
                rule: event_rule("transfer", &[]),
                enabled: true,
                webhook_url: None,
                webhook_secret: None,
                severity: None,
            }),
        };

        let no_event_tx = make_tx(true, &[], None);
        let payloads = run(std::slice::from_ref(&not_rule), &no_event_tx);
        assert_eq!(payloads.len(), 1);

        let payloads = run(&[not_rule], &tx);
        assert!(payloads.is_empty());
    }

    #[test]
    fn contract_upgraded_label_is_stable() {
        assert_eq!(rule_label(&AlertRule::ContractUpgraded), "ContractUpgraded");
    }

    // ── Issue #597: rule_types validation ─────────────────────────────────────

    #[test]
    fn all_rule_types_matches_expected_variants() {
        let mut types = all_rule_types();
        types.sort_unstable();
        let mut expected = vec![
            "AdminFunctionCalled",
            "All",
            "Any",
            "AnyTransaction",
            "ContractUpgraded",
            "EventEmitted",
            "FunctionCalled",
            "HighFee",
            "LargeTransfer",
            "Memo",
            "NoActivity",
            "Not",
            "Rate",
            "SourceAccount",
            "TransactionFailed",
        ];
        expected.sort_unstable();
        assert_eq!(types, expected);
    }

    #[test]
    fn rule_type_validation_accepts_valid_and_rejects_typos() {
        for name in all_rule_types() {
            assert!(is_valid_rule_type(name), "{name} should be valid");
        }
        assert!(!is_valid_rule_type("LargeTransfr"));
        assert_eq!(suggest_rule_type("LargeTransfr"), Some("LargeTransfer"));
        assert_eq!(suggest_rule_type("largetransfer"), Some("LargeTransfer"));
        assert_eq!(suggest_rule_type("TransactionFaild"), Some("TransactionFailed"));
        assert_eq!(suggest_rule_type("completely unrelated"), None);
    }

    // ── Issue #49: cooldowns ──────────────────────────────────────────────────

    /// A clock the test advances by hand.
    struct TestClock(DateTime<Utc>);

    impl TestClock {
        fn start() -> Self {
            Self("2024-01-15T12:00:00Z".parse().unwrap())
        }
        fn now(&self) -> DateTime<Utc> {
            self.0
        }
        fn advance(&mut self, secs: i64) {
            self.0 += chrono::TimeDelta::seconds(secs);
        }
    }

    fn with_cooldown(rule: AlertRule, cooldown: u64) -> RuleConfig {
        RuleConfig {
            rule,
            cooldown_seconds: Some(cooldown),
            cooldown_summary: false,
            enabled: true,
            webhook_url: None,
            webhook_secret: None,
            severity: None,
        }
    }

    fn fire(
        tracker: &mut CooldownTracker,
        rules: &[RuleConfig],
        clock: &TestClock,
    ) -> Vec<AlertPayload> {
        let tx = make_tx(false, &[], None);
        let plain: Vec<AlertRule> = rules.iter().map(|r| r.rule.clone()).collect();
        tracker.apply(rules, run(&plain, &tx), clock.now())
    }

    #[test]
    fn cooldown_suppresses_within_window_and_reports_count() {
        let rules = vec![with_cooldown(AlertRule::AnyTransaction, 60)];
        let mut tracker = CooldownTracker::new();
        let mut clock = TestClock::start();

        let first = fire(&mut tracker, &rules, &clock);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].suppressed_count, 0);

        for _ in 0..3 {
            clock.advance(10);
            assert!(fire(&mut tracker, &rules, &clock).is_empty());
        }

        clock.advance(30); // 60s after the first alert
        let next = fire(&mut tracker, &rules, &clock);
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].suppressed_count, 3);

        clock.advance(60);
        let after = fire(&mut tracker, &rules, &clock);
        assert_eq!(after[0].suppressed_count, 0, "count resets after firing");
    }

    #[test]
    fn no_cooldown_passes_everything_through() {
        let rules: Vec<RuleConfig> = vec![AlertRule::AnyTransaction.into()];
        let mut tracker = CooldownTracker::new();
        let clock = TestClock::start();
        for _ in 0..5 {
            let out = fire(&mut tracker, &rules, &clock);
            assert_eq!(out.len(), 1);
            assert_eq!(out[0].suppressed_count, 0);
        }
    }

    #[test]
    fn zero_cooldown_is_disabled() {
        let rules = vec![with_cooldown(AlertRule::AnyTransaction, 0)];
        let mut tracker = CooldownTracker::new();
        let clock = TestClock::start();
        assert_eq!(fire(&mut tracker, &rules, &clock).len(), 1);
        assert_eq!(fire(&mut tracker, &rules, &clock).len(), 1);
    }

    #[test]
    fn cooldown_is_tracked_per_rule() {
        let rules = vec![
            with_cooldown(AlertRule::AnyTransaction, 60),
            AlertRule::TransactionFailed.into(),
        ];
        let mut tracker = CooldownTracker::new();
        let mut clock = TestClock::start();
        assert_eq!(fire(&mut tracker, &rules, &clock).len(), 2);
        clock.advance(1);
        let second = fire(&mut tracker, &rules, &clock);
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].rule_type, "TransactionFailed");
    }

    #[test]
    fn cooldown_prune_drops_removed_rules() {
        let mut tracker = CooldownTracker::new();
        let now = TestClock::start().now();
        assert_eq!(tracker.check("CA", "AnyTransaction", 60, now), Some(0));
        assert_eq!(tracker.check("CA", "TransactionFailed", 60, now), Some(0));
        let mut keys = std::collections::HashSet::new();
        keys.insert(("CA".to_owned(), "AnyTransaction".to_owned()));
        tracker.prune(&keys);
        let persisted: Vec<((String, String), CooldownState)> = tracker.into();
        assert_eq!(persisted.len(), 1);
        assert_eq!(persisted[0].0 .1, "AnyTransaction");
    }
}

#[tracing::instrument(skip(client), fields(tx = %tx_hash))]
async fn fetch_soroban_details(
    client: &Client,
    base: &str,
    tx_hash: &str,
    contract_id: &str,
) -> Result<SorobanDetails> {
    let fetches = OPERATION_FETCHES.fetch_add(1, Ordering::Relaxed) + 1;
    debug!(tx = %tx_hash, fallback_operation_fetches = fetches, "fetching operations for transaction");

    let mut url = format!(
        "{}/transactions/{}/operations?limit={}",
        base, tx_hash, OPERATIONS_PAGE_LIMIT
    );
    let mut ops: Vec<HorizonOperation> = Vec::new();

    for _ in 0..MAX_OPERATION_PAGES {
        let page = fetch_operations_page(client, &url).await?;
        ops.extend(page._embedded.records);
        let next = page._links.and_then(|l| l.next).map(|n| n.href);
        match next {
            Some(next_url) => url = next_url,
            None => break,
        }
    fn ctx() -> EvalContext<'static> {
        EvalContext {
            label: "Oracle",
            contract_id: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            network: "testnet",
            network_id: "testnet".into(),
            horizon_base: "https://horizon-testnet.stellar.org",
            explorer_base: Some("https://stellar.expert/explorer/testnet"),
        }
    }

    #[test]
    fn cooldown_summary_emitted_when_window_expires_with_suppressed_matches() {
        let rule_cfg = RuleConfig {
            rule: AlertRule::AnyTransaction,
            cooldown_seconds: Some(60),
            cooldown_summary: true,
            enabled: true,
            webhook_url: None,
            webhook_secret: None,
            severity: None,
        };
        let rules = vec![rule_cfg];
        let mut tracker = CooldownTracker::new();
        let mut clock = TestClock::start();
        let contract = ctx();
        let eval_ctx = contract;

        let first = fire(&mut tracker, &rules, &clock);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].suppressed_count, 0);

        for _ in 0..5 {
            clock.advance(5);
            assert!(fire(&mut tracker, &rules, &clock).is_empty());
        }

        assert!(tracker
            .check_summaries(&rules, &eval_ctx, clock.now())
            .is_empty());

        clock.advance(40);

        let summaries = tracker.check_summaries(&rules, &eval_ctx, clock.now());
        assert_eq!(summaries.len(), 1);
        let s = &summaries[0];
        assert_eq!(s.rule_type, "AnyTransaction");
        assert_eq!(s.suppressed_count, 5);
        assert!(
            s.transaction_hash.is_empty(),
            "summary alert has no transaction"
        );
        assert!(!s.resolved);

        assert!(tracker
            .check_summaries(&rules, &eval_ctx, clock.now())
            .is_empty());
    }

    let mut details = extract_soroban_details(ops.clone(), contract_id)?;
    details.wasm_upgrade = detect_wasm_upgrade(&ops, contract_id);
    Ok(details)
}

// ── Soroban contract events ───────────────────────────────────────────────────

async fn transaction_events(
    client: &Client,
    contract: &WatchedContract,
    tx_hash: &str,
    ledger: Option<u32>,
    cache: &mut HashMap<u32, Vec<RpcEvent>>,
) -> Vec<ContractEvent> {
    let Some(rpc_url) = contract.effective_soroban_rpc_url() else {
        warn!(contract = %contract.label, tx = %tx_hash,
            "no Soroban RPC endpoint configured — cannot fetch contract events");
        return Vec::new();
    };
    let Some(ledger) = ledger else {
        warn!(contract = %contract.label, tx = %tx_hash,
            "Horizon did not report the transaction's ledger — cannot fetch contract events");
        return Vec::new();
    };

    if let std::collections::hash_map::Entry::Vacant(slot) = cache.entry(ledger) {
        match fetch_ledger_events(client, rpc_url, &contract.contract_id, ledger).await {
            Ok(events) => {
                slot.insert(events);
            }
            Err(e) => {
                warn!(contract = %contract.label, ledger, error = %e,
                    "could not fetch contract events for ledger — EventEmitted rules will not match");
                return Vec::new();
            }
        }
    }

    let events = cache.get(&ledger).cloned().unwrap_or_default();
    events
        .into_iter()
        .filter(|e| e.tx_hash == tx_hash)
        .map(|e| ContractEvent {
            contract_id: e.contract_id,
            topics: e.topic_json,
            data: e.value_json,
        })
        .collect()
}

async fn fetch_ledger_events(
    client: &Client,
    rpc_url: &str,
    contract_id: &str,
    ledger: u32,
) -> Result<Vec<RpcEvent>> {
    let mut events = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..10 {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "getEvents",
            "params": {
                "startLedger": ledger,
                "filters": [{"type": "contract", "contractIds": [contract_id]}],
                "pagination": {
                    "limit": RPC_EVENTS_PAGE_LIMIT,
                    **cursor.as_ref().map(|c| serde_json::json!({ "cursor": c })).unwrap_or_default()
                },
                "xdrFormat": "json",
            }
        });
        let response: RpcResponse<GetEventsResult> = client
            .post(rpc_url)
            .json(&body)
            .send()
            .await
            .with_context(|| format!("POST {} failed", rpc_url))?
            .json()
            .await
            .with_context(|| format!("failed to parse getEvents response from {}", rpc_url))?;

        if let Some(error) = response.error {
            anyhow::bail!("getEvents error {}: {}", error.code, error.message);
        }
        let Some(result) = response.result else {
            break;
        };
        events.extend(result.events);
        match result.cursor {
            Some(next) if !next.is_empty() => cursor = Some(next),
            _ => break,
        }
    }
    Ok(events)
// ── Property-based tests for stateful trackers (#490) ─────────────────────────

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tracker_prop_tests {
    // Moved next to the code under test in `trackers`; kept here as a thin
    // re-export so the test module name stays stable.
    use super::*;
    use proptest::prelude::*;
    use txwatch_config::AlertRule;

    #[derive(Debug, Clone, Copy)]
    struct MatchAttempt {
        delta_secs: u64,
        matched: bool,
    }

    fn arb_attempts() -> impl Strategy<Value = Vec<MatchAttempt>> {
        proptest::collection::vec(
            (0u64..=120u64, proptest::bool::ANY).prop_map(|(delta_secs, matched)| {
                MatchAttempt {
                    delta_secs,
                    matched,
                }
            }),
            0..40,
        )
    }

    fn drive_cooldown(
        tracker: &mut CooldownTracker,
        cooldown_secs: u64,
        attempts: &[MatchAttempt],
        start: DateTime<Utc>,
    ) -> (Vec<DateTime<Utc>>, u64) {
        let mut now = start;
        let mut fired_at = Vec::new();
        let mut reported_suppressed = 0u64;
        for attempt in attempts {
            now += chrono::TimeDelta::seconds(attempt.delta_secs as i64);
            if !attempt.matched {
                continue;
            }
            if let Some(suppressed) = tracker.check("CA", "AnyTransaction", cooldown_secs, now) {
                reported_suppressed += suppressed;
                fired_at.push(now);
            }
        }
        (fired_at, reported_suppressed)
    }

    proptest! {
        #[test]
        fn cooldown_never_fires_twice_within_window(
            cooldown_secs in 1u64..=600u64,
            attempts in arb_attempts(),
        ) {
            let start: DateTime<Utc> = "2024-01-15T12:00:00Z".parse().unwrap();
            let mut tracker = CooldownTracker::new();
            let (fired_at, reported_suppressed) =
                drive_cooldown(&mut tracker, cooldown_secs, &attempts, start);

            for pair in fired_at.windows(2) {
                let gap = (pair[1] - pair[0]).num_seconds();
                prop_assert!(
                    gap >= cooldown_secs as i64,
                    "two alerts let through {}s apart with cooldown {}s",
                    gap,
                    cooldown_secs
                );
            }

            let total_matches = attempts.iter().filter(|a| a.matched).count() as u64;
            let dropped = total_matches - fired_at.len() as u64;
            prop_assert_eq!(
                reported_suppressed,
                dropped,
                "suppressed_count total must equal dropped matches"
            );
        }

        #[test]
        fn zero_cooldown_lets_every_match_through(attempts in arb_attempts()) {
            let start: DateTime<Utc> = "2024-01-15T12:00:00Z".parse().unwrap();
            let mut tracker = CooldownTracker::new();
            let (fired_at, reported_suppressed) = drive_cooldown(&mut tracker, 0, &attempts, start);
            let total_matches = attempts.iter().filter(|a| a.matched).count();
            prop_assert_eq!(fired_at.len(), total_matches);
            prop_assert_eq!(reported_suppressed, 0);
        }

        #[test]
        fn rate_tracker_fires_at_most_floor_matches_over_count(
            count in 1u32..=20u32,
            window_secs in 1u64..=3600u64,
            matches in 0u32..=200u32,
        ) {
            let start: DateTime<Utc> = "2024-01-15T12:00:00Z".parse().unwrap();
            let mut tracker = RateTracker::new();
            let mut fired = 0u32;
            for _ in 0..matches {
                if tracker.check("CA", "AnyTransaction", count, window_secs, start) {
                    fired += 1;
                }
            }
            let expected = matches / count;
            prop_assert_eq!(
                fired,
                expected,
                "RateTracker fired {} times for {} matches with count {}",
                fired,
                matches,
                count
            );
            prop_assert!(fired <= matches / count);
        }

        #[test]
        fn rate_tracker_respects_window(
            count in 1u32..=10u32,
            window_secs in 1u64..=600u64,
            attempts in arb_attempts(),
        ) {
            let start: DateTime<Utc> = "2024-01-15T12:00:00Z".parse().unwrap();
            let mut tracker = RateTracker::new();
            let mut now = start;
            let mut fired_at = Vec::new();
            for attempt in &attempts {
                now += chrono::TimeDelta::seconds(attempt.delta_secs as i64);
                if attempt.matched
                    && tracker.check("CA", "AnyTransaction", count, window_secs, now)
                {
                    fired_at.push(now);
                }
            }
            for window in fired_at.windows(count as usize + 1) {
                let span = (window[count as usize] - window[0]).num_seconds();
                prop_assert!(
                    span >= window_secs as i64,
                    "{} fires within {}s with count {} and window {}s",
                    count + 1,
                    span,
                    count,
                    window_secs
                );
            }
        }
    }

    #[test]
    fn cooldown_tracker_helpers_are_exercised() {
        let start: DateTime<Utc> = "2024-01-15T12:00:00Z".parse().unwrap();
        let attempts = vec![
            MatchAttempt { delta_secs: 0, matched: true },
            MatchAttempt { delta_secs: 10, matched: true },
            MatchAttempt { delta_secs: 60, matched: true },
        ];
        let mut tracker = CooldownTracker::new();
        let (fired_at, suppressed) = drive_cooldown(&mut tracker, 60, &attempts, start);
        assert_eq!(fired_at.len(), 2);
        assert_eq!(suppressed, 1);
        let _ = AlertRule::AnyTransaction;
    }
}