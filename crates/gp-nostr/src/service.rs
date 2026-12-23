//! The daemon service loop, adapted from `goblin/src/nostr/client.rs`
//! (`run_service`): connect the relay pool, publish the kind 10050 inbox
//! (with the NIP-17 `encryption` capability
//! tag) and its kind 10002 mirror, catch up on missed gift wraps, subscribe
//! live, and for every received payment dispatch the S2 reply to the payer's
//! advertised relays (their 10050; our own set as the fallback), encrypted
//! with the best mutual NIP-44 version.
//!
//! No UI, no contacts, no relay-pool gist (G10 is pending): the relay set is
//! configuration plus defaults.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use log::{error, info, warn};
use nostr_sdk::{
    Client, Event, EventBuilder, Filter, Keys, Kind, PublicKey, RelayPoolNotification, RelayStatus,
    RelayUrl, SubscriptionId, Tag, TagKind, Timestamp,
};

use crate::ingest::{Ingest, IngestOutcome, PendingReply};
use crate::relays::{MAX_DM_RELAYS, MAX_HINTED_RELAYS};
use crate::unix_time;
use crate::wrap;
use crate::{KeyDirectory, MasterDirectory, SlatepackReceiver, LOOKBACK_SECS};

/// Catch-up fetch timeout.
const FETCH_TIMEOUT: Duration = Duration::from_secs(30);
/// Send dispatch timeout.
const SEND_TIMEOUT: Duration = Duration::from_secs(40);
/// How often the live watch set is diffed against the active subscription and
/// re-subscribed on change. Matched to the directory's snapshot-rebuild cadence
/// (`REFRESH_INTERVAL` in gp-server) so a newly derived invoice key is picked up
/// within roughly one rebuild + one refresh tick, without a service restart.
const REFRESH_INTERVAL: Duration = Duration::from_secs(30);
/// First wait before re-sending an undelivered reply; doubles per attempt.
const RESEND_BASE_SECS: i64 = 60;
/// Longest wait between two re-sends of the same reply.
const RESEND_MAX_SECS: i64 = 3_600;
/// Re-sends per tick. Each can wait on slow relays, and the loop that receives
/// new payments is the one doing the waiting.
const RESEND_PER_TICK: usize = 3;
/// Stable subscription id for the gift-wrap watch, so each refresh REPLACES the
/// prior filter (rather than piling up subscriptions) and reconnects resend the
/// latest key set.
const WATCH_SUB_ID: &str = "gp-watch";

/// The re-subscribe decision for one refresh tick: whether the watched set
/// changed at all, and which keys are newly added (so only those need a
/// catch-up fetch). Pure and unit-tested — no relay I/O.
#[derive(Debug, PartialEq, Eq)]
struct RefreshPlan {
    /// The set changed (added and/or retired keys): re-issue the REQ.
    changed: bool,
    /// Keys present now but not at the last subscribe: fetch their backlog.
    added: Vec<PublicKey>,
}

/// Diff the last-subscribed set against the current watched set. A pure grow
/// yields `changed` with the new keys in `added`; a pure shrink yields
/// `changed` with `added` empty (re-subscribe to drop retired keys, no fetch);
/// an unchanged set yields `changed == false` (no relay traffic at all).
fn plan_refresh(last: &HashSet<PublicKey>, current: &HashSet<PublicKey>) -> RefreshPlan {
    let mut added: Vec<PublicKey> = current.difference(last).copied().collect();
    // Deterministic order so logs and tests are stable.
    added.sort_by_key(|k| k.to_hex());
    RefreshPlan {
        changed: last != current,
        added,
    }
}

/// Build the gift-wrap watch filter for a set of watched pubkeys, bounded by the
/// NIP-59 look-back window. Shared by the boot subscription, each live refresh,
/// and the per-key catch-up fetch.
fn watch_filter(watched: impl IntoIterator<Item = PublicKey>, since_secs: u64) -> Filter {
    Filter::new()
        .kind(Kind::GiftWrap)
        .pubkeys(watched)
        .since(Timestamp::from_secs(since_secs))
}

/// A cheap, lock-free snapshot of relay connectivity, shared with the HTTP
/// side so `/health` can answer "is the till actually reachable on Nostr?".
///
/// A till whose relays are all down still binds, still serves checkout pages
/// and still reports `status: ok`, but cannot receive a single payment. The
/// service refreshes this on its existing refresh tick; nothing else polls.
#[derive(Debug, Default)]
pub struct RelayHealth {
    configured: AtomicUsize,
    connected: AtomicUsize,
    /// Unix seconds of the last refresh; 0 means never (no reading yet).
    updated_at: AtomicI64,
}

impl RelayHealth {
    /// A fresh, never-refreshed snapshot.
    pub fn new() -> RelayHealth {
        RelayHealth::default()
    }

    /// Record a reading (called from the service's refresh tick).
    pub fn set(&self, configured: usize, connected: usize) {
        self.configured.store(configured, Ordering::Relaxed);
        self.connected.store(connected, Ordering::Relaxed);
        self.updated_at.store(unix_time(), Ordering::Relaxed);
    }

    /// `(configured, connected)` as of the last refresh, or `None` while no
    /// reading has been taken yet (so `/health` never reports a fabricated
    /// "0 connected" in the seconds before the service's first tick).
    pub fn snapshot(&self) -> Option<(usize, usize)> {
        if self.updated_at.load(Ordering::Relaxed) == 0 {
            return None;
        }
        Some((
            self.configured.load(Ordering::Relaxed),
            self.connected.load(Ordering::Relaxed),
        ))
    }
}

/// Service configuration (already resolved from the environment).
#[derive(Debug, Clone)]
pub struct ServiceOptions {
    /// Relay set to listen on and publish to.
    pub relays: Vec<String>,
    /// Optional NIP-17 payment DMs (milestone 6, all off by default).
    pub notify: NotifyOptions,
    /// Shared connectivity snapshot for `/health`, refreshed on the tick.
    pub health: Arc<RelayHealth>,
}

/// Optional payment-notification DMs (milestone 6). Both are off by default.
#[derive(Debug, Clone, Default)]
pub struct NotifyOptions {
    /// Merchant public key for the confirmed-payment DM.
    pub merchant: Option<PublicKey>,
    /// Send the merchant a NIP-17 DM on a received payment.
    pub merchant_dm: bool,
    /// Send the payer a NIP-17 receipt DM.
    pub payer_receipt: bool,
}

/// Merchant DM text for a received payment.
pub fn merchant_dm_text(amount: u64, slate_id: &str) -> String {
    format!(
        "[GoblinPay] Received {} GRIN (slate {}).",
        gp_core::webhook::nanogrin_to_grin(amount),
        slate_id
    )
}

/// Payer receipt DM text.
pub fn payer_receipt_text(amount: u64) -> String {
    format!(
        "[GoblinPay] Payment of {} GRIN received. Thank you.",
        gp_core::webhook::nanogrin_to_grin(amount)
    )
}

/// Start the ingest service on its own thread with its own tokio runtime
/// (mirrors Goblin's service thread; keeps relay I/O off the HTTP runtime).
/// Watches the master identity only.
pub fn spawn<R>(keys: Keys, opts: ServiceOptions, receiver: R) -> std::thread::JoinHandle<()>
where
    R: SlatepackReceiver + 'static,
{
    let directory: Arc<dyn KeyDirectory> = Arc::new(MasterDirectory(keys.clone()));
    spawn_with_directory(keys, opts, receiver, directory)
}

/// Like [`spawn`] but with a multi-identity directory (master + per-invoice and
/// per-user derived children), so payments to any watched endpub are received
/// and replied from the right identity.
pub fn spawn_with_directory<R>(
    keys: Keys,
    opts: ServiceOptions,
    receiver: R,
    directory: Arc<dyn KeyDirectory>,
) -> std::thread::JoinHandle<()>
where
    R: SlatepackReceiver + 'static,
{
    std::thread::Builder::new()
        .name("gp-nostr".into())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("build gp-nostr runtime");
            rt.block_on(run(keys, opts, receiver, directory));
        })
        .expect("spawn gp-nostr thread")
}

/// The service loop. Runs until the process exits (a payment server has no
/// reason to stop listening).
pub async fn run<R: SlatepackReceiver>(
    keys: Keys,
    opts: ServiceOptions,
    receiver: R,
    directory: Arc<dyn KeyDirectory>,
) {
    // This server's relay traffic goes over clearnet. The payer's Goblin Wallet
    // still provides sender privacy, and the payload stays gift-wrapped end to
    // end regardless of the pipe it travels through.
    let client = Client::builder().build();

    let ingest = Ingest::with_directory(keys.clone(), receiver, directory);
    let npub_prefix: String = keys.public_key().to_hex().chars().take(8).collect();
    info!(
        "nostr: starting service for {npub_prefix}… with {} relay(s)",
        opts.relays.len()
    );
    for relay in &opts.relays {
        if let Err(e) = client.add_relay(relay.clone()).await {
            warn!("nostr: add relay failed: {e}");
        }
    }
    client.connect().await;

    // Publish the replaceable identity events: kind 10050 DM relays with the
    // encryption capability tag, plus the kind 10002 (NIP-65) mirror. No
    // kind 0 — the till is anonymous by design.
    publish_inbox(&client, &keys, &opts.relays).await;

    // Re-dispatch stored replies that never verifiably left (crash between
    // receive_tx and the reply send) before processing anything new.
    let mut resend = ResendSchedule::default();
    reconcile(&client, &ingest, &opts.relays, &mut resend, usize::MAX).await;

    // Catch-up + live subscription for gift wraps addressed to any identity we
    // watch: the master, plus per-invoice (matching mode 2) and per-user (5b)
    // derived children the directory currently holds. Targeted at our OWN
    // advertised set only (a pool-wide subscription would leak the listener
    // filter to relays added later for reply fan-out).
    //
    // The watched set is NOT frozen here. `directory.watched()` reads the live,
    // periodically rebuilt snapshot, and the refresh tick below re-issues the
    // REQ whenever that set changes — so an invoice (and its one-time derived
    // key) created after boot is subscribed and back-filled without a restart.
    let sub_id = SubscriptionId::new(WATCH_SUB_ID);
    let mut last_watched: HashSet<PublicKey> = ingest.watched().into_iter().collect();
    let since = (unix_time() - LOOKBACK_SECS).max(0) as u64;
    let filter = watch_filter(last_watched.iter().copied(), since);
    match client
        .fetch_events_from(&opts.relays, filter.clone(), FETCH_TIMEOUT)
        .await
    {
        Ok(events) => {
            info!("nostr: catch-up fetched {} wrap(s)", events.len());
            for event in events.into_iter() {
                handle(&client, &ingest, &keys, &opts.notify, &event, &opts.relays).await;
            }
        }
        Err(e) => warn!("nostr: catch-up fetch failed: {e}"),
    }
    if let Err(e) = client
        .subscribe_with_id_to(&opts.relays, sub_id.clone(), filter, None)
        .await
    {
        error!("nostr: subscribe failed: {e}");
    }

    let mut notifications = client.notifications();
    let mut refresh = tokio::time::interval(REFRESH_INTERVAL);
    refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // The first interval tick fires immediately; the no-change guard in
    // `refresh_subscription` makes that a cheap no-op right after boot.
    loop {
        tokio::select! {
            notification = notifications.recv() => match notification {
                Ok(RelayPoolNotification::Event { event, .. }) => {
                    handle(&client, &ingest, &keys, &opts.notify, &event, &opts.relays).await;
                }
                Ok(_) => {}
                Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                    warn!("nostr: notifications lagged by {n}");
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            },
            _ = refresh.tick() => {
                // Connectivity first: `refresh_subscription` returns early in
                // the steady state (an unchanged watch set), which is exactly
                // when a monitor most wants a fresh reading.
                snapshot_relay_health(&client, &opts.relays, &opts.health).await;
                // Then re-run wraps whose receive failed transiently. The relay
                // pool will not re-offer them, so this is the only path back.
                for event in ingest.due_retries(unix_time()) {
                    info!(
                        "nostr: retrying wrap {}… after a transient receive failure",
                        &event.id.to_hex()[..8]
                    );
                    handle(&client, &ingest, &keys, &opts.notify, &event, &opts.relays).await;
                }
                // Replies that failed to send get another go here, not only at
                // the next boot.
                reconcile(&client, &ingest, &opts.relays, &mut resend, RESEND_PER_TICK).await;
                refresh_subscription(
                    &client,
                    &ingest,
                    &keys,
                    &opts.notify,
                    &opts.relays,
                    &sub_id,
                    &mut last_watched,
                )
                .await;
            }
        }
    }
    error!("nostr: notification stream closed; service stopped");
}

/// Count how many of our OWN configured relays are connected and publish the
/// reading. Deliberately scoped to `configured` rather than the whole pool:
/// `connect_relays` dials a payer's advertised relays for reply fan-out, and
/// counting those would make "connected" drift above the set the till actually
/// listens on.
async fn snapshot_relay_health(client: &Client, configured: &[String], health: &RelayHealth) {
    let mut connected = 0usize;
    for url in configured {
        if let Ok(relay) = client.relay(url).await {
            if relay.status() == RelayStatus::Connected {
                connected += 1;
            }
        }
    }
    if connected == 0 && !configured.is_empty() {
        warn!(
            "nostr: none of the {} configured relay(s) are connected; \
             the till cannot receive payments over Nostr right now",
            configured.len()
        );
    }
    health.set(configured.len(), connected);
}

/// One live refresh pass: diff the current watched set against the active
/// subscription and, on change, re-issue the REQ with the updated filter, then
/// back-fill the newly added keys.
///
/// Ordering is subscribe-then-fetch on purpose: the new REQ starts delivering
/// live wraps for the added keys immediately, and the catch-up fetch then covers
/// anything published in the gap before the REQ took effect (including the NIP-59
/// look-back window). Ingest dedupe makes the overlap harmless, so a payment that
/// lands mid-swap is picked up by exactly one of the two paths, never neither.
async fn refresh_subscription<R: SlatepackReceiver>(
    client: &Client,
    ingest: &Ingest<R>,
    keys: &Keys,
    notify: &NotifyOptions,
    relays: &[String],
    sub_id: &SubscriptionId,
    last_watched: &mut HashSet<PublicKey>,
) {
    let current: HashSet<PublicKey> = ingest.watched().into_iter().collect();
    let plan = plan_refresh(last_watched, &current);
    if !plan.changed {
        return;
    }

    // Re-issue the watch REQ under the stable id with the full current set.
    // This replaces the prior filter and drops any retired keys; a failed
    // re-subscribe leaves `last_watched` unchanged so the next tick retries.
    let since = (unix_time() - LOOKBACK_SECS).max(0) as u64;
    let filter = watch_filter(current.iter().copied(), since);
    if let Err(e) = client
        .subscribe_with_id_to(relays, sub_id.clone(), filter, None)
        .await
    {
        error!("nostr: re-subscribe failed: {e}");
        return;
    }

    // Back-fill only the newly added keys (a pure shrink adds none).
    if !plan.added.is_empty() {
        let filter = watch_filter(plan.added.iter().copied(), since);
        match client
            .fetch_events_from(relays, filter, FETCH_TIMEOUT)
            .await
        {
            Ok(events) => {
                info!(
                    "nostr: refresh added {} key(s), catch-up fetched {} wrap(s)",
                    plan.added.len(),
                    events.len()
                );
                for event in events.into_iter() {
                    handle(client, ingest, keys, notify, &event, relays).await;
                }
            }
            Err(e) => warn!("nostr: refresh catch-up fetch failed: {e}"),
        }
    } else {
        info!(
            "nostr: refresh retired keys, watch set now {}",
            current.len()
        );
    }

    *last_watched = current;
}

/// Handle one incoming event end to end: ingest, dispatch the reply, then
/// (if configured) send the optional merchant / payer NIP-17 DMs.
async fn handle<R: SlatepackReceiver>(
    client: &Client,
    ingest: &Ingest<R>,
    keys: &Keys,
    notify: &NotifyOptions,
    event: &Event,
    own_relays: &[String],
) {
    match ingest.handle_wrap(event).await {
        IngestOutcome::Received {
            slate_id,
            amount,
            reply,
        } => {
            // Optional notifications (M6): merchant DM from the server identity,
            // payer receipt from the identity that received. Best effort; a
            // failed DM never affects the money or the reply.
            if notify.merchant_dm {
                if let Some(merchant) = &notify.merchant {
                    send_dm(
                        client,
                        keys,
                        merchant,
                        merchant_dm_text(amount, &slate_id),
                        own_relays,
                    )
                    .await;
                }
            }
            if notify.payer_receipt {
                send_dm(
                    client,
                    &reply.from,
                    &reply.payer,
                    payer_receipt_text(amount),
                    own_relays,
                )
                .await;
            }
            if deliver_reply(client, &reply, own_relays).await {
                ingest.receiver().mark_replied(&slate_id).await;
            } else {
                // Left in status 'received': the reconcile pass on the refresh
                // tick (and at boot) re-sends it. The payment itself is safe in the
                // wallet either way.
                warn!("nostr: S2 reply dispatch failed for slate {slate_id}, will reconcile");
            }
        }
        IngestOutcome::Dropped(reason) => {
            info!("nostr: dropped wrap {}…: {reason}", &event.id.to_hex()[..8]);
        }
        IngestOutcome::RateLimited => {}
        IngestOutcome::Failed(e) => {
            error!("nostr: receive failed (will retry on catch-up): {e}");
        }
    }
}

/// Gift wrap and publish one S2 reply, FROM the identity that received the
/// payment (master or the derived child the payer addressed). Targets the
/// payer's advertised 10050 relays when discoverable, else our own set
/// (Goblin's send-target fallback); the encryption version is the best mutual
/// method from the same 10050 (absent = v2). Returns true when a relay
/// accepted the event.
async fn deliver_reply(client: &Client, reply: &PendingReply, own_relays: &[String]) -> bool {
    let (hinted, encryption) = recipient_hints(client, &reply.payer, own_relays).await;
    let version = wrap::choose_version(encryption.as_deref());
    let event = match wrap::gift_wrap(&reply.from, &reply.payer, reply.rumor.clone(), version) {
        Ok(event) => event,
        Err(e) => {
            error!("nostr: reply wrap failed: {e}");
            return false;
        }
    };
    // Dial any target relays we don't already hold (the payer's relays may
    // differ from ours), then publish to exactly what the pool holds.
    let mut targets = connect_relays(client, &hinted, own_relays).await;
    if targets.is_empty() {
        // NIP-17 pragmatic fallback: the wrap reached us through a shared
        // relay, so our own set is the best remaining route.
        targets = own_relays.to_vec();
    }
    match tokio::time::timeout(SEND_TIMEOUT, client.send_event_to(&targets, &event)).await {
        Ok(Ok(output)) => {
            info!(
                "nostr: S2 reply {}… published ({:?}, {} relay(s) ok)",
                &output.val.to_hex()[..8],
                version,
                output.success.len()
            );
            !output.success.is_empty()
        }
        Ok(Err(e)) => {
            warn!("nostr: reply publish failed: {e}");
            false
        }
        Err(_) => {
            warn!("nostr: reply publish timed out");
            false
        }
    }
}

/// Send a plain NIP-17 DM `from` an identity `to` a recipient (the optional
/// M6 merchant/payer notifications). Version is negotiated from the
/// recipient's 10050 like a reply; best effort, errors are logged only.
async fn send_dm(
    client: &Client,
    from: &Keys,
    to: &PublicKey,
    content: String,
    own_relays: &[String],
) {
    let rumor = EventBuilder::new(Kind::PrivateDirectMessage, content)
        .tags([Tag::public_key(*to)])
        .build(from.public_key());
    let (hinted, encryption) = recipient_hints(client, to, own_relays).await;
    let version = wrap::choose_version(encryption.as_deref());
    let event = match wrap::gift_wrap(from, to, rumor, version) {
        Ok(event) => event,
        Err(e) => {
            warn!("nostr: notify DM wrap failed: {e}");
            return;
        }
    };
    let mut targets = connect_relays(client, &hinted, own_relays).await;
    if targets.is_empty() {
        targets = own_relays.to_vec();
    }
    match tokio::time::timeout(SEND_TIMEOUT, client.send_event_to(&targets, &event)).await {
        Ok(Ok(_)) => info!("nostr: notify DM sent to {}…", &to.to_hex()[..8]),
        Ok(Err(e)) => warn!("nostr: notify DM send failed: {e}"),
        Err(_) => warn!("nostr: notify DM send timed out"),
    }
}

/// Fetch the payer's kind 10050: their advertised DM relays (capped) and the
/// `encryption` capability tag. Queried from our own relay set — most Goblin
/// peers share the Goblin relay; the discovery-indexer fan-out arrives with
/// the G10 relay-strategy work.
async fn recipient_hints(
    client: &Client,
    payer: &PublicKey,
    own_relays: &[String],
) -> (Vec<String>, Option<String>) {
    let filter = Filter::new()
        .kind(Kind::InboxRelays)
        .author(*payer)
        .limit(1);
    let events = match client
        .fetch_events_from(own_relays, filter, FETCH_TIMEOUT)
        .await
    {
        Ok(events) => events,
        Err(e) => {
            warn!("nostr: 10050 lookup failed: {e}");
            return (vec![], None);
        }
    };
    hints_from(events.iter(), payer)
}

/// The relay hints and encryption capability a payer advertises, read from a
/// kind 10050 THEY authored.
///
/// A relay answers a REQ with whatever it likes, so the author check is what
/// makes this the payer's own advice rather than any event the relay chose to
/// return: without it a relay could redirect a reply (still end-to-end
/// encrypted to the payer, but delivered where the relay says) and downgrade
/// its encryption to v2 by supplying its own capability tag. Non-WebSocket
/// URLs are dropped: they cannot be a relay.
fn hints_from<'a>(
    events: impl IntoIterator<Item = &'a Event>,
    payer: &PublicKey,
) -> (Vec<String>, Option<String>) {
    let Some(event) = events
        .into_iter()
        .find(|e| e.pubkey == *payer && e.kind == Kind::InboxRelays)
    else {
        return (vec![], None);
    };
    let mut relays = vec![];
    for tag in event.tags.iter() {
        let parts = tag.as_slice();
        if parts.first().map(|s| s.as_str()) == Some("relay") {
            if let Some(url) = parts.get(1) {
                let url = url.trim_end_matches('/').to_string();
                if relays.len() < MAX_DM_RELAYS && gp_core::config::is_relay_url(&url) {
                    relays.push(url);
                }
            }
        }
    }
    (relays, wrap::encryption_capability(event))
}

/// Publish the kind 10050 inbox (relay tags + encryption capability) and the
/// kind 10002 mirror, signed once, to the advertised set.
async fn publish_inbox(client: &Client, keys: &Keys, relays: &[String]) {
    let advertised: Vec<String> = relays.iter().take(MAX_DM_RELAYS).cloned().collect();
    let mut dm_tags: Vec<Tag> = advertised
        .iter()
        .map(|r| Tag::custom(TagKind::custom("relay"), [r.clone()]))
        .collect();
    // The NIP-17 extension: ["encryption", "nip44_v3 nip44_v2"], best first.
    dm_tags.push(wrap::capability_tag());

    let builders = vec![
        EventBuilder::new(Kind::InboxRelays, "").tags(dm_tags),
        // The NIP-65 list mirrors the same set, unmarked (read + write).
        EventBuilder::relay_list(
            advertised
                .iter()
                .filter_map(|r| RelayUrl::parse(r).ok())
                .map(|u| (u, None)),
        ),
    ];
    for builder in builders {
        match builder.sign_with_keys(keys) {
            Ok(event) => {
                if let Err(e) = client.send_event_to(&advertised, &event).await {
                    warn!("nostr: publish kind {} failed: {e}", event.kind);
                }
            }
            Err(e) => warn!("nostr: identity event signing failed: {e}"),
        }
    }
}

/// When each undelivered reply may next be re-sent, so one unreachable payer is
/// retried ever more slowly instead of on every tick.
#[derive(Debug, Default)]
struct ResendSchedule {
    /// Slate id -> (failed attempts, unix second the next one is due).
    entries: HashMap<String, (u32, i64)>,
}

impl ResendSchedule {
    /// The slates to try now: at most `limit`, longest overdue first. Also
    /// forgets every slate that is no longer waiting.
    fn due(&mut self, waiting: &[String], now: i64, limit: usize) -> HashSet<String> {
        let live: HashSet<&String> = waiting.iter().collect();
        self.entries.retain(|id, _| live.contains(id));
        let mut due: Vec<(i64, &String)> = waiting
            .iter()
            .map(|id| (self.entries.get(id).map_or(0, |(_, at)| *at), id))
            .filter(|(at, _)| *at <= now)
            .collect();
        due.sort_unstable();
        due.into_iter()
            .take(limit)
            .map(|(_, id)| id.clone())
            .collect()
    }

    /// Record a failed attempt and push the next one back.
    fn failed(&mut self, slate_id: &str, now: i64) {
        let entry = self.entries.entry(slate_id.to_string()).or_insert((0, 0));
        let wait = (RESEND_BASE_SECS << entry.0.min(10)).min(RESEND_MAX_SECS);
        *entry = (entry.0 + 1, now + wait);
    }
}

/// Re-dispatch stored S2 replies that never verifiably left (Goblin's
/// reconcile, narrowed to the one message type a till sends).
async fn reconcile<R: SlatepackReceiver>(
    client: &Client,
    ingest: &Ingest<R>,
    own_relays: &[String],
    schedule: &mut ResendSchedule,
    limit: usize,
) {
    let unreplied = ingest.receiver().unreplied().await;
    let waiting: Vec<String> = unreplied.iter().map(|p| p.slate_id.clone()).collect();
    let due = schedule.due(&waiting, unix_time(), limit);
    for pending in unreplied {
        if !due.contains(&pending.slate_id) {
            continue;
        }
        let Ok(payer) = PublicKey::from_hex(&pending.payer_hex) else {
            warn!(
                "nostr: reconcile skipped slate {} (bad payer key)",
                pending.slate_id
            );
            schedule.failed(&pending.slate_id, unix_time());
            continue;
        };
        // Rebuild the identity that received it, so the re-dispatched reply is
        // signed by the same key (master or the derived child) the payer paid.
        let Some(from) = ingest.resolve(&pending.recipient_hex) else {
            warn!(
                "nostr: reconcile skipped slate {} (unwatched recipient)",
                pending.slate_id
            );
            schedule.failed(&pending.slate_id, unix_time());
            continue;
        };
        info!(
            "nostr: reconcile re-dispatch S2 for slate {}",
            pending.slate_id
        );
        let reply = ingest.build_reply(from, payer, &pending.s2_armor);
        if deliver_reply(client, &reply, own_relays).await {
            ingest.receiver().mark_replied(&pending.slate_id).await;
        } else {
            schedule.failed(&pending.slate_id, unix_time());
        }
    }
}

/// Add + dial the relays in `urls` so a targeted send reaches relays we don't
/// already hold (Goblin's `connect_relays`: idempotent add, short bounded dial,
/// concurrent so one dead relay doesn't stall the rest), and report which of
/// them the pool actually ended up holding.
///
/// Two bounds beyond Goblin's version. A payer-advertised relay only enters the
/// pool while there is room in a fixed budget of `own_relays + MAX_HINTED_RELAYS`
/// (nothing ever removes a relay, so an unbounded add grew the pool and its live
/// connections with every new payer), and our own configured relays are always
/// dialed and never counted against that budget: a hint can add reach, never
/// take it away.
///
/// Returning the in-pool subset is load bearing, not tidiness:
/// `send_event_to` fails the WHOLE publish with `RelayNotFound` if any single
/// target is missing from the pool (nostr-relay-pool 0.44.3 `pool/mod.rs:763`),
/// so a hint that could not be added must not stay in the target list.
async fn connect_relays(client: &Client, urls: &[String], own_relays: &[String]) -> Vec<String> {
    let pool = client.relays().await;
    let in_pool = |url: &str| RelayUrl::parse(url).is_ok_and(|parsed| pool.contains_key(&parsed));
    let budget = (own_relays.len() + MAX_HINTED_RELAYS).saturating_sub(pool.len());
    let wanted = plan_dials(urls, own_relays, in_pool, budget);

    let dials = wanted.iter().map(|url| {
        let url = url.clone();
        async move {
            let _ = client.add_relay(&url).await;
            // Short cap: a reachable relay connects in ~2-4s; one dead relay in
            // the list must not stall the whole send.
            let _ = client.try_connect_relay(&url, Duration::from_secs(6)).await;
        }
    });
    async_wsocket::futures_util::future::join_all(dials).await;

    let pool = client.relays().await;
    wanted
        .into_iter()
        .filter(|url| RelayUrl::parse(url).is_ok_and(|parsed| pool.contains_key(&parsed)))
        .collect()
}

/// Which of `urls` to dial, given how many NEW relays the pool may still take.
/// Pure, so the bound is unit-testable without a relay pool.
///
/// Our own relays and anything the pool already holds are always kept and cost
/// nothing: the budget exists to stop payer hints accumulating, never to drop
/// the set the till listens on. A hint that is not a WebSocket URL is skipped,
/// and once the budget is spent further NEW hints are skipped individually
/// (not `break`, which would also discard our own relays listed after them).
fn plan_dials(
    urls: &[String],
    own_relays: &[String],
    in_pool: impl Fn(&str) -> bool,
    mut budget: usize,
) -> Vec<String> {
    let mut wanted: Vec<String> = Vec::with_capacity(urls.len());
    let mut refused = 0usize;
    for url in urls {
        if own_relays.iter().any(|own| own == url) || in_pool(url) {
            wanted.push(url.clone());
            continue;
        }
        if !gp_core::config::is_relay_url(url) {
            warn!("nostr: ignoring a relay hint that is not a WebSocket URL");
            continue;
        }
        if budget == 0 {
            refused += 1;
            continue;
        }
        budget -= 1;
        wanted.push(url.clone());
    }
    if refused > 0 {
        warn!(
            "nostr: relay pool budget reached, ignored {refused} payer relay hint(s) \
             (own relays are unaffected)"
        );
    }
    wanted
}

#[cfg(test)]
mod tests {
    use nostr_sdk::JsonUtil;

    use super::*;

    #[test]
    fn failed_replies_are_resent_with_backoff() {
        let mut s = ResendSchedule::default();
        let waiting: Vec<String> = ["a", "b", "c"].map(String::from).to_vec();
        // Everything is due at first, but only `limit` per pass.
        assert_eq!(s.due(&waiting, 1_000, 2).len(), 2);
        assert_eq!(s.due(&waiting, 1_000, usize::MAX).len(), 3);

        // A failure waits a minute, then two, while the others stay due.
        s.failed("a", 1_000);
        assert!(!s.due(&waiting, 1_059, 9).contains("a"));
        assert!(s.due(&waiting, 1_059, 9).contains("b"));
        assert!(s.due(&waiting, 1_060, 9).contains("a"));
        s.failed("a", 1_060);
        assert!(!s.due(&waiting, 1_179, 9).contains("a"));
        assert!(s.due(&waiting, 1_180, 9).contains("a"));

        // The wait is capped, and a delivered reply is forgotten.
        for _ in 0..40 {
            s.failed("a", 2_000);
        }
        assert!(s.due(&waiting, 2_000 + RESEND_MAX_SECS, 9).contains("a"));
        s.due(&waiting[1..], 2_000, 9);
        assert!(s.entries.is_empty());
    }

    #[test]
    fn notification_dm_text() {
        assert_eq!(
            merchant_dm_text(2_500_000_000, "slate-1"),
            "[GoblinPay] Received 2.5 GRIN (slate slate-1)."
        );
        assert_eq!(
            payer_receipt_text(1_000_000_000),
            "[GoblinPay] Payment of 1 GRIN received. Thank you."
        );
    }

    /// The premise the in-process retry queue rests on: the SDK's relay pool
    /// does NOT re-deliver an event it has already stored, so a wrap whose
    /// receive failed transiently is never offered again.
    ///
    /// `relay/inner.rs:1211` matches on `database().check_id(&event.id)` and
    /// the `DatabaseEventStatus::Saved` arm is empty: it falls straight through
    /// WITHOUT calling `send_notification`, so no `RelayPoolNotification::Event`
    /// is emitted on re-receipt. This test pins the other half, that the default
    /// client database really does report `Saved` for an event it has seen (its
    /// default `MemoryDatabase` is an id tracker, `nostr-database-0.44.0`
    /// `memory.rs:110`, and stores no event bodies).
    #[tokio::test]
    async fn the_relay_pool_does_not_re_deliver_an_event_it_has_stored() {
        let client = Client::builder().build();
        let db = client.database();
        let event = EventBuilder::new(Kind::TextNote, "once")
            .sign_with_keys(&Keys::generate())
            .unwrap();

        assert_eq!(
            db.check_id(&event.id).await.unwrap(),
            nostr_sdk::prelude::DatabaseEventStatus::NotExistent,
            "unseen events are new, so the first delivery notifies"
        );
        db.save_event(&event).await.unwrap();
        assert_eq!(
            db.check_id(&event.id).await.unwrap(),
            nostr_sdk::prelude::DatabaseEventStatus::Saved,
            "a stored event reports Saved, the branch that skips the notification"
        );
        // Saving again is not an error and does not change the verdict.
        db.save_event(&event).await.unwrap();
        assert_eq!(
            db.check_id(&event.id).await.unwrap(),
            nostr_sdk::prelude::DatabaseEventStatus::Saved
        );
    }

    /// Build a kind 10050 with the given relay tags, signed by `author`.
    fn inbox(author: &Keys, relays: &[&str]) -> Event {
        let mut tags: Vec<Tag> = relays
            .iter()
            .map(|r| Tag::custom(TagKind::custom("relay"), [r.to_string()]))
            .collect();
        tags.push(wrap::capability_tag());
        EventBuilder::new(Kind::InboxRelays, "")
            .tags(tags)
            .sign_with_keys(author)
            .unwrap()
    }

    #[test]
    fn relay_hints_are_only_taken_from_the_payer_s_own_event() {
        let payer = Keys::generate();
        let stranger = Keys::generate();

        // The payer's own list is used, capped at MAX_DM_RELAYS.
        let mine = inbox(
            &payer,
            &[
                "wss://a.example",
                "wss://b.example/",
                "wss://c.example",
                "wss://d.example",
            ],
        );
        let (relays, encryption) = hints_from([&mine], &payer.public_key());
        assert_eq!(
            relays,
            vec![
                "wss://a.example".to_string(),
                "wss://b.example".to_string(),
                "wss://c.example".to_string(),
            ],
            "capped at {MAX_DM_RELAYS} and trailing slashes trimmed"
        );
        assert_eq!(encryption.as_deref(), Some(wrap::ENCRYPTION_CAPABILITIES));

        // A relay can answer a REQ with anything. An event by someone else is
        // NOT the payer's advice: taking it would let a relay redirect the
        // reply and downgrade its encryption with its own capability tag.
        let theirs = inbox(&stranger, &["wss://attacker.example"]);
        let (relays, encryption) = hints_from([&theirs], &payer.public_key());
        assert!(relays.is_empty(), "a stranger's 10050 is ignored");
        assert_eq!(encryption, None);
        assert_eq!(
            wrap::choose_version(encryption.as_deref()),
            wrap::WrapVersion::V2,
            "and the fallback is the mandatory baseline, not a downgrade"
        );

        // Non-WebSocket hints are dropped; they cannot be a relay.
        let junk = inbox(
            &payer,
            &["https://not-a-relay.example", "wss://good.example"],
        );
        let (relays, _) = hints_from([&junk], &payer.public_key());
        assert_eq!(relays, vec!["wss://good.example".to_string()]);
    }

    #[test]
    fn payer_relay_hints_are_capped_and_never_displace_our_own() {
        let own: Vec<String> = vec!["wss://ours-a.example".into(), "wss://ours-b.example".into()];
        let none_in_pool = |_: &str| false;

        // Room for MAX_HINTED_RELAYS new hints, and no more.
        let hints: Vec<String> = (0..MAX_HINTED_RELAYS + 4)
            .map(|i| format!("wss://payer-{i}.example"))
            .collect();
        let planned = plan_dials(&hints, &own, none_in_pool, MAX_HINTED_RELAYS);
        assert_eq!(planned.len(), MAX_HINTED_RELAYS, "hints are capped");
        assert_eq!(planned[0], "wss://payer-0.example");

        // Budget spent: our own relays and anything already dialed still go
        // through, and they are kept even when listed AFTER a refused hint.
        let mixed: Vec<String> = vec![
            "wss://payer-x.example".into(), // new, refused (budget 0)
            "wss://ours-a.example".into(),  // ours, always kept
            "wss://known.example".into(),   // already in the pool, free
            "wss://payer-y.example".into(), // new, refused
        ];
        let in_pool = |url: &str| url == "wss://known.example";
        assert_eq!(
            plan_dials(&mixed, &own, in_pool, 0),
            vec![
                "wss://ours-a.example".to_string(),
                "wss://known.example".to_string(),
            ],
            "a refused hint must not swallow the entries after it"
        );

        // Non-WebSocket hints never consume budget and are never dialed.
        let junk: Vec<String> = vec![
            "https://not-a-relay.example".into(),
            "wss://payer-z.example".into(),
        ];
        assert_eq!(
            plan_dials(&junk, &own, none_in_pool, 1),
            vec!["wss://payer-z.example".to_string()]
        );
    }

    #[test]
    fn relay_health_reports_nothing_until_it_is_refreshed() {
        // Before the first tick there is no reading, so `/health` stays silent
        // rather than claiming "0 of 2 connected" during boot.
        let health = RelayHealth::new();
        assert_eq!(health.snapshot(), None);

        health.set(2, 1);
        assert_eq!(health.snapshot(), Some((2, 1)));
        // An all-down till is a real reading, not an absent one.
        health.set(2, 0);
        assert_eq!(health.snapshot(), Some((2, 0)));
        // Shared across threads: the service writes, the HTTP side reads.
        let shared = Arc::new(health);
        let writer = Arc::clone(&shared);
        std::thread::spawn(move || writer.set(3, 3)).join().unwrap();
        assert_eq!(shared.snapshot(), Some((3, 3)));
    }

    fn set(keys: &[&Keys]) -> HashSet<PublicKey> {
        keys.iter().map(|k| k.public_key()).collect()
    }

    #[test]
    fn refresh_is_a_noop_when_the_watched_set_is_unchanged() {
        let master = Keys::generate();
        let child = Keys::generate();
        let s = set(&[&master, &child]);
        let plan = plan_refresh(&s, &s.clone());
        assert!(!plan.changed, "identical sets must not re-subscribe");
        assert!(plan.added.is_empty());
    }

    #[test]
    fn a_key_added_after_boot_is_reported_for_catch_up() {
        // "Boot" watched only the master; an invoice then derived `child`.
        let master = Keys::generate();
        let child = Keys::generate();
        let last = set(&[&master]);
        let current = set(&[&master, &child]);

        let plan = plan_refresh(&last, &current);
        assert!(plan.changed, "a grown set must trigger a re-subscribe");
        assert_eq!(
            plan.added,
            vec![child.public_key()],
            "only the new key is back-filled, not the master"
        );
    }

    #[test]
    fn a_retired_key_re_subscribes_without_a_catch_up_fetch() {
        let master = Keys::generate();
        let child = Keys::generate();
        let last = set(&[&master, &child]);
        let current = set(&[&master]);

        let plan = plan_refresh(&last, &current);
        assert!(
            plan.changed,
            "a shrunk set must re-subscribe to drop the key"
        );
        assert!(
            plan.added.is_empty(),
            "a shrink adds no keys, so nothing is fetched"
        );
    }

    #[test]
    fn refresh_reports_multiple_added_keys_in_a_stable_order() {
        let master = Keys::generate();
        let a = Keys::generate();
        let b = Keys::generate();
        let plan = plan_refresh(&set(&[&master]), &set(&[&master, &a, &b]));
        assert!(plan.changed);
        let mut expected = vec![a.public_key(), b.public_key()];
        expected.sort_by_key(|k| k.to_hex());
        assert_eq!(plan.added, expected);
    }

    #[test]
    fn watch_filter_carries_every_watched_key() {
        // The re-subscribe filter must ask each connected relay for the newly
        // added key, or wraps to it stay invisible until a restart (the bug).
        let master = Keys::generate();
        let child = Keys::generate();
        let filter = watch_filter([master.public_key(), child.public_key()], 1_700_000_000);
        let json = filter.as_json();
        assert!(
            json.contains(&master.public_key().to_hex()),
            "filter missing the master key: {json}"
        );
        assert!(
            json.contains(&child.public_key().to_hex()),
            "filter missing the newly added key: {json}"
        );
        // Gift wraps only, look-back honoured.
        assert!(json.contains("1059"), "filter must be scoped to kind 1059");
        assert!(json.contains("1700000000"), "filter must carry `since`");
    }
}
