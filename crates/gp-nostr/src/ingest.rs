//! The guarded ingest pipeline: what to do with an incoming gift wrap.
//! Mirrors the shape of `goblin/src/nostr/ingest.rs` (a pure, unit-tested
//! `decide()` plus dedupe and rate limiting around it), simplified for a
//! receive-only payment server:
//!
//! - The accept policy is fixed to **auto-receive everyone** — a public till
//!   takes payments from strangers by design.
//! - Only Standard1 sends are processed, and that invariant is enforced by
//!   the WALLET (`gp_wallet::receive_slatepack` rejects everything else), so
//!   the policy here reasons about the message, not slate internals.
//! - There is no finalize/post path, no payment requests, no contacts: a
//!   reply-to-us (S2) or an invoice would target a sender wallet we do not
//!   have. They drop.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use log::{debug, info, warn};
use nostr_sdk::{Event, EventBuilder, Keys, Kind, PublicKey, Tag, UnsignedEvent};

use crate::{
    protocol, unix_time, IncomingContext, KeyDirectory, MasterDirectory, ReceiveError,
    SlatepackReceiver, LOOKBACK_SECS,
};

/// Rate limit for incoming wraps per sender (events/hour). A payment server
/// has no contact book, so everyone gets Goblin's unknown-sender budget.
const RATE_PER_SENDER_PER_HOUR: usize = 10;
/// Global ceiling on gift-wrap decrypt attempts per minute across ALL
/// senders (Goblin's fresh-keypair-spam bound: the per-sender limit only
/// applies after the expensive decrypt reveals the sender). Set well above
/// Goblin's 120: a till shares this one budget between all its customers, and an
/// unwrap costs around a millisecond.
const GLOBAL_UNWRAP_PER_MIN: usize = 600;
/// Cap on rate-limited wraps held until their window reopens. A wrap is at most
/// 64 KiB, so this bounds the memory at about 128 MiB in the worst case.
const DEFERRED_CAP: usize = 2_000;
/// How many of those one known sender may hold, so a single key cannot fill it.
const DEFERRED_PER_SENDER: usize = 20;
/// Cap on remembered rate-limiter senders before pruning.
const RATE_MAP_CAP: usize = 10_000;
/// Cap on remembered dedupe markers before pruning.
const SEEN_MAP_CAP: usize = RATE_MAP_CAP;
/// How long a dedupe marker is kept. Deliberately equal to the oldest wrap
/// [`accepts_created_at`] still accepts, so pruning a marker can never reopen a
/// replay: any wrap old enough for its marker to be dropped is already refused
/// on its timestamp.
const SEEN_TTL_SECS: i64 = MAX_WRAP_AGE_SECS;
/// Oldest wrap `created_at` accepted: the subscription look-back plus a day of
/// slack (NIP-59 randomizes timestamps up to two days into the past, and the
/// look-back already covers three).
const MAX_WRAP_AGE_SECS: i64 = LOOKBACK_SECS + 86_400;
/// How far into the future a wrap `created_at` may be (clock skew allowance).
const MAX_WRAP_SKEW_SECS: i64 = 15 * 60;
/// The invariant the pruning rests on, checked at compile time: a marker is
/// never dropped while a wrap that old would still be accepted.
const _: () = assert!(SEEN_TTL_SECS >= MAX_WRAP_AGE_SECS);

/// Is this wrap's `created_at` inside the window we will act on? Outside it the
/// wrap is either older than anything the subscription asked for, or dated in a
/// future no honest clock explains.
fn accepts_created_at(created_at: i64, now: i64) -> bool {
    created_at >= now - MAX_WRAP_AGE_SECS && created_at <= now + MAX_WRAP_SKEW_SECS
}
/// Cap on wraps held for in-process retry after a transient receive failure.
const RETRY_CAP: usize = 256;
/// Give up on a wrap after this many in-process retries.
const RETRY_MAX_ATTEMPTS: u32 = 5;
/// First retry delay (seconds); doubles with each further attempt.
const RETRY_BASE_SECS: i64 = 30;

/// Delay before the Nth in-process retry: 30s, 60s, 120s, 240s, 480s.
fn retry_backoff_secs(attempts: u32) -> i64 {
    RETRY_BASE_SECS << attempts.saturating_sub(1).min(10)
}

/// A wrap awaiting an in-process retry.
#[derive(Debug)]
struct RetryEntry {
    event: Event,
    /// Failures so far (1 after the first).
    attempts: u32,
    /// Unix seconds the retry becomes due.
    next_at: i64,
}

/// A rate-limited wrap waiting for its window to reopen.
#[derive(Debug)]
struct DeferredEntry {
    event: Event,
    /// Known only when the per-sender limit (after the unwrap) stopped it.
    sender: Option<String>,
    /// Unix seconds the window reopens.
    next_at: i64,
}

/// What the pipeline should do with a validated incoming message.
/// Pure policy — unit tested, no side effects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngestDecision {
    /// A fresh payment message: receive it and reply S2 automatically.
    AutoReceive,
    /// Drop silently (reason for logging only).
    Drop(&'static str),
}

/// Inputs for the policy decision.
pub struct IngestContext<'a> {
    /// Seal-verified sender public key, hex.
    pub sender: &'a str,
    /// The sender is ourselves (wrap-to-self copy).
    pub is_self: bool,
    /// The rumor is a kind 14 DM within the size cap.
    pub rumor_is_dm: bool,
    /// The rumor content carries exactly one slatepack armor block.
    pub has_slatepack: bool,
    /// This wrap/rumor was already processed.
    pub duplicate: bool,
}

/// Pure policy function (auto-receive everyone, mirroring Goblin's shape).
pub fn decide(ctx: &IngestContext) -> IngestDecision {
    if ctx.duplicate {
        return IngestDecision::Drop("already processed");
    }
    if ctx.is_self {
        return IngestDecision::Drop("own message");
    }
    if !ctx.rumor_is_dm {
        return IngestDecision::Drop("not a kind 14 DM");
    }
    if !ctx.has_slatepack {
        return IngestDecision::Drop("no slatepack payload");
    }
    IngestDecision::AutoReceive
}

/// A reply ready to be encrypted and dispatched: the identity it is sent FROM
/// (the master key, or the derived child the payer addressed), the payer, and
/// the unsigned kind-14 rumor carrying the S2 armor. Version choice + gift
/// wrapping happen at the send site (they depend on the payer's advertised
/// 10050).
#[derive(Debug, Clone)]
pub struct PendingReply {
    pub from: Keys,
    pub payer: PublicKey,
    pub rumor: UnsignedEvent,
}

/// Outcome of handling one gift wrap event.
#[derive(Debug)]
pub enum IngestOutcome {
    /// A payment was received; dispatch the reply. Boxed: the reply carries a
    /// full key pair, far larger than the other (unit/string) variants.
    Received {
        slate_id: String,
        amount: u64,
        reply: Box<PendingReply>,
    },
    /// Dropped permanently (marked processed).
    Dropped(&'static str),
    /// Rate limited — NOT marked processed; held in process and re-run once the
    /// window reopens (see [`Ingest::due_retries`]).
    RateLimited,
    /// Transient receive failure — NOT marked processed, the next catch-up
    /// retries (an incoming payment is never silently lost on a hiccup).
    Failed(String),
}

/// The ingest state machine: dedupe, rate limits, unwrap, policy, handoff.
pub struct Ingest<R> {
    keys: Keys,
    receiver: R,
    /// Resolves an incoming wrap's `p` tag to the identity we hold for it
    /// (master, or a per-invoice / per-user derived child).
    directory: Arc<dyn KeyDirectory>,
    /// Processed markers (wrap ids, rumor ids, `slate:<id>` markers) with the
    /// unix second each was set, so the set can be pruned by age instead of
    /// growing for the process lifetime.
    seen: Mutex<HashMap<String, i64>>,
    /// Per-sender sliding-window rate state (unix seconds of accepted events;
    /// the `"\0global"` key carries the global unwrap ceiling).
    rate: Mutex<HashMap<String, Vec<i64>>>,
    /// Wraps whose receive failed transiently, awaiting an in-process retry,
    /// keyed by wrap id. The relay pool does NOT resend an event it has already
    /// seen (nostr-relay-pool 0.44.3 `relay/inner.rs:1211`: a wrap whose id is
    /// already in the SDK's memory database is saved-and-silent, no
    /// `RelayPoolNotification::Event`), so nothing else would ever re-offer it.
    retry: Mutex<HashMap<String, RetryEntry>>,
    /// Wraps stopped by a rate limit, keyed by wrap id. Held for the same reason
    /// as `retry`: nothing else would ever re-offer them.
    deferred: Mutex<HashMap<String, DeferredEntry>>,
}

impl<R: SlatepackReceiver> Ingest<R> {
    /// Ingest for the single master identity (the milestone-3 default).
    pub fn new(keys: Keys, receiver: R) -> Ingest<R> {
        let directory = Arc::new(MasterDirectory(keys.clone()));
        Ingest::with_directory(keys, receiver, directory)
    }

    /// Ingest with a multi-identity directory (master + derived children), so a
    /// payment to a per-invoice or per-user endpub unwraps and its reply is
    /// signed by that same identity.
    pub fn with_directory(keys: Keys, receiver: R, directory: Arc<dyn KeyDirectory>) -> Ingest<R> {
        Ingest {
            keys,
            receiver,
            directory,
            seen: Mutex::new(HashMap::new()),
            rate: Mutex::new(HashMap::new()),
            retry: Mutex::new(HashMap::new()),
            deferred: Mutex::new(HashMap::new()),
        }
    }

    /// The wallet-handoff seam (for reconcile + status updates).
    pub fn receiver(&self) -> &R {
        &self.receiver
    }

    /// The identities we watch (for the relay subscription filter).
    pub fn watched(&self) -> Vec<PublicKey> {
        self.directory.watched()
    }

    /// Resolve a recipient pubkey (hex) to the keys we hold, for reconcile.
    pub fn resolve(&self, recipient_hex: &str) -> Option<Keys> {
        self.directory.resolve(recipient_hex)
    }

    /// Build the S2 reply rumor from `from` to `payer` (also used by
    /// reconcile). The rumor author is the identity that received the payment,
    /// so the payer's wallet associates the reply with what it paid.
    pub fn build_reply(&self, from: Keys, payer: PublicKey, s2_armor: &str) -> PendingReply {
        let mut tags = protocol::build_rumor_tags(None);
        tags.push(Tag::public_key(payer));
        let rumor = EventBuilder::new(
            Kind::PrivateDirectMessage,
            protocol::build_payment_content(s2_armor),
        )
        .tags(tags)
        .build(from.public_key());
        PendingReply { from, payer, rumor }
    }

    /// Full guarded pipeline for one incoming gift wrap event, mirroring
    /// Goblin's `handle_wrap` step for step (minus contacts/requests).
    pub async fn handle_wrap(&self, event: &Event) -> IngestOutcome {
        // 0. Only gift wraps.
        if event.kind != Kind::GiftWrap {
            return IngestOutcome::Dropped("not a gift wrap");
        }
        let wrap_id = event.id.to_hex();
        // 1. Cheap size cap before any crypto.
        if event.content.len() > protocol::MAX_WRAP_CONTENT {
            self.mark(&wrap_id);
            return IngestOutcome::Dropped("oversized wrap");
        }
        // 1.5 Timestamp window, before any crypto. Older than the subscription
        // look-back (plus a day of slack for NIP-59's backdating) means nothing
        // we would still act on; dated into the future means a clock no honest
        // sender has. Deliberately NOT marked processed: the verdict comes from
        // the event alone, so re-deciding it is free and costs no dedupe slot.
        if !accepts_created_at(event.created_at.as_secs() as i64, unix_time()) {
            debug!(
                "ingest: wrap {}… outside the accepted time window (created_at {})",
                &wrap_id[..8],
                event.created_at.as_secs()
            );
            return IngestOutcome::Dropped("created_at outside the accepted window");
        }
        // 2. Wrap-level dedupe.
        if self.is_seen(&wrap_id) {
            return IngestOutcome::Dropped("already processed");
        }
        // 2.5 Global decrypt ceiling (fresh-keypair spam bound). Not marked
        // processed — a genuine backlog re-attempts once the window reopens.
        if let Err(next_at) = self.allow_global_unwrap() {
            self.defer(event, None, next_at);
            return IngestOutcome::RateLimited;
        }
        // 2.7 Resolve WHICH of our identities this wrap addresses, from its
        //     public `p` tag (how relays route NIP-59), then unwrap with that
        //     key. The master identity, a per-invoice derived child, or a
        //     per-user endpub all resolve here; anything else is not for us.
        let recipient_hex = event.tags.iter().find_map(|t| {
            let parts = t.as_slice();
            if parts.first().map(|s| s.as_str()) == Some("p") {
                parts.get(1).cloned()
            } else {
                None
            }
        });
        let recipient_keys = match recipient_hex
            .as_deref()
            .and_then(|h| self.directory.resolve(h))
        {
            Some(keys) => keys,
            None => {
                self.mark(&wrap_id);
                return IngestOutcome::Dropped("not a watched identity");
            }
        };
        let recipient_hex = recipient_keys.public_key().to_hex();
        // 3. Unwrap (version-dispatching; seal signature verified, rumor
        //    author must equal the seal signer — enforced inside).
        let unwrapped = match crate::wrap::unwrap_gift_wrap(&recipient_keys, event) {
            Ok(u) => u,
            Err(_) => {
                self.mark(&wrap_id);
                return IngestOutcome::Dropped("unwrap failed");
            }
        };
        let sender_hex = unwrapped.sender.to_hex();
        let mut rumor = unwrapped.rumor;
        let rumor_id = rumor.id().to_hex();
        // 4. Policy over the message shape.
        let armor = protocol::extract_slatepack(&rumor.content);
        let decision = decide(&IngestContext {
            sender: &sender_hex,
            is_self: unwrapped.sender == self.keys.public_key(),
            rumor_is_dm: rumor.kind == Kind::PrivateDirectMessage
                && rumor.content.len() <= protocol::MAX_RUMOR_CONTENT,
            has_slatepack: armor.is_some(),
            duplicate: self.is_seen(&rumor_id),
        });
        let reason = match decision {
            IngestDecision::AutoReceive => None,
            IngestDecision::Drop(reason) => Some(reason),
        };
        if let Some(reason) = reason {
            self.mark(&wrap_id);
            self.mark(&rumor_id);
            return IngestOutcome::Dropped(reason);
        }
        // 5. Rate limit per sender. Deliberately NOT marked processed:
        //    legitimate bursts can retry later (Goblin's rule).
        if let Err(next_at) = self.allow_sender(&sender_hex) {
            self.defer(event, Some(&sender_hex), next_at);
            warn!("ingest: rate limited sender {}…", &sender_hex[..8]);
            return IngestOutcome::RateLimited;
        }
        // 6. Hand the armor to the wallet (parse, S1-only check, receive_tx,
        //    persist, match to an invoice/user — all enforced on the wallet
        //    + core side). The memo (subject tag) and the receiving identity
        //    are what the matching layer keys off.
        let armor = armor.expect("checked by decide");
        let memo = protocol::extract_subject(&rumor.tags);
        let ctx = IncomingContext {
            payer_hex: &sender_hex,
            recipient_hex: &recipient_hex,
            memo: memo.as_deref(),
        };
        match self.receiver.receive(&armor, &ctx).await {
            Ok(payment) => {
                // Durable: commit dedupe markers before the reply leg, so a
                // crash there cannot re-trigger a second receive on catch-up
                // (grin's TransactionAlreadyReceived also backstops this).
                self.mark(&wrap_id);
                self.mark(&rumor_id);
                self.mark(&format!("slate:{}", payment.slate_id));
                info!(
                    "ingest: received slate {} ({} nanogrin) from {}…",
                    payment.slate_id,
                    payment.amount,
                    &sender_hex[..8]
                );
                let reply = self.build_reply(recipient_keys, unwrapped.sender, &payment.s2_armor);
                IngestOutcome::Received {
                    slate_id: payment.slate_id,
                    amount: payment.amount,
                    reply: Box::new(reply),
                }
            }
            Err(ReceiveError::Duplicate) => {
                self.mark(&wrap_id);
                self.mark(&rumor_id);
                IngestOutcome::Dropped("slate already received")
            }
            Err(ReceiveError::Rejected(m)) => {
                self.mark(&wrap_id);
                self.mark(&rumor_id);
                warn!("ingest: rejected slatepack from {}…: {m}", &sender_hex[..8]);
                IngestOutcome::Dropped("invalid slatepack")
            }
            // Transient: leave UNMARKED and queue an in-process retry. A
            // catch-up fetch only happens at boot and for newly derived keys,
            // and the relay pool never re-offers a wrap it has already
            // delivered, so without this queue a wallet hiccup on a live
            // payment loses it until the service is restarted.
            Err(ReceiveError::Failed(m)) => {
                self.remember_for_retry(event);
                IngestOutcome::Failed(m)
            }
        }
    }

    /// Hold a rate-limited wrap until `next_at`. Bounded overall and per sender;
    /// past either bound the wrap is dropped and named, and only a service
    /// restart will see it again.
    fn defer(&self, event: &Event, sender: Option<&str>, next_at: i64) {
        let id = event.id.to_hex();
        let mut deferred = self.deferred.lock().expect("deferred lock");
        let from_sender = match sender {
            Some(s) => deferred
                .values()
                .filter(|e| e.sender.as_deref() == Some(s))
                .count(),
            None => 0,
        };
        if !deferred.contains_key(&id)
            && (deferred.len() >= DEFERRED_CAP || from_sender >= DEFERRED_PER_SENDER)
        {
            warn!(
                "ingest: too many rate-limited wraps waiting, dropping {}…; \
                 a service restart re-fetches it",
                &id[..8]
            );
            return;
        }
        deferred.insert(
            id,
            DeferredEntry {
                event: event.clone(),
                sender: sender.map(str::to_string),
                next_at,
            },
        );
    }

    /// Queue (or re-queue) a wrap for an in-process retry, with a doubling
    /// backoff and a hard ceiling. Full queue or ceiling reached: it is dropped
    /// and named, and only a service restart (whose catch-up fetch re-reads the
    /// look-back window) will see it again.
    fn remember_for_retry(&self, event: &Event) {
        let id = event.id.to_hex();
        let short = &id[..8.min(id.len())];
        let mut retry = self.retry.lock().expect("retry lock");
        let attempts = retry.get(&id).map_or(0, |e| e.attempts) + 1;
        if attempts > RETRY_MAX_ATTEMPTS {
            retry.remove(&id);
            warn!(
                "ingest: giving up on wrap {short}… after {RETRY_MAX_ATTEMPTS} in-process \
                 retries; a service restart re-fetches it"
            );
            return;
        }
        if !retry.contains_key(&id) && retry.len() >= RETRY_CAP {
            warn!(
                "ingest: retry queue full ({RETRY_CAP}), dropping wrap {short}…; \
                 a service restart re-fetches it"
            );
            return;
        }
        let next_at = unix_time() + retry_backoff_secs(attempts);
        retry.insert(
            id,
            RetryEntry {
                event: event.clone(),
                attempts,
                next_at,
            },
        );
    }

    /// Wraps whose retry backoff or rate-limit wait has elapsed, for the service
    /// loop to re-run through [`Ingest::handle_wrap`]. An entry the pipeline has since settled
    /// (the wrap is marked processed) is discarded rather than re-run.
    ///
    /// Entries stay queued across a take: a repeat failure only bumps their
    /// attempt count, and success marks the wrap so the next call clears it.
    /// Rate-limited wraps leave their queue here, longest wait first; one that is
    /// limited again simply rejoins it.
    pub fn due_retries(&self, now: i64) -> Vec<Event> {
        let candidates: Vec<(String, Event)> = {
            let retry = self.retry.lock().expect("retry lock");
            retry
                .iter()
                .filter(|(_, entry)| entry.next_at <= now)
                .map(|(id, entry)| (id.clone(), entry.event.clone()))
                .collect()
        };
        // The `seen` check is deliberately made outside the retry lock: the two
        // mutexes are never held at the same time anywhere.
        let mut due = Vec::new();
        let mut settled = Vec::new();
        for (id, event) in candidates {
            // Settled = already marked processed, or aged out of the window
            // (re-running that one would only be dropped on its timestamp,
            // which does not mark, so it would never leave the queue).
            let stale = !accepts_created_at(event.created_at.as_secs() as i64, now);
            if stale || self.is_seen(&id) {
                settled.push(id);
            } else {
                due.push(event);
            }
        }
        if !settled.is_empty() {
            let mut retry = self.retry.lock().expect("retry lock");
            for id in settled {
                retry.remove(&id);
            }
        }
        due.extend(self.take_due_deferred(now));
        due
    }

    /// Take the rate-limited wraps whose window has reopened, in queue order.
    fn take_due_deferred(&self, now: i64) -> Vec<Event> {
        let mut deferred = self.deferred.lock().expect("deferred lock");
        let mut ready: Vec<(i64, String)> = deferred
            .iter()
            .filter(|(_, e)| e.next_at <= now)
            .map(|(id, e)| (e.next_at, id.clone()))
            .collect();
        ready.sort_unstable();
        ready
            .into_iter()
            .filter_map(|(_, id)| deferred.remove(&id))
            .map(|e| e.event)
            .collect()
    }

    /// How many rate-limited wraps are waiting (observability + tests).
    pub fn deferred_queued(&self) -> usize {
        self.deferred.lock().expect("deferred lock").len()
    }

    /// How many wraps are queued for retry (observability + tests).
    pub fn retry_queued(&self) -> usize {
        self.retry.lock().expect("retry lock").len()
    }

    fn is_seen(&self, key: &str) -> bool {
        self.seen.lock().expect("seen lock").contains_key(key)
    }

    /// Remember a marker, pruning the set when it grows past its cap: first by
    /// age (a marker older than the wrap window is unreachable anyway), then, if
    /// a flood kept everything young, oldest-first down to the cap. The wallet's
    /// own already-received guard is the money-level backstop either way.
    fn mark(&self, key: &str) {
        let now = unix_time();
        let mut seen = self.seen.lock().expect("seen lock");
        seen.insert(key.to_string(), now);
        if seen.len() <= SEEN_MAP_CAP {
            return;
        }
        seen.retain(|_, marked| now - *marked < SEEN_TTL_SECS);
        if seen.len() > SEEN_MAP_CAP {
            let excess = seen.len() - SEEN_MAP_CAP;
            let mut by_age: Vec<(String, i64)> =
                seen.iter().map(|(k, t)| (k.clone(), *t)).collect();
            by_age.sort_unstable_by_key(|(_, t)| *t);
            for (key, _) in by_age.into_iter().take(excess) {
                seen.remove(&key);
            }
        }
    }

    /// How many dedupe markers are held (observability + tests).
    pub fn seen_len(&self) -> usize {
        self.seen.lock().expect("seen lock").len()
    }

    /// Sliding-window per-sender rate limiter (Goblin's `allow_sender`). `Err`
    /// carries the unix second the window next has room.
    fn allow_sender(&self, sender: &str) -> Result<(), i64> {
        let now = unix_time();
        let mut rate = self.rate.lock().expect("rate lock");
        let hits = rate.entry(sender.to_string()).or_default();
        hits.retain(|t| now - *t < 3600);
        if hits.len() >= RATE_PER_SENDER_PER_HOUR {
            return Err(hits[0] + 3600);
        }
        hits.push(now);
        if rate.len() > RATE_MAP_CAP {
            rate.retain(|_, v| v.iter().any(|t| now - *t < 3600));
        }
        Ok(())
    }

    /// Global unwrap ceiling (Goblin's `allow_global_unwrap`); `Err` as above.
    fn allow_global_unwrap(&self) -> Result<(), i64> {
        let now = unix_time();
        let mut rate = self.rate.lock().expect("rate lock");
        let hits = rate.entry("\0global".to_string()).or_default();
        hits.retain(|t| now - *t < 60);
        if hits.len() >= GLOBAL_UNWRAP_PER_MIN {
            return Err(hits[0] + 60);
        }
        hits.push(now);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex as StdMutex;

    use nostr_sdk::EventBuilder;

    use super::*;
    use crate::{ReceivedPayment, UnrepliedPayment};

    const ALICE: &str = "91cf9dbbea5e6511fd2bbb190b112055ee4131c5d2bbb9faedf3ee8cbeac0d05";

    fn ctx<'a>(sender: &'a str) -> IngestContext<'a> {
        IngestContext {
            sender,
            is_self: false,
            rumor_is_dm: true,
            has_slatepack: true,
            duplicate: false,
        }
    }

    #[test]
    fn fresh_payment_auto_receives_from_anyone() {
        assert_eq!(decide(&ctx(ALICE)), IngestDecision::AutoReceive);
    }

    #[test]
    fn duplicates_own_messages_and_junk_drop() {
        let mut c = ctx(ALICE);
        c.duplicate = true;
        assert!(matches!(decide(&c), IngestDecision::Drop(_)));

        let mut c = ctx(ALICE);
        c.is_self = true;
        assert!(matches!(decide(&c), IngestDecision::Drop(_)));

        let mut c = ctx(ALICE);
        c.rumor_is_dm = false;
        assert!(matches!(decide(&c), IngestDecision::Drop(_)));

        let mut c = ctx(ALICE);
        c.has_slatepack = false;
        assert!(matches!(decide(&c), IngestDecision::Drop(_)));
    }

    /// A directory over an explicit set of identities, for the derived-key test.
    struct MultiDirectory(Vec<Keys>);

    impl KeyDirectory for MultiDirectory {
        fn resolve(&self, recipient_hex: &str) -> Option<Keys> {
            self.0
                .iter()
                .find(|k| k.public_key().to_hex() == recipient_hex)
                .cloned()
        }

        fn watched(&self) -> Vec<PublicKey> {
            self.0.iter().map(|k| k.public_key()).collect()
        }
    }

    /// Scripted stand-in for the wallet handoff. Captures the last context so
    /// tests can assert the recipient identity and memo were threaded through.
    struct StubReceiver {
        outcomes: StdMutex<Vec<Result<ReceivedPayment, ReceiveError>>>,
        calls: StdMutex<usize>,
        last_recipient: StdMutex<Option<String>>,
        last_memo: StdMutex<Option<String>>,
    }

    impl Ingest<StubReceiver> {
        /// Pretend a rate window's hits happened `secs` earlier.
        fn age_rate_window(&self, key: &str, secs: i64) {
            let mut rate = self.rate.lock().unwrap();
            for t in rate.get_mut(key).unwrap() {
                *t -= secs;
            }
        }
    }

    impl StubReceiver {
        fn new(outcomes: Vec<Result<ReceivedPayment, ReceiveError>>) -> StubReceiver {
            StubReceiver {
                outcomes: StdMutex::new(outcomes),
                calls: StdMutex::new(0),
                last_recipient: StdMutex::new(None),
                last_memo: StdMutex::new(None),
            }
        }

        fn calls(&self) -> usize {
            *self.calls.lock().unwrap()
        }
    }

    impl SlatepackReceiver for StubReceiver {
        async fn receive(
            &self,
            _s1_armor: &str,
            ctx: &IncomingContext<'_>,
        ) -> Result<ReceivedPayment, ReceiveError> {
            *self.calls.lock().unwrap() += 1;
            *self.last_recipient.lock().unwrap() = Some(ctx.recipient_hex.to_string());
            *self.last_memo.lock().unwrap() = ctx.memo.map(|m| m.to_string());
            self.outcomes.lock().unwrap().remove(0)
        }

        async fn mark_replied(&self, _slate_id: &str) {}

        async fn unreplied(&self) -> Vec<UnrepliedPayment> {
            vec![]
        }
    }

    const PACK: &str = "BEGINSLATEPACK. 4H1qx1wHe668tFW yC2gfL8PPd8kSgv \
        pcXQhyRkHbyKHZg GN75o7uWoT3dkib. ENDSLATEPACK.";

    fn payment_wrap(payer: &Keys, server: &Keys, version: crate::wrap::WrapVersion) -> Event {
        payment_wrap_noted(payer, server, version, "test")
    }

    /// Like [`payment_wrap`] but with a distinct note, so rumors built within
    /// the same second (same content, seconds-resolution `created_at`) do not
    /// collide on the rumor id — distinct real payments always differ by
    /// their slatepack.
    fn payment_wrap_noted(
        payer: &Keys,
        server: &Keys,
        version: crate::wrap::WrapVersion,
        note: &str,
    ) -> Event {
        let mut tags = protocol::build_rumor_tags(Some(note));
        tags.push(Tag::public_key(server.public_key()));
        let rumor = EventBuilder::new(
            Kind::PrivateDirectMessage,
            protocol::build_payment_content(PACK),
        )
        .tags(tags)
        .build(payer.public_key());
        crate::wrap::gift_wrap(payer, &server.public_key(), rumor, version).unwrap()
    }

    #[tokio::test]
    async fn pipeline_receives_replies_and_dedupes() {
        let payer = Keys::generate();
        let server = Keys::generate();
        let ingest = Ingest::new(
            server.clone(),
            StubReceiver::new(vec![Ok(ReceivedPayment {
                slate_id: "slate-1".into(),
                amount: 42,
                s2_armor: "BEGINSLATEPACK. reply. ENDSLATEPACK.".into(),
            })]),
        );
        let wrap = payment_wrap(&payer, &server, crate::wrap::WrapVersion::V3);

        let outcome = ingest.handle_wrap(&wrap).await;
        let reply = match outcome {
            IngestOutcome::Received {
                slate_id,
                amount,
                reply,
            } => {
                assert_eq!(slate_id, "slate-1");
                assert_eq!(amount, 42);
                reply
            }
            other => panic!("expected Received, got {other:?}"),
        };
        assert_eq!(reply.payer, payer.public_key());
        assert_eq!(reply.rumor.kind, Kind::PrivateDirectMessage);
        assert!(protocol::extract_slatepack(&reply.rumor.content).is_some());

        // The same wrap again drops without another wallet call.
        assert!(matches!(
            ingest.handle_wrap(&wrap).await,
            IngestOutcome::Dropped(_)
        ));
        assert_eq!(ingest.receiver().calls(), 1);
    }

    #[tokio::test]
    async fn transient_failure_is_retryable_permanent_rejection_is_not() {
        let payer = Keys::generate();
        let server = Keys::generate();
        let ingest = Ingest::new(
            server.clone(),
            StubReceiver::new(vec![
                Err(ReceiveError::Failed("wallet hiccup".into())),
                Ok(ReceivedPayment {
                    slate_id: "slate-2".into(),
                    amount: 7,
                    s2_armor: "BEGINSLATEPACK. r. ENDSLATEPACK.".into(),
                }),
            ]),
        );
        let wrap = payment_wrap(&payer, &server, crate::wrap::WrapVersion::V2);

        // Transient failure leaves the wrap unmarked...
        assert!(matches!(
            ingest.handle_wrap(&wrap).await,
            IngestOutcome::Failed(_)
        ));
        // ...so the catch-up retry succeeds.
        assert!(matches!(
            ingest.handle_wrap(&wrap).await,
            IngestOutcome::Received { .. }
        ));

        // A rejected slatepack is a permanent drop.
        let ingest = Ingest::new(
            server.clone(),
            StubReceiver::new(vec![Err(ReceiveError::Rejected("not S1".into()))]),
        );
        let wrap = payment_wrap(&payer, &server, crate::wrap::WrapVersion::V2);
        assert!(matches!(
            ingest.handle_wrap(&wrap).await,
            IngestOutcome::Dropped(_)
        ));
        assert!(matches!(
            ingest.handle_wrap(&wrap).await,
            IngestOutcome::Dropped("already processed")
        ));
        assert_eq!(ingest.receiver().calls(), 1);
    }

    #[tokio::test]
    async fn non_payment_messages_never_reach_the_wallet() {
        let payer = Keys::generate();
        let server = Keys::generate();
        let ingest = Ingest::new(server.clone(), StubReceiver::new(vec![]));

        // A DM without a slatepack.
        let rumor = EventBuilder::new(Kind::PrivateDirectMessage, "just chatting")
            .tags([Tag::public_key(server.public_key())])
            .build(payer.public_key());
        let wrap = crate::wrap::gift_wrap(
            &payer,
            &server.public_key(),
            rumor,
            crate::wrap::WrapVersion::V2,
        )
        .unwrap();
        assert!(matches!(
            ingest.handle_wrap(&wrap).await,
            IngestOutcome::Dropped("no slatepack payload")
        ));

        // A non-gift-wrap event.
        let plain = EventBuilder::new(Kind::TextNote, "hello")
            .sign_with_keys(&payer)
            .unwrap();
        assert!(matches!(
            ingest.handle_wrap(&plain).await,
            IngestOutcome::Dropped("not a gift wrap")
        ));

        // A wrap addressed to someone else: its `p` tag resolves to no
        // identity we watch, so it drops before any decrypt attempt.
        let other = Keys::generate();
        let wrap = payment_wrap(&payer, &other, crate::wrap::WrapVersion::V3);
        assert!(matches!(
            ingest.handle_wrap(&wrap).await,
            IngestOutcome::Dropped("not a watched identity")
        ));
        assert_eq!(ingest.receiver().calls(), 0);
    }

    #[tokio::test]
    async fn per_sender_rate_limit_kicks_in() {
        let payer = Keys::generate();
        let server = Keys::generate();
        let outcomes = (0..RATE_PER_SENDER_PER_HOUR)
            .map(|i| {
                Ok(ReceivedPayment {
                    slate_id: format!("slate-{i}"),
                    amount: 1,
                    s2_armor: "BEGINSLATEPACK. r. ENDSLATEPACK.".into(),
                })
            })
            .collect();
        let ingest = Ingest::new(server.clone(), StubReceiver::new(outcomes));

        for i in 0..RATE_PER_SENDER_PER_HOUR {
            let wrap = payment_wrap_noted(
                &payer,
                &server,
                crate::wrap::WrapVersion::V2,
                &format!("payment {i}"),
            );
            assert!(matches!(
                ingest.handle_wrap(&wrap).await,
                IngestOutcome::Received { .. }
            ));
        }
        // One more within the hour: rate limited, wallet untouched.
        let wrap = payment_wrap_noted(
            &payer,
            &server,
            crate::wrap::WrapVersion::V2,
            "one too many",
        );
        assert!(matches!(
            ingest.handle_wrap(&wrap).await,
            IngestOutcome::RateLimited
        ));
        assert_eq!(ingest.receiver().calls(), RATE_PER_SENDER_PER_HOUR);

        // It is held, not lost: due once the hour is up, and received then.
        assert_eq!(ingest.deferred_queued(), 1);
        let now = unix_time();
        assert!(ingest.due_retries(now + 60).is_empty());
        ingest.age_rate_window(&payer.public_key().to_hex(), 3600);
        let due = ingest.due_retries(now + 3600);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].id, wrap.id);
        ingest
            .receiver()
            .outcomes
            .lock()
            .unwrap()
            .push(Ok(ReceivedPayment {
                slate_id: "slate-late".into(),
                amount: 1,
                s2_armor: "BEGINSLATEPACK. r. ENDSLATEPACK.".into(),
            }));
        assert!(matches!(
            ingest.handle_wrap(&due[0]).await,
            IngestOutcome::Received { .. }
        ));
        assert_eq!(ingest.deferred_queued(), 0);
    }

    #[tokio::test]
    async fn a_flood_defers_a_payment_instead_of_losing_it() {
        let payer = Keys::generate();
        let server = Keys::generate();
        let ingest = Ingest::new(
            server.clone(),
            StubReceiver::new(vec![Ok(ReceivedPayment {
                slate_id: "slate-real".into(),
                amount: 1,
                s2_armor: "BEGINSLATEPACK. r. ENDSLATEPACK.".into(),
            })]),
        );
        // Somebody else has used up the whole shared budget.
        while ingest.allow_global_unwrap().is_ok() {}
        let wrap = payment_wrap(&payer, &server, crate::wrap::WrapVersion::V2);
        assert!(matches!(
            ingest.handle_wrap(&wrap).await,
            IngestOutcome::RateLimited
        ));
        assert_eq!(ingest.receiver().calls(), 0);

        ingest.age_rate_window("\0global", 60);
        let due = ingest.due_retries(unix_time() + 60);
        assert_eq!(due.len(), 1);
        assert!(matches!(
            ingest.handle_wrap(&due[0]).await,
            IngestOutcome::Received { .. }
        ));
    }

    #[test]
    fn the_deferred_queue_is_bounded_overall_and_per_sender() {
        let ingest = Ingest::new(Keys::generate(), StubReceiver::new(vec![]));
        let signed = EventBuilder::new(Kind::GiftWrap, "wrap")
            .sign_with_keys(&Keys::generate())
            .unwrap();
        // Only the id matters here, and signing thousands of events is slow.
        let event = |i: usize| {
            let mut event = signed.clone();
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&i.to_be_bytes());
            event.id = nostr_sdk::EventId::from_byte_array(id);
            event
        };
        for i in 0..DEFERRED_PER_SENDER + 5 {
            ingest.defer(&event(i), Some(ALICE), 0);
        }
        assert_eq!(ingest.deferred_queued(), DEFERRED_PER_SENDER);
        for i in 0..DEFERRED_CAP + 5 {
            ingest.defer(&event(10_000 + i), None, 0);
        }
        assert_eq!(ingest.deferred_queued(), DEFERRED_CAP);
    }

    #[test]
    fn created_at_window_rejects_stale_and_future_wraps() {
        let now = 1_800_000_000;
        assert!(accepts_created_at(now, now));
        // NIP-59 backdates up to 2 days; the look-back covers 3, plus a day of
        // slack. Everything in that range is still actionable.
        assert!(accepts_created_at(now - 2 * 86_400, now));
        assert!(accepts_created_at(now - MAX_WRAP_AGE_SECS, now));
        assert!(!accepts_created_at(now - MAX_WRAP_AGE_SECS - 1, now));
        // Modest clock skew is tolerated, an implausible future is not.
        assert!(accepts_created_at(now + MAX_WRAP_SKEW_SECS, now));
        assert!(!accepts_created_at(now + MAX_WRAP_SKEW_SECS + 1, now));
        assert!(!accepts_created_at(now + 86_400, now));
        // (That the dedupe TTL is never shorter than this window is asserted at
        // compile time next to the constants.)
    }

    #[tokio::test]
    async fn a_stale_wrap_never_reaches_the_wallet() {
        use nostr_sdk::Timestamp;

        let payer = Keys::generate();
        let server = Keys::generate();
        let ingest = Ingest::new(server.clone(), StubReceiver::new(vec![]));

        // A well-formed payment wrap, but dated a week ago.
        let mut tags = protocol::build_rumor_tags(Some("stale"));
        tags.push(Tag::public_key(server.public_key()));
        let rumor = EventBuilder::new(
            Kind::PrivateDirectMessage,
            protocol::build_payment_content(PACK),
        )
        .tags(tags)
        .build(payer.public_key());
        let fresh = crate::wrap::gift_wrap(
            &payer,
            &server.public_key(),
            rumor,
            crate::wrap::WrapVersion::V2,
        )
        .unwrap();
        let stale = EventBuilder::new(Kind::GiftWrap, fresh.content.clone())
            .tags(fresh.tags.clone().to_vec())
            .custom_created_at(Timestamp::from_secs(
                (unix_time() - 7 * 86_400).max(0) as u64
            ))
            .sign_with_keys(&Keys::generate())
            .unwrap();

        assert!(matches!(
            ingest.handle_wrap(&stale).await,
            IngestOutcome::Dropped("created_at outside the accepted window")
        ));
        assert_eq!(ingest.receiver().calls(), 0);
        // Refused on the event alone, so no dedupe slot was spent on it.
        assert_eq!(ingest.seen_len(), 0);
    }

    #[test]
    fn the_dedupe_set_is_bounded() {
        // It used to be an unbounded HashSet: every wrap ever seen stayed for
        // the process lifetime. Now it prunes back to the cap.
        let ingest = Ingest::new(Keys::generate(), StubReceiver::new(vec![]));
        for i in 0..SEEN_MAP_CAP + 500 {
            ingest.mark(&format!("marker-{i}"));
        }
        assert!(
            ingest.seen_len() <= SEEN_MAP_CAP,
            "seen grew to {}",
            ingest.seen_len()
        );
        // The most recent markers survive the prune, so live dedupe still works.
        assert!(ingest.is_seen(&format!("marker-{}", SEEN_MAP_CAP + 499)));
    }

    #[test]
    fn retry_backoff_doubles_from_thirty_seconds() {
        assert_eq!(retry_backoff_secs(1), 30);
        assert_eq!(retry_backoff_secs(2), 60);
        assert_eq!(retry_backoff_secs(3), 120);
        assert_eq!(retry_backoff_secs(4), 240);
        assert_eq!(retry_backoff_secs(RETRY_MAX_ATTEMPTS), 480);
    }

    /// A transient receive failure queues the wrap for an in-process retry,
    /// backs off, retries, and stops queuing once it succeeds. Without this the
    /// payment was lost until a restart: the relay pool never re-offers a wrap
    /// it has already delivered.
    #[tokio::test]
    async fn transient_failures_are_queued_and_retried_in_process() {
        let payer = Keys::generate();
        let server = Keys::generate();
        let ingest = Ingest::new(
            server.clone(),
            StubReceiver::new(vec![
                Err(ReceiveError::Failed("wallet busy".into())),
                Err(ReceiveError::Failed("wallet busy".into())),
                Ok(ReceivedPayment {
                    slate_id: "slate-r".into(),
                    amount: 9,
                    s2_armor: "BEGINSLATEPACK. r. ENDSLATEPACK.".into(),
                }),
            ]),
        );
        let wrap = payment_wrap(&payer, &server, crate::wrap::WrapVersion::V2);
        let now = unix_time();

        // First failure: queued, not yet due.
        assert!(matches!(
            ingest.handle_wrap(&wrap).await,
            IngestOutcome::Failed(_)
        ));
        assert_eq!(ingest.retry_queued(), 1);
        assert!(ingest.due_retries(now).is_empty(), "30s backoff applies");

        // Once the backoff elapses the wrap comes back for another run.
        let due = ingest.due_retries(now + 30);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].id, wrap.id);

        // It fails again: still queued, now on the longer backoff.
        assert!(matches!(
            ingest.handle_wrap(&due[0]).await,
            IngestOutcome::Failed(_)
        ));
        assert_eq!(ingest.retry_queued(), 1, "one entry, not two");
        assert!(ingest.due_retries(now + 30).is_empty(), "backed off to 60s");

        // Third run succeeds, and the settled entry is cleared on the next take.
        let due = ingest.due_retries(now + 60);
        assert_eq!(due.len(), 1);
        assert!(matches!(
            ingest.handle_wrap(&due[0]).await,
            IngestOutcome::Received { .. }
        ));
        assert!(ingest.due_retries(now + 10_000).is_empty());
        assert_eq!(ingest.retry_queued(), 0, "a settled wrap stops retrying");
        assert_eq!(ingest.receiver().calls(), 3);
    }

    /// The queue gives up rather than retrying forever, and is bounded.
    #[tokio::test]
    async fn the_retry_queue_gives_up_and_is_bounded() {
        let payer = Keys::generate();
        let server = Keys::generate();
        let outcomes = (0..RETRY_MAX_ATTEMPTS + 1)
            .map(|_| Err(ReceiveError::Failed("wallet down".into())))
            .collect();
        let ingest = Ingest::new(server.clone(), StubReceiver::new(outcomes));
        let wrap = payment_wrap(&payer, &server, crate::wrap::WrapVersion::V2);

        // Fail it RETRY_MAX_ATTEMPTS times: it stays queued throughout.
        for _ in 0..RETRY_MAX_ATTEMPTS {
            assert!(matches!(
                ingest.handle_wrap(&wrap).await,
                IngestOutcome::Failed(_)
            ));
            assert_eq!(ingest.retry_queued(), 1);
        }
        // One more and it is abandoned rather than retried forever.
        assert!(matches!(
            ingest.handle_wrap(&wrap).await,
            IngestOutcome::Failed(_)
        ));
        assert_eq!(ingest.retry_queued(), 0, "gave up after the ceiling");

        // The queue never grows past its cap.
        let ingest = Ingest::new(server.clone(), StubReceiver::new(vec![]));
        for i in 0..RETRY_CAP + 10 {
            let event = payment_wrap_noted(
                &payer,
                &server,
                crate::wrap::WrapVersion::V2,
                &format!("wrap {i}"),
            );
            ingest.remember_for_retry(&event);
        }
        assert_eq!(ingest.retry_queued(), RETRY_CAP);
    }

    /// The conversation key the Goblin wallet derives for a v3 layer, copied
    /// from `goblin/src/nostr/wrapv3.rs:60` (`conversation_key`).
    fn wallet_conversation_key(secret: &nostr_sdk::SecretKey, public: &PublicKey) -> [u8; 32] {
        let sk = secp256k1::SecretKey::from_byte_array(secret.to_secret_bytes())
            .expect("wallet secret key");
        let pk = secp256k1::XOnlyPublicKey::from_byte_array(public.to_bytes())
            .expect("wallet public key");
        nip44::get_conversation_key_v3(sk, pk)
    }

    /// The wallet's NIP-44 v3 gift wrap, rebuilt here straight from the `nip44`
    /// crate as `goblin/src/nostr/wrapv3.rs:100` (`wrap_kind`) builds it, so this
    /// pin does NOT go through gp-nostr's own `wrap::gift_wrap` and therefore
    /// keeps testing the on-the-wire shape even if that builder changes.
    fn wallet_v3_wrap(
        sender: &Keys,
        receiver: &PublicKey,
        content: String,
        extra_tags: Vec<Tag>,
    ) -> Event {
        use nostr_sdk::nips::nip59::RANGE_RANDOM_TIMESTAMP_TWEAK;
        use nostr_sdk::{JsonUtil, Timestamp};

        // Rumor: receiver p-tag FIRST, then the extra tags (the wallet's shape,
        // matching `EventBuilder::private_msg_rumor`). Never signed (NIP-59).
        let mut rumor: UnsignedEvent = EventBuilder::new(Kind::PrivateDirectMessage, content)
            .tag(Tag::public_key(*receiver))
            .tags(extra_tags)
            .build(sender.public_key());
        rumor.ensure_id();

        // Seal (kind 13), context kind=13 / empty scope, signed by the sender.
        let ck = wallet_conversation_key(sender.secret_key(), receiver);
        let sealed = nip44::encrypt_v3(&ck, rumor.as_json().as_bytes(), 13, b"").expect("v3 seal");
        let seal = EventBuilder::new(Kind::Seal, sealed)
            .custom_created_at(Timestamp::tweaked(RANGE_RANDOM_TIMESTAMP_TWEAK))
            .sign_with_keys(sender)
            .expect("sign seal");

        // Gift wrap (kind 1059), context kind=1059 / empty scope, ephemeral key.
        let ephemeral = Keys::generate();
        let ck = wallet_conversation_key(ephemeral.secret_key(), receiver);
        let wrapped =
            nip44::encrypt_v3(&ck, seal.as_json().as_bytes(), 1059, b"").expect("v3 wrap");
        EventBuilder::new(Kind::GiftWrap, wrapped)
            .tag(Tag::public_key(*receiver))
            .custom_created_at(Timestamp::tweaked(RANGE_RANDOM_TIMESTAMP_TWEAK))
            .sign_with_keys(&ephemeral)
            .expect("sign wrap")
    }

    /// Wallet-compatibility pin. The shipped Goblin wallet puts payments on the
    /// wire two ways (`goblin/src/nostr/client/send.rs:216`): stock nostr-sdk
    /// NIP-59 (NIP-44 v2) for a peer that advertises no v3, and its own v3
    /// layering otherwise. Both are rebuilt here from nostr-sdk 0.44 and nip44
    /// 0.3.2 directly, so any change to this crate that stops accepting what the
    /// wallet actually sends fails HERE rather than in production.
    #[tokio::test]
    async fn wallet_gift_wraps_are_accepted_in_both_v2_and_v3() {
        let payer = Keys::generate();
        let till = Keys::generate();
        let content = protocol::build_payment_content(PACK);

        // v2: exactly what `Client::send_private_msg_to` builds.
        let v2_rumor = EventBuilder::private_msg_rumor(till.public_key(), content.clone())
            .tags(protocol::build_rumor_tags(Some("order-v2")))
            .build(payer.public_key());
        let v2 = EventBuilder::gift_wrap(&payer, &till.public_key(), v2_rumor, [])
            .await
            .expect("sdk v2 gift wrap");
        // v3: the wallet's own layering. A distinct note keeps the two rumors
        // distinct (same content + same second would collide on the rumor id).
        let v3 = wallet_v3_wrap(
            &payer,
            &till.public_key(),
            content,
            protocol::build_rumor_tags(Some("order-v3")),
        );

        let ingest = Ingest::new(
            till.clone(),
            StubReceiver::new(vec![
                Ok(ReceivedPayment {
                    slate_id: "wallet-v2".into(),
                    amount: 1,
                    s2_armor: "BEGINSLATEPACK. r. ENDSLATEPACK.".into(),
                }),
                Ok(ReceivedPayment {
                    slate_id: "wallet-v3".into(),
                    amount: 2,
                    s2_armor: "BEGINSLATEPACK. r. ENDSLATEPACK.".into(),
                }),
            ]),
        );

        for (label, wrap, expect_slate, expect_memo) in [
            ("v2", v2, "wallet-v2", "order-v2"),
            ("v3", v3, "wallet-v3", "order-v3"),
        ] {
            match ingest.handle_wrap(&wrap).await {
                IngestOutcome::Received {
                    slate_id, reply, ..
                } => {
                    assert_eq!(slate_id, expect_slate, "{label} wrap");
                    assert_eq!(reply.payer, payer.public_key(), "{label} reply payer");
                    assert_eq!(
                        reply.from.public_key(),
                        till.public_key(),
                        "{label} reply identity"
                    );
                }
                other => panic!("{label} wallet wrap rejected: {other:?}"),
            }
            assert_eq!(
                ingest.receiver().last_memo.lock().unwrap().as_deref(),
                Some(expect_memo),
                "{label} memo must reach the wallet handoff"
            );
        }
        assert_eq!(ingest.receiver().calls(), 2);
    }

    #[tokio::test]
    async fn derived_identity_is_resolved_and_reply_signed_from_it() {
        // A payment addressed to a derived child (not the master) unwraps via
        // the directory, threads the recipient + memo to the wallet handoff,
        // and its reply is signed FROM the derived identity the payer paid.
        let payer = Keys::generate();
        let master = Keys::generate();
        let derived = Keys::generate(); // stands in for a per-invoice child
        let directory = Arc::new(MultiDirectory(vec![master.clone(), derived.clone()]));
        let ingest = Ingest::with_directory(
            master.clone(),
            StubReceiver::new(vec![Ok(ReceivedPayment {
                slate_id: "slate-x".into(),
                amount: 5,
                s2_armor: "BEGINSLATEPACK. r. ENDSLATEPACK.".into(),
            })]),
            directory,
        );

        // Payer wraps to the DERIVED key with an order memo.
        let mut tags = protocol::build_rumor_tags(Some("order-99"));
        tags.push(Tag::public_key(derived.public_key()));
        let rumor = EventBuilder::new(
            Kind::PrivateDirectMessage,
            protocol::build_payment_content(PACK),
        )
        .tags(tags)
        .build(payer.public_key());
        let wrap = crate::wrap::gift_wrap(
            &payer,
            &derived.public_key(),
            rumor,
            crate::wrap::WrapVersion::V3,
        )
        .unwrap();

        let reply = match ingest.handle_wrap(&wrap).await {
            IngestOutcome::Received { reply, .. } => reply,
            other => panic!("expected Received, got {other:?}"),
        };
        // The reply comes FROM the derived identity, TO the payer.
        assert_eq!(reply.from.public_key(), derived.public_key());
        assert_eq!(reply.payer, payer.public_key());
        // The wallet handoff saw the derived recipient and the memo.
        assert_eq!(
            ingest.receiver().last_recipient.lock().unwrap().as_deref(),
            Some(derived.public_key().to_hex().as_str())
        );
        assert_eq!(
            ingest.receiver().last_memo.lock().unwrap().as_deref(),
            Some("order-99")
        );
    }
}
