//! The DB-backed key directory: resolves an incoming gift wrap's `p` tag to
//! the identity we hold for it (the master key, a per-invoice derived child,
//! or a per-user endpub), and lists the identities to subscribe to.
//!
//! Derived child secrets are never stored: the directory keeps a periodically
//! refreshed snapshot of `pubkey -> secret` computed on the fly from the open
//! derived invoices, the watched endpubs (current + overlap epochs), and any
//! identity that still owes a payer its reply. The
//! same maintenance tick advances endpub rotation, so the watch set rolls
//! forward with the users' clocks.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use gp_core::config::MatchMode;
use gp_core::{derive, endpub};
use gp_nostr::{keys_from_secret, KeyDirectory, Keys, PublicKey};
use log::{info, warn};
use sqlx::SqlitePool;

/// How often the watch set is rebuilt (and rotation advanced).
const REFRESH_INTERVAL: Duration = Duration::from_secs(30);

/// Snapshot of derived identities we currently watch: pubkey hex -> secret.
type Snapshot = Arc<RwLock<HashMap<String, [u8; 32]>>>;

/// A directory over the master identity plus a refreshed set of derived
/// children.
pub struct DbKeyDirectory {
    master: Keys,
    master_hex: String,
    snapshot: Snapshot,
}

impl DbKeyDirectory {
    pub fn new(master: Keys) -> DbKeyDirectory {
        let master_hex = master.public_key().to_hex();
        DbKeyDirectory {
            master,
            master_hex,
            snapshot: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// A handle to the shared snapshot, for the maintenance task.
    pub fn snapshot(&self) -> Snapshot {
        self.snapshot.clone()
    }
}

impl KeyDirectory for DbKeyDirectory {
    fn resolve(&self, recipient_hex: &str) -> Option<Keys> {
        if recipient_hex == self.master_hex {
            return Some(self.master.clone());
        }
        let secret = *self.snapshot.read().ok()?.get(recipient_hex)?;
        keys_from_secret(&secret).ok()
    }

    fn watched(&self) -> Vec<PublicKey> {
        let mut out = vec![self.master.public_key()];
        if let Ok(snap) = self.snapshot.read() {
            for hex in snap.keys() {
                if let Ok(pk) = PublicKey::from_hex(hex) {
                    out.push(pk);
                }
            }
        }
        out
    }
}

/// Master secret bytes for deriving child keys.
fn master_secret(master: &Keys) -> [u8; 32] {
    master.secret_key().to_secret_bytes()
}

/// Rebuild the derived-identity snapshot from the open derived invoices, the
/// watched endpubs (current + `overlap` epochs), and every derived identity
/// with a payment whose S2 reply has not gone out yet. The last group matters
/// because receiving a payment closes its invoice: without it the key needed to
/// re-send a lost reply would be gone exactly when it is needed.
pub async fn build_snapshot(
    pool: &SqlitePool,
    master: &Keys,
    default_mode: MatchMode,
    overlap: i64,
) -> HashMap<String, [u8; 32]> {
    let sk = master_secret(master);
    let mut map = HashMap::new();

    // Open or reply-owing derived-mode invoices: recompute each child secret from its id.
    let default = match default_mode {
        MatchMode::Memo => "memo",
        MatchMode::Derived => "derived",
        MatchMode::Amount => "amount",
    };
    let derived_invoices: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT id, recipient_pubkey FROM invoice \
         WHERE COALESCE(match_mode, ?1) = 'derived' AND (status = 'open' \
           OR recipient_pubkey IN (SELECT recipient FROM payment WHERE status = 'received' \
                AND payer IS NOT NULL AND s2_armor IS NOT NULL))",
    )
    .bind(default)
    .fetch_all(pool)
    .await
    .unwrap_or_else(|e| {
        warn!("directory: derived-invoice scan failed: {e}");
        vec![]
    });
    for (id, recipient) in derived_invoices {
        let pubkey = recipient.unwrap_or_else(|| derive::invoice_pubkey_hex(&sk, &id));
        map.insert(pubkey, derive::invoice_secret(&sk, &id));
    }

    // Watched endpubs (current + overlap epochs) per user.
    match endpub::watched_pubkeys(pool, overlap).await {
        Ok(endpubs) => {
            for ep in endpubs {
                map.insert(ep.pubkey, derive::endpub_secret(&sk, &ep.user_id, ep.epoch));
            }
        }
        Err(e) => warn!("directory: endpub scan failed: {e}"),
    }
    // Endpubs rotated past the watch window that still owe a reply.
    let owing: Vec<(String, i64, String)> = sqlx::query_as(
        "SELECT user_id, epoch, pubkey FROM endpub_assignment \
         WHERE pubkey IN (SELECT recipient FROM payment WHERE status = 'received' \
           AND payer IS NOT NULL AND s2_armor IS NOT NULL)",
    )
    .fetch_all(pool)
    .await
    .unwrap_or_else(|e| {
        warn!("directory: reply-owing endpub scan failed: {e}");
        vec![]
    });
    for (user_id, epoch, pubkey) in owing {
        map.insert(pubkey, derive::endpub_secret(&sk, &user_id, epoch));
    }
    map
}

/// Spawn the maintenance tick on the current (Actix) runtime: advance endpub
/// rotation, then rebuild the watch snapshot. Runs for the process lifetime.
pub fn spawn_maintenance(
    pool: SqlitePool,
    master: Keys,
    default_mode: MatchMode,
    rotate_interval: i64,
    overlap: i64,
    snapshot: Snapshot,
) {
    actix_web::rt::spawn(async move {
        let sk = master_secret(&master);
        loop {
            // Advance any users whose rotation clock elapsed (staggered).
            if rotate_interval > 0 {
                match endpub::rotate_due(&pool, &sk, rotate_interval).await {
                    Ok(n) if n > 0 => info!("endpub: rotated {n} user(s)"),
                    Ok(_) => {}
                    Err(e) => warn!("endpub: rotation tick failed: {e}"),
                }
            }
            let fresh = build_snapshot(&pool, &master, default_mode, overlap).await;
            if let Ok(mut guard) = snapshot.write() {
                *guard = fresh;
            }
            actix_web::rt::time::sleep(REFRESH_INTERVAL).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::{persist_and_match, MatchTarget};
    use gp_core::invoice::{self, AmountSpec, NewInvoice};
    use gp_wallet::Received;

    async fn pay(pool: &SqlitePool, slate_id: &str, recipient: &str) {
        let received = Received {
            slate_id: slate_id.into(),
            amount: 100,
            s2_armor: "BEGINSLATEPACK. s2. ENDSLATEPACK.".into(),
            kernel_excess: "08".repeat(33),
            proof: None,
        };
        let target = MatchTarget::Infer(MatchMode::Derived);
        persist_and_match(pool, &received, Some("aa"), recipient, None, target, None)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn an_identity_is_kept_until_its_reply_has_gone_out() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        gp_core::db::MIGRATOR.run(&pool).await.unwrap();
        let master = Keys::generate();
        let sk = master_secret(&master);

        let inv = invoice::create(
            &pool,
            NewInvoice {
                order_ref: None,
                amount: AmountSpec::Grin(100),
                memo: None,
                match_mode: Some(MatchMode::Derived),
                expiry_secs: None,
            },
            &sk,
            &master.public_key().to_hex(),
            MatchMode::Derived,
        )
        .await
        .unwrap();
        let invoice_key = inv.recipient_pubkey.unwrap();
        // An endpub that rotates out of a zero-length overlap window.
        let (_, endpub) = endpub::create_user(&pool, &sk, Some("bob".into()), None)
            .await
            .unwrap();
        endpub::rotate(&pool, &sk, "bob").await.unwrap();

        pay(&pool, "slate-inv", &invoice_key).await;
        pay(&pool, "slate-user", &endpub.pubkey).await;
        let paid = invoice::get(&pool, &inv.id).await.unwrap().unwrap();
        assert_eq!(paid.status(), invoice::InvoiceStatus::Paid);

        // Both replies are still owed, so both keys resolve, to the right secret.
        let snap = build_snapshot(&pool, &master, MatchMode::Memo, 0).await;
        for key in [&invoice_key, &endpub.pubkey] {
            let keys = keys_from_secret(snap.get(key).expect("still held")).unwrap();
            assert_eq!(&keys.public_key().to_hex(), key);
        }

        // Once they are out, the identities are retired as before.
        sqlx::query("UPDATE payment SET status = 'replied'")
            .execute(&pool)
            .await
            .unwrap();
        let snap = build_snapshot(&pool, &master, MatchMode::Memo, 0).await;
        assert!(!snap.contains_key(&invoice_key));
        assert!(!snap.contains_key(&endpub.pubkey));
    }
}
