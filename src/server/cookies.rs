//! NTS cookies (RFC 8915 §6): a client's keys, encrypted under a key only this server
//! has, so that it keeps no state per client.

use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::crypto::{Aead, Key, SUPPORTED};
use crate::error::Error;
use crate::random;

/// RFC 8915 §6: cookie keys are replaced daily.
const KEY_PERIOD: Duration = Duration::from_hours(24);
/// How long a key's cookies are accepted, which makes them valid for two to three days.
const KEY_LIFETIME: Duration = Duration::from_hours(72);

/// What a cookie stands for: the outcome of one key exchange.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Association {
    pub(super) aead: Aead,
    pub(super) c2s: Zeroizing<Vec<u8>>,
    pub(super) s2c: Zeroizing<Vec<u8>>,
}

#[derive(Debug)]
struct CookieKey {
    id: [u8; 4],
    key: Key,
    created: Instant,
}

impl CookieKey {
    fn generate(now: Instant) -> Result<Self, Error> {
        let aead = *SUPPORTED.first().ok_or(Error::KeProtocol)?;
        let mut bytes = Zeroizing::new(vec![0; aead.key_len()]);
        getrandom::fill(&mut bytes).map_err(|_e| Error::RandomUnavailable)?;
        Ok(Self {
            id: random()?,
            key: Key::new(aead, &bytes)?,
            created: now,
        })
    }

    fn younger_than(&self, age: Duration, now: Instant) -> bool {
        now.saturating_duration_since(self.created) < age
    }
}

/// The keys cookies are encrypted with, newest last. They are never stored: a restart
/// makes every cookie invalid, and clients run a new key exchange.
#[derive(Debug, Default)]
pub(super) struct CookieKeys(RwLock<Vec<Arc<CookieKey>>>);

impl CookieKeys {
    /// `count` new cookies for `association`: `key ID | nonce | AEAD(algorithm | C2S | S2C)`.
    /// Each has a whole number of words, so it fits an extension field without padding.
    pub(super) fn issue(
        &self,
        association: &Association,
        count: usize,
        now: Instant,
    ) -> Result<Vec<Vec<u8>>, Error> {
        let Association { aead, c2s, s2c } = association;
        let algorithm = u32::from(aead.id()).to_be_bytes();
        let plaintext = Zeroizing::new([&algorithm[..], c2s, s2c].concat());
        let newest = self.newest(now)?;
        let CookieKey { id, key, .. } = &*newest;
        (0..count)
            .map(|_| {
                let nonce = key.random_nonce()?;
                let sealed = key.seal(&nonce, id, &plaintext).ok_or(Error::KeProtocol)?;
                Ok([&id[..], &nonce, &sealed].concat())
            })
            .collect()
    }

    /// The association `cookie` was issued for, unless it is forged or too old.
    pub(super) fn open(&self, cookie: &[u8], now: Instant) -> Option<Association> {
        let (id, rest) = cookie.split_first_chunk::<4>()?;
        let CookieKey { key, .. } = &*self.find(*id, now)?;
        let (nonce, sealed) = rest.split_at_checked(key.nonce_len())?;
        let plaintext = Zeroizing::new(key.open(nonce, id, sealed)?);
        let (aead, keys) = plaintext.split_first_chunk::<4>()?;
        let aead = Aead::from_id(u16::try_from(u32::from_be_bytes(*aead)).ok()?)?;
        let (c2s, s2c) = keys.split_at_checked(aead.key_len())?;
        Some(Association {
            aead,
            c2s: Zeroizing::new(c2s.to_vec()),
            s2c: Zeroizing::new(s2c.to_vec()),
        })
    }

    fn find(&self, id: [u8; 4], now: Instant) -> Option<Arc<CookieKey>> {
        let usable = |key: &&Arc<CookieKey>| key.id == id && key.younger_than(KEY_LIFETIME, now);
        let keys = self.0.read().unwrap_or_else(PoisonError::into_inner);
        keys.iter().find(usable).cloned()
    }

    /// The key for new cookies. If it is due for replacement, this creates the next one and
    /// erases those too old: an idle server keeps them, but refuses their cookies.
    fn newest(&self, now: Instant) -> Result<Arc<CookieKey>, Error> {
        let current = |keys: &[Arc<CookieKey>]| {
            let newest = keys.last().filter(|key| key.younger_than(KEY_PERIOD, now));
            newest.cloned()
        };
        let found = current(&self.0.read().unwrap_or_else(PoisonError::into_inner));
        if let Some(key) = found {
            return Ok(key);
        }
        let mut keys = self.0.write().unwrap_or_else(PoisonError::into_inner);
        // Another task may have been faster.
        if let Some(key) = current(&keys) {
            return Ok(key);
        }
        let mut key = CookieKey::generate(now)?;
        while keys.iter().any(|old| old.id == key.id) {
            key.id = random()?;
        }
        let key = Arc::new(key);
        keys.push(Arc::clone(&key));
        keys.retain(|key| key.younger_than(KEY_LIFETIME, now));
        drop(keys);
        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use tokio::time::Instant;
    use zeroize::Zeroizing;

    use super::{Association, CookieKeys, KEY_LIFETIME, KEY_PERIOD};
    use crate::crypto::SUPPORTED;

    #[test]
    fn cookies_open_until_their_key_expires() {
        let aead = SUPPORTED[rand::random_range(0..SUPPORTED.len())];
        let key = || Zeroizing::new((0..aead.key_len()).map(|_| rand::random()).collect());
        let association = Association {
            aead,
            c2s: key(),
            s2c: key(),
        };
        let keys = CookieKeys::default();
        let start = Instant::now();

        let cookies = keys.issue(&association, 2, start).unwrap();
        assert_ne!(cookies[0], cookies[1]);
        assert!(cookies[0].len().is_multiple_of(4));
        let mut forged = cookies[0].clone();
        let at = rand::random_range(0..forged.len());
        forged[at] ^= 1 << rand::random_range(0..8);
        assert_eq!(keys.open(&forged, start), None, "byte {at}");
        assert_eq!(CookieKeys::default().open(&cookies[0], start), None);

        // Replaced after a day, which the old cookies outlive.
        let next_day = start + KEY_PERIOD;
        let newer = keys.issue(&association, 1, next_day).unwrap();
        assert_ne!(newer[0][..4], cookies[0][..4]);
        assert_eq!(
            keys.open(&cookies[0], next_day).as_ref(),
            Some(&association)
        );
        let expiry = start + KEY_LIFETIME;
        assert_eq!(keys.open(&cookies[0], expiry), None);
        assert_eq!(keys.open(&newer[0], expiry).as_ref(), Some(&association));
        // The expired key itself is gone, not just refused.
        keys.issue(&association, 1, expiry).unwrap();
        assert_eq!(keys.open(&cookies[0], start), None);
    }
}
