//! Where a node's unpredictable choices come from.
//!
//! A node draws on entropy for two things: the starting point of each connection's request-id
//! counter, and the fresh [`FingerprintSeed`](sedimentree_core::crypto::fingerprint::FingerprintSeed)
//! of every sync round. Both are values a peer must not be able to predict, so the default is the
//! operating system's generator. They are also values that shape what a node does: the seed fixes
//! the order a responder walks the requester's fingerprints in, and so the order the missing
//! commits are sent in. A host that replays a run from a seed (a deterministic simulation)
//! supplies its own source, so that two runs of one seed make the same choices.

use alloc::sync::Arc;
use core::fmt;

/// A source of random bytes, shared by everything a node draws on.
#[derive(Clone)]
pub struct Entropy(Arc<dyn Fn(&mut [u8]) + Send + Sync>);

impl Entropy {
    /// A source that fills a buffer with `fill`. It must be unpredictable to peers.
    pub fn new(fill: impl Fn(&mut [u8]) + Send + Sync + 'static) -> Self {
        Self(Arc::new(fill))
    }

    /// Fill `buf`.
    pub fn fill(&self, buf: &mut [u8]) {
        (self.0)(buf);
    }

    /// Eight random bytes as a number.
    #[must_use]
    pub fn u64(&self) -> u64 {
        let mut buf = [0u8; 8];
        self.fill(&mut buf);
        u64::from_be_bytes(buf)
    }
}

impl Default for Entropy {
    /// The operating system's generator.
    ///
    /// # Panics
    ///
    /// Panics, when drawn on, if the platform's random number generator is unavailable.
    fn default() -> Self {
        Self::new(|buf| getrandom::getrandom(buf).expect("OS RNG unavailable"))
    }
}

impl fmt::Debug for Entropy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Entropy(..)")
    }
}
