//! Conditional collection types that use `HashMap`/`HashSet` when `std` is enabled,
//! and fall back to `BTreeMap`/`BTreeSet` for `no_std` environments.
//!
//! The `std` maps hash with a fixed-key SipHash and not `RandomState`, so that iterating a map is a
//! function of what was inserted and in what order, and not of the process's random hash keys. A
//! caller that drains or walks a map (disconnecting every connection, say) then acts in the same
//! order on every run, which a deterministic simulation of the whole system needs. Their keys are
//! authenticated peers and content-addressed ids, not input an attacker can choose to flood a
//! bucket. Build one with `Map::default()` (the `HashMap` and the `BTreeMap` both have it) and
//! from items with `from_iter`.

pub mod nonempty_ext;

#[cfg(feature = "std")]
mod inner {
    pub use std::collections::hash_map::Entry;

    /// SipHash with fixed keys: the same order of iteration in every process.
    type Hasher = core::hash::BuildHasherDefault<std::hash::DefaultHasher>;
    pub type Map<K, V> = std::collections::HashMap<K, V, Hasher>;
    pub type Set<T> = std::collections::HashSet<T, Hasher>;
}

#[cfg(not(feature = "std"))]
mod inner {
    pub use alloc::collections::{BTreeMap as Map, BTreeSet as Set, btree_map::Entry};
}

pub use inner::{Entry, Map, Set};
