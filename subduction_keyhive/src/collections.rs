//! Conditional collection types that use `HashMap`/`HashSet` when `std` is enabled,
//! and fall back to `BTreeMap`/`BTreeSet` for `no_std` environments.
//!
//! The `std` maps hash with a fixed-key SipHash and not `RandomState`, so that iterating one is the
//! same in every process (see `sedimentree_core::collections`).

#[cfg(feature = "std")]
mod inner {
    type Hasher = core::hash::BuildHasherDefault<std::hash::DefaultHasher>;
    pub(crate) type Map<K, V> = std::collections::HashMap<K, V, Hasher>;
    pub(crate) type Set<T> = std::collections::HashSet<T, Hasher>;
}

#[cfg(not(feature = "std"))]
mod inner {
    pub(crate) use alloc::collections::{BTreeMap as Map, BTreeSet as Set};
}

pub(crate) use inner::Map;

#[allow(unused_imports)]
// Used by protocol + storage_ops, but only with certain feature combos
pub(crate) use inner::Set;
