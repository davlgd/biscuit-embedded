#![no_std]
#![forbid(unsafe_code)]
#![doc = include_str!("../README.md")]

mod chain;
mod logic;
mod wire;
pub use chain::{
    Algorithms, MAX_BLOCKS, MAX_TOKEN, PublicKey, Root, Trust, Verified, verify, verify_with,
};
pub use logic::{
    Check, CheckKind, Comparison, Decision, Derivation, Effect, Filter, Policy, Predicate, Query,
    Request, Scope, Stats, Term, Workspace,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    Malformed,
    Unsupported,
    Algorithm,
    Version,
    Limit,
    Scratch,
    RootId,
    Key,
    Signature,
    Proof,
    Revoked,
    Symbol,
    Unbound,
    Expression,
    Work,
    NoPolicy,
}
pub type Result<T> = core::result::Result<T, Error>;

#[cfg(feature = "attenuation")]
pub use chain::attenuation::seal_for_read;
