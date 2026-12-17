#![no_std]
#![forbid(unsafe_code)]
//! Offline verification for a bounded Ed25519 profile of Biscuit 7.
//! A verified signature chain alone never authorizes an operation.

mod chain;
mod logic;
mod wire;
pub use chain::{MAX_BLOCKS, MAX_TOKEN, Root, Verified, verify};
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
