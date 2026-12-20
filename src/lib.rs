//! Client-side simulator for private Solana transactions.
//!
//! An RPC `simulateTransaction` sees only ciphertext: it can say a private
//! transaction will not fail, but not what it does to the user's balance.
//! Sending the transaction to an RPC to find out also leaks it. This crate
//! runs the transaction in a local LiteSVM fork and decrypts the user-side
//! state with the user's own keys, so the wallet can show "you send 25,
//! you keep 75" before anything is signed or sent.

pub mod ct;
pub mod engine;
pub mod fixtures;
pub mod spp;
pub mod simprover;
pub mod simvk;
pub mod opaque;
pub mod spp_private;

pub use engine::{AccountDiff, AccountSource, Fixtures, Fork, Rpc, SimReport};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("svm: {0}")]
    Svm(String),
    #[error("rpc: {0}")]
    Rpc(String),
    #[error("decode: {0}")]
    Decode(String),
}
pub mod fork;
