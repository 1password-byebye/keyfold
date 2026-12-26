//! Keyfold CLI (`kfold`) library surface.
//!
//! Strictly `#![forbid(unsafe_code)]`, panic-free, zero-direct-vault-access client
//! speaking the domain-separated `KFCLI1` encrypted protocol to the running Keyfold desktop host.

pub mod args;
pub mod envfile;
pub mod inject;
pub mod masking;
pub mod run;
pub mod transport;
pub mod uri;
