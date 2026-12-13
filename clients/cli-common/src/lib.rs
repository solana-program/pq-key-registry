//! Shared pieces of the command line tools: `solana-pq-keygen` works offline,
//! `solana-pq-key-registry` talks to the cluster, and both need the same
//! wallet, key set, key file and secret handling. Nothing here uses the
//! network, so `solana-pq-keygen` has no network dependency.
//!
//! Secrets (`--mnemonic`, `--bip39-passphrase`, `--lock-passphrase`) are never
//! command-line arguments, which leak into shell history and the process
//! list: each is asked for on the terminal or read from a private file.

use std::sync::atomic::{AtomicBool, Ordering};

pub mod import;
pub mod keys;
pub mod secret;
pub mod wallet;

/// Set by `--verbose`: progress and context lines are printed only then.
static VERBOSE: AtomicBool = AtomicBool::new(false);

/// Turns progress output on or off, for `--verbose`.
pub fn set_verbose(on: bool) {
    VERBOSE.store(on, Ordering::Relaxed);
}

pub fn is_verbose() -> bool {
    VERBOSE.load(Ordering::Relaxed)
}

/// `println!` that prints only with `--verbose`.
#[macro_export]
macro_rules! vprintln {
    ($($arg:tt)*) => {
        if $crate::is_verbose() {
            println!($($arg)*);
        }
    };
}

/// `eprintln!` that prints only with `--verbose`.
#[macro_export]
macro_rules! veprintln {
    ($($arg:tt)*) => {
        if $crate::is_verbose() {
            eprintln!($($arg)*);
        }
    };
}

/// Reads a key file and verifies it.
pub fn read_key_file(
    path: &std::path::Path,
) -> Result<solana_pq_key_registry_keygen::keyfile::KeyFile, String> {
    let json = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    solana_pq_key_registry_keygen::keyfile::KeyFile::from_json(&json).map_err(|e| e.to_string())
}

/// A root, 32 bytes in base64, for clap.
pub fn parse_root(s: &str) -> Result<solana_pq_key_registry_interface::merkle::Hash32, String> {
    solana_pq_key_registry_keygen::keyfile::decode_hash(s)
        .ok_or_else(|| "root must be 32 bytes, base64".into())
}
