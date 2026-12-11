//! The update lock.

use {
    solana_pq_key_registry_interface::{lock::lock_of, merkle::Hash32, state::Registry},
    solana_pq_key_registry_keygen::derive::WalletSeed,
    zeroize::Zeroizing,
};

/// The unlock of `reg`'s current lock, checked before anything is sent.
pub(crate) fn current_unlock(
    seed: &WalletSeed,
    reg: &Registry,
) -> Result<Zeroizing<Hash32>, String> {
    let unlock = seed.unlock(&reg.lock_nonce);
    if lock_of(&unlock) != reg.lock {
        return Err("the registered update lock does not open with this wallet's seed".into());
    }
    Ok(unlock)
}
