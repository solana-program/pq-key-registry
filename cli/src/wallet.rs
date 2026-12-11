//! The wallet: a keypair file or a mnemonic.

use {
    crate::chain::read_keypair,
    clap::Args,
    solana_derivation_path::DerivationPath,
    solana_keypair::{seed_derivable::keypair_from_seed_and_derivation_path, Keypair},
    solana_pq_key_registry_keygen::derive::WalletSeed,
    std::path::PathBuf,
    zeroize::Zeroizing,
};

/// The wallet: a keypair file, or a BIP39 mnemonic and an account index. Its
/// ed25519 seed is what the PQ keys are derived from (see docs/PROTOCOL.md).
///
/// WARNING (demo only): secrets on the command line leak into shell history
/// and the process list. Do not use real funds' secrets with this tool.
#[derive(Args)]
pub(crate) struct WalletArgs {
    /// Wallet keypair file (`solana-keygen` JSON). Use this for wallets
    /// without a derivation path, such as those from `solana-keygen new`.
    #[arg(
        long,
        required_unless_present = "mnemonic",
        conflicts_with = "mnemonic"
    )]
    keypair: Option<PathBuf>,
    /// The wallet's BIP39 mnemonic (English); the wallet is derived at Solana
    /// path `m/44'/501'/<account-index>'/0'`. DEMO ONLY: leaks via argv.
    #[arg(long)]
    mnemonic: Option<String>,
    /// BIP39 passphrase ("25th word"), if the wallet uses one. DEMO ONLY:
    /// leaks via argv.
    #[arg(long, requires = "mnemonic")]
    bip39_passphrase: Option<String>,
    /// Account index of the derivation path, with `--mnemonic`.
    #[arg(long, default_value_t = 0)]
    account_index: u32,
}

impl WalletArgs {
    /// The wallet keypair: `--keypair`, else derived from `--mnemonic`.
    pub(crate) fn keypair(&self) -> Result<Keypair, String> {
        if let Some(path) = &self.keypair {
            return read_keypair(path);
        }
        let words = self
            .mnemonic
            .as_deref()
            .expect("clap requires --keypair or --mnemonic");
        let m = bip39::Mnemonic::parse_in(bip39::Language::English, words)
            .map_err(|e| format!("invalid mnemonic: {e}"))?;
        let passphrase = self.bip39_passphrase.as_deref().unwrap_or("");
        let seed = Zeroizing::new(m.to_seed(passphrase));
        let path = DerivationPath::new_bip44(Some(self.account_index), Some(0));
        keypair_from_seed_and_derivation_path(&seed[..], Some(path)).map_err(|e| e.to_string())
    }

    /// The wallet's seed, for commands that need no signer.
    pub(crate) fn seed(&self) -> Result<WalletSeed, String> {
        Ok(WalletSeed::from_keypair(&self.keypair()?))
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        solana_pq_key_registry_keygen::{
            backend::RustCryptoBackend, keyfile::encode_base64, keyset::KeySet, tree,
        },
        solana_signer::Signer,
    };

    /// Pins the whole derivation, from mnemonic to registered root, so that a
    /// change anywhere along it (wallet path, HKDF, keygen, tree or root
    /// hashing) fails here instead of silently changing every user's root.
    /// The root is this implementation's own output, recorded once.
    #[test]
    fn mnemonic_to_root_vector() {
        let wallet = WalletArgs {
            keypair: None,
            mnemonic: Some(
                "abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                 abandon abandon about"
                    .into(),
            ),
            bip39_passphrase: None,
            account_index: 0,
        }
        .keypair()
        .unwrap();
        let seed = WalletSeed::from_keypair(&wallet);
        let commitment =
            tree::checked_commitment(&RustCryptoBackend, &seed, &KeySet::default()).unwrap();
        // The well-known address of this mnemonic at m/44'/501'/0'/0'.
        assert_eq!(
            wallet.pubkey().to_string(),
            "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk"
        );
        assert_eq!(
            encode_base64(&commitment.root()),
            "6N1aOfrehWgbhKtEpKh4l4RdCbKB9EuUz4fcudR44uU="
        );
    }
}
