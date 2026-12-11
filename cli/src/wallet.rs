//! The wallet: a keypair file, a mnemonic, or an address only.

use {
    crate::chain::read_keypair,
    clap::{ArgGroup, Args},
    solana_derivation_path::DerivationPath,
    solana_keypair::{seed_derivable::keypair_from_seed_and_derivation_path, Keypair},
    solana_pq_key_registry_keygen::derive::WalletSeed,
    solana_pubkey::Pubkey,
    solana_signer::Signer,
    std::path::PathBuf,
    zeroize::Zeroizing,
};

/// The wallet: a keypair file, or a BIP39 mnemonic and an account index. Its
/// ed25519 seed is what the PQ keys are derived from (see docs/PROTOCOL.md).
/// A wallet whose seed this tool cannot read is given by `--wallet-address`:
/// every key must then be imported, the lock must come from a passphrase, and
/// the transaction is signed elsewhere.
///
/// WARNING (demo only): secrets on the command line leak into shell history
/// and the process list. Do not use real funds' secrets with this tool.
#[derive(Args)]
#[command(next_help_heading = "Wallet")]
#[command(group = ArgGroup::new("wallet_source")
    .required(true)
    .args(["keypair", "wallet_address", "mnemonic"]))]
pub(crate) struct WalletArgs {
    /// Wallet keypair file (`solana-keygen` JSON). Use this for wallets
    /// without a derivation path, such as those from `solana-keygen new`.
    #[arg(long)]
    pub(crate) keypair: Option<PathBuf>,
    /// The address of a wallet whose seed this tool cannot read, such as a
    /// hardware wallet. Needs `--import-key` for every key.
    #[arg(long)]
    pub(crate) wallet_address: Option<Pubkey>,
    /// The wallet's BIP39 mnemonic (English); the wallet is derived at Solana
    /// path `m/44'/501'/<account-index>'/0'`. DEMO ONLY: leaks via argv.
    #[arg(long)]
    pub(crate) mnemonic: Option<String>,
    /// BIP39 passphrase ("25th word"), if the wallet uses one. DEMO ONLY:
    /// leaks via argv.
    #[arg(long, conflicts_with_all = ["keypair", "wallet_address"])]
    bip39_passphrase: Option<String>,
    /// Account index of the derivation path, with `--mnemonic`.
    #[arg(long, default_value_t = 0, conflicts_with_all = ["keypair", "wallet_address"])]
    pub(crate) account_index: u32,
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
            .ok_or("this wallet is given by address only: it has no keypair")?;
        let m = bip39::Mnemonic::parse_in(bip39::Language::English, words)
            .map_err(|e| format!("invalid mnemonic: {e}"))?;
        let passphrase = self.bip39_passphrase.as_deref().unwrap_or("");
        let seed = Zeroizing::new(m.to_seed(passphrase));
        let path = DerivationPath::new_bip44(Some(self.account_index), Some(0));
        keypair_from_seed_and_derivation_path(&seed[..], Some(path)).map_err(|e| e.to_string())
    }

    /// The wallet address and its keypair, or `None` for a wallet given by
    /// address only. Loads the keypair once.
    pub(crate) fn load(&self) -> Result<(Pubkey, Option<Keypair>), String> {
        match self.wallet_address {
            Some(address) => Ok((address, None)),
            None => {
                let keypair = self.keypair()?;
                Ok((keypair.pubkey(), Some(keypair)))
            }
        }
    }

    /// The wallet address and, unless it is given by address only, its seed.
    /// For commands that need no signer.
    pub(crate) fn identity(&self) -> Result<(Pubkey, Option<WalletSeed>), String> {
        let (address, keypair) = self.load()?;
        Ok((address, keypair.as_ref().map(WalletSeed::from_keypair)))
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        solana_pq_key_registry_keygen::{
            backend::RustCryptoBackend, keyfile::encode_base64, keyset::KeySet, tree,
        },
    };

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
            wallet_address: None,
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

    /// Exactly one wallet source, and the mnemonic-only flags only with a
    /// mnemonic.
    #[test]
    fn wallet_source_flags_exclude_each_other() {
        use crate::Cli;
        use clap::Parser;
        let a = "11111111111111111111111111111112";
        let ok = |args: &[&str]| Cli::try_parse_from(["x", "root"].iter().chain(args)).is_ok();
        assert!(ok(&["--keypair", "k"]));
        assert!(ok(&["--wallet-address", a]));
        assert!(ok(&[
            "--mnemonic",
            "m",
            "--account-index",
            "1",
            "--bip39-passphrase",
            "p"
        ]));
        assert!(!ok(&[]));
        assert!(!ok(&["--keypair", "k", "--wallet-address", a]));
        assert!(!ok(&["--keypair", "k", "--mnemonic", "m"]));
        assert!(!ok(&["--wallet-address", a, "--mnemonic", "m"]));
        assert!(!ok(&["--wallet-address", a, "--bip39-passphrase", "p"]));
        assert!(!ok(&["--keypair", "k", "--account-index", "1"]));
    }
}
