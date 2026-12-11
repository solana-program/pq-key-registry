//! The keys a command commits, and the key file.

use {
    crate::chain::Sent,
    crate::import::ImportSpec,
    crate::session::{report, Kind},
    crate::wallet::WalletArgs,
    clap::Args,
    solana_pq_key_registry_interface::{lock::LockNonce, scheme::SchemeId},
    solana_pq_key_registry_keygen::{
        backend::RustCryptoBackend,
        derive::WalletSeed,
        kat,
        keyfile::KeyFile,
        keyset::KeySet,
        tree::{self, Commitment},
    },
    solana_pubkey::Pubkey,
    std::{fs, io::Write, path::PathBuf, time::Instant},
};

/// Which keys to derive, and for which wallet.
#[derive(Args)]
pub(crate) struct KeyArgs {
    #[command(flatten)]
    pub(crate) wallet: WalletArgs,
    /// Keys to commit: comma-separated `scheme_id=count`, IDs in hex
    /// (e.g. `0x0101=1,0x0301=4`). Defaults to one ML-DSA-44, one
    /// FN-DSA-R3-512 and one SLH-DSA-SHA2-128s key. Back up a non-default value
    /// with the wallet: it is needed to rebuild the root.
    #[arg(long, default_value_t = KeySet::default(), help_heading = "Keys")]
    pub(crate) keys: KeySet,
    /// Commit a key generated elsewhere instead of deriving it, as
    /// `SCHEME_ID:KEY_INDEX:PUBLIC_KEY_FILE:SIGNATURE_FILE`; repeatable. For
    /// advanced use only: the wallet backup does not cover it, so keep the
    /// key file. See docs/PROTOCOL.md, "Imported keys".
    #[arg(long = "import-key", value_name = "SPEC", help_heading = "Keys")]
    pub(crate) import_keys: Vec<ImportSpec>,
    /// Write the wallet, key set, root and every public key to this JSON
    /// file (no secrets; proofs follow from the keys). Refuses to overwrite
    /// an existing file.
    #[arg(long, help_heading = "Keys")]
    pub(crate) key_file: Option<PathBuf>,
}

impl KeyArgs {
    /// The only way this tool produces a root: derive and self-check every
    /// key of the wallet of `seed`. Fails first if the key file to write
    /// exists already, so that is found before anything is sent; the caller
    /// writes it with [`Self::write_key_file`] once the root is in use.
    pub(crate) fn checked_commitment(
        &self,
        address: &Pubkey,
        seed: Option<&WalletSeed>,
    ) -> Result<Commitment, String> {
        if let Some(path) = self.key_file.as_ref().filter(|p| p.exists()) {
            return Err(format!("{}: key file exists already", path.display()));
        }
        let schemes: Vec<SchemeId> = self.keys.entries().map(|(s, _)| s).collect();
        kat::check(&RustCryptoBackend, &schemes).map_err(|e| e.to_string())?;
        veprintln!("self-checking {} keys ({})...", self.keys.len(), self.keys);
        let start = Instant::now();
        let imported = self
            .import_keys
            .iter()
            .map(ImportSpec::load)
            .collect::<Result<Vec<_>, _>>()?;
        let c = tree::checked_commitment_with(
            &RustCryptoBackend,
            address.to_bytes(),
            seed,
            &self.keys,
            &imported,
        )
        .map_err(|e| format!("self-check failed: {e}"))?;
        veprintln!("self-check ok ({:.2?})", start.elapsed());
        Ok(c)
    }

    /// Writes the key file of `c`, if one was requested. Never overwrites.
    pub(crate) fn write_key_file(&self, c: &Commitment) -> Result<(), String> {
        let Some(path) = &self.key_file else {
            return Ok(());
        };
        let io = |e: std::io::Error| {
            format!(
                "{}: {e}. Rebuild it with `root --key-file`.",
                path.display()
            )
        };
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        // The key file is as sensitive as a wallet backup: owner-only.
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut f = options.open(path).map_err(io)?;
        f.write_all(KeyFile::from_commitment(c).to_json().as_bytes())
            .map_err(io)?;
        eprintln!("wrote key file {}", path.display());
        Ok(())
    }
}

impl KeyArgs {
    /// Writes the key file once `sent` is confirmed. An unsent root is not
    /// in use, so its key file would describe a root that is not on chain.
    pub(crate) fn finish(
        &self,
        sent: Sent,
        kind: Kind,
        done: &str,
        c: &Commitment,
        nonce: Option<&LockNonce>,
    ) -> Result<(), String> {
        if report(sent, kind, done, nonce) {
            return self.write_key_file(c);
        }
        if self.key_file.is_some() {
            println!(
                "no key file written: the root is not registered yet. After the transaction \
                 is sent, rebuild it with `root --key-file` and the same keys"
            );
        }
        Ok(())
    }
}
