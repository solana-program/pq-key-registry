//! `solana-pq-key-registry` command line tool.
//!
//! DEMO ONLY: secrets (`--mnemonic`, `--bip39-passphrase`) are passed as
//! command-line arguments, which leak into shell history and the process
//! list. A production tool must read them from a file, stdin or a prompt, and
//! zeroize every copy.

mod chain;

use {
    chain::{read_keypair, Client, NetArgs, SignerArgs},
    clap::{Args, Parser, Subcommand},
    solana_derivation_path::DerivationPath,
    solana_keypair::{seed_derivable::keypair_from_seed_and_derivation_path, Keypair},
    solana_pq_key_registry_interface::{
        lock::lock_of, merkle::Hash32, scheme::SchemeId, state::Registry,
    },
    solana_pq_key_registry_keygen::{
        backend::RustCryptoBackend,
        derive::{new_lock_nonce, WalletSeed},
        kat,
        keyfile::{decode_hash, encode_base64, KeyFile},
        keyset::KeySet,
        tree::{self, Commitment},
    },
    solana_pubkey::Pubkey,
    solana_signer::Signer,
    std::{fs, io::Write, path::PathBuf, process::ExitCode, time::Instant},
    zeroize::Zeroizing,
};

#[derive(Parser)]
#[command(version, about = "Post-quantum key registry tooling")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// The wallet: a keypair file, or a BIP39 mnemonic and an account index. Its
/// ed25519 seed is what the PQ keys are derived from (see docs/PROTOCOL.md).
///
/// WARNING (demo only): secrets on the command line leak into shell history
/// and the process list. Do not use real funds' secrets with this tool.
#[derive(Args)]
struct WalletArgs {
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
    fn keypair(&self) -> Result<Keypair, String> {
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
    fn seed(&self) -> Result<WalletSeed, String> {
        Ok(WalletSeed::from_keypair(&self.keypair()?))
    }
}

/// Which keys to derive, and for which wallet.
#[derive(Args)]
struct KeyArgs {
    #[command(flatten)]
    wallet: WalletArgs,
    /// Keys to commit: comma-separated `scheme_id=count`, IDs in hex
    /// (e.g. `0x0101=1,0x0301=4`). Defaults to one ML-DSA-44, one
    /// FN-DSA-R3-512 and one SLH-DSA-SHA2-128s key. Back up a non-default value
    /// with the wallet: it is needed to rebuild the root.
    #[arg(long, default_value_t = KeySet::default())]
    keys: KeySet,
    /// Write the wallet, key set, root and every public key to this JSON
    /// file (no secrets; proofs follow from the keys). Refuses to overwrite
    /// an existing file.
    #[arg(long)]
    key_file: Option<PathBuf>,
}

impl KeyArgs {
    /// The only way this tool produces a root: derive and self-check every
    /// key of the wallet of `seed`. Fails first if the key file to write
    /// exists already, so that is found before anything is sent; the caller
    /// writes it with [`Self::write_key_file`] once the root is in use.
    fn checked_commitment(&self, seed: &WalletSeed) -> Result<Commitment, String> {
        if let Some(path) = self.key_file.as_ref().filter(|p| p.exists()) {
            return Err(format!("{}: key file exists already", path.display()));
        }
        let schemes: Vec<SchemeId> = self.keys.entries().map(|(s, _)| s).collect();
        kat::check(&RustCryptoBackend, &schemes).map_err(|e| e.to_string())?;
        eprintln!("self-checking {} keys ({})...", self.keys.len(), self.keys);
        let start = Instant::now();
        let c = tree::checked_commitment(&RustCryptoBackend, seed, &self.keys)
            .map_err(|e| format!("self-check failed: {e}"))?;
        eprintln!("self-check ok ({:.2?})", start.elapsed());
        Ok(c)
    }

    /// Writes the key file of `c`, if one was requested. Never overwrites.
    fn write_key_file(&self, c: &Commitment) -> Result<(), String> {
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

/// The connection and signers of an on-chain command.
struct Session {
    client: Client,
    wallet: Keypair,
    /// The seed of `wallet`.
    seed: WalletSeed,
    payer: Option<Keypair>,
}

impl Session {
    /// Loads the signers, connects, and prints the wallet and its registry.
    fn open(net: &NetArgs, wallet: &WalletArgs, signer: &SignerArgs) -> Result<Self, String> {
        let wallet = wallet.keypair()?;
        let payer = signer.fee_payer()?;
        let client = Client::new(net)?;
        println!("wallet:   {}", wallet.pubkey());
        println!("registry: {}", client.registry_address(&wallet.pubkey()));
        Ok(Self {
            client,
            seed: WalletSeed::from_keypair(&wallet),
            wallet,
            payer,
        })
    }
}

/// Arguments of `register` and `update`.
#[derive(Args)]
struct SendArgs {
    #[command(flatten)]
    keys: KeyArgs,
    #[command(flatten)]
    net: NetArgs,
    #[command(flatten)]
    signer: SignerArgs,
}

#[derive(Subcommand)]
enum Command {
    /// List supported signature schemes and their IDs.
    Schemes,
    /// Check the signature backend against every known-answer vector.
    Kat,
    /// Self-check every key and print the resulting root.
    Root(KeyArgs),
    /// Self-check every key and compare against an expected root.
    SelfCheck {
        #[command(flatten)]
        keys: KeyArgs,
        /// Expected root, base64.
        #[arg(long)]
        root: String,
    },
    /// Self-check every key, then register the resulting root for the
    /// wallet.
    ///
    /// There is deliberately no way to pass a root in: the registered root is
    /// always the one this command has just rebuilt and self-checked.
    Register(SendArgs),
    /// Self-check every key, then replace the wallet's registered root with
    /// the resulting one and set a fresh update lock. Takes no root as input,
    /// like `register`. With the same keys, it only rotates the lock.
    Update(SendArgs),
    /// Delete the wallet's registry and reclaim its rent deposit. The wallet
    /// then has no registered root.
    Close {
        #[command(flatten)]
        net: NetArgs,
        #[command(flatten)]
        wallet: WalletArgs,
        #[command(flatten)]
        signer: SignerArgs,
        /// Where the rent deposit goes. Default: the wallet.
        #[arg(long)]
        destination: Option<Pubkey>,
    },
    /// Show a wallet's registered root. Needs no secret. With `--key-file`
    /// or `--root`, fails unless the registered root matches.
    Status {
        #[command(flatten)]
        net: NetArgs,
        /// Wallet address. Default: the wallet recorded in `--key-file`.
        #[arg(long, required_unless_present = "key_file")]
        wallet: Option<Pubkey>,
        /// Key file to compare against (it is verified first).
        #[arg(long)]
        key_file: Option<PathBuf>,
        /// Root to compare against, base64 (e.g. from `root`).
        #[arg(long)]
        root: Option<String>,
    },
    /// Check a key file offline: rebuild the root from its keys. Needs no
    /// secret.
    CheckKeyFile {
        /// Path to the key file.
        path: PathBuf,
    },
}

fn parse_root(s: &str) -> Result<Hash32, String> {
    decode_hash(s).ok_or_else(|| "root must be 32 bytes, base64".into())
}

fn read_key_file(path: &PathBuf) -> Result<KeyFile, String> {
    let json = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    KeyFile::from_json(&json).map_err(|e| e.to_string())
}

/// The unlock of `reg`'s current lock, checked before anything is sent.
fn current_unlock(seed: &WalletSeed, reg: &Registry) -> Result<Zeroizing<Hash32>, String> {
    let unlock = seed.unlock(&reg.lock_nonce);
    if lock_of(&unlock) != reg.lock {
        return Err("the registered update lock does not open with this wallet's seed".into());
    }
    Ok(unlock)
}

/// Adds what to do to the error of a transaction that revealed an unlock.
fn unlock_revealed(e: String) -> String {
    format!(
        "{e}\nwarning: the transaction revealed the current unlock. If it did not land, \
         run `update` (the same keys are fine) until a new lock is confirmed"
    )
}

fn register(args: SendArgs) -> Result<(), String> {
    let s = Session::open(&args.net, &args.keys.wallet, &args.signer)?;
    if let Some(reg) = s.client.fetch(&s.wallet.pubkey())? {
        return Err(format!(
            "already registered (root {}); use `update`",
            encode_base64(&reg.root)
        ));
    }
    let c = args.keys.checked_commitment(&s.seed)?;
    let root = c.root();
    println!("root:     {}", encode_base64(&root));
    println!("keys:     {}", args.keys.keys);
    let nonce = new_lock_nonce();
    let lock = s.seed.lock(&nonce);
    let sig = s
        .client
        .create(&s.wallet, s.payer.as_ref(), root, nonce, lock)?;
    println!("registered: {sig}");
    args.keys.write_key_file(&c)
}

fn update(args: SendArgs) -> Result<(), String> {
    let s = Session::open(&args.net, &args.keys.wallet, &args.signer)?;
    let current = s
        .client
        .fetch(&s.wallet.pubkey())?
        .ok_or("not registered; use `register`")?;
    let unlock = current_unlock(&s.seed, &current)?;
    let c = args.keys.checked_commitment(&s.seed)?;
    let root = c.root();
    println!("old root: {}", encode_base64(&current.root));
    println!("new root: {}", encode_base64(&root));
    println!("keys:     {}", args.keys.keys);
    if root == current.root {
        println!("root unchanged; rotating the update lock");
    }
    let nonce = new_lock_nonce();
    let next_lock = s.seed.lock(&nonce);
    let sig = s
        .client
        .update(&s.wallet, s.payer.as_ref(), root, *unlock, nonce, next_lock)
        .map_err(unlock_revealed)?;
    println!("updated: {sig}");
    args.keys.write_key_file(&c)
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Command::Schemes => {
            for s in SchemeId::ALL {
                println!(
                    "{s}  {:<18} pk={:>5}B  sig<={:>5}B",
                    s.name(),
                    s.public_key_len(),
                    s.max_signature_len()
                );
            }
            Ok(())
        }
        Command::Kat => {
            kat::check_all(&RustCryptoBackend).map_err(|e| e.to_string())?;
            println!("ok: every scheme matches its known answers");
            Ok(())
        }
        Command::Root(args) => {
            let c = args.checked_commitment(&args.wallet.seed()?)?;
            println!("{}", encode_base64(&c.root()));
            args.write_key_file(&c)
        }
        Command::SelfCheck { keys, root } => {
            let expected = parse_root(&root)?;
            let c = keys.checked_commitment(&keys.wallet.seed()?)?;
            if c.root() != expected {
                return Err("rebuilt root does not match expected root".into());
            }
            println!("ok");
            keys.write_key_file(&c)
        }
        Command::Register(args) => register(args),
        Command::Update(args) => update(args),
        Command::Close {
            net,
            wallet,
            signer,
            destination,
        } => {
            let s = Session::open(&net, &wallet, &signer)?;
            let address = s.wallet.pubkey();
            let current = s.client.fetch(&address)?.ok_or("not registered")?;
            let unlock = current_unlock(&s.seed, &current)?;
            let destination = destination.unwrap_or(address);
            let sig = s
                .client
                .close(&s.wallet, s.payer.as_ref(), &destination, *unlock)
                .map_err(unlock_revealed)?;
            println!("closed, deposit sent to {destination}: {sig}");
            Ok(())
        }
        Command::Status {
            net,
            wallet,
            key_file,
            root,
        } => {
            let file = key_file.as_ref().map(read_key_file).transpose()?;
            let file_wallet = file
                .as_ref()
                .map(|f| f.wallet().map_err(|e| e.to_string()))
                .transpose()?;
            let wallet = match (wallet, file_wallet) {
                (Some(w), Some(fw)) if w != fw => {
                    return Err(format!(
                        "--wallet {w} differs from the key file's wallet {fw}"
                    ))
                }
                (Some(w), _) | (None, Some(w)) => w,
                (None, None) => unreachable!("clap requires --wallet or --key-file"),
            };
            let client = Client::new(&net)?;
            println!("wallet:   {wallet}");
            println!("registry: {}", client.registry_address(&wallet));
            let registered = client.fetch(&wallet)?.map(|r| r.root);
            match registered {
                Some(r) => println!("root:     {}", encode_base64(&r)),
                None => println!("root:     (not registered)"),
            }
            let mut expected = Vec::new();
            if let (Some(path), Some(f)) = (&key_file, &file) {
                expected.push((
                    format!("key file {}", path.display()),
                    f.root().map_err(|e| e.to_string())?,
                ));
            }
            if let Some(r) = &root {
                expected.push(("--root".to_string(), parse_root(r)?));
            }
            for (what, want) in expected {
                if registered != Some(want) {
                    return Err(format!("registered root does not match {what}"));
                }
                println!("matches {what}");
            }
            Ok(())
        }
        Command::CheckKeyFile { path } => {
            let f = read_key_file(&path)?;
            println!("ok: {} keys ({}), root {}", f.keys.len(), f.key_set, f.root);
            println!("wallet: {}", f.wallet);
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
