//! `solana-pq-key-registry` command line tool.
//!
//! DEMO ONLY: secrets (`--mnemonic`, `--bip39-passphrase`, `--master-secret`)
//! are passed as command-line arguments, which leak into shell history and the
//! process list. A production tool must read them from a file, stdin or a
//! prompt, and zeroize every copy.

mod chain;

use {
    chain::{Client, NetArgs, SignerArgs},
    clap::{Args, Parser, Subcommand},
    pq_key_registry_interface::{merkle::Hash32, scheme::SchemeId},
    pq_key_registry_keygen::{
        backend::RustCryptoBackend, derive::MasterSecret, kat, keyfile::KeyFile, keyset::KeySet,
        tree,
    },
    solana_keypair::Keypair,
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

/// The wallet's BIP39 mnemonic and which of its accounts to use.
///
/// WARNING (demo only): secrets on the command line leak into shell history
/// and the process list. Do not use real funds' secrets with this tool.
#[derive(Args)]
struct MnemonicArgs {
    /// The wallet's BIP39 mnemonic (English). Both the wallet keypair and the
    /// PQ master secret are derived from its BIP39 seed (see docs/PROTOCOL.md). DEMO
    /// ONLY: leaks via argv.
    #[arg(long)]
    mnemonic: Option<String>,
    /// BIP39 passphrase ("25th word"), if the wallet uses one. DEMO ONLY:
    /// leaks via argv.
    #[arg(long, requires = "mnemonic")]
    bip39_passphrase: Option<String>,
    /// Account index: the wallet at Solana path `m/44'/501'/<index>'/0'`, and
    /// the PQ key tree registered for it.
    #[arg(long, default_value_t = 0)]
    account_index: u32,
}

impl MnemonicArgs {
    /// The 64-byte BIP39 seed of `--mnemonic`, if given.
    fn bip39_seed(&self) -> Result<Option<Zeroizing<[u8; 64]>>, String> {
        let Some(words) = &self.mnemonic else {
            return Ok(None);
        };
        let m = bip39::Mnemonic::parse_in(bip39::Language::English, words)
            .map_err(|e| format!("invalid mnemonic: {e}"))?;
        let passphrase = self.bip39_passphrase.as_deref().unwrap_or("");
        Ok(Some(Zeroizing::new(m.to_seed(passphrase))))
    }
}

/// Which keys to derive: exactly one of `--mnemonic` or `--master-secret`.
#[derive(Args)]
struct KeyArgs {
    #[command(flatten)]
    mnemonic: MnemonicArgs,
    /// A raw master secret, hex, from `new-secret`, for wallets without a
    /// mnemonic. DEMO ONLY: leaks via argv.
    #[arg(
        long,
        required_unless_present = "mnemonic",
        // `--bip39-passphrase` requires `--mnemonic`, but clap drops that
        // requirement once `--mnemonic` conflicts with a present argument.
        conflicts_with_all = ["mnemonic", "bip39_passphrase"]
    )]
    master_secret: Option<String>,
    /// Keys to commit: comma-separated `scheme_id=count`, IDs in hex
    /// (e.g. `0x0101=1,0x0301=4`). Defaults to one ML-DSA-44, one
    /// FN-DSA-R3-512 and one SLH-DSA-SHA2-128s key. Back up a non-default value
    /// with the master secret: it is needed to rebuild the root.
    #[arg(long, default_value_t = KeySet::default())]
    keys: KeySet,
    /// Write every public key and its Merkle path to this JSON file (no
    /// secrets). Refuses to overwrite an existing file.
    #[arg(long)]
    key_file: Option<PathBuf>,
}

impl KeyArgs {
    /// The master secret: from the BIP39 seed of `--mnemonic`, else
    /// `--master-secret`.
    fn master_secret(&self, bip39_seed: Option<&[u8; 64]>) -> Result<MasterSecret, String> {
        if let Some(seed) = bip39_seed {
            return Ok(MasterSecret::from_bip39_seed(seed));
        }
        let hex_str = self
            .master_secret
            .as_deref()
            .expect("clap requires --mnemonic or --master-secret");
        let bytes = hex::decode(hex_str).map_err(|e| format!("master secret: {e}"))?;
        MasterSecret::from_bytes(&bytes).ok_or_else(|| "master secret must be >= 32 bytes".into())
    }

    /// The only way this tool produces a root: derive and self-check every
    /// key. Also writes the key file if one was requested, recording
    /// `wallet` in it if given.
    fn checked_root(
        &self,
        bip39_seed: Option<&[u8; 64]>,
        wallet: Option<&Pubkey>,
    ) -> Result<Hash32, String> {
        let master = self.master_secret(bip39_seed)?;
        let schemes: Vec<SchemeId> = self.keys.entries().iter().map(|(s, _)| *s).collect();
        kat::check(&RustCryptoBackend, &schemes).map_err(|e| e.to_string())?;
        eprintln!("self-checking {} keys ({})...", self.keys.len(), self.keys);
        let start = Instant::now();
        let c = tree::checked_commitment(
            &RustCryptoBackend,
            &master,
            self.mnemonic.account_index,
            &self.keys,
        )
        .map_err(|e| format!("self-check failed: {e}"))?;
        eprintln!("self-check ok ({:.2?})", start.elapsed());
        if let Some(path) = &self.key_file {
            let mut f =
                fs::File::create_new(path).map_err(|e| format!("{}: {e}", path.display()))?;
            let file = KeyFile::from_commitment(&c, wallet.map(|w| w.to_string()));
            f.write_all(file.to_json().as_bytes())
                .map_err(|e| format!("{}: {e}", path.display()))?;
            eprintln!("wrote key file {}", path.display());
        }
        Ok(c.root())
    }
}

/// The connection and signers of an on-chain command.
struct Session {
    client: Client,
    wallet: Keypair,
    payer: Option<Keypair>,
}

impl Session {
    /// Loads the signers, connects, and prints the wallet and its registry.
    fn open(
        net: &NetArgs,
        signer: &SignerArgs,
        bip39_seed: Option<&[u8; 64]>,
        account_index: u32,
    ) -> Result<Self, String> {
        let wallet = signer.wallet(bip39_seed, account_index)?;
        let payer = signer.fee_payer()?;
        let client = Client::new(net)?;
        println!("wallet:   {}", wallet.pubkey());
        println!("registry: {}", client.registry_address(&wallet.pubkey()));
        Ok(Self {
            client,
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
    /// Generate a random master secret and print it as hex (for wallets
    /// without a BIP39 mnemonic; back it up separately).
    NewSecret,
    /// Check the signature backend against every known-answer vector.
    Kat,
    /// Self-check every key and print the resulting root.
    Root(KeyArgs),
    /// Self-check every key and compare against an expected root.
    SelfCheck {
        #[command(flatten)]
        keys: KeyArgs,
        /// Expected root, hex.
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
    /// the resulting one. Takes no root as input, like `register`.
    Update(SendArgs),
    /// Delete the wallet's registry and reclaim its rent deposit. The wallet
    /// then has no registered root.
    Close {
        #[command(flatten)]
        net: NetArgs,
        #[command(flatten)]
        signer: SignerArgs,
        /// Derives the wallet when `--keypair` is not given.
        #[command(flatten)]
        mnemonic: MnemonicArgs,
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
        /// Root to compare against, hex (e.g. from `root`).
        #[arg(long)]
        root: Option<String>,
    },
    /// Check a key file offline: every leaf and Merkle proof against its
    /// root. Needs no secret.
    CheckKeyFile {
        /// Path to the key file.
        path: PathBuf,
    },
}

fn parse_root(hex_str: &str) -> Result<Hash32, String> {
    hex::decode(hex_str)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| "root must be 32 bytes hex".into())
}

fn read_key_file(path: &PathBuf) -> Result<KeyFile, String> {
    let json = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    KeyFile::from_json(&json).map_err(|e| e.to_string())
}

fn register(args: SendArgs) -> Result<(), String> {
    let seed = args.keys.mnemonic.bip39_seed()?;
    let seed = seed.as_deref();
    let s = Session::open(
        &args.net,
        &args.signer,
        seed,
        args.keys.mnemonic.account_index,
    )?;
    if let Some(reg) = s.client.fetch(&s.wallet.pubkey())? {
        return Err(format!(
            "already registered (root {}); use `update`",
            hex::encode(reg.root)
        ));
    }
    let root = args.keys.checked_root(seed, Some(&s.wallet.pubkey()))?;
    println!("root:     {}", hex::encode(root));
    println!("keys:     {}", args.keys.keys);
    let sig = s.client.create(&s.wallet, s.payer.as_ref(), root)?;
    println!("registered: {sig}");
    Ok(())
}

fn update(args: SendArgs) -> Result<(), String> {
    let seed = args.keys.mnemonic.bip39_seed()?;
    let seed = seed.as_deref();
    let s = Session::open(
        &args.net,
        &args.signer,
        seed,
        args.keys.mnemonic.account_index,
    )?;
    let current = s
        .client
        .fetch(&s.wallet.pubkey())?
        .ok_or("not registered; use `register`")?;
    let root = args.keys.checked_root(seed, Some(&s.wallet.pubkey()))?;
    println!("old root: {}", hex::encode(current.root));
    println!("new root: {}", hex::encode(root));
    println!("keys:     {}", args.keys.keys);
    if root == current.root {
        println!("already registered; nothing to send");
        return Ok(());
    }
    let sig = s.client.update(&s.wallet, s.payer.as_ref(), root)?;
    println!("updated: {sig}");
    Ok(())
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
        Command::NewSecret => {
            println!("{}", hex::encode(MasterSecret::generate().as_bytes()));
            Ok(())
        }
        Command::Kat => {
            kat::check_all(&RustCryptoBackend).map_err(|e| e.to_string())?;
            println!("ok: every scheme matches its known answers");
            Ok(())
        }
        Command::Root(args) => {
            let seed = args.mnemonic.bip39_seed()?;
            println!("{}", hex::encode(args.checked_root(seed.as_deref(), None)?));
            Ok(())
        }
        Command::SelfCheck { keys, root } => {
            let expected = parse_root(&root)?;
            let seed = keys.mnemonic.bip39_seed()?;
            if keys.checked_root(seed.as_deref(), None)? != expected {
                return Err("rebuilt root does not match expected root".into());
            }
            println!("ok");
            Ok(())
        }
        Command::Register(args) => register(args),
        Command::Update(args) => update(args),
        Command::Close {
            net,
            signer,
            mnemonic,
            destination,
        } => {
            let seed = mnemonic.bip39_seed()?;
            let s = Session::open(&net, &signer, seed.as_deref(), mnemonic.account_index)?;
            let address = s.wallet.pubkey();
            s.client.fetch(&address)?.ok_or("not registered")?;
            let destination = destination.unwrap_or(address);
            let sig = s.client.close(&s.wallet, s.payer.as_ref(), &destination)?;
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
                .and_then(|f| f.wallet.as_deref())
                .map(|w| {
                    w.parse::<Pubkey>()
                        .map_err(|e| format!("key file wallet {w:?}: {e}"))
                })
                .transpose()?;
            let wallet = match (wallet, file_wallet) {
                (Some(w), Some(fw)) if w != fw => {
                    return Err(format!(
                        "--wallet {w} differs from the key file's wallet {fw}"
                    ))
                }
                (Some(w), _) | (None, Some(w)) => w,
                (None, None) => return Err("the key file names no wallet; pass --wallet".into()),
            };
            let client = Client::new(&net)?;
            println!("wallet:   {wallet}");
            println!("registry: {}", client.registry_address(&wallet));
            let registered = client.fetch(&wallet)?.map(|r| r.root);
            match registered {
                Some(r) => println!("root:     {}", hex::encode(r)),
                None => println!("root:     (not registered)"),
            }
            let mut expected = Vec::new();
            if let (Some(path), Some(f)) = (&key_file, &file) {
                expected.push((
                    format!("key file {}", path.display()),
                    f.root().map_err(|e| e.to_string())?,
                ));
            }
            if let Some(hex_str) = &root {
                expected.push(("--root".to_string(), parse_root(hex_str)?));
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
            match &f.wallet {
                Some(w) => println!("wallet: {w}"),
                None => println!("wallet: (not recorded)"),
            }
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
