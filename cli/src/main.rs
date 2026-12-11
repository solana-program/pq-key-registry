//! `solana-pq-key-registry` command line tool.
//!
//! DEMO ONLY: secrets (`--mnemonic`, `--bip39-passphrase`) are passed as
//! command-line arguments, which leak into shell history and the process
//! list. A production tool must read them from a file, stdin or a prompt, and
//! zeroize every copy.

mod chain;
mod import;
mod keys;
mod lock;
mod session;
mod wallet;

use {
    chain::{Client, NetArgs, SignerArgs},
    clap::{Args, Parser, Subcommand},
    keys::KeyArgs,
    lock::{LockArgs, NewLockArgs},
    session::Session,
    solana_pq_key_registry_interface::{merkle::Hash32, scheme::SchemeId},
    solana_pq_key_registry_keygen::{
        backend::RustCryptoBackend,
        kat,
        keyfile::{decode_hash, encode_base64, KeyFile},
    },
    solana_pubkey::Pubkey,
    solana_signer::Signer,
    std::{fs, path::PathBuf, process::ExitCode},
    wallet::WalletArgs,
};

#[derive(Parser)]
#[command(version, about = "Post-quantum key registry tooling")]
struct Cli {
    #[command(subcommand)]
    command: Command,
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
    #[command(flatten)]
    lock: LockArgs,
}

/// Arguments of `update`: those of `register`, and a new passphrase.
#[derive(Args)]
struct UpdateArgs {
    #[command(flatten)]
    send: SendArgs,
    #[command(flatten)]
    new_lock: NewLockArgs,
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
    Update(UpdateArgs),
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
        #[command(flatten)]
        lock: LockArgs,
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

/// Adds what to do to the error of a transaction that revealed an unlock.
fn unlock_revealed(e: String) -> String {
    format!(
        "{e}\nwarning: the transaction revealed the current unlock. If it did not land, \
         run `update` (the same keys are fine, with a new lock) until a new lock is confirmed"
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
    let c = args
        .keys
        .checked_commitment(&s.wallet.pubkey(), Some(&s.seed))?;
    let root = c.root();
    println!("root:     {}", encode_base64(&root));
    println!("keys:     {}", args.keys.keys);
    let secret = args.lock.secret(&s.wallet.pubkey(), true)?;
    let (nonce, lock) = args.lock.next(Some(&s.seed), secret.as_ref())?;
    let sig = s
        .client
        .create(&s.wallet, s.payer.as_ref(), root, nonce, lock)?;
    println!("registered: {sig}");
    args.keys.write_key_file(&c)
}

fn update(
    UpdateArgs {
        send: args,
        new_lock,
    }: UpdateArgs,
) -> Result<(), String> {
    let s = Session::open(&args.net, &args.keys.wallet, &args.signer)?;
    let current = s
        .client
        .fetch(&s.wallet.pubkey())?
        .ok_or("not registered; use `register`")?;
    let opened = args.lock.open(&s, &current)?;
    let c = args
        .keys
        .checked_commitment(&s.wallet.pubkey(), Some(&s.seed))?;
    let root = c.root();
    println!("old root: {}", encode_base64(&current.root));
    println!("new root: {}", encode_base64(&root));
    println!("keys:     {}", args.keys.keys);
    if root == current.root {
        println!("root unchanged; rotating the update lock");
    }
    let new_secret = new_lock.secret(&s.wallet.pubkey())?;
    let (nonce, next_lock) = args.lock.next(
        Some(&s.seed),
        new_secret.as_ref().or(opened.secret.as_ref()),
    )?;
    let sig = s
        .client
        .update(
            &s.wallet,
            s.payer.as_ref(),
            root,
            *opened.unlock,
            nonce,
            next_lock,
        )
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
            let (address, seed) = args.wallet.identity()?;
            let c = args.checked_commitment(&address, seed.as_ref())?;
            println!("{}", encode_base64(&c.root()));
            args.write_key_file(&c)
        }
        Command::SelfCheck { keys, root } => {
            let expected = parse_root(&root)?;
            let (address, seed) = keys.wallet.identity()?;
            let c = keys.checked_commitment(&address, seed.as_ref())?;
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
            lock,
        } => {
            let s = Session::open(&net, &wallet, &signer)?;
            let address = s.wallet.pubkey();
            let current = s.client.fetch(&address)?.ok_or("not registered")?;
            let opened = lock.open(&s, &current)?;
            let destination = destination.unwrap_or(address);
            let sig = s
                .client
                .close(&s.wallet, s.payer.as_ref(), &destination, *opened.unlock)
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
