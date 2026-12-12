//! `solana-pq-key-registry` command line tool.
//!
//! Secrets (`--mnemonic`, `--bip39-passphrase`, `--lock-passphrase`) are never
//! command-line arguments, which leak into shell history and the process
//! list: each is asked for on the terminal or read from a private file.

use std::sync::atomic::{AtomicBool, Ordering};

/// Set by `--verbose`: progress and context lines are printed only then.
static VERBOSE: AtomicBool = AtomicBool::new(false);

fn is_verbose() -> bool {
    VERBOSE.load(Ordering::Relaxed)
}

/// `println!` that prints only with `--verbose`.
macro_rules! vprintln {
    ($($arg:tt)*) => {
        if crate::is_verbose() {
            println!($($arg)*);
        }
    };
}

/// `eprintln!` that prints only with `--verbose`.
macro_rules! veprintln {
    ($($arg:tt)*) => {
        if crate::is_verbose() {
            eprintln!($($arg)*);
        }
    };
}

mod chain;
mod import;
mod keys;
mod lock;
mod session;
mod wallet;

use {
    chain::{Client, NetArgs, SignerArgs},
    clap::{Args, Parser, Subcommand},
    solana_pq_key_registry_interface::{lock::LockNonce, merkle::Hash32, scheme::SchemeId},
    solana_pq_key_registry_keygen::{
        backend::RustCryptoBackend,
        kat,
        keyfile::{decode_base64, decode_hash, encode_base64, KeyFile},
    },
    solana_pubkey::Pubkey,
    std::{fs, path::PathBuf, process::ExitCode},
};

use crate::{
    keys::KeyArgs,
    lock::{LockArgs, NewLockArgs, SeedOrPassphrase},
    session::{report, Kind, Session},
    wallet::WalletArgs,
};

#[derive(Parser)]
#[command(version, about = "Post-quantum key registry tooling")]
struct Cli {
    /// Also print the wallet and registry addresses, the roots and the
    /// progress of the self-check.
    #[arg(long, short, global = true)]
    verbose: bool,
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
    /// The nonce of the new update lock, base64, as `--sign-only` printed it,
    /// to rebuild the same transaction. Needs `--blockhash`, which limits it
    /// to a short window. Default: a fresh random one. Never use a nonce that
    /// an earlier transaction has used: its unlock is public.
    #[arg(long, value_parser = parse_nonce, requires = "blockhash")]
    lock_nonce: Option<LockNonce>,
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
        #[arg(long, value_parser = parse_root)]
        root: Hash32,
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
        #[arg(long, value_parser = parse_root)]
        root: Option<Hash32>,
    },
    /// Check a key file offline: rebuild the root from its keys. Needs no
    /// secret.
    CheckKeyFile {
        /// Path to the key file.
        path: PathBuf,
    },
}

fn parse_nonce(s: &str) -> Result<LockNonce, String> {
    decode_base64(s)
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| "lock nonce must be 16 bytes, base64".into())
}

fn parse_root(s: &str) -> Result<Hash32, String> {
    decode_hash(s).ok_or_else(|| "root must be 32 bytes, base64".into())
}

fn read_key_file(path: &PathBuf) -> Result<KeyFile, String> {
    let json = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    KeyFile::from_json(&json).map_err(|e| e.to_string())
}

fn register(args: SendArgs) -> Result<(), String> {
    let s = Session::open(&args.net, &args.keys.wallet, &args.signer)?;
    if let Some(reg) = s.client.fetch(&s.wallet)? {
        return Err(format!(
            "already registered (root {}); use `update`",
            encode_base64(&reg.root)
        ));
    }
    let c = args.keys.checked_commitment(&s.wallet, s.seed.as_ref())?;
    let root = c.root();
    vprintln!("root:     {}", encode_base64(&root));
    vprintln!("keys:     {}", args.keys.keys);
    let secret = args.lock.secret(&s.wallet, true)?;
    let (nonce, lock) =
        SeedOrPassphrase::new(s.seed.as_ref(), secret.as_ref())?.next(args.lock_nonce);
    let sent = s.client.create(&s.auth(), root, nonce, lock)?;
    args.keys.finish(
        sent,
        Kind::Register,
        "registered",
        &c,
        Some(&nonce),
        s.seed.as_ref(),
    )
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
        .fetch(&s.wallet)?
        .ok_or("not registered; use `register`")?;
    let opened = args.lock.open(&s, &current)?;
    let c = args.keys.checked_commitment(&s.wallet, s.seed.as_ref())?;
    let root = c.root();
    vprintln!("old root: {}", encode_base64(&current.root));
    vprintln!("new root: {}", encode_base64(&root));
    vprintln!("keys:     {}", args.keys.keys);
    if root == current.root {
        println!("root unchanged; rotating the update lock");
    }
    let new_secret = new_lock.secret(&s.wallet)?;
    let (nonce, next_lock) = SeedOrPassphrase::new(
        s.seed.as_ref(),
        new_secret.as_ref().or(opened.secret.as_ref()),
    )?
    .next(args.lock_nonce);
    if nonce == current.lock_nonce {
        return Err("--lock-nonce is the current one: its unlock is already public".into());
    }
    let sent = s
        .client
        .update(&s.auth(), root, *opened.unlock, nonce, next_lock)?;
    args.keys.finish(
        sent,
        Kind::Update,
        "updated",
        &c,
        Some(&nonce),
        s.seed.as_ref(),
    )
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
            args.write_outputs(&c, seed.as_ref())
        }
        Command::SelfCheck { keys, root } => {
            let (address, seed) = keys.wallet.identity()?;
            let c = keys.checked_commitment(&address, seed.as_ref())?;
            if c.root() != root {
                return Err("rebuilt root does not match expected root".into());
            }
            println!("ok");
            keys.write_outputs(&c, seed.as_ref())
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
            let current = s.client.fetch(&s.wallet)?.ok_or("not registered")?;
            let opened = lock.open(&s, &current)?;
            let destination = destination.unwrap_or(s.wallet);
            let sent = s.client.close(&s.auth(), &destination, *opened.unlock)?;
            report(
                sent,
                Kind::Close,
                &format!("closed, deposit sent to {destination}"),
                None,
            );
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
                expected.push(("--root".to_string(), *r));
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
    let cli = Cli::parse();
    VERBOSE.store(cli.verbose, Ordering::Relaxed);
    match run(cli) {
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

    /// Malformed roots and signatures are refused by clap, before any work.
    #[test]
    fn roots_and_signatures_are_parsed_by_clap() {
        let a = "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk";
        let root = encode_base64(&[7; 32]);
        let ok = |args: &[&str]| Cli::try_parse_from(args.iter()).is_ok();
        assert!(ok(&["x", "status", "--wallet", a, "--root", &root]));
        assert!(!ok(&["x", "status", "--wallet", a, "--root", "AAAA"]));
        assert!(!ok(&[
            "x",
            "status",
            "--wallet",
            a,
            "--root",
            "not base64!"
        ]));
        assert!(ok(&[
            "x",
            "self-check",
            "--wallet-address",
            a,
            "--root",
            &root
        ]));
        assert!(!ok(&[
            "x",
            "self-check",
            "--wallet-address",
            a,
            "--root",
            "AAAA"
        ]));
    }

    /// A lock nonce is 16 bytes, only for `register` and `update`, and only
    /// together with the blockhash that bounds its use.
    #[test]
    fn lock_nonce_needs_a_blockhash_and_fits_register_and_update() {
        let a = "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk";
        let nonce = encode_base64(&[7; 16]);
        let ok = |cmd: &str, extra: &[&str]| {
            Cli::try_parse_from(
                ["x", cmd, "--wallet-address", a, "--lock-passphrase", "f"]
                    .iter()
                    .chain(extra),
            )
            .is_ok()
        };
        let hash = a;
        for cmd in ["register", "update"] {
            assert!(
                ok(cmd, &["--lock-nonce", &nonce, "--blockhash", hash]),
                "{cmd}"
            );
            assert!(!ok(cmd, &["--lock-nonce", &nonce]), "{cmd}");
            let short = encode_base64(&[7; 15]);
            assert!(
                !ok(cmd, &["--lock-nonce", &short, "--blockhash", hash]),
                "{cmd}"
            );
        }
        assert!(!ok("close", &["--lock-nonce", &nonce, "--blockhash", hash]));
        // `--sign-only` and `--signer` exclude each other.
        let sig = solana_signature::Signature::default().to_string();
        let signer = format!("{a}={sig}");
        assert!(ok("close", &["--sign-only"]));
        assert!(ok("close", &["--signer", &signer]));
        assert!(!ok("close", &["--sign-only", "--signer", &signer]));
    }
}
