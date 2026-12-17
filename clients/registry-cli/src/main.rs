//! `solana-pq-key-registry` command line tool: the on-chain commands. Key
//! generation and the offline checks are in `solana-pq-keys`, which never
//! talks to the network.

mod verbose;

mod chain;
mod lock;
mod session;

use {
    chain::{Client, NetArgs, SignerArgs},
    clap::{Args, Parser, Subcommand},
    solana_address::Address,
    solana_hash::Hash,
    solana_pq_key_registry_cli_common::{
        keys::KeyArgs, parse_root, read_key_file, wallet::WalletArgs,
    },
    solana_pq_key_registry_interface::{commit::Action, lock::LockNonce},
    solana_pq_key_registry_keys::keyfile::{decode_base64, encode_base64},
    std::{path::PathBuf, process::ExitCode},
};

use crate::{
    lock::{LockArgs, NewLockArgs, SeedOrPassphrase},
    session::{commit_and_wait, committed_hint, find_commit, finish, not_written, report, Session},
    verbose::vprintln,
};

#[derive(Parser)]
#[command(
    version,
    about = "Post-quantum key registry: register, update, close and look up a wallet's root. \
Key generation and offline checks are in `solana-pq-keys`"
)]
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
    /// an earlier transaction has used: its unlock may be public.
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
    /// Self-check every key, then register the resulting root for the
    /// wallet.
    ///
    /// There is deliberately no way to pass a root in: the registered root is
    /// always the one this command has just rebuilt and self-checked.
    Register(SendArgs),
    /// Self-check every key, then replace the wallet's registered root with
    /// the resulting one and set a fresh update lock. Takes no root as input,
    /// like `register`. With the same keys, it only rotates the lock.
    ///
    /// Sends two transactions: the first commits to the new root and lock,
    /// the second reveals the secret of the current lock once the first is
    /// final (about 15 seconds). If it is interrupted, run it again with the
    /// same keys: the first commitment made with a lock's secret is the one
    /// that counts, and nothing replaces it.
    Update(UpdateArgs),
    /// Delete the wallet's registry and reclaim its rent deposit. The wallet
    /// then has no registered root.
    ///
    /// Sends two transactions, like `update`: the first commits to the
    /// destination of the deposit.
    Close {
        #[command(flatten)]
        net: NetArgs,
        #[command(flatten)]
        wallet: WalletArgs,
        #[command(flatten)]
        signer: SignerArgs,
        /// Where the rent deposit goes. Default: the wallet.
        #[arg(long)]
        destination: Option<Address>,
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
        wallet: Option<Address>,
        /// Key file to compare against (it is verified first).
        #[arg(long)]
        key_file: Option<PathBuf>,
        /// Root to compare against, base64 (e.g. from `root`).
        #[arg(long, value_parser = parse_root)]
        root: Option<Hash>,
    },
}

fn parse_nonce(s: &str) -> Result<LockNonce, String> {
    decode_base64(s)
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| "lock nonce must be 16 bytes, base64".into())
}

fn register(args: SendArgs) -> Result<(), String> {
    let s = Session::open(&args.net, &args.keys.wallet, &args.signer)?;
    if let Some(reg) = s.client.fetch(&s.wallet)? {
        return Err(format!(
            "already registered (root {}); use `update`",
            encode_base64(reg.root.as_ref())
        ));
    }
    let c = args
        .keys
        .checked_commitment(&s.wallet, s.seed.as_ref(), verbose::is_verbose())?;
    let root = c.root();
    vprintln!("root:     {}", encode_base64(root.as_ref()));
    vprintln!("keys:     {}", args.keys.keys);
    let secret = args.lock.secret(&s.wallet, true)?;
    let (nonce, lock) =
        SeedOrPassphrase::new(s.seed.as_ref(), secret.as_ref())?.next(args.lock_nonce);
    let sent = s.client.create(&s.auth(), root, nonce, lock)?;
    finish(
        &args.keys,
        sent,
        "registered",
        &c,
        Some(&nonce),
        s.seed.as_ref(),
    )
}

/// What a commitment commits to, for a message about it.
fn describe_action(action: &Action) -> String {
    match action {
        Action::Update { new_root, .. } => format!(
            "an update to the root {}: finish it with `update` and the keys of that root",
            encode_base64(new_root.as_ref())
        ),
        Action::Close { destination } => format!(
            "`close` with the deposit going to {}: finish it with `close`",
            Address::new_from_array(*destination)
        ),
    }
}

/// The error of a command that wants another change than the one the
/// current lock is committed to.
fn committed_to(action: &Action) -> String {
    format!(
        "the current lock is already committed to {}. The first commitment made with the \
         unlock is the one that counts, and nothing replaces it",
        describe_action(action)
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
    let found = find_commit(&s, &opened.unlock)?;
    let pending = found.action;
    let c = args
        .keys
        .checked_commitment(&s.wallet, s.seed.as_ref(), verbose::is_verbose())?;
    let root = c.root();
    vprintln!("old root: {}", encode_base64(current.root.as_ref()));
    vprintln!("new root: {}", encode_base64(root.as_ref()));
    vprintln!("keys:     {}", args.keys.keys);
    if root == current.root {
        println!("root unchanged; rotating the update lock");
    }
    let new_secret = new_lock.secret(&s.wallet)?;
    let source = SeedOrPassphrase::new(
        s.seed.as_ref(),
        new_secret.as_ref().or(opened.secret.as_ref()),
    )?;
    let committed = pending.is_some();
    let (next_lock_nonce, next_lock) = match pending {
        None => {
            let next = source.next(args.lock_nonce);
            if next.0 == current.lock_nonce {
                return Err(
                    "--lock-nonce is the current one: its unlock is about to be public".into(),
                );
            }
            next
        }
        // An earlier run committed and did not finish: this one does, if it
        // is the same update and this wallet can open the lock it sets.
        Some(Action::Update {
            new_root,
            next_lock_nonce,
            next_lock,
        }) if new_root == root => {
            if source.next(Some(next_lock_nonce)).1 != next_lock {
                return Err(
                    "the committed update sets a lock that this passphrase or wallet seed \
                     does not open: give the passphrase it was committed with"
                        .into(),
                );
            }
            if args.lock_nonce.is_some_and(|n| n != next_lock_nonce) {
                return Err("--lock-nonce is not the committed one: drop it".into());
            }
            println!("already committed; finishing the update");
            (next_lock_nonce, next_lock)
        }
        Some(other) => return Err(committed_to(&other)),
    };
    let action = Action::Update {
        new_root: root,
        next_lock_nonce,
        next_lock,
    };
    if !commit_and_wait(&s, &opened.unlock, found.index, &action, committed)? {
        not_written(&args.keys);
        return Ok(());
    }
    let sent = s
        .client
        .update(&s.auth(), Hash::new_from_array(*opened.unlock), found.index)
        .map_err(committed_hint)?;
    finish(&args.keys, sent, "updated", &c, None, s.seed.as_ref())
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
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
            let found = find_commit(&s, &opened.unlock)?;
            let pending = found.action;
            let committed = pending.is_some();
            let wanted = destination.map(|d| d.to_bytes());
            let destination = match pending {
                None => wanted.unwrap_or(s.wallet.to_bytes()),
                // An earlier run committed and did not finish: this one does.
                Some(Action::Close { destination }) if wanted.is_none_or(|d| d == destination) => {
                    println!("already committed; finishing the close");
                    destination
                }
                Some(other) => return Err(committed_to(&other)),
            };
            let action = Action::Close { destination };
            let destination = Address::new_from_array(destination);
            if !commit_and_wait(&s, &opened.unlock, found.index, &action, committed)? {
                return Ok(());
            }
            let sent = s
                .client
                .close(
                    &s.auth(),
                    &destination,
                    Hash::new_from_array(*opened.unlock),
                    found.index,
                )
                .map_err(committed_hint)?;
            report(
                sent,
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
            let file = key_file.as_deref().map(read_key_file).transpose()?;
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
                Some(r) => println!("root:     {}", encode_base64(r.as_ref())),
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
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    verbose::set(cli.verbose);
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
