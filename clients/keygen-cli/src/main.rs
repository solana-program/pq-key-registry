//! `solana-pq-keygen` command line tool: key management that works offline,
//! like `solana-keygen` next to `solana`. It derives and self-checks the keys
//! of a wallet, prints their root, and can store their secrets. It has no
//! network code: registering the root is `solana-pq-key-registry`.

use {
    clap::{Parser, Subcommand},
    solana_pq_key_registry_cli_common::{keys::KeyArgs, parse_root, read_key_file},
    solana_pq_key_registry_interface::{merkle::Hash32, scheme::SchemeId},
    solana_pq_key_registry_keygen::{backend::RustCryptoBackend, kat, keyfile::encode_base64},
    std::{path::PathBuf, process::ExitCode},
};

#[derive(Parser)]
#[command(
    version,
    about = "Post-quantum key management, offline: derive, self-check and store keys. \
             Registering a root is `solana-pq-key-registry`"
)]
struct Cli {
    /// Also print the progress of the self-check.
    #[arg(long, short, global = true)]
    verbose: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// List supported signature schemes and their IDs.
    Schemes,
    /// Check the signature backend against every known-answer vector.
    Kat,
    /// Self-check every key and print the resulting root. With `--key-file`,
    /// also write the public keys; with `--secret-dir`, the secrets.
    Root(KeyArgs),
    /// Self-check every key and compare against an expected root.
    SelfCheck {
        #[command(flatten)]
        keys: KeyArgs,
        /// Expected root, base64.
        #[arg(long, value_parser = parse_root)]
        root: Hash32,
    },
    /// Check a key file offline: rebuild the root from its keys. Needs no
    /// secret.
    CheckKeyFile {
        /// Path to the key file.
        path: PathBuf,
    },
}

fn run(cli: Cli) -> Result<(), String> {
    let verbose = cli.verbose;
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
            let c = args.checked_commitment(&address, seed.as_ref(), verbose)?;
            println!("{}", encode_base64(&c.root()));
            args.write_outputs(&c, seed.as_ref())
        }
        Command::SelfCheck { keys, root } => {
            let (address, seed) = keys.wallet.identity()?;
            let c = keys.checked_commitment(&address, seed.as_ref(), verbose)?;
            if c.root() != root {
                return Err("rebuilt root does not match expected root".into());
            }
            println!("ok");
            keys.write_outputs(&c, seed.as_ref())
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

    /// Malformed roots are refused by clap, before any work.
    #[test]
    fn roots_are_parsed_by_clap() {
        let a = "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk";
        let root = encode_base64(&[7; 32]);
        let ok = |root: &str| {
            Cli::try_parse_from(["x", "self-check", "--wallet-address", a, "--root", root]).is_ok()
        };
        assert!(ok(&root));
        assert!(!ok("AAAA"));
        assert!(!ok("not base64!"));
    }
}
