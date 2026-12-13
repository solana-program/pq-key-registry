//! DEMO ONLY: stands in for the holder of an imported key (an HSM), to try
//! `--import-key` without one. Makes a key pair and writes `PREFIX.pk`,
//! `PREFIX.sig` (its signature of the self-check message, for `--import-key`)
//! and `PREFIX.sk`. The secret key is written in the clear: a real holder
//! keeps it in an HSM. An example, so it is never part of the released tool.
//!
//! Usage: cargo run --release -p solana-pq-key-registry-cli --example holder_key -- SCHEME PREFIX
//! (SCHEME is a scheme ID in hex, e.g. 0x0201; refuses to overwrite).

use {
    solana_pq_key_registry_interface::scheme::SchemeId,
    solana_pq_key_registry_keygen::{
        backend::{os_random, RustCryptoBackend, SignatureBackend},
        keyfile::encode_base64,
        tree::SELF_CHECK_MESSAGE,
    },
    std::{fs, io::Write, path::PathBuf, process::ExitCode},
    zeroize::Zeroizing,
};

/// Writes `bytes` as base64 to a new file, owner-only.
fn write_new(path: PathBuf, bytes: &[u8]) -> Result<(), String> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
        .open(&path)
        .and_then(|mut f| f.write_all(encode_base64(bytes).as_bytes()))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    println!("wrote {}", path.display());
    Ok(())
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let (Some(scheme), Some(prefix), None) = (args.next(), args.next(), args.next()) else {
        return Err("usage: holder_key SCHEME PREFIX".into());
    };
    let scheme: SchemeId = scheme
        .parse()
        .map_err(|e| format!("scheme {scheme:?}: {e}"))?;
    let with = |ext: &str| PathBuf::from(format!("{prefix}{ext}"));
    let [pk, sig, sk] = [with(".pk"), with(".sig"), with(".sk")];
    if let Some(p) = [&pk, &sig, &sk].into_iter().find(|p| p.exists()) {
        return Err(format!("{}: exists already", p.display()));
    }
    let backend = RustCryptoBackend;
    let mut seed = Zeroizing::new(vec![0u8; scheme.keygen_seed_len()]);
    os_random(&mut seed);
    let kp = backend
        .keypair_from_seed(scheme, &seed)
        .map_err(|e| e.to_string())?;
    let signature = backend
        .sign(scheme, &kp.secret_key, SELF_CHECK_MESSAGE)
        .map_err(|e| e.to_string())?;
    write_new(pk, &kp.public_key)?;
    write_new(sig, &signature)?;
    write_new(sk, &kp.secret_key)
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
