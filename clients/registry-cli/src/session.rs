//! The connection and signers of an on-chain command.

use {
    crate::{
        chain::{Auth, Client, CommitSlot, NetArgs, OfflineArgs, SendError, Sent, SignerArgs},
        verbose::vprintln,
    },
    solana_address::Address,
    solana_keypair::Keypair,
    solana_pq_key_registry_cli_common::{keys::KeyArgs, wallet::WalletArgs},
    solana_pq_key_registry_interface::{
        commit::{Action, MAX_COMMITS},
        error::RegistryError,
        lock::LockNonce,
    },
    solana_pq_key_registry_keys::{derive::WalletSeed, keyfile::encode_base64, tree::Commitment},
};

/// The connection and signers of an on-chain command.
pub(crate) struct Session {
    pub(crate) client: Client,
    pub(crate) wallet: Address,
    /// The wallet's keypair; `None` if it is signed for elsewhere.
    pub(crate) keypair: Option<Keypair>,
    /// The wallet's seed; `None` if this tool cannot read it.
    pub(crate) seed: Option<WalletSeed>,
    pub(crate) payer: Option<Keypair>,
    offline: OfflineArgs,
}

impl Session {
    /// Loads the signers and connects. With `--verbose` it prints the wallet and
    /// its registry.
    pub(crate) fn open(
        net: &NetArgs,
        wallet: &WalletArgs,
        signer: &SignerArgs,
    ) -> Result<Self, String> {
        let (address, keypair) = wallet.load()?;
        let seed = keypair.as_ref().map(WalletSeed::from_keypair);
        let payer = signer.fee_payer()?;
        let client = Client::new(net)?;
        vprintln!("wallet:   {address}");
        vprintln!("registry: {}", client.registry_address(&address));
        Ok(Self {
            client,
            wallet: address,
            keypair,
            seed,
            payer,
            offline: signer.offline.clone(),
        })
    }

    pub(crate) fn auth(&self) -> Auth<'_> {
        Auth {
            wallet: self.wallet,
            keypair: self.keypair.as_ref(),
            payer: self.payer.as_ref(),
            offline: &self.offline,
        }
    }
}

/// Prints the result of a transaction and tells whether it was sent. One
/// that was only signed is for a second run with `--signer`; `nonce` is the
/// new lock's, which that run needs to rebuild the same transaction.
pub(crate) fn report(sent: Sent, done: &str, nonce: Option<&LockNonce>) -> bool {
    match sent {
        Sent::Confirmed(sig) => {
            println!("{done}: {sig}");
            true
        }
        Sent::SignOnly {
            blockhash,
            message,
            signed,
            missing,
        } => {
            println!("not sent (--sign-only)");
            println!("blockhash: {blockhash}");
            println!("message to sign (base64): {message}");
            let rerun_flags = nonce.map_or_else(String::new, |n| {
                let n = encode_base64(n);
                println!("lock-nonce: {n}");
                format!(" --lock-nonce {n}")
            });
            for (key, sig) in &signed {
                println!("signed here: {key}={sig}");
            }
            for key in &missing {
                println!("missing: {key}");
            }
            println!(
                "Sign the message with each missing signer. Then, within 30 seconds, run the \
                 same command again without --sign-only, with `--blockhash {blockhash}{rerun_flags}` and \
                 one `--signer ADDRESS=SIGNATURE` (base58) per missing signer."
            );
            false
        }
    }
}

/// Where the commitment of the lock that `unlock` opens is, or goes. Warns
/// if someone took the indexes below it.
pub(crate) fn find_commit(s: &Session, unlock: &[u8; 32]) -> Result<CommitSlot, String> {
    let found = s.client.fetch_commit(&s.wallet, unlock)?;
    if found.index > 0 {
        eprintln!(
            "warning: {} of the {MAX_COMMITS} commitment accounts of the current lock were \
             not made with its unlock: someone who can sign as this wallet saw your \
             commitments before they landed and took them. Using the next one. Send through \
             a node you trust (`--url`): the node sees the commitment first.",
            found.index
        );
    }
    Ok(found)
}

/// What `update` and `close` do before they reveal the unlock: commit the
/// lock that `unlock` opens to `action` at `index`, unless it is `committed`
/// there already, and wait until the commitment is final. Tells whether the
/// reveal can follow in this run. It cannot if the commitment was only signed, or was
/// sent with a signature made elsewhere: the reveal is another transaction
/// to sign, in another run.
pub(crate) fn commit_and_wait(
    s: &Session,
    unlock: &[u8; 32],
    index: u8,
    action: &Action,
    committed: bool,
) -> Result<bool, String> {
    if !committed {
        let nonce = match action {
            Action::Update {
                next_lock_nonce, ..
            } => Some(next_lock_nonce),
            Action::Close { .. } => None,
        };
        let sent = s
            .client
            .commit(&s.auth(), unlock, index, action)
            .map_err(taken_hint)?;
        if !report(sent, "committed", nonce) {
            println!(
                "This transaction only commits to the change. After it is sent, repeat both \
                 steps to make the change, without --lock-nonce."
            );
            return Ok(false);
        }
        if s.offline.signed_elsewhere() {
            println!(
                "The change is committed, not made yet. To make it, run the same command \
                 again with --sign-only and without --blockhash, --lock-nonce and --signer, \
                 and sign the second transaction the same way."
            );
            return Ok(false);
        }
    }
    println!("waiting for the commitment to be final (about 15 seconds)...");
    s.client.wait_for_commit(&s.wallet, unlock, index)?;
    Ok(true)
}

/// What to do after a `Commit` found its account taken: someone who can
/// sign as the wallet saw it and got there first.
fn taken_hint(e: SendError) -> String {
    if e.refused == Some(RegistryError::CommitAlreadyExists) {
        format!(
            "{}\nThe account of this commitment was taken first. Run the same command \
             again: it finds what is there and goes on from it.",
            e.message
        )
    } else {
        e.message
    }
}

/// What to do after the reveal of a committed change failed.
pub(crate) fn committed_hint(e: SendError) -> String {
    format!(
        "{}\nThe change is committed: run the same command again to make it.",
        e.message
    )
}

/// Writes the key file and the secret files of `c` once `sent` is confirmed,
/// and reports the transaction. An unsent root is not in use, so its files
/// would describe a root that is not on chain.
pub(crate) fn finish(
    keys: &KeyArgs,
    sent: Sent,
    done: &str,
    c: &Commitment,
    nonce: Option<&LockNonce>,
    seed: Option<&WalletSeed>,
) -> Result<(), String> {
    if report(sent, done, nonce) {
        return keys.write_outputs(c, seed);
    }
    not_written(keys);
    Ok(())
}

/// Says which of the files asked for were not written, because the root is
/// not registered yet.
pub(crate) fn not_written(keys: &KeyArgs) {
    if keys.key_file.is_some() {
        println!(
            "no key file written: the root is not registered yet. After the transaction \
             is sent, rebuild it with `solana-pq-keys root --key-file` and the same keys"
        );
    }
    if keys.secret_dir.is_some() {
        println!(
            "no secret files written: the root is not registered yet. After the transaction \
             is sent, write them with `solana-pq-keys root --secret-dir` and the same keys"
        );
    }
}
