//! Talking to the cluster: the wallet signer, the registry PDA, and sending
//! the registry instructions.

use {
    base64::{engine::general_purpose::STANDARD as BASE64, Engine},
    clap::Args,
    solana_address::Address,
    solana_commitment_config::CommitmentConfig,
    solana_hash::Hash,
    solana_instruction::Instruction,
    solana_instruction_error::InstructionError,
    solana_keypair::Keypair,
    solana_pq_key_registry_cli_common::wallet::read_keypair,
    solana_pq_key_registry_interface::{
        commit::{
            binding_of, commit_id_of, find_commit_address, Action, MAX_COMMITS,
            MIN_COMMIT_AGE_SLOTS,
        },
        error::RegistryError,
        find_registry_address, instruction,
        lock::LockNonce,
        state::{Commit, Registry, ACCOUNT_LEN, ACCOUNT_VERSION, COMMIT_LEN, COMMIT_VERSION},
        PROGRAM_ID,
    },
    solana_rpc_client::rpc_client::RpcClient,
    solana_rpc_client_api::client_error::Error as ClientError,
    solana_signature::Signature,
    solana_signer::Signer,
    solana_transaction::Transaction,
    solana_transaction_error::TransactionError,
    std::{
        path::PathBuf,
        thread::sleep,
        time::{Duration, Instant},
    },
    wincode::ZeroCopy,
};

/// Which cluster and program to talk to.
#[derive(Args)]
#[command(next_help_heading = "Network")]
pub struct NetArgs {
    /// RPC URL, or a moniker: mainnet-beta (m), devnet (d), testnet (t),
    /// localhost (l).
    #[arg(long, short = 'u', default_value = "localhost")]
    url: String,
    /// Registry program ID. Required until a real program ID is set in the
    /// interface crate (`PROGRAM_ID` is all zeros).
    #[arg(long)]
    program_id: Option<Address>,
}

/// Who pays. The wallet itself signs every registry instruction.
#[derive(Args)]
#[command(next_help_heading = "Signing")]
pub struct SignerArgs {
    /// Keypair file that pays the fees and the deposits: the registry's, for
    /// `register`, and the one of the commitment of `update` and `close`,
    /// which goes to the wallet (`update`) or the destination (`close`)
    /// when the change is done. Default: the wallet.
    #[arg(long)]
    fee_payer: Option<PathBuf>,
    #[command(flatten)]
    pub offline: OfflineArgs,
}

/// Signing a transaction in two steps, as with the Solana CLI: the first run
/// has `--sign-only` and prints what the missing signers sign; the second run
/// repeats the command with `--blockhash` and one `--signer` per missing
/// signer, and sends the transaction.
#[derive(Args, Clone, Default)]
pub struct OfflineArgs {
    /// Build and sign the transaction with the keypairs held here, print the
    /// blockhash, the message and the signatures, and do not send it. Nothing
    /// else is written.
    #[arg(long, conflicts_with = "signers")]
    sign_only: bool,
    /// Blockhash of the transaction. Default: the latest one. Pass the one
    /// `--sign-only` printed, so that the same transaction is rebuilt.
    #[arg(long)]
    blockhash: Option<Hash>,
    /// `ADDRESS=SIGNATURE` of a signer that signed elsewhere, the signature
    /// in base58; repeatable.
    #[arg(long = "signer", value_name = "ADDRESS=SIGNATURE", value_parser = parse_signer_signature)]
    signers: Vec<(Address, Signature)>,
}

impl OfflineArgs {
    /// Whether this run sends a transaction that was signed elsewhere, in
    /// part: it cannot sign another one.
    pub fn signed_elsewhere(&self) -> bool {
        !self.signers.is_empty()
    }
}

/// `ADDRESS=SIGNATURE`, the signature in base58.
fn parse_signer_signature(s: &str) -> Result<(Address, Signature), String> {
    let (key, sig) = s.split_once('=').ok_or("expected ADDRESS=SIGNATURE")?;
    Ok((
        key.parse().map_err(|e| format!("{key}: {e}"))?,
        sig.parse().map_err(|e| format!("{sig}: {e}"))?,
    ))
}

impl SignerArgs {
    /// The fee payer: `--fee-payer`, else `None` (the wallet pays).
    pub fn fee_payer(&self) -> Result<Option<Keypair>, String> {
        self.fee_payer.as_deref().map(read_keypair).transpose()
    }
}

/// Who signs a registry transaction. The wallet always must; the fee payer
/// too, if it is another account. A signer given as `None` is signed for
/// elsewhere (for example by a hardware wallet), see [`OfflineArgs`].
pub struct Auth<'a> {
    pub wallet: Address,
    pub keypair: Option<&'a Keypair>,
    /// The fee payer, if not the wallet.
    pub payer: Option<&'a Keypair>,
    pub offline: &'a OfflineArgs,
}

/// The outcome of a registry transaction.
pub enum Sent {
    Confirmed(String),
    /// `--sign-only`: nothing was sent. `message` is what each missing signer
    /// signs, in base64; `signed` are the signatures made here.
    SignOnly {
        blockhash: Hash,
        message: String,
        signed: Vec<(Address, Signature)>,
        missing: Vec<Address>,
    },
}

/// Where the commitment of a lock is, or goes: the lowest index whose
/// account was made with the unlock, or else is empty. The accounts below it
/// were made by someone who can sign as the wallet and does not have the
/// unlock; they open nothing.
pub struct CommitSlot {
    pub index: u8,
    /// What the lock is committed to; `None` if the account at `index` is
    /// empty.
    pub action: Option<Action>,
    /// The slot of the commitment.
    slot: u64,
}

/// How long `update` and `close` wait for their commitment to be final,
/// which takes about 15 seconds on a healthy cluster.
const FINALITY_TIMEOUT: Duration = Duration::from_secs(120);

/// An RPC connection to the registry program.
pub struct Client {
    rpc: RpcClient,
    program_id: Address,
}

fn rpc_url(moniker: &str) -> &str {
    match moniker {
        "m" | "mainnet-beta" => "https://api.mainnet-beta.solana.com",
        "d" | "devnet" => "https://api.devnet.solana.com",
        "t" | "testnet" => "https://api.testnet.solana.com",
        "l" | "localhost" => "http://127.0.0.1:8899",
        url => url,
    }
}

/// Why a registry transaction was not sent, or failed.
#[derive(Debug)]
pub struct SendError {
    pub message: String,
    /// The error of the registry program, if it refused the transaction.
    pub refused: Option<RegistryError>,
}

impl From<String> for SendError {
    fn from(message: String) -> Self {
        Self {
            message,
            refused: None,
        }
    }
}

impl From<SendError> for String {
    fn from(e: SendError) -> Self {
        e.message
    }
}

/// The error of a failed transaction `tx`, with a readable message that
/// names registry errors. Custom error codes are decoded only when the
/// failing instruction belongs to the registry program: other programs'
/// codes overlap with it.
fn describe_send(e: ClientError, program_id: &Address, tx: &Transaction) -> SendError {
    let program_of = |index: u8| {
        let ix = tx.message.instructions.get(usize::from(index))?;
        tx.message
            .account_keys
            .get(usize::from(ix.program_id_index))
    };
    let refused = match e.get_transaction_error() {
        Some(TransactionError::InstructionError(index, InstructionError::Custom(code)))
            if program_of(index) == Some(program_id) =>
        {
            RegistryError::from_u32(code)
        }
        _ => None,
    };
    SendError {
        message: match refused {
            Some(re) => format!("the registry program refused: {re:?} (code {})", re as u32),
            None => e.to_string(),
        },
        refused,
    }
}

/// A readable message for a failed RPC call outside a transaction.
fn describe(e: ClientError) -> String {
    e.to_string()
}

impl Client {
    pub fn new(net: &NetArgs) -> Result<Self, String> {
        let program_id = match net.program_id {
            Some(id) => id,
            None if PROGRAM_ID != [0; 32] => Address::new_from_array(PROGRAM_ID),
            None => return Err("no program ID is configured yet: pass --program-id".into()),
        };
        if program_id == Address::new_from_array([0; 32]) {
            return Err("the program ID is the System Program's (all zeros)".into());
        }
        Ok(Self {
            rpc: RpcClient::new_with_commitment(rpc_url(&net.url), CommitmentConfig::confirmed()),
            program_id,
        })
    }

    /// `[REGISTRY_SEED, wallet]` under the registry program.
    pub fn registry_address(&self, wallet: &Address) -> Address {
        find_registry_address(&self.program_id, wallet).0
    }

    /// The wallet's registry, or `None` if it has no registered root.
    pub fn fetch(&self, wallet: &Address) -> Result<Option<Registry>, String> {
        let address = self.registry_address(wallet);
        let Some(account) = self
            .rpc
            .get_account_with_commitment(&address, self.rpc.commitment())
            .map_err(describe)?
            .value
        else {
            return Ok(None);
        };
        if account.owner != self.program_id {
            // Only lamports sent to the not-yet-created PDA.
            return Ok(None);
        }
        let reg = Registry::from_bytes(&account.data)
            .ok()
            .filter(|r| r.account_version == ACCOUNT_VERSION && r.wallet == wallet.to_bytes())
            .ok_or_else(|| format!("registry account {address} is malformed"))?;
        Ok(Some(reg.clone()))
    }

    /// Sends the transaction of `ixs`, or with `--sign-only` returns its
    /// message and signatures instead.
    fn send(&self, ixs: &[Instruction], auth: &Auth) -> Result<Sent, SendError> {
        match self.sign(ixs, auth)? {
            Ok(tx) => self.send_and_confirm_transaction(&tx),
            Err(sign_only) => Ok(sign_only),
        }
    }

    /// Builds the transaction of `ixs` and signs it with the keypairs `auth`
    /// holds and the `--signer` signatures, which must be valid. With
    /// `--sign-only` it returns the message and the signatures as the inner
    /// error; otherwise every signature must be there.
    fn sign(&self, ixs: &[Instruction], auth: &Auth) -> Result<Result<Transaction, Sent>, String> {
        let payer = Self::payer(auth);
        let mut tx = Transaction::new_with_payer(ixs, Some(&payer));
        let blockhash = match auth.offline.blockhash {
            Some(h) => h,
            None => self.rpc.get_latest_blockhash().map_err(describe)?,
        };
        let held: Vec<&Keypair> = auth.payer.into_iter().chain(auth.keypair).collect();
        tx.try_partial_sign(&held, blockhash)
            .map_err(|e| format!("signing: {e}"))?;
        let required = usize::from(tx.message.header.num_required_signatures);
        for (key, sig) in &auth.offline.signers {
            let at = tx.message.account_keys[..required]
                .iter()
                .position(|k| k == key)
                .ok_or_else(|| format!("{key} is not a required signer of this transaction"))?;
            if tx.signatures[at] != Signature::default() {
                return Err(format!(
                    "{key} is already signed here, or given twice: drop its --signer"
                ));
            }
            tx.signatures[at] = *sig;
        }
        let data = tx.message_data();
        let signers = tx.message.account_keys[..required]
            .iter()
            .zip(&tx.signatures);
        if auth.offline.sign_only {
            let (signed, missing): (Vec<_>, Vec<_>) =
                signers.partition(|(_, sig)| **sig != Signature::default());
            return Ok(Err(Sent::SignOnly {
                blockhash,
                message: BASE64.encode(&data),
                signed: signed.into_iter().map(|(k, s)| (*k, *s)).collect(),
                missing: missing.into_iter().map(|(k, _)| *k).collect(),
            }));
        }
        for (key, sig) in signers {
            if !sig.verify(key.as_ref(), &data) {
                return Err(if auth.offline.signers.is_empty() {
                    format!(
                        "missing signature of {key}: sign the message elsewhere, after \
                         `--sign-only`, and pass `--signer {key}=SIGNATURE`"
                    )
                } else {
                    format!(
                        "invalid signature of {key}: it must sign the message of the \
                         `--sign-only` run, so repeat that command with the same flags and \
                         with its `--blockhash` and `--lock-nonce`. (The registry's balance \
                         must also be unchanged since.)"
                    )
                });
            }
        }
        Ok(Ok(tx))
    }

    fn send_and_confirm_transaction(&self, tx: &Transaction) -> Result<Sent, SendError> {
        self.rpc
            .send_and_confirm_transaction(tx)
            .map(|sig| Sent::Confirmed(sig.to_string()))
            .map_err(|e| describe_send(e, &self.program_id, tx))
    }

    /// What the account at `address` lacks of the rent-exempt minimum for
    /// `len` bytes: lamports already there count.
    fn deposit(&self, address: &Address, len: usize) -> Result<u64, String> {
        let rent = self
            .rpc
            .get_minimum_balance_for_rent_exemption(len)
            .map_err(describe)?;
        let held = self
            .rpc
            .get_balance_with_commitment(address, self.rpc.commitment())
            .map_err(describe)?
            .value;
        Ok(rent.saturating_sub(held))
    }

    /// The account `auth` pays fees and deposits from.
    fn payer(auth: &Auth) -> Address {
        auth.payer.map_or(auth.wallet, |p| p.pubkey())
    }

    /// Funds the registry up to the rent-exempt minimum and runs `Create`,
    /// in one transaction. The fee payer pays the deposit.
    pub fn create(
        &self,
        auth: &Auth,
        root: Hash,
        lock_nonce: LockNonce,
        lock: Hash,
    ) -> Result<Sent, SendError> {
        let registry = self.registry_address(&auth.wallet);
        let ixs = instruction::create_with_deposit(
            &self.program_id,
            &Self::payer(auth),
            &auth.wallet,
            self.deposit(&registry, ACCOUNT_LEN)?,
            root,
            lock_nonce,
            lock,
        );
        self.send(&ixs, auth)
    }

    /// `[COMMIT_SEED, wallet, commit_id]` under the registry program, for
    /// the commit ID of `unlock` at `index`.
    fn commit_address(&self, wallet: &Address, unlock: &[u8; 32], index: u8) -> Address {
        find_commit_address(&self.program_id, wallet, &commit_id_of(unlock, index)).0
    }

    /// Where the commitment of the lock that `unlock` opens is, or goes, as
    /// the cluster has it at `level`. Fails if every index is taken by an
    /// account that was not made with `unlock`.
    fn fetch_commit_at(
        &self,
        wallet: &Address,
        unlock: &[u8; 32],
        level: CommitmentConfig,
    ) -> Result<CommitSlot, String> {
        for index in 0..MAX_COMMITS {
            let address = self.commit_address(wallet, unlock, index);
            let account = self
                .rpc
                .get_account_with_commitment(&address, level)
                .map_err(describe)?
                .value
                // Else only lamports sent to the not-yet-created PDA.
                .filter(|account| account.owner == self.program_id);
            let Some(account) = account else {
                return Ok(CommitSlot {
                    index,
                    action: None,
                    slot: 0,
                });
            };
            let commit = Commit::from_bytes(&account.data)
                .ok()
                .filter(|c| c.account_version == COMMIT_VERSION);
            let (commit, action) = commit
                .and_then(|c| Some((c, c.action()?)))
                .ok_or_else(|| format!("commitment account {address} is malformed"))?;
            if binding_of(unlock, &action) == commit.binding {
                return Ok(CommitSlot {
                    index,
                    action: Some(action),
                    slot: commit.slot(),
                });
            }
        }
        Err(format!(
            "all {MAX_COMMITS} commitment accounts of the current lock were made without its \
             unlock: someone who can sign as this wallet took each of them first. The \
             registered root is safe, but `update` and `close` cannot be done with this lock"
        ))
    }

    /// Where the commitment of the lock that `unlock` opens is, or goes.
    pub fn fetch_commit(&self, wallet: &Address, unlock: &[u8; 32]) -> Result<CommitSlot, String> {
        self.fetch_commit_at(wallet, unlock, self.rpc.commitment())
    }

    /// Funds the commitment account at `index` up to the rent-exempt
    /// minimum and runs `Commit` to `action` there, for the lock that
    /// `unlock` opens, in one transaction. The fee payer pays the deposit.
    /// The unlock is not sent.
    pub fn commit(
        &self,
        auth: &Auth,
        unlock: &[u8; 32],
        index: u8,
        action: &Action,
    ) -> Result<Sent, SendError> {
        let address = self.commit_address(&auth.wallet, unlock, index);
        let ixs = instruction::commit_with_deposit(
            &self.program_id,
            &Self::payer(auth),
            &auth.wallet,
            self.deposit(&address, COMMIT_LEN)?,
            commit_id_of(unlock, index),
            binding_of(unlock, action),
            action,
        );
        self.send(&ixs, auth)
    }

    /// Waits until the commitment made with `unlock` at `index` is final,
    /// is the lock's, and is old enough to be opened. Only then may the
    /// unlock be sent, or even put in a transaction: until the commitment is
    /// final, a fork without it lets whoever reads the unlock commit first.
    pub fn wait_for_commit(
        &self,
        wallet: &Address,
        unlock: &[u8; 32],
        index: u8,
    ) -> Result<(), String> {
        let start = Instant::now();
        loop {
            let found = self.fetch_commit_at(wallet, unlock, CommitmentConfig::finalized())?;
            if found.index == index && found.action.is_some() {
                let slot = self.rpc.get_slot().map_err(describe)?;
                if slot.saturating_sub(found.slot) >= MIN_COMMIT_AGE_SLOTS {
                    return Ok(());
                }
            }
            if start.elapsed() > FINALITY_TIMEOUT {
                return Err(
                    "the commitment is not final yet: run the command again later to finish".into(),
                );
            }
            sleep(Duration::from_secs(1));
        }
    }

    /// `Update`: opens the commitment made with `unlock` at `index`.
    pub fn update(&self, auth: &Auth, unlock: Hash, index: u8) -> Result<Sent, SendError> {
        let ix = instruction::update(&self.program_id, &auth.wallet, unlock, index);
        self.send(&[ix], auth)
    }

    /// `Close`: opens the commitment made with `unlock` at `index`, which
    /// names `destination`.
    pub fn close(
        &self,
        auth: &Auth,
        destination: &Address,
        unlock: Hash,
        index: u8,
    ) -> Result<Sent, SendError> {
        let ix = instruction::close(&self.program_id, &auth.wallet, destination, unlock, index);
        self.send(&[ix], auth)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Registry error codes are named only for the registry's instructions.
    #[test]
    fn registry_errors_are_decoded_from_the_transaction() {
        let payer = Keypair::new();
        let program = Address::new_unique();
        let unlock = Hash::new_from_array([1; 32]);
        let registry_ix = instruction::close(&program, &payer.pubkey(), &payer.pubkey(), unlock, 0);
        let other_ix = instruction::close(
            &Address::new_unique(),
            &payer.pubkey(),
            &payer.pubkey(),
            unlock,
            0,
        );
        let tx = Transaction::new_with_payer(&[other_ix, registry_ix], Some(&payer.pubkey()));
        let fail = |index: u8| {
            let e = TransactionError::InstructionError(index, InstructionError::Custom(6));
            describe_send(ClientError::from(e), &program, &tx).message
        };
        assert!(fail(1).contains("WrongUnlock"), "{}", fail(1));
        assert!(!fail(0).contains("WrongUnlock"));
        assert!(!fail(9).contains("WrongUnlock"));
    }
}
