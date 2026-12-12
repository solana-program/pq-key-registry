//! Talking to the cluster: the wallet signer, the registry PDA, and sending
//! the registry instructions.

use {
    base64::{engine::general_purpose::STANDARD as BASE64, Engine},
    clap::Args,
    solana_commitment_config::CommitmentConfig,
    solana_instruction::Instruction,
    solana_instruction_error::InstructionError,
    solana_keypair::{read_keypair_file, Keypair},
    solana_pq_key_registry_interface::{
        error::RegistryError,
        find_registry_address, instruction,
        lock::LockNonce,
        merkle::Hash32,
        state::{Registry, ACCOUNT_LEN},
        PROGRAM_ID,
    },
    solana_pubkey::Pubkey,
    solana_rpc_client::rpc_client::RpcClient,
    solana_rpc_client_api::client_error::Error as ClientError,
    solana_signature::Signature,
    solana_signer::Signer,
    solana_transaction::Transaction,
    solana_transaction_error::TransactionError,
    std::path::{Path, PathBuf},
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
    program_id: Option<Pubkey>,
}

/// Who pays. The wallet itself signs every registry instruction.
#[derive(Args)]
#[command(next_help_heading = "Signing")]
pub struct SignerArgs {
    /// Keypair file that pays the fees and, for `register`, the rent deposit.
    /// Default: the wallet.
    #[arg(long)]
    fee_payer: Option<PathBuf>,
}

pub fn read_keypair(path: &Path) -> Result<Keypair, String> {
    read_keypair_file(path).map_err(|e| format!("{}: {e}", path.display()))
}

impl SignerArgs {
    /// The fee payer: `--fee-payer`, else `None` (the wallet pays).
    pub fn fee_payer(&self) -> Result<Option<Keypair>, String> {
        self.fee_payer.as_deref().map(read_keypair).transpose()
    }
}

/// Who signs a registry transaction. The wallet always must; the fee payer
/// too, if it is another account. A signer given as `None` is signed for
/// elsewhere (for example by a hardware wallet), see [`Sent::Pending`].
pub struct Auth<'a> {
    pub wallet: Pubkey,
    pub keypair: Option<&'a Keypair>,
    /// The fee payer, if not the wallet.
    pub payer: Option<&'a Keypair>,
}

/// The outcome of a registry transaction.
pub enum Sent {
    Confirmed(String),
    /// Signatures are missing. `message` is what each missing signer signs;
    /// `transaction` is the partially signed transaction to complete with
    /// [`Client::submit`]. Both are base64.
    Pending {
        transaction: String,
        message: String,
        missing: Vec<Pubkey>,
    },
}

/// An RPC connection to the registry program.
pub struct Client {
    rpc: RpcClient,
    program_id: Pubkey,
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

/// A readable message for a failed transaction `tx`, naming registry errors.
/// Custom error codes are decoded only when the failing instruction belongs
/// to the registry program: other programs' codes overlap with it.
fn describe_send(e: ClientError, program_id: &Pubkey, tx: &Transaction) -> String {
    let program_of = |index: u8| {
        let ix = tx.message.instructions.get(usize::from(index))?;
        tx.message
            .account_keys
            .get(usize::from(ix.program_id_index))
    };
    match e.get_transaction_error() {
        Some(TransactionError::InstructionError(index, InstructionError::Custom(code)))
            if program_of(index) == Some(program_id) =>
        {
            match RegistryError::from_u32(code) {
                Some(re) => format!("the registry program refused: {re:?} (code {code})"),
                None => e.to_string(),
            }
        }
        _ => e.to_string(),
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
            None if PROGRAM_ID != [0; 32] => Pubkey::new_from_array(PROGRAM_ID),
            None => return Err("no program ID is configured yet: pass --program-id".into()),
        };
        Ok(Self {
            rpc: RpcClient::new_with_commitment(rpc_url(&net.url), CommitmentConfig::confirmed()),
            program_id,
        })
    }

    /// `[REGISTRY_SEED, wallet]` under the registry program.
    pub fn registry_address(&self, wallet: &Pubkey) -> Pubkey {
        find_registry_address(&self.program_id, wallet).0
    }

    /// The wallet's registry, or `None` if it has no registered root.
    pub fn fetch(&self, wallet: &Pubkey) -> Result<Option<Registry>, String> {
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
        let reg = Registry::unpack_initialized(&account.data)
            .filter(|r| r.wallet == wallet.to_bytes())
            .ok_or_else(|| format!("registry account {address} is malformed"))?;
        Ok(Some(reg))
    }

    /// Builds the transaction of `ixs`, signs it with the keypairs `auth`
    /// holds, and sends it if no other signature is missing. Otherwise it
    /// returns the partially signed transaction for [`Self::submit`].
    fn send(&self, ixs: &[Instruction], auth: &Auth) -> Result<Sent, String> {
        let payer = auth.payer.map_or(auth.wallet, |p| p.pubkey());
        let mut tx = Transaction::new_with_payer(ixs, Some(&payer));
        let blockhash = self.rpc.get_latest_blockhash().map_err(describe)?;
        let held: Vec<&Keypair> = auth.payer.into_iter().chain(auth.keypair).collect();
        tx.try_partial_sign(&held, blockhash)
            .map_err(|e| format!("signing: {e}"))?;
        let required = usize::from(tx.message.header.num_required_signatures);
        let missing: Vec<Pubkey> = tx.message.account_keys[..required]
            .iter()
            .zip(&tx.signatures)
            .filter(|(_, sig)| **sig == Signature::default())
            .map(|(key, _)| *key)
            .collect();
        if !missing.is_empty() {
            let message = BASE64.encode(tx.message_data());
            let transaction = BASE64.encode(wincode::serialize(&tx).map_err(|e| e.to_string())?);
            return Ok(Sent::Pending {
                transaction,
                message,
                missing,
            });
        }
        self.send_and_confirm_transaction(&tx)
    }

    fn send_and_confirm_transaction(&self, tx: &Transaction) -> Result<Sent, String> {
        self.rpc
            .send_and_confirm_transaction(tx)
            .map(|sig| Sent::Confirmed(sig.to_string()))
            .map_err(|e| describe_send(e, &self.program_id, tx))
    }

    /// Adds `signatures` (signer address and signature) to a partially
    /// signed `transaction` (base64) from [`Sent::Pending`], checks that it
    /// is fully and validly signed, and sends it. The blockhash expires after
    /// 150 slots (about 30 seconds at 200 ms), so this must follow soon after.
    pub fn submit(
        &self,
        transaction: &str,
        signatures: &[(Pubkey, Signature)],
    ) -> Result<String, String> {
        let bytes = BASE64
            .decode(transaction)
            .map_err(|_| "transaction is not base64")?;
        let mut tx: Transaction =
            wincode::deserialize(&bytes).map_err(|e| format!("transaction: {e}"))?;
        let required = usize::from(tx.message.header.num_required_signatures);
        if required > tx.message.account_keys.len() || tx.signatures.len() != required {
            return Err(format!(
                "malformed transaction: {required} required signatures, {} signature slots, \
                 {} account keys",
                tx.signatures.len(),
                tx.message.account_keys.len()
            ));
        }
        for (key, sig) in signatures {
            let at = tx.message.account_keys[..required]
                .iter()
                .position(|k| k == key)
                .ok_or_else(|| format!("{key} is not a required signer of this transaction"))?;
            tx.signatures[at] = *sig;
        }
        let data = tx.message_data();
        for (key, sig) in tx.message.account_keys[..required]
            .iter()
            .zip(&tx.signatures)
        {
            if !sig.verify(key.as_ref(), &data) {
                return Err(format!("missing or invalid signature of {key}"));
            }
        }
        let reveals_unlock = self.reveals_unlock(&tx);
        match self.send_and_confirm_transaction(&tx) {
            Ok(Sent::Confirmed(sig)) => Ok(sig),
            Ok(Sent::Pending { .. }) => unreachable!("send_and_confirm_transaction only sends"),
            Err(e) if reveals_unlock => Err(crate::unlock_revealed(e)),
            Err(e) => Err(e),
        }
    }

    /// Whether `tx` holds an `Update` or `Close` of this program, which
    /// carries the current unlock.
    fn reveals_unlock(&self, tx: &Transaction) -> bool {
        tx.message.instructions.iter().any(|ix| {
            tx.message
                .account_keys
                .get(usize::from(ix.program_id_index))
                == Some(&self.program_id)
                && matches!(
                    ix.data.first(),
                    Some(&(instruction::tag::UPDATE | instruction::tag::CLOSE))
                )
        })
    }

    /// Funds the registry up to the rent-exempt minimum (lamports already at
    /// the PDA count) and runs `Create`, in one transaction. The fee payer
    /// pays the deposit.
    pub fn create(
        &self,
        auth: &Auth,
        root: Hash32,
        lock_nonce: LockNonce,
        lock: Hash32,
    ) -> Result<Sent, String> {
        let registry = self.registry_address(&auth.wallet);
        let rent = self
            .rpc
            .get_minimum_balance_for_rent_exemption(ACCOUNT_LEN)
            .map_err(describe)?;
        let held = self
            .rpc
            .get_balance_with_commitment(&registry, self.rpc.commitment())
            .map_err(describe)?
            .value;
        let ixs = instruction::create_with_deposit(
            &self.program_id,
            &auth.payer.map_or(auth.wallet, |p| p.pubkey()),
            &auth.wallet,
            rent.saturating_sub(held),
            root,
            lock_nonce,
            lock,
        );
        self.send(&ixs, auth)
    }

    pub fn update(
        &self,
        auth: &Auth,
        new_root: Hash32,
        unlock: Hash32,
        next_lock_nonce: LockNonce,
        next_lock: Hash32,
    ) -> Result<Sent, String> {
        let ix = instruction::update(
            &self.program_id,
            &auth.wallet,
            new_root,
            unlock,
            next_lock_nonce,
            next_lock,
        );
        self.send(&[ix], auth)
    }

    pub fn close(&self, auth: &Auth, destination: &Pubkey, unlock: Hash32) -> Result<Sent, String> {
        let ix = instruction::close(&self.program_id, &auth.wallet, destination, unlock);
        self.send(&[ix], auth)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A partially signed transaction survives the base64 hand-off between
    /// `register` and `send-signed`.
    #[test]
    fn transaction_roundtrips_through_wincode() {
        let payer = Keypair::new();
        let ix = instruction::close(
            &Pubkey::new_unique(),
            &payer.pubkey(),
            &payer.pubkey(),
            [1; 32],
        );
        let mut tx = Transaction::new_with_payer(&[ix], Some(&payer.pubkey()));
        let blockhash = tx.message.recent_blockhash;
        tx.partial_sign(&[&payer], blockhash);
        let bytes = wincode::serialize(&tx).unwrap();
        let back: Transaction = wincode::deserialize(&bytes).unwrap();
        assert_eq!(back, tx);
    }

    /// Registry error codes are named only for the registry's instructions.
    #[test]
    fn registry_errors_are_decoded_from_the_transaction() {
        let payer = Keypair::new();
        let program = Pubkey::new_unique();
        let registry_ix = instruction::close(&program, &payer.pubkey(), &payer.pubkey(), [1; 32]);
        let other_ix = instruction::close(
            &Pubkey::new_unique(),
            &payer.pubkey(),
            &payer.pubkey(),
            [1; 32],
        );
        let tx = Transaction::new_with_payer(&[other_ix, registry_ix], Some(&payer.pubkey()));
        let fail = |index: u8| {
            let e = TransactionError::InstructionError(index, InstructionError::Custom(6));
            describe_send(ClientError::from(e), &program, &tx)
        };
        assert!(fail(1).contains("WrongUnlock"), "{}", fail(1));
        assert!(!fail(0).contains("WrongUnlock"));
        assert!(!fail(9).contains("WrongUnlock"));
    }
}
