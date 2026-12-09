//! Talking to the cluster: the wallet signer, the registry PDA, and sending
//! the registry instructions.

use {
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
    solana_signer::Signer,
    solana_transaction::Transaction,
    solana_transaction_error::TransactionError,
    std::path::{Path, PathBuf},
};

/// Which cluster and program to talk to.
#[derive(Args)]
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

/// A readable message for a failed transaction of `ixs`, naming registry
/// errors. Custom error codes are decoded only when the failing instruction
/// belongs to the registry program: other programs' codes overlap with it.
fn describe_send(e: ClientError, program_id: &Pubkey, ixs: &[Instruction]) -> String {
    match e.get_transaction_error() {
        Some(TransactionError::InstructionError(index, InstructionError::Custom(code)))
            if ixs
                .get(usize::from(index))
                .is_some_and(|ix| ix.program_id == *program_id) =>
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

    fn send(
        &self,
        ixs: &[Instruction],
        wallet: &Keypair,
        payer: Option<&Keypair>,
    ) -> Result<String, String> {
        let payer = payer.unwrap_or(wallet);
        let mut signers = vec![payer];
        if payer.pubkey() != wallet.pubkey() {
            signers.push(wallet);
        }
        let blockhash = self.rpc.get_latest_blockhash().map_err(describe)?;
        let tx =
            Transaction::new_signed_with_payer(ixs, Some(&payer.pubkey()), &signers, blockhash);
        self.rpc
            .send_and_confirm_transaction(&tx)
            .map(|sig| sig.to_string())
            .map_err(|e| describe_send(e, &self.program_id, ixs))
    }

    /// Funds the registry up to the rent-exempt minimum (lamports already at
    /// the PDA count) and runs `Create`, in one transaction. The fee payer
    /// pays the deposit.
    pub fn create(
        &self,
        wallet: &Keypair,
        payer: Option<&Keypair>,
        root: Hash32,
        lock_nonce: LockNonce,
        lock: Hash32,
    ) -> Result<String, String> {
        let registry = self.registry_address(&wallet.pubkey());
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
            &payer.unwrap_or(wallet).pubkey(),
            &wallet.pubkey(),
            rent.saturating_sub(held),
            root,
            lock_nonce,
            lock,
        );
        self.send(&ixs, wallet, payer)
    }

    pub fn update(
        &self,
        wallet: &Keypair,
        payer: Option<&Keypair>,
        new_root: Hash32,
        unlock: Hash32,
        next_lock_nonce: LockNonce,
        next_lock: Hash32,
    ) -> Result<String, String> {
        let ix = instruction::update(
            &self.program_id,
            &wallet.pubkey(),
            new_root,
            unlock,
            next_lock_nonce,
            next_lock,
        );
        self.send(&[ix], wallet, payer)
    }

    pub fn close(
        &self,
        wallet: &Keypair,
        payer: Option<&Keypair>,
        destination: &Pubkey,
        unlock: Hash32,
    ) -> Result<String, String> {
        let ix = instruction::close(&self.program_id, &wallet.pubkey(), destination, unlock);
        self.send(&[ix], wallet, payer)
    }
}
