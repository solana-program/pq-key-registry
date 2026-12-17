//! Shared by the offline signing tests: a mock JSON-RPC node, a fixture with a
//! wallet whose seed the tool cannot read, and the commands under test.

#![allow(dead_code)]

use {
    base64::{engine::general_purpose::STANDARD as BASE64, Engine},
    serde_json::{json, Value},
    solana_address::Address,
    solana_keypair::{write_keypair_file, Keypair},
    solana_pq_key_registry_interface::{
        commit::{binding_of, commit_id_of, find_commit_address, Action},
        find_registry_address,
        instruction::RegistryInstruction,
        scheme::SchemeId,
        state::{Commit, Registry, ACCOUNT_LEN, COMMIT_LEN, COMMIT_VERSION},
    },
    solana_pq_key_registry_keys::{
        backend::{RustCryptoBackend, SignatureBackend},
        derive::LockSecret,
        tree::SELF_CHECK_MESSAGE,
    },
    solana_signer::Signer,
    solana_transaction::Transaction,
    std::{
        collections::HashMap,
        fs,
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        path::{Path, PathBuf},
        process::{Command, Output},
        sync::{Arc, Mutex},
        thread,
    },
};

/// A JSON-RPC node that answers what the CLI asks of a cluster with the
/// accounts it was given, and records the transactions it is sent without
/// running them.
pub struct MockRpc {
    pub url: String,
    pub node: Arc<Shared>,
}

/// The transactions sent, and the accounts by address: owner and data.
pub type Shared = (
    Mutex<Vec<Transaction>>,
    Mutex<HashMap<String, (Address, Vec<u8>)>>,
);

pub fn respond(method: &str, params: &Value, node: &Shared) -> Result<Value, String> {
    let (sent, accounts) = node;
    let ctx = |value: Value| json!({ "context": { "slot": 1 }, "value": value });
    Ok(match method {
        "getAccountInfo" => ctx(
            match accounts
                .lock()
                .unwrap()
                .get(params[0].as_str().ok_or("no address")?)
            {
                None => Value::Null,
                Some((owner, data)) => json!({
                    "lamports": 1_684_320, "owner": owner.to_string(),
                    "data": [BASE64.encode(data), "base64"],
                    "executable": false, "rentEpoch": 0, "space": data.len(),
                }),
            },
        ),
        "getBalance" => ctx(json!(0)),
        "getMinimumBalanceForRentExemption" => json!(1_684_320),
        "getLatestBlockhash" => ctx(json!({
            "blockhash": Address::new_from_array([7; 32]).to_string(),
            "lastValidBlockHeight": 1000,
        })),
        "getBlockHeight" => json!(10),
        // Far past the slot of any commitment the tests make.
        "getSlot" => json!(1000),
        "isBlockhashValid" => ctx(json!(true)),
        "sendTransaction" => {
            let b64 = params[0].as_str().ok_or("no transaction")?;
            let bytes = BASE64.decode(b64).map_err(|e| e.to_string())?;
            let tx: Transaction = wincode::deserialize(&bytes).map_err(|e| e.to_string())?;
            let sig = tx.signatures[0].to_string();
            sent.lock().unwrap().push(tx);
            json!(sig)
        }
        "getSignatureStatuses" => ctx(json!([{
            "slot": 1, "confirmations": null, "err": null,
            "status": { "Ok": null }, "confirmationStatus": "finalized",
        }])),
        other => return Err(format!("mock RPC: unexpected method {other}")),
    })
}

pub fn serve(mut stream: TcpStream, node: &Shared) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let (header_end, len) = loop {
        let n = stream.read(&mut chunk).unwrap_or(0);
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..at]).to_lowercase();
            let len = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            break (at.saturating_add(4), len);
        }
    };
    let body_end = header_end.saturating_add(len);
    while buf.len() < body_end {
        let n = stream.read(&mut chunk).unwrap_or(0);
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let req: Value = serde_json::from_slice(&buf[header_end..body_end]).unwrap();
    let reply = |r: &Value| match respond(r["method"].as_str().unwrap_or(""), &r["params"], node) {
        Ok(result) => json!({ "jsonrpc": "2.0", "id": r["id"], "result": result }),
        Err(message) => {
            json!({ "jsonrpc": "2.0", "id": r["id"], "error": { "code": -32601, "message": message } })
        }
    };
    let body = match req.as_array() {
        Some(batch) => Value::Array(batch.iter().map(reply).collect()),
        None => reply(&req),
    }
    .to_string();
    let _ = write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
}

impl MockRpc {
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let node: Arc<Shared> = Arc::default();
        let shared = node.clone();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let shared = shared.clone();
                thread::spawn(move || serve(stream, &shared));
            }
        });
        Self { url, node }
    }
}

pub struct Fixture {
    pub dir: PathBuf,
    pub rpc: MockRpc,
    pub program_id: Address,
    /// Stands in for a hardware wallet: the CLI is given its address only.
    pub wallet: Keypair,
}

impl Fixture {
    pub fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("pq-reg-e2e-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self {
            dir,
            rpc: MockRpc::start(),
            program_id: Address::new_unique(),
            wallet: Keypair::new(),
        }
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// The imported key's holder makes the key and its self-check signature
    /// (`key.pk`, `key.sig`); the wallet's keypair is written for `wallet_sign`,
    /// which stands in for the hardware wallet. Both stand-ins live here, not
    /// in the released tool, because the holder's secret key is never needed.
    pub fn holder_files(&self) {
        let backend = RustCryptoBackend;
        let scheme: SchemeId = "0x0101".parse().unwrap();
        let kp = backend
            .keypair_from_seed(scheme, &vec![7u8; scheme.keygen_seed_len()])
            .unwrap();
        let sig = backend
            .sign(scheme, &kp.secret_key, SELF_CHECK_MESSAGE)
            .unwrap();
        fs::write(self.path("key.pk"), BASE64.encode(&kp.public_key)).unwrap();
        fs::write(self.path("key.sig"), BASE64.encode(&sig)).unwrap();
        write_keypair_file(&self.wallet, self.path("wallet.json")).unwrap();
        let pass = self.path("pass");
        fs::write(&pass, format!("{PASSPHRASE}\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&pass, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    pub fn cli(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_solana-pq-key-registry"))
            .args(args)
            .args([
                "-u",
                &self.rpc.url,
                "--program-id",
                &self.program_id.to_string(),
            ])
            .output()
            .unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

pub fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// The value printed after `label` on its line.
pub fn field(output: &str, label: &str) -> String {
    output
        .lines()
        .find_map(|l| l.strip_prefix(label))
        .unwrap_or_else(|| panic!("no {label:?} in:\n{output}"))
        .trim()
        .to_string()
}

/// `register` of the wallet with `extra` arguments, such as `--sign-only`.
pub fn register(f: &Fixture, key_file: &Path, extra: &[&str]) -> Output {
    let address = f.wallet.pubkey().to_string();
    let import = format!(
        "0x0101:0:{}:{}",
        f.path("key.pk").display(),
        f.path("key.sig").display()
    );
    let pass = f.path("pass").display().to_string();
    let mut args = vec![
        "register",
        "--wallet-address",
        &address,
        "--keys",
        "0x0101=1",
        "--import-key",
        &import,
        "--lock-passphrase",
        &pass,
        "--key-file",
        key_file.to_str().unwrap(),
    ];
    args.extend_from_slice(extra);
    f.cli(&args)
}

/// The passphrase that `holder_files` writes.
pub const PASSPHRASE: &str = "correct horse battery staple";

/// The nonce of the lock that `registered` sets.
pub const NONCE: [u8; 16] = [5; 16];

/// The unlock of the lock that `registered` sets.
pub fn unlock(f: &Fixture) -> [u8; 32] {
    let secret = LockSecret::from_passphrase(PASSPHRASE, &f.wallet.pubkey().to_bytes()).unwrap();
    *secret.unlock(&NONCE)
}

/// Makes the registry hold the lock of the passphrase in `holder_files`, and
/// returns its nonce.
pub fn registered(f: &Fixture) -> [u8; 16] {
    let address = f.wallet.pubkey();
    let secret = LockSecret::from_passphrase(PASSPHRASE, &address.to_bytes()).unwrap();
    let reg = Registry {
        account_version: 1,
        bump: 0,
        wallet: address.to_bytes(),
        root: solana_hash::Hash::new_from_array([1; 32]),
        lock_nonce: NONCE,
        lock: secret.lock(&NONCE),
    };
    let mut data = Vec::with_capacity(ACCOUNT_LEN);
    wincode::serialize_into(&mut data, &reg).unwrap();
    let registry = find_registry_address(&f.program_id, &address).0;
    f.rpc
        .node
        .1
        .lock()
        .unwrap()
        .insert(registry.to_string(), (f.program_id, data));
    NONCE
}

/// Puts a commitment to `action` at `index` of the registered lock's
/// commitment accounts, final and old enough to be opened: with the lock's
/// `binding` if `bound`, else with one made without the unlock.
pub fn committed(f: &Fixture, index: u8, action: Action, bound: bool) {
    let unlock = unlock(f);
    let commit = Commit {
        account_version: COMMIT_VERSION,
        bump: 0,
        slot: 0u64.to_le_bytes(),
        binding: binding_of(if bound { &unlock } else { &[0; 32] }, &action),
        action: action.pack(),
    };
    let mut data = Vec::with_capacity(COMMIT_LEN);
    wincode::serialize_into(&mut data, &commit).unwrap();
    let commit_id = commit_id_of(&unlock, index);
    let address = find_commit_address(&f.program_id, &f.wallet.pubkey(), &commit_id).0;
    f.rpc
        .node
        .1
        .lock()
        .unwrap()
        .insert(address.to_string(), (f.program_id, data));
}

/// The registry instruction that the last transaction sent ends with, and
/// its data.
pub fn last_sent(f: &Fixture) -> (RegistryInstruction, Vec<u8>) {
    let sent = f.rpc.node.0.lock().unwrap();
    let tx = sent.last().expect("a transaction was sent");
    let ix = tx.message.instructions.last().unwrap();
    assert_eq!(
        tx.message.account_keys[usize::from(ix.program_id_index)],
        f.program_id
    );
    let (discriminant, data) = ix.data.split_first().expect("a discriminator");
    (
        wincode::deserialize(&[*discriminant]).expect("a registry instruction"),
        data.to_vec(),
    )
}

/// Signs `--sign-only` output with the wallet and returns the arguments of
/// the run that sends it: the blockhash, the nonce if one was printed, and
/// the signature.
pub fn signed(f: &Fixture, printed: &str) -> Vec<String> {
    let message = BASE64
        .decode(field(printed, "message to sign (base64):"))
        .unwrap();
    let mut args = vec![
        "--blockhash".to_string(),
        field(printed, "blockhash:"),
        "--signer".to_string(),
        format!("{}={}", f.wallet.pubkey(), f.wallet.sign_message(&message)),
    ];
    if printed.contains("lock-nonce:") {
        args.extend(["--lock-nonce".to_string(), field(printed, "lock-nonce:")]);
    }
    args
}

/// `update` of the wallet to the imported key, with `extra` arguments.
pub fn update(f: &Fixture, extra: &[&str]) -> Output {
    let address = f.wallet.pubkey().to_string();
    let import = format!(
        "0x0101:0:{}:{}",
        f.path("key.pk").display(),
        f.path("key.sig").display()
    );
    let pass = f.path("pass").display().to_string();
    let mut args = vec![
        "update",
        "--wallet-address",
        &address,
        "--keys",
        "0x0101=1",
        "--import-key",
        &import,
        "--lock-passphrase",
        &pass,
    ];
    args.extend_from_slice(extra);
    f.cli(&args)
}

/// `close` of the wallet, with `extra` arguments.
pub fn close(f: &Fixture, extra: &[&str]) -> Output {
    let address = f.wallet.pubkey().to_string();
    let pass = f.path("pass").display().to_string();
    let mut args = vec![
        "close",
        "--wallet-address",
        &address,
        "--lock-passphrase",
        &pass,
    ];
    args.extend_from_slice(extra);
    f.cli(&args)
}
