//! `register` for a wallet whose seed the tool cannot read: `--sign-only`
//! prints the message to sign, and a second run with `--blockhash` and
//! `--signer` rebuilds the same transaction and sends it. Runs the real
//! binary against a mock JSON-RPC node.

use {
    base64::{engine::general_purpose::STANDARD as BASE64, Engine},
    serde_json::{json, Value},
    solana_keypair::{write_keypair_file, Keypair},
    solana_pq_key_registry_interface::scheme::SchemeId,
    solana_pq_key_registry_keygen::{
        backend::{RustCryptoBackend, SignatureBackend},
        tree::SELF_CHECK_MESSAGE,
    },
    solana_pubkey::Pubkey,
    solana_signer::Signer,
    solana_transaction::Transaction,
    std::{
        fs,
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        path::{Path, PathBuf},
        process::{Command, Output},
        sync::{Arc, Mutex},
        thread,
    },
};

/// A JSON-RPC node that answers what the CLI asks of an empty cluster and
/// records the transactions it is sent.
struct MockRpc {
    url: String,
    node: Arc<Shared>,
}

type Shared = (Mutex<Vec<Transaction>>, Mutex<Option<(Pubkey, Vec<u8>)>>);

fn respond(method: &str, params: &Value, node: &Shared) -> Result<Value, String> {
    let (sent, registry) = node;
    let ctx = |value: Value| json!({ "context": { "slot": 1 }, "value": value });
    Ok(match method {
        "getAccountInfo" => ctx(match &*registry.lock().unwrap() {
            None => Value::Null,
            Some((owner, data)) => json!({
                "lamports": 1_684_320, "owner": owner.to_string(),
                "data": [BASE64.encode(data), "base64"],
                "executable": false, "rentEpoch": 0, "space": data.len(),
            }),
        }),
        "getBalance" => ctx(json!(0)),
        "getMinimumBalanceForRentExemption" => json!(1_684_320),
        "getLatestBlockhash" => ctx(json!({
            "blockhash": Pubkey::new_from_array([7; 32]).to_string(),
            "lastValidBlockHeight": 1000,
        })),
        "getBlockHeight" => json!(10),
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

fn serve(mut stream: TcpStream, node: &Shared) {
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
    fn start() -> Self {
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

struct Fixture {
    dir: PathBuf,
    rpc: MockRpc,
    program_id: Pubkey,
    /// Stands in for a hardware wallet: the CLI is given its address only.
    wallet: Keypair,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("pq-reg-e2e-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self {
            dir,
            rpc: MockRpc::start(),
            program_id: Pubkey::new_unique(),
            wallet: Keypair::new(),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// The imported key's holder makes the key and its self-check signature
    /// (`key.pk`, `key.sig`); the wallet's keypair is written for `wallet_sign`,
    /// which stands in for the hardware wallet. Both stand-ins live here, not
    /// in the released tool, because the holder's secret key is never needed.
    fn holder_files(&self) {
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
        fs::write(&pass, "correct horse battery staple\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&pass, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    fn cli(&self, args: &[&str]) -> Output {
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

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// The value printed after `label` on its line.
fn field(output: &str, label: &str) -> String {
    output
        .lines()
        .find_map(|l| l.strip_prefix(label))
        .unwrap_or_else(|| panic!("no {label:?} in:\n{output}"))
        .trim()
        .to_string()
}

/// `register` of the wallet with `extra` arguments, such as `--sign-only`.
fn register(f: &Fixture, key_file: &Path, extra: &[&str]) -> Output {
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

#[test]
fn register_without_the_seed_then_sign_only_and_signer() {
    let f = Fixture::new("ok");
    f.holder_files();
    let key_file = f.path("keys.json");
    let address = f.wallet.pubkey().to_string();

    // Nothing can be sent: the wallet's signature is missing.
    let out = register(&f, &key_file, &[]);
    assert!(!out.status.success());
    assert!(text(&out).contains("--sign-only"), "{}", text(&out));

    let out = register(&f, &key_file, &["--sign-only"]);
    let printed = text(&out);
    assert!(out.status.success(), "{printed}");
    assert!(printed.contains("not sent"), "{printed}");
    assert!(f.rpc.node.0.lock().unwrap().is_empty());
    // An unsent root has no key file yet, so a rerun is not blocked.
    assert!(!key_file.exists());
    assert!(printed.contains("no key file written"), "{printed}");
    assert_eq!(field(&printed, "missing:"), address);

    // The wallet signs the message elsewhere; the same command with the
    // printed blockhash and the signature rebuilds the transaction and sends it.
    let message = BASE64
        .decode(field(&printed, "message to sign (base64):"))
        .unwrap();
    let blockhash = field(&printed, "blockhash:");
    let nonce = field(&printed, "lock-nonce:").to_string();
    assert!(
        printed.contains(&format!("--lock-nonce {nonce}")),
        "{printed}"
    );
    let signature = f.wallet.sign_message(&message).to_string();
    let out = register(
        &f,
        &key_file,
        &[
            "--blockhash",
            &blockhash,
            "--lock-nonce",
            &nonce,
            "--signer",
            &format!("{address}={signature}"),
        ],
    );
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("registered:"), "{}", text(&out));
    assert!(key_file.exists());

    // The node got the very transaction that was signed, for the registry
    // program, with `Create` last.
    let sent = f.rpc.node.0.lock().unwrap();
    assert_eq!(sent.len(), 1);
    let tx = &sent[0];
    assert_eq!(tx.message_data(), message);
    assert!(tx.signatures[0].verify(f.wallet.pubkey().as_ref(), &message));
    let last = tx.message.instructions.last().unwrap();
    assert_eq!(
        tx.message.account_keys[usize::from(last.program_id_index)],
        f.program_id
    );
}

#[test]
fn signer_refuses_a_signature_of_another_key() {
    let f = Fixture::new("bad");
    f.holder_files();
    let key_file = f.path("keys.json");
    let printed = text(&register(&f, &key_file, &["--sign-only"]));
    let message = BASE64
        .decode(field(&printed, "message to sign (base64):"))
        .unwrap();
    let blockhash = field(&printed, "blockhash:");
    let address = f.wallet.pubkey().to_string();

    let forged = Keypair::new().sign_message(&message).to_string();
    let out = register(
        &f,
        &key_file,
        &[
            "--blockhash",
            &blockhash,
            "--signer",
            &format!("{address}={forged}"),
        ],
    );
    assert!(!out.status.success());
    assert!(text(&out).contains("invalid signature"), "{}", text(&out));
    // Without a signature at all, the hint is another one.
    let out = register(&f, &key_file, &["--blockhash", &blockhash]);
    assert!(text(&out).contains("missing signature"), "{}", text(&out));
    // Not a required signer.
    let other = Pubkey::new_unique();
    let sig = f.wallet.sign_message(&message).to_string();
    let out = register(
        &f,
        &key_file,
        &[
            "--blockhash",
            &blockhash,
            "--signer",
            &format!("{other}={sig}"),
        ],
    );
    assert!(
        text(&out).contains("not a required signer"),
        "{}",
        text(&out)
    );
    // A signature made for another blockhash does not fit.
    let out = register(
        &f,
        &key_file,
        &[
            "--blockhash",
            &Pubkey::new_unique().to_string(),
            "--signer",
            &format!("{address}={sig}"),
        ],
    );
    assert!(text(&out).contains("invalid signature"), "{}", text(&out));
    assert!(f.rpc.node.0.lock().unwrap().is_empty());
}

/// Makes the registry hold the lock of the passphrase in `holder_files`, and
/// returns its nonce.
fn registered(f: &Fixture) -> [u8; 16] {
    use solana_pq_key_registry_interface::state::{Registry, ACCOUNT_LEN};
    use solana_pq_key_registry_keygen::derive::LockSecret;

    let address = f.wallet.pubkey();
    let nonce = [5u8; 16];
    let secret =
        LockSecret::from_passphrase("correct horse battery staple", &address.to_bytes()).unwrap();
    let reg = Registry {
        account_version: 1,
        bump: 0,
        wallet: address.to_bytes(),
        root: [1; 32],
        lock_nonce: nonce,
        lock: secret.lock(&nonce),
    };
    let mut data = vec![0u8; ACCOUNT_LEN];
    reg.pack(&mut data).unwrap();
    *f.rpc.node.1.lock().unwrap() = Some((f.program_id, data));
    nonce
}

/// `update` of the wallet to the imported key, with `extra` arguments.
fn update(f: &Fixture, extra: &[&str]) -> Output {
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
fn close(f: &Fixture, extra: &[&str]) -> Output {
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

/// An `update` or `close` left unsent contains the current unlock, and says
/// so; `register` has nothing to warn about.
#[test]
fn an_unsent_update_warns_that_it_contains_the_unlock() {
    let f = Fixture::new("warn");
    f.holder_files();
    registered(&f);

    let update = update(&f, &["--sign-only"]);
    let printed = text(&update);
    assert!(update.status.success(), "{printed}");
    assert!(printed.contains("not sent"), "{printed}");
    assert!(printed.contains("contains the current unlock"), "{printed}");

    let close = close(&f, &["--sign-only"]);
    assert!(
        text(&close).contains("contains the current unlock"),
        "{}",
        text(&close)
    );
    assert!(f.rpc.node.0.lock().unwrap().is_empty());
}

/// A failure before anything is sent reveals no unlock, so it must not say so.
#[test]
fn a_missing_signature_is_not_reported_as_a_revealed_unlock() {
    let f = Fixture::new("local");
    f.holder_files();
    registered(&f);

    for out in [close(&f, &[]), update(&f, &[])] {
        let printed = text(&out);
        assert!(!out.status.success(), "{printed}");
        assert!(printed.contains("missing signature"), "{printed}");
        assert!(!printed.contains("revealed"), "{printed}");
    }
    assert!(f.rpc.node.0.lock().unwrap().is_empty());
}

/// A `--signer` for an address that is signed here would replace a valid
/// signature, so it is refused, and so is the same address twice.
#[test]
fn signer_refuses_an_address_that_is_already_signed() {
    let f = Fixture::new("dup");
    f.holder_files();
    let key_file = f.path("keys.json");
    let payer = Keypair::new();
    write_keypair_file(&payer, f.path("payer.json")).unwrap();
    let fee_payer = f.path("payer.json").display().to_string();
    let hash = Pubkey::new_unique().to_string();
    let sig = payer.sign_message(b"x").to_string();

    let out = register(
        &f,
        &key_file,
        &[
            "--fee-payer",
            &fee_payer,
            "--blockhash",
            &hash,
            "--signer",
            &format!("{}={sig}", payer.pubkey()),
        ],
    );
    assert!(text(&out).contains("already signed"), "{}", text(&out));

    let wallet = f.wallet.pubkey();
    let twice = format!("{wallet}={sig}");
    let out = register(
        &f,
        &key_file,
        &["--blockhash", &hash, "--signer", &twice, "--signer", &twice],
    );
    assert!(text(&out).contains("given twice"), "{}", text(&out));
    assert!(f.rpc.node.0.lock().unwrap().is_empty());
}

/// `update` is rebuilt from the blockhash and the nonce that `--sign-only`
/// printed, and sent with the wallet's signature; `close` has no nonce.
#[test]
fn update_and_close_sign_only_then_signer() {
    let f = Fixture::new("update");
    f.holder_files();
    registered(&f);
    let address = f.wallet.pubkey().to_string();

    let printed = text(&update(&f, &["--sign-only"]));
    let message = BASE64
        .decode(field(&printed, "message to sign (base64):"))
        .unwrap();
    let blockhash = field(&printed, "blockhash:");
    let nonce = field(&printed, "lock-nonce:").to_string();
    let signature = f.wallet.sign_message(&message).to_string();
    let out = update(
        &f,
        &[
            "--blockhash",
            &blockhash,
            "--lock-nonce",
            &nonce,
            "--signer",
            &format!("{address}={signature}"),
        ],
    );
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(f.rpc.node.0.lock().unwrap().len(), 1);
    assert_eq!(f.rpc.node.0.lock().unwrap()[0].message_data(), message);

    let printed = text(&close(&f, &["--sign-only"]));
    assert!(!printed.contains("--lock-nonce"), "{printed}");
    let message = BASE64
        .decode(field(&printed, "message to sign (base64):"))
        .unwrap();
    let blockhash = field(&printed, "blockhash:");
    let signature = f.wallet.sign_message(&message).to_string();
    let out = close(
        &f,
        &[
            "--blockhash",
            &blockhash,
            "--signer",
            &format!("{address}={signature}"),
        ],
    );
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(f.rpc.node.0.lock().unwrap().len(), 2);
}

/// The lock that is registered now has a public unlock, so `update` refuses
/// its nonce for the next lock.
#[test]
fn update_refuses_the_current_lock_nonce() {
    let f = Fixture::new("current");
    f.holder_files();
    let current = registered(&f);
    let out = update(
        &f,
        &[
            "--sign-only",
            "--blockhash",
            &Pubkey::new_unique().to_string(),
            "--lock-nonce",
            &BASE64.encode(current),
        ],
    );
    assert!(!out.status.success());
    assert!(text(&out).contains("is the current one"), "{}", text(&out));
}
