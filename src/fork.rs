//! Fork simulation as a library call (used by `ptxsim_serve` and the `ptxsim_fork` CLI: ONE code path).
//!
//! Input JSON (what the wallet sends; nothing from a dapp form, see `trace.input`):
//!   {"payer": "<optional, default = tx fee payer>", "tx": "<base64 wire tx>",
//!    "decrypt_seeds": {"name": "<64 hex ed25519 seed>"},
//!    "wallet_notes": [{"nullifier": "<hex>", "amount": "<u64>", "mint": "<address>"}]   // optional: this wallet's own unspent notes
//!   }
//! Output JSON: {ok, cu, error, logs[], changed[], events[], effects[], trace{...}}.
//! `trace` is a pure function of (tx bytes, seeds, chain state at `trace.accounts.slot`): no timings, no randomness.
use base64::Engine;
use litesvm::LiteSVM;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use solana_account::Account;
use solana_address::Address;
use solana_transaction::versioned::VersionedTransaction;
use std::collections::BTreeMap;
use std::str::FromStr;

/// Keep in sync with Cargo.lock (a unit test checks it).
pub const LITESVM_VERSION: &str = "0.18.2";
const UPGRADEABLE_LOADER: &str = "BPFLoaderUpgradeab1e11111111111111111111111";
const LOADER_V2: &str = "BPFLoader2111111111111111111111111111111111";
const WALLET_KEYS: [&str; 4] = ["payer", "tx", "decrypt_seeds", "wallet_notes"];

pub fn sha256_hex(b: &[u8]) -> String {
    Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect()
}

/// Where chain state comes from. Two implementations: Helius RPC (real) and a LiteSVM snapshot (tests).
pub trait ChainSource {
    /// Human-readable source label, printed in the trace.
    fn label(&self) -> String;
    fn accounts(&mut self, keys: &[Address]) -> Result<Vec<Option<Account>>, String>;
    fn slot_time(&mut self) -> Result<(u64, i64), String>;
}

pub struct RpcSource { pub url: String, pub cluster: String }

impl RpcSource {
    pub fn new(cluster: &str, helius_key: &str) -> Result<Self, String> {
        if cluster != "devnet" && cluster != "mainnet" { return Err("cluster must be devnet or mainnet".into()); }
        Ok(Self { url: format!("https://{cluster}.helius-rpc.com/?api-key={helius_key}"), cluster: cluster.into() })
    }
    fn rpc(&self, method: &str, params: Value) -> Result<Value, String> {
        // curl honours the sandbox proxy and CA bundle; the key never reaches any output.
        // Hosted (serverless) runtimes have no curl: fall back to ureq (same request).
        let body = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}).to_string();
        let out_stdout: Vec<u8> = match std::process::Command::new("curl")
            .args(["-sS", "-m", "60", "-X", "POST", &self.url, "-H", "content-type: application/json", "-d", &body])
            .output() {
            Ok(o) => o.stdout,
            Err(_) => {
                let r = ureq::post(&self.url).timeout(std::time::Duration::from_secs(60)).set("content-type", "application/json")
                    .send_string(&body).map_err(|_| format!("rpc {method}: request failed"))?;
                let mut buf = Vec::new();
                std::io::Read::read_to_end(&mut r.into_reader(), &mut buf).map_err(|_| format!("rpc {method}: read failed"))?;
                buf
            }
        };
        let v: Value = serde_json::from_slice(&out_stdout).map_err(|_| format!("rpc {method}: bad response"))?;
        Ok(v["result"].clone())
    }
}

impl ChainSource for RpcSource {
    fn label(&self) -> String { format!("Helius {} getMultipleAccounts (key not shown)", self.cluster) }
    fn accounts(&mut self, keys: &[Address]) -> Result<Vec<Option<Account>>, String> {
        let list: Vec<String> = keys.iter().map(|k| k.to_string()).collect();
        let r = self.rpc("getMultipleAccounts", json!([list, {"encoding":"base64"}]))?;
        let arr = r["value"].as_array().ok_or("getMultipleAccounts: no value")?;
        arr.iter().map(|v| {
            if v.is_null() { return Ok(None); }
            let data = base64::engine::general_purpose::STANDARD.decode(v["data"][0].as_str().ok_or("data")?).map_err(|e| e.to_string())?;
            Ok(Some(Account {
                lamports: v["lamports"].as_u64().ok_or("lamports")?,
                data,
                owner: Address::from_str(v["owner"].as_str().ok_or("owner")?).map_err(|e| e.to_string())?,
                executable: v["executable"].as_bool().unwrap_or(false),
                rent_epoch: 0,
            }))
        }).collect()
    }
    fn slot_time(&mut self) -> Result<(u64, i64), String> {
        let slot = self.rpc("getSlot", json!([]))?.as_u64().ok_or("slot")?;
        let ts = self.rpc("getBlockTime", json!([slot]))?.as_i64().unwrap_or(1_763_500_000);
        Ok((slot, ts))
    }
}

/// Offline source: the accounts of an existing LiteSVM (used by tests; same code path as RPC afterwards).
pub struct SnapshotSource<'a> { pub svm: &'a LiteSVM, pub slot: u64, pub unix_timestamp: i64 }

impl ChainSource for SnapshotSource<'_> {
    fn label(&self) -> String { "offline LiteSVM snapshot (test)".into() }
    fn accounts(&mut self, keys: &[Address]) -> Result<Vec<Option<Account>>, String> {
        Ok(keys.iter().map(|k| self.svm.get_account(k)).collect())
    }
    fn slot_time(&mut self) -> Result<(u64, i64), String> { Ok((self.slot, self.unix_timestamp)) }
}

/// Seed as 64 hex chars (ed25519 seed) or a base58 keypair (DEVNET_TEST_SECRET style).
pub fn parse_key(s: &str) -> Result<solana_keypair::Keypair, String> {
    let s = s.trim();
    if s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()) {
        let seed: Vec<u8> = (0..64).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string())).collect::<Result<_, _>>()?;
        Ok(solana_keypair::Keypair::new_from_array(seed.try_into().unwrap()))
    } else {
        std::panic::catch_unwind(|| solana_keypair::Keypair::from_base58_string(s)).map_err(|_| "key must be 64 hex chars or a base58 keypair".to_string())
    }
}

/// CLI input builder: tx file (base64 text) + seed file -> the same JSON the browser service receives.
pub fn input_from_files(tx_file: &str, seed_file: Option<&str>, notes_file: Option<&str>) -> Result<Value, String> {
    let tx = std::fs::read_to_string(tx_file).map_err(|e| format!("{tx_file}: {e}"))?;
    let mut v = json!({"tx": tx.trim()});
    if let Some(sf) = seed_file {
        let s = std::fs::read_to_string(sf).map_err(|e| format!("{sf}: {e}"))?;
        let kp = parse_key(&s)?;
        let seed: String = kp.secret_bytes().iter().map(|b| format!("{b:02x}")).collect();
        v["decrypt_seeds"] = json!({"you": seed});
    }
    if let Some(nf) = notes_file {
        v["wallet_notes"] = serde_json::from_slice(&std::fs::read(nf).map_err(|e| format!("{nf}: {e}"))?).map_err(|e| e.to_string())?;
    }
    Ok(v)
}

/// Real run against Helius.
pub fn run(input: &Value, cluster: &str, helius_key: &str) -> Result<Value, String> {
    let mut src = RpcSource::new(cluster, helius_key)?;
    simulate(input, &mut src)
}

fn acct_json(a: &Account) -> Value {
    json!({"owner": a.owner.to_string(), "lamports": a.lamports, "executable": a.executable, "data_len": a.data.len(), "data_sha256": sha256_hex(&a.data)})
}

pub fn simulate(input: &Value, src: &mut dyn ChainSource) -> Result<Value, String> {
    // ---- (a) input
    let tx_b64 = input["tx"].as_str().ok_or("tx missing")?;
    let bytes = base64::engine::general_purpose::STANDARD.decode(tx_b64).map_err(|e| e.to_string())?;
    let tx: VersionedTransaction = wincode::deserialize::<VersionedTransaction>(&bytes).map_err(|e| format!("tx parse failed: {e}"))?;
    let received: Vec<String> = input.as_object().map(|m| m.keys().cloned().collect()).unwrap_or_default();
    let extra: Vec<&String> = received.iter().filter(|k| !WALLET_KEYS.contains(&k.as_str())).collect();
    let seed_names: Vec<String> = input["decrypt_seeds"].as_object().map(|m| m.keys().cloned().collect()).unwrap_or_default();
    let note_count = match &input["wallet_notes"] { Value::Array(a) => a.len(), Value::Object(m) => m.values().filter_map(|v| v.as_array()).map(|a| a.len()).sum(), _ => 0 };
    let t_input = json!({
        "tx_sha256": sha256_hex(&bytes), "tx_len": bytes.len(),
        "received_keys": received,
        "decrypt_seed_names": seed_names, "decrypt_seeds_shown": "never (names only)",
        "wallet_notes_count": note_count,
        "form_values_received": if extra.is_empty() { json!("none") } else { json!(extra) },
    });

    // ---- (b) tx decode
    let keys = tx.message.static_account_keys().to_vec();
    let payer = match input["payer"].as_str() { Some(p) => Address::from_str(p).map_err(|e| e.to_string())?, None => keys[0] };
    let t_accounts_list: Vec<Value> = keys.iter().enumerate().map(|(i, k)| json!({
        "index": i, "address": k.to_string(), "signer": tx.message.is_signer(i),
        "writable": tx.message.is_maybe_writable(i, None)})).collect();
    let t_ixs: Vec<Value> = tx.message.instructions().iter().enumerate().map(|(i, ix)| json!({
        "index": i, "program_id": keys.get(ix.program_id_index as usize).map(|k| k.to_string()),
        "accounts": ix.accounts.iter().map(|a| keys.get(*a as usize).map(|k| k.to_string())).collect::<Vec<_>>(),
        "data_len": ix.data.len(), "data_sha256": sha256_hex(&ix.data)})).collect();
    let n_lookups = tx.message.address_table_lookups().map_or(0, |l| l.len());
    let t_decode = json!({
        "message_version": if matches!(tx.message, solana_message::VersionedMessage::V1(_)) { "v1" } else { "legacy/v0" },
        "signatures": tx.signatures.len(), "accounts": t_accounts_list, "instructions": t_ixs,
        "address_table_lookups": n_lookups,
        "note": if n_lookups > 0 { "address-table accounts are NOT imported (static keys only)" } else { "" },
    });

    // ---- (c) import accounts + (d) VM
    let mut svm = LiteSVM::new().with_sigverify(false).with_blockhash_check(false);
    let accts = src.accounts(&keys)?;
    let (mut program_id, mut tree_id) = (None, None);
    let mut t_imported: Vec<Value> = vec![];
    let mut t_programs: Vec<Value> = vec![];
    for (k, a) in keys.iter().zip(accts) {
        let Some(a) = a else {
            t_imported.push(json!({"address": k.to_string(), "found": false, "role": "absent from chain source"}));
            continue;
        };
        let mut item = acct_json(&a);
        item["address"] = json!(k.to_string()); item["found"] = json!(true);
        if a.executable && a.owner.to_string() == UPGRADEABLE_LOADER {
            let pd = Address::try_from(&a.data[4..36]).map_err(|_| "programdata addr")?;
            let pda = src.accounts(&[pd])?.remove(0).ok_or("programdata missing")?;
            let elf = &pda.data[45..];
            svm.add_program(*k, elf).map_err(|e| format!("add program: {e:?}"))?;
            program_id = Some(*k);
            item["role"] = json!("program (upgradeable loader)");
            item["programdata"] = json!({"address": pd.to_string(), "account": acct_json(&pda)});
            t_programs.push(json!({"address": k.to_string(), "source": format!("{} programdata {pd}", src.label()), "elf_len": elf.len(), "elf_sha256": sha256_hex(elf)}));
        } else if a.executable && a.owner.to_string() == LOADER_V2 {
            svm.add_program(*k, &a.data).map_err(|e| format!("add program: {e:?}"))?;
            program_id = Some(*k);
            item["role"] = json!("program (loader v2)");
            t_programs.push(json!({"address": k.to_string(), "source": src.label(), "elf_len": a.data.len(), "elf_sha256": sha256_hex(&a.data)}));
        } else if a.executable {
            item["role"] = json!("builtin/native program, bundled in LiteSVM (not imported)");
        } else {
            if tree_id.is_none() { tree_id = spr_interface::state::read_tree_id(&a.data); }
            item["role"] = json!("state account (imported as is)");
            svm.set_account(*k, a).map_err(|e| format!("{e:?}"))?;
        }
        t_imported.push(item);
    }
    let (slot, ts) = src.slot_time()?;
    let mut clock = svm.get_sysvar::<solana_clock::Clock>();
    clock.slot = slot; clock.unix_timestamp = ts; clock.epoch = slot / 432_000;
    svm.set_sysvar(&clock);
    let mut payer_funded = false;
    if svm.get_account(&payer).is_none() {
        svm.set_account(payer, Account { lamports: 10_000_000_000, data: vec![], owner: Address::default(), executable: false, rent_epoch: 0 }).map_err(|e| format!("{e:?}"))?;
        payer_funded = true;
    }
    let t_vm = json!({
        "litesvm_version": LITESVM_VERSION, "sigverify": false, "blockhash_check": false,
        "clock": {"slot": slot, "unix_timestamp": ts, "epoch": slot / 432_000},
        "programs_loaded": t_programs,
        "payer": payer.to_string(), "payer_funded_inside_fork_only": payer_funded,
    });

    // ---- (e) execution
    let sim = crate::engine::simulate_on(&svm, tx.clone());
    let t_exec = json!({"success": sim.success, "error": sim.error.as_ref().map(|e| e.to_string()),
        "compute_units": sim.compute_units, "fee_lamports": sim.fee, "logs": sim.logs});

    // ---- (f) events, (g) decryption per output, wallet-style effects
    let mut events_summary = vec![];
    let mut t_events = Value::Null;
    let mut t_decrypt: Vec<Value> = vec![];
    let mut effects: Vec<Value> = vec![];
    if sim.success {
        if let (Some(pid), Some(tid)) = (program_id, tree_id) {
            let mut seeds: Vec<(String, String)> = input["decrypt_seeds"].as_object().map(|m| m.iter().map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_string())).collect()).unwrap_or_default();
            if seeds.is_empty() { seeds.push(("(no key given)".into(), String::new())); }
            for (name, s) in &seeds {
                if s.is_empty() { t_decrypt.push(json!({"user": name, "tried": false})); continue; }
                let kp = parse_key(s)?;
                let sk = spr_keypair::ShieldedKeypair::from_keypair(&kp).map_err(|e| format!("{e:?}"))?;
                let uk = spr_transaction::LocalShieldedKeys::from_keypair(&sk).map_err(|e| format!("{e:?}"))?;
                let tr = crate::opaque::trace_events(&sim, &tx, pid, tid, &uk).map_err(|e| e.to_string())?;
                if t_events.is_null() {
                    t_events = json!({
                        "pool_program": pid.to_string(), "tree_id": tid,
                        "outputs": tr.outputs.iter().map(|o| json!({"event": o.event_index, "output": o.output_index, "view_tag": o.view_tag_hex,
                            "ciphertext_len": o.ciphertext_len, "ciphertext_prefix_hex": o.ciphertext_prefix_hex, "commitment_onchain": o.onchain_commitment_hex})).collect::<Vec<_>>(),
                        "input_nullifiers": tr.input_nullifiers,
                        "public_spl_legs": tr.spl_transfers.iter().map(|(d, a, m)| json!({"is_deposit": d, "amount": a.to_string(), "mint": m})).collect::<Vec<_>>(),
                    });
                }
                let outs: Vec<Value> = tr.outputs.iter().map(|o| match &o.decoded {
                    Some(d) => json!({"output": o.output_index, "tried": "your key", "result": "ok", "mint": d.mint.to_string(), "amount": d.amount.to_string(),
                        "commitment_recomputed": d.recomputed_commitment_hex, "commitment_onchain": o.onchain_commitment_hex,
                        "commitment_match": d.commitment_matches, "owner_is_your_key": d.owner_is_this_key}),
                    None => json!({"output": o.output_index, "tried": "your key", "result": "fail (not decryptable by your key)", "commitment_onchain": o.onchain_commitment_hex}),
                }).collect();
                t_decrypt.push(json!({"user": name, "unknown_asset_ids_left_out": tr.unknown_asset_ids, "outputs": outs}));
                // received = decoded AND commitment matches AND owned by this key
                let mut received: BTreeMap<String, u128> = BTreeMap::new();
                let mut n_received = 0usize;
                for o in &tr.outputs {
                    if let Some(d) = &o.decoded {
                        if d.commitment_matches && d.owner_is_this_key { *received.entry(d.mint.to_string()).or_default() += d.amount as u128; n_received += 1; }
                    }
                }
                let not_yours = tr.outputs.len() - n_received;
                events_summary.push(json!({"user": name, "outputs_total": tr.outputs.len(), "decryptable": n_received, "not_decryptable": not_yours,
                    "received": received.iter().map(|(m, a)| json!({"mint": m, "amount": a.to_string()})).collect::<Vec<_>>()}));
                // wallet-style: spent = the wallet's own unspent notes whose nullifier appears among the tx inputs
                let wn = if input["wallet_notes"].is_object() { &input["wallet_notes"][name.as_str()] } else { &input["wallet_notes"] }; // object = per-seed notes, array = single wallet
                let mut spent: BTreeMap<String, u128> = BTreeMap::new();
                let mut n_spent = 0usize;
                let mut before: BTreeMap<String, u128> = BTreeMap::new();
                if let Some(notes) = wn.as_array() {
                    for n in notes {
                        let (nf, amt, mint) = (n["nullifier"].as_str().unwrap_or(""), n["amount"].as_str().map(|s| s.parse::<u128>().unwrap_or(0)).or(n["amount"].as_u64().map(|x| x as u128)).unwrap_or(0), n["mint"].as_str().unwrap_or("").to_string());
                        *before.entry(mint.clone()).or_default() += amt;
                        if tr.input_nullifiers.iter().any(|x| x.eq_ignore_ascii_case(nf)) { *spent.entry(mint).or_default() += amt; n_spent += 1; }
                    }
                }
                let mints: std::collections::BTreeSet<&String> = before.keys().chain(received.keys()).chain(spent.keys()).collect();
                let net: Vec<Value> = mints.iter().map(|m| {
                    let b = before.get(*m).copied().unwrap_or(0);
                    let s = spent.get(*m).copied().unwrap_or(0);
                    let r = received.get(*m).copied().unwrap_or(0);
                    json!({"mint": m, "before": if wn.is_array() { json!(b.to_string()) } else { Value::Null },
                        "spent": s.to_string(), "received": r.to_string(),
                        "after": if wn.is_array() { json!((b + r - s).to_string()) } else { Value::Null },
                        "delta": (r as i128 - s as i128).to_string()})
                }).collect();
                effects.push(json!({"user": name,
                    "notes_spent_by_you": n_spent, "inputs_in_tx": tr.input_nullifiers.len(),
                    "inputs_not_matched_to_your_wallet_notes": tr.input_nullifiers.len() - n_spent,
                    "notes_received_by_you": n_received, "outputs_not_yours": not_yours,
                    "net": net, "fee_lamports": sim.fee,
                    "before_known": wn.is_array()}));
            }
        }
    }
    // ---- (h) balance diff
    let t_diff: Vec<Value> = sim.accounts.iter().map(|d| {
        let pre = d.pre.as_ref();
        json!({"address": d.address.to_string(), "lamports_pre": pre.map(|a| a.lamports), "lamports_post": d.post.lamports,
            "lamports_delta": d.lamports_delta().to_string(), "data_len_pre": pre.map(|a| a.data.len()), "data_len_post": d.post.data.len(),
            "data_sha256_pre": pre.map(|a| sha256_hex(&a.data)), "data_sha256_post": sha256_hex(&d.post.data), "data_changed": d.data_changed()})
    }).collect();
    let changed: Vec<Value> = sim.accounts.iter().filter(|d| d.lamports_delta() != 0 || d.data_changed())
        .map(|d| json!({"address": d.address.to_string(), "lamports_delta": d.lamports_delta(), "data_changed": d.data_changed()})).collect();
    let trace = json!({
        "version": 1,
        "input": t_input, "decode": t_decode,
        "accounts": {"source": src.label(), "slot": slot, "imported": t_imported},
        "vm": t_vm, "execution": t_exec, "events": t_events, "decryption": t_decrypt, "balance_diff": t_diff,
    });
    Ok(json!({"ok": sim.success, "cu": sim.compute_units, "error": sim.error.as_ref().map(|e| e.to_string()),
        "logs": sim.logs.iter().take(20).collect::<Vec<_>>(), "changed": changed, "events": events_summary, "effects": effects, "trace": trace}))
}

fn s(v: &Value) -> String { match v { Value::String(x) => x.clone(), Value::Null => "-".into(), o => o.to_string() } }
fn short(a: &str) -> String { if a.len() > 12 { format!("{}..{}", &a[..4], &a[a.len() - 4..]) } else { a.to_string() } }

/// Step-by-step text rendering of `trace` (CLI). The web card renders the same JSON.
pub fn render_trace(r: &Value) -> String {
    use std::fmt::Write;
    let t = &r["trace"];
    let mut o = String::new();
    let _ = writeln!(o, "STEP 1  INPUT   tx sha256 {}  ({} bytes)", s(&t["input"]["tx_sha256"]), s(&t["input"]["tx_len"]));
    let _ = writeln!(o, "        received keys: {}   decrypt seeds: {} ({})   form values received: {}", s(&t["input"]["received_keys"]), s(&t["input"]["decrypt_seed_names"]), s(&t["input"]["decrypt_seeds_shown"]), s(&t["input"]["form_values_received"]));
    let _ = writeln!(o, "STEP 2  DECODE  {} signatures, {} accounts, {} instructions", s(&t["decode"]["signatures"]), t["decode"]["accounts"].as_array().map_or(0, |a| a.len()), t["decode"]["instructions"].as_array().map_or(0, |a| a.len()));
    for ix in t["decode"]["instructions"].as_array().into_iter().flatten() {
        let _ = writeln!(o, "          ix{} program {}  {} accounts  data {} bytes (sha256 {})", s(&ix["index"]), s(&ix["program_id"]), ix["accounts"].as_array().map_or(0, |a| a.len()), s(&ix["data_len"]), short(&s(&ix["data_sha256"])));
    }
    let _ = writeln!(o, "STEP 3  ACCOUNTS IMPORTED from {} at slot {}", s(&t["accounts"]["source"]), s(&t["accounts"]["slot"]));
    for a in t["accounts"]["imported"].as_array().into_iter().flatten() {
        if a["found"] == json!(true) {
            let _ = writeln!(o, "          {}  {}  owner {}  {} lamports  {} data bytes  sha256 {}", s(&a["address"]), s(&a["role"]), short(&s(&a["owner"])), s(&a["lamports"]), s(&a["data_len"]), short(&s(&a["data_sha256"])));
        } else {
            let _ = writeln!(o, "          {}  {}", s(&a["address"]), s(&a["role"]));
        }
    }
    let _ = writeln!(o, "STEP 4  VM      LiteSVM {}  clock slot {}  payer funded inside the fork: {}", s(&t["vm"]["litesvm_version"]), s(&t["vm"]["clock"]["slot"]), s(&t["vm"]["payer_funded_inside_fork_only"]));
    for p in t["vm"]["programs_loaded"].as_array().into_iter().flatten() {
        let _ = writeln!(o, "          program {}  ELF {} bytes  sha256 {}  from {}", s(&p["address"]), s(&p["elf_len"]), s(&p["elf_sha256"]), s(&p["source"]));
    }
    let _ = writeln!(o, "STEP 5  EXECUTION  {}  CU {}  fee {} lamports  error {}", if t["execution"]["success"] == json!(true) { "SUCCESS" } else { "FAILED" }, s(&t["execution"]["compute_units"]), s(&t["execution"]["fee_lamports"]), s(&t["execution"]["error"]));
    for l in t["execution"]["logs"].as_array().into_iter().flatten() { let _ = writeln!(o, "          {}", s(l)); }
    if !t["events"].is_null() {
        let _ = writeln!(o, "STEP 6  EVENTS  pool {} tree {}", s(&t["events"]["pool_program"]), s(&t["events"]["tree_id"]));
        for x in t["events"]["outputs"].as_array().into_iter().flatten() {
            let _ = writeln!(o, "          output {}  ciphertext {} bytes  {}...  commitment {}", s(&x["output"]), s(&x["ciphertext_len"]), s(&x["ciphertext_prefix_hex"]), short(&s(&x["commitment_onchain"])));
        }
        let _ = writeln!(o, "          inputs spent (nullifiers): {}", t["events"]["input_nullifiers"].as_array().map_or(0, |a| a.len()));
    }
    for d in t["decryption"].as_array().into_iter().flatten() {
        let _ = writeln!(o, "STEP 7  DECRYPT as '{}'", s(&d["user"]));
        for x in d["outputs"].as_array().into_iter().flatten() {
            if x["result"] == json!("ok") {
                let _ = writeln!(o, "          output {}: ok  mint {}  amount {}  commitment recomputed {} vs on-chain {} -> match {}", s(&x["output"]), short(&s(&x["mint"])), s(&x["amount"]), short(&s(&x["commitment_recomputed"])), short(&s(&x["commitment_onchain"])), s(&x["commitment_match"]));
            } else {
                let _ = writeln!(o, "          output {}: {}", s(&x["output"]), s(&x["result"]));
            }
        }
    }
    let _ = writeln!(o, "STEP 8  BALANCE DIFF of every writable account touched");
    for d in t["balance_diff"].as_array().into_iter().flatten() {
        let _ = writeln!(o, "          {}  lamports {} -> {} ({})  data {} -> {} bytes  changed {}", s(&d["address"]), s(&d["lamports_pre"]), s(&d["lamports_post"]), s(&d["lamports_delta"]), s(&d["data_len_pre"]), s(&d["data_len_post"]), s(&d["data_changed"]));
    }
    for e in r["effects"].as_array().into_iter().flatten() {
        let _ = writeln!(o, "EFFECT as '{}': spent by you {} note(s) ({} input(s) in tx), received by you {} note(s), outputs not yours {}, fee {} lamports", s(&e["user"]), s(&e["notes_spent_by_you"]), s(&e["inputs_in_tx"]), s(&e["notes_received_by_you"]), s(&e["outputs_not_yours"]), s(&e["fee_lamports"]));
        for n in e["net"].as_array().into_iter().flatten() {
            let _ = writeln!(o, "          {}: before {} -> after {}  (spent {}, received {}, net {})", short(&s(&n["mint"])), s(&n["before"]), s(&n["after"]), s(&n["spent"]), s(&n["received"]), s(&n["delta"]));
        }
    }
    o
}
