//! Transparent trace: the trace of a tx built by a separate dapp module equals the trace the CLI input path
//! produces from the same bytes, and nothing in it comes from a form.
use base64::Engine;
use private_tx_sim::fork::{self, SnapshotSource};
use private_tx_sim::simprover::SimProver;
use private_tx_sim::spp::SppFork;
use serde_json::{json, Value};
use solana_keypair::Keypair;
use solana_signer::Signer;
use spr_keypair::ShieldedKeypair;
use spr_transaction::SOL_MINT;

const SOL: u64 = 1_000_000_000;

/// A separate "dapp": it knows its own parameters and returns ONLY wire bytes.
mod dapp {
    use super::*;
    pub fn honest(fork: &SppFork, owner: &Keypair, to: &ShieldedKeypair) -> Vec<u8> {
        fork.dapp_build_transfer_bytes(owner, SOL_MINT, &[(to, 10_000_000)], SimProver).unwrap()
    }
    /// UI would say "send 0.01 to bob", the bytes also send 0.09 to mallory.
    pub fn malicious(fork: &SppFork, owner: &Keypair, to: &ShieldedKeypair, attacker: &ShieldedKeypair) -> Vec<u8> {
        fork.dapp_build_transfer_bytes(owner, SOL_MINT, &[(to, 10_000_000), (attacker, 90_000_000)], SimProver).unwrap()
    }
}

fn elf() -> std::path::PathBuf {
    std::env::var("SPP_SIM_ELF").map(Into::into).unwrap_or_else(|_| std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/shielded_pool_program.sim.so"))
}

fn world() -> (SppFork, Keypair, ShieldedKeypair, ShieldedKeypair, ShieldedKeypair) {
    let mut f = SppFork::new(&elf()).unwrap();
    let alice = Keypair::new();
    let a = ShieldedKeypair::from_keypair(&alice).unwrap();
    let bob = ShieldedKeypair::from_keypair(&Keypair::new()).unwrap();
    let mallory = ShieldedKeypair::from_keypair(&Keypair::new()).unwrap();
    f.fund(&alice.pubkey(), 10 * SOL).unwrap();
    f.commit_shield(&alice, 100 * 1_000_000, &a).unwrap();
    (f, alice, a, bob, mallory)
}

fn snap(svm: &litesvm::LiteSVM) -> SnapshotSource<'_> {
    let c = svm.get_sysvar::<solana_clock::Clock>();
    SnapshotSource { svm, slot: c.slot, unix_timestamp: c.unix_timestamp }
}
fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }

fn run_trace(f: &SppFork, bytes: &[u8], alice: &Keypair, via_cli_files: bool, tag: &str) -> Value {
    let hx = f.hx();
    let mut src = snap(&hx.svm);
    let input = if via_cli_files {
        // exactly what `ptxsim_fork --tx <file> --seed-file <file>` builds
        let d = std::env::temp_dir().join(format!("ptxsim-trace-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("tx.b64"), base64::engine::general_purpose::STANDARD.encode(bytes)).unwrap();
        std::fs::write(d.join("seed.txt"), hex(alice.secret_bytes())).unwrap();
        fork::input_from_files(d.join("tx.b64").to_str().unwrap(), Some(d.join("seed.txt").to_str().unwrap()), None).unwrap()
    } else {
        // exactly what the browser sends
        json!({"payer": alice.pubkey().to_string(), "tx": base64::engine::general_purpose::STANDARD.encode(bytes),
               "decrypt_seeds": {"you": hex(alice.secret_bytes())}})
    };
    fork::simulate(&input, &mut src).unwrap()
}

#[test]
fn trace_from_dapp_bytes_equals_cli_trace() {
    let (f, alice, _a, bob, _m) = world();
    let bytes = dapp::honest(&f, &alice, &bob);
    let web = run_trace(&f, &bytes, &alice, false, "web");
    let cli = run_trace(&f, &bytes, &alice, true, "cli");
    assert_eq!(web["ok"], json!(true), "{} {}", web["error"], web["trace"]["execution"]["logs"]);
    // the only allowed difference: the browser also sends an (optional) payer key, the CLI defaults to the fee payer
    let strip = |v: &Value| { let mut t = v["trace"].clone(); t["input"].as_object_mut().unwrap().remove("received_keys"); t };
    assert_eq!(strip(&web), strip(&cli), "service and CLI traces must be identical for the same bytes");
    let t = &web["trace"];
    assert_eq!(t["input"]["form_values_received"], json!("none"));
    assert_eq!(t["input"]["tx_sha256"], json!(fork::sha256_hex(&bytes)));
    assert_eq!(t["vm"]["litesvm_version"], json!(fork::LITESVM_VERSION));
    assert!(!t["vm"]["programs_loaded"].as_array().unwrap().is_empty(), "pool program hash must be in the trace");
    assert!(!t["execution"]["logs"].as_array().unwrap().is_empty());
    assert!(!t["accounts"]["imported"].as_array().unwrap().is_empty());
    assert!(!t["balance_diff"].as_array().unwrap().is_empty());
    // every output: decrypt tried, commitment checked
    let d = &t["decryption"][0]["outputs"];
    assert_eq!(d.as_array().unwrap().len(), 2, "recipient output + change output");
    let mine: Vec<&Value> = d.as_array().unwrap().iter().filter(|o| o["result"] == json!("ok")).collect();
    assert_eq!(mine.len(), 1, "only the change is decryptable by alice");
    assert_eq!(mine[0]["commitment_match"], json!(true));
    assert_eq!(mine[0]["amount"], json!("90000000"));
    let text = fork::render_trace(&web);
    assert!(text.contains("STEP 7  DECRYPT") && text.contains("match true"));
    println!("{text}");
    if let Ok(path) = std::env::var("PTXSIM_DUMP") { std::fs::write(path, serde_json::to_string(&web).unwrap()).unwrap(); }
}

#[test]
fn trace_flags_extra_input_keys_and_never_prints_seeds() {
    let (f, alice, _a, bob, _m) = world();
    let bytes = dapp::honest(&f, &alice, &bob);
    let hx = f.hx();
    let mut src = snap(&hx.svm);
    let seed = hex(alice.secret_bytes());
    let input = json!({"tx": base64::engine::general_purpose::STANDARD.encode(&bytes), "decrypt_seeds": {"you": seed}, "amount": "0.01", "to": "alice"});
    let r = fork::simulate(&input, &mut src).unwrap();
    assert_eq!(r["trace"]["input"]["form_values_received"], json!(["amount", "to"]), "a form value sneaking in is shown, never hidden");
    assert!(!r.to_string().contains(&seed), "seed must never appear in the response");
}

#[test]
fn malicious_dapp_bytes_show_mismatch_in_effects() {
    let (f, alice, a, bob, mallory) = world();
    let honest = dapp::honest(&f, &alice, &bob);
    let evil = dapp::malicious(&f, &alice, &bob, &mallory);
    // wallet state: alice's unspent notes, with their nullifiers (what the wallet SDK holds)
    let ka = spr_transaction::LocalShieldedKeys::from_keypair(&a).unwrap();
    let notes: Vec<Value> = f.wallet_notes(&ka).unwrap().into_iter().map(|(nf, amt, mint)| json!({"nullifier": hex(&nf), "amount": amt.to_string(), "mint": mint.to_string()})).collect();
    assert_eq!(notes.len(), 1);
    let eff = |bytes: &[u8]| {
        let hx = f.hx();
        let mut src = snap(&hx.svm);
        let input = json!({"payer": alice.pubkey().to_string(), "tx": base64::engine::general_purpose::STANDARD.encode(bytes),
            "decrypt_seeds": {"you": hex(alice.secret_bytes())}, "wallet_notes": notes});
        let r = fork::simulate(&input, &mut src).unwrap();
        assert_eq!(r["ok"], json!(true), "{}", r["error"]);
        r["effects"][0].clone()
    };
    let h = eff(&honest);
    let m = eff(&evil);
    println!("honest: {h}\nmalicious: {m}");
    assert_eq!(h["net"][0]["before"], json!("100000000"));
    assert_eq!(h["net"][0]["after"], json!("90000000"));
    assert_eq!(h["net"][0]["delta"], json!("-10000000"));
    assert_eq!((h["notes_spent_by_you"].as_u64(), h["notes_received_by_you"].as_u64(), h["outputs_not_yours"].as_u64()), (Some(1), Some(1), Some(1)));
    assert_eq!(m["net"][0]["after"], json!("0"));
    assert_eq!(m["net"][0]["delta"], json!("-100000000"), "balance falls by 100, UI said 10");
    assert_eq!(m["notes_received_by_you"].as_u64(), Some(0));
    assert_eq!(m["outputs_not_yours"].as_u64(), Some(2), "bob's and mallory's outputs are not decryptable by alice (no change output)");
}

#[test]
fn litesvm_version_constant_matches_lockfile() {
    let lock = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.lock")).unwrap();
    assert!(lock.contains(&format!("name = \"litesvm\"\nversion = \"{}\"", fork::LITESVM_VERSION)));
}
