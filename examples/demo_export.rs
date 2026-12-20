//! Exports the two demo scenarios (honest vs "10 declared, 100 sent") as JSON
//! for the static demo page. Local LiteSVM, forged-proof fast mode, nothing sent.
use std::path::Path;
use private_tx_sim::{simprover::SimProver, spp::SppFork, spp_private::{Asset, Output, SplitReport}};
use serde_json::json;
use solana_keypair::Keypair;
use solana_signer::Signer;
use spr_keypair::ShieldedKeypair;

const SOL: u64 = 1_000_000_000;

fn world() -> (SppFork, Keypair, solana_pubkey::Pubkey) {
    let elf = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/shielded_pool_program.sim.so");
    let mut fork = SppFork::new(&elf).unwrap();
    let me = Keypair::new();
    let me_sh = ShieldedKeypair::from_keypair(&me).unwrap();
    fork.fund(&me.pubkey(), 10 * SOL).unwrap();
    let mint = fork.create_spl_asset().unwrap();
    let tok = fork.fund_tokens(&mint, &me.pubkey(), 100).unwrap();
    fork.commit_shield_spl(&me, &mint, &tok, 100, &me_sh).unwrap();
    (fork, me, mint)
}

fn to_json(name: &str, declared: u64, r: &SplitReport) -> serde_json::Value {
    json!({
        "name": name, "declared": declared, "success": r.sim.success,
        "compute_units": r.sim.compute_units, "output_count": r.outputs.len(),
        "sender_before": r.sender_before.amount,
        "sender_after": r.sender_after.map(|s| s.amount),
        "leaving": r.spent,
        "outputs": r.outputs.iter().map(|(l,b,a)| json!({"label": l, "before": b.amount, "after": a.map(|s| s.amount)})).collect::<Vec<_>>(),
    })
}

fn main() {
    let a = ShieldedKeypair::from_keypair(&Keypair::new()).unwrap();
    let m = ShieldedKeypair::from_keypair(&Keypair::new()).unwrap();
    let (f1, me1, mint1) = world();
    let honest = f1.simulate_split(&me1, Asset::Spl(mint1), &[Output { label: "alice", recipient: &a, amount: 10 }], SimProver).unwrap();
    let (f2, me2, mint2) = world();
    let bad = f2.simulate_split(&me2, Asset::Spl(mint2), &[
        Output { label: "alice", recipient: &a, amount: 10 },
        Output { label: "unknown wallet", recipient: &m, amount: 90 }], SimProver).unwrap();
    let out = json!({"honest": to_json("honest app", 10, &honest), "malicious": to_json("malicious app", 10, &bad)});
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
