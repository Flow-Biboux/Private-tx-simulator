//! Demo: shield SPL tokens, then a SHIELDED TOKEN TRANSFER between two users,
//! simulated locally. Decrypted pre/post balances for sender AND recipient.
//! Proof-skipping mode: no ZK proof is made (see README "How the transfer is simulated").
use private_tx_sim::{
    simprover::SimProver,
    spp::SppFork,
    spp_private::{Asset, Target},
};
use solana_keypair::Keypair;
use solana_signer::Signer;
use spr_keypair::ShieldedKeypair;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let elf = std::env::args().nth(1).unwrap_or_else(|| "fixtures/shielded_pool_program.sim.so".into());
    let mut fork = SppFork::new(std::path::Path::new(&elf))?;
    let alice = Keypair::new();
    let alice_sh = ShieldedKeypair::from_keypair(&alice)?;
    let bob = ShieldedKeypair::from_keypair(&Keypair::new())?;
    fork.fund(&alice.pubkey(), 10_000_000_000)?;
    let mint = fork.create_spl_asset()?;
    let tok = fork.fund_tokens(&mint, &alice.pubkey(), 1_000)?;

    println!("private-tx-sim (Helius Privacy): private token transfer, simulated locally\n");
    let r = fork.simulate_shield_spl(&alice, &mint, &tok, 800, &alice_sh)?;
    println!("== 1. alice shields 800 of her 1000 tokens");
    if let Some((b, Some(a))) = r.spl {
        println!("  status: {}  |  compute units: {}", if r.sim.success { "OK" } else { "FAIL" }, r.sim.compute_units);
        println!("  alice public tokens   {:>5} -> {:>5}", b.public_amount, a.public_amount);
        println!("  alice shielded tokens {:>5} -> {:>5}", b.shielded_amount, a.shielded_amount);
    }
    fork.commit_shield_spl(&alice, &mint, &tok, 800, &alice_sh)?;

    let r = fork.simulate_private(
        &alice,
        Asset::Spl(mint),
        300,
        Target::Shielded { recipient: &bob, view_as_recipient: true },
        SimProver,
    )?;
    println!("\n== 2. alice sends 300 shielded tokens to bob");
    println!("  status: {}  |  compute units: {}", if r.sim.success { "OK" } else { "FAIL" }, r.sim.compute_units);
    println!("  alice shielded {:>5} -> {:>5}", r.sender_before.amount, r.sender_after.map_or(0, |s| s.amount));
    println!(
        "  bob   shielded {:>5} -> {:>5}   (decrypted with bob's keys)",
        r.recipient_before.map_or(0, |s| s.amount),
        r.recipient_after.flatten().map_or(0, |s| s.amount)
    );
    println!("  (an RPC simulateTransaction would show only opaque pool-account byte changes)");

    println!("\n== 3. alice sends 900 (only 800 are shielded)");
    match fork.simulate_private(&alice, Asset::Spl(mint), 900, Target::Shielded { recipient: &bob, view_as_recipient: true }, SimProver) {
        Ok(r) => println!("  unexpected: {:?}", r.sim.success),
        Err(e) => println!("  status: FAIL  ({e}) caught before proving or sending"),
    }

    let dest = Keypair::new().pubkey();
    fork.create_ata(&mint, &dest)?;
    let r = fork.simulate_private(&alice, Asset::Spl(mint), 250, Target::Public(dest), SimProver)?;
    println!("\n== 4. alice unshields 250 tokens to a public account");
    println!("  status: {}  |  compute units: {}", if r.sim.success { "OK" } else { "FAIL" }, r.sim.compute_units);
    println!("  alice shielded {:>5} -> {:>5}", r.sender_before.amount, r.sender_after.map_or(0, |s| s.amount));
    println!("  public tokens  {:>5} -> {:>5}", r.public_before.unwrap_or(0), r.public_after.unwrap_or(0));
    println!("\nno ZK proof is generated here: the pool runs with simulation-only verifying keys, so a simulation can never become a spendable tx");
    Ok(())
}
