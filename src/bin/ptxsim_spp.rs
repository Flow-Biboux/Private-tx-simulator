//! Demo: Helius Privacy shield simulated locally, shielded balance decrypted before/after.
use private_tx_sim::spp::SppFork;
use solana_keypair::Keypair;
use solana_signer::Signer;
use spr_keypair::ShieldedKeypair;

const SOL: f64 = 1e9;
fn sol(l: u64) -> String { format!("{:>8.4}", l as f64 / SOL) }

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let elf = std::env::args().nth(1).unwrap_or_else(|| "fixtures/shielded_pool_program.so".into());
    let mut fork = SppFork::new(std::path::Path::new(&elf))?;
    let user = Keypair::new();
    let owner = ShieldedKeypair::from_keypair(&Keypair::new())?;
    fork.fund(&user.pubkey(), 10_000_000_000)?;
    fork.commit_shield(&user, 1_000_000_000, &owner)?;
    println!("private-tx-sim (Helius Privacy): shield simulated locally, decrypted with the viewing key\n");
    for (title, lamports) in [("shield 0.50 SOL", 500_000_000u64), ("shield 50 SOL (more than owned)", 50_000_000_000)] {
        let r = fork.simulate_shield(&user, lamports, &owner)?;
        println!("== {title}\n  status: {}  |  compute units: {}", if r.sim.success { "OK" } else { "FAIL" }, r.sim.compute_units);
        match r.after {
            Some(a) => {
                println!("  public SOL      {} -> {}", sol(r.before.public_lamports), sol(a.public_lamports));
                println!("  shielded SOL    {} -> {}   (notes {} -> {})", sol(r.before.shielded_lamports), sol(a.shielded_lamports), r.before.notes, a.notes);
                println!("  (an RPC simulateTransaction would show only opaque pool-account byte changes)");
            }
            None => println!("  error: {} (caught before sending)", r.sim.error.unwrap_or_default()),
        }
    }
    // SPL token shield: predicted token units, public and shielded.
    let mint = fork.create_spl_asset()?;
    let tok = fork.fund_tokens(&mint, &user.pubkey(), 1_000)?;
    fork.commit_shield_spl(&user, &mint, &tok, 300, &owner)?;
    let r = fork.simulate_shield_spl(&user, &mint, &tok, 250, &owner)?;
    println!("== shield 250 tokens (SPL)\n  status: {}  |  compute units: {}", if r.sim.success { "OK" } else { "FAIL" }, r.sim.compute_units);
    if let Some((b, Some(a))) = r.spl {
        println!("  public tokens   {:>6} -> {:>6}", b.public_amount, a.public_amount);
        println!("  shielded tokens {:>6} -> {:>6}   (notes {} -> {})", b.shielded_amount, a.shielded_amount, b.notes, a.notes);
    }
    println!("\nnot covered yet: private transfer and unshield (need a ZK prover, see README)");
    Ok(())
}
