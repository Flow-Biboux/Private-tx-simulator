//! `ptxsim demo`: simulate a Token-2022 confidential deposit and an
//! apply-pending locally, print what the owner sees, decrypted.

use private_tx_sim::{
    ct::{CtBalances, CtKeys},
    fixtures::{mint_account, token_account, DECIMALS},
    Fork,
};
use solana_address::Address;
use solana_keypair::Keypair;
use solana_message::Message;
use solana_signer::Signer;
use solana_transaction::Transaction;
use solana_zk_sdk::encryption::{auth_encryption::AeKey, elgamal::ElGamalKeypair};
use spl_token_2022_interface::{extension::confidential_transfer::instruction as ct_ix, ID};

fn row(label: &str, b: &CtBalances, a: &CtBalances) {
    let f = |x: u64| format!("{:.2}", x as f64 / 10f64.powi(DECIMALS as i32));
    println!("  {label:<22} {:>10} -> {:>10}", f_pair(b, label, &f), f_pair(a, label, &f));
}
fn f_pair(b: &CtBalances, label: &str, f: &dyn Fn(u64) -> String) -> String {
    match label {
        "public" => f(b.public),
        "confidential pending" => f(b.pending),
        _ => f(b.available),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut fork = Fork::new();
    let owner = Keypair::new();
    fork.svm.airdrop(&owner.pubkey(), 1_000_000_000).map_err(|e| format!("{e:?}"))?;
    let keys = CtKeys { elgamal: ElGamalKeypair::new_rand(), ae: AeKey::new_rand() };
    let (mint, account) = (Address::new_unique(), Address::new_unique());
    fork.set_account(mint, mint_account(&owner.pubkey()))?;
    fork.set_account(account, token_account(&mint, &owner.pubkey(), &keys, 1_000))?;

    let sign = |fork: &Fork, ix| {
        Transaction::new(&[&owner], Message::new(&[ix], Some(&owner.pubkey())), fork.svm.latest_blockhash())
    };
    let show = |title: &str, fork: &Fork, tx: Transaction| -> Result<(), Box<dyn std::error::Error>> {
        let r = fork.simulate(tx);
        println!("\n== {title}");
        println!("  status: {}  |  compute units: {}", if r.success { "OK" } else { "FAIL" }, r.compute_units);
        if let Some(e) = &r.error { println!("  error: {e}"); return Ok(()); }
        let d = keys.delta(&r, &account)?;
        for l in ["public", "confidential pending", "confidential available"] { row(l, &d.before, &d.after); }
        println!("  (an RPC simulateTransaction would only show the ciphertext bytes changed)");
        Ok(())
    };

    println!("private-tx-sim demo: Token-2022 confidential balance, simulated locally, decrypted with the owner's keys");
    let dep = ct_ix::deposit(&ID, &account, &mint, 400, DECIMALS, &owner.pubkey(), &[])?;
    show("1. deposit 4.00 into confidential balance", &fork, sign(&fork, dep.clone()))?;
    fork.svm.send_transaction(sign(&fork, dep)).map_err(|e| format!("{:?}", e.err))?;
    fork.svm.expire_blockhash();
    let new_avail = bytemuck::cast(keys.ae.encrypt(400).to_bytes());
    let apply = ct_ix::apply_pending_balance(&ID, &account, 1, &new_avail, &owner.pubkey(), &[])?;
    show("2. apply pending balance", &fork, sign(&fork, apply))?;
    let bad = ct_ix::deposit(&ID, &account, &mint, 50_000, DECIMALS, &owner.pubkey(), &[])?;
    show("3. deposit 500.00 (more than owned): caught before sending", &fork, sign(&fork, bad))?;
    Ok(())
}
