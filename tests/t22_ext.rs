//! Variant C: Token-2022 extension mints through the pool's shield path.
//! Each case prints what the local simulation shows (neutral facts); the
//! asserts pin the behaviour of the dumped pool binary.
use std::path::Path;
use solana_keypair::Keypair;
use solana_pubkey::Pubkey;
use solana_signer::Signer;
use spr_keypair::ShieldedKeypair;
use private_tx_sim::spp::SppFork;

const SOL: u64 = 1_000_000_000;

struct W { fork: SppFork, user: Keypair, owner: ShieldedKeypair, mint: Pubkey }

fn world(kind: &str, max_fee: u64) -> W {
    let elf = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/shielded_pool_program.so");
    let mut fork = SppFork::new(&elf).expect("fork");
    let user = Keypair::new();
    let owner = ShieldedKeypair::from_keypair(&Keypair::new()).unwrap();
    fork.fund(&user.pubkey(), 10 * SOL).unwrap();
    let mint = fork.create_t22_mint_pub(kind, max_fee);
    W { fork, user, owner, mint }
}

/// Registration result as a short string ("ok" or the program error).
fn register(w: &mut W) -> String {
    match w.fork.register_t22_asset(&w.mint) {
        Ok(()) => "ok".into(),
        Err(e) => {
            let s = format!("{e:?}");
            let code = s.split("Custom(").nth(1).and_then(|x| x.split(')').next()).unwrap_or("?");
            format!("rejected by pool (error {code})")
        }
    }
}

struct Out { ok: bool, err: String, public: (u64, u64), shielded: (u64, u64), vault_delta: u64 }

fn shield(w: &mut W, amount: u64) -> Out {
    let tok = w.fork.fund_t22_tokens(&w.mint, &w.user.pubkey(), 1_000_000).expect("tokens");
    let vault = w.fork.vault_of(&w.mint);
    let r = w.fork.simulate_shield_t22(&w.user, &w.mint, &tok, amount, &w.owner).expect("sim");
    let (b, a) = r.spl.unwrap();
    let vault_delta = r.sim.account(&vault).map(|d| {
        let g = |x: Option<&solana_account::Account>| x.and_then(|a| a.data.get(64..72)).map(|x| u64::from_le_bytes(x.try_into().unwrap())).unwrap_or(0);
        g(Some(&d.post)) - g(d.pre.as_ref())
    }).unwrap_or(0);
    Out {
        ok: r.sim.success,
        err: r.sim.error.clone().unwrap_or_default(),
        public: (b.public_amount, a.map_or(b.public_amount, |a| a.public_amount)),
        shielded: (b.shielded_amount, a.map_or(b.shielded_amount, |a| a.shielded_amount)),
        vault_delta,
    }
}

#[test]
fn c0_plain_token2022_shield_works() {
    let mut w = world("plain", 0);
    assert_eq!(register(&mut w), "ok");
    let o = shield(&mut w, 100_000);
    println!("[plain] {:?} public {:?} shielded {:?} vault +{}", o.ok, o.public, o.shielded, o.vault_delta);
    assert!(o.ok);
    assert_eq!(o.public, (1_000_000, 900_000));
    assert_eq!(o.shielded, (0, 100_000));
    assert_eq!(o.vault_delta, 100_000);
}

#[test]
fn c1_transfer_fee_mint_is_registered_but_shield_fails_and_sim_says_so() {
    let mut w = world("transfer_fee:100", 1_000_000); // 1% fee
    assert_eq!(register(&mut w), "ok");
    let o = shield(&mut w, 100_000);
    println!("[fee 1%] ok={} err={} public {:?} shielded {:?}", o.ok, o.err, o.public, o.shielded);
    // the pool refuses: vault would receive 99_000 but note would claim 100_000
    assert!(!o.ok);
    assert!(o.err.contains("7010"), "{}", o.err);
    assert_eq!(o.shielded, (0, 0));
}

#[test]
fn c1b_transfer_fee_zero_bps_shield_works() {
    let mut w = world("transfer_fee:0", 0);
    assert_eq!(register(&mut w), "ok");
    let o = shield(&mut w, 100_000);
    println!("[fee 0%] ok={} err={} vault +{}", o.ok, o.err, o.vault_delta);
    assert!(o.ok, "{}", o.err);
    assert_eq!(o.vault_delta, 100_000);
}

#[test]
fn c2_extension_probe_registration() {
    // Which extensions does create_spl_interface accept? (neutral facts)
    for kind in ["permanent_delegate", "transfer_hook", "non_transferable", "mint_close_authority"] {
        let mut w = world(kind, 0);
        let r = register(&mut w);
        println!("[probe] {kind}: {r}");
    }
}

/// The only plausible remaining case: registered at 0%, fee raised later, user unshields.
/// Uses the simulation pool binary (forged proof); extension/amount logic is the real program's.
#[test]
fn c4_fee_raised_after_shield_unshield_shows_received_amount() {
    use private_tx_sim::{simprover::SimProver, spp_private::{Asset, Target}};
    let elf = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/shielded_pool_program.sim.so");
    let mut fork = SppFork::new(&elf).expect("fork");
    let alice = Keypair::new();
    let alice_sh = ShieldedKeypair::from_keypair(&alice).unwrap();
    fork.fund(&alice.pubkey(), 10 * SOL).unwrap();
    let mint = fork.create_t22_mint_pub("transfer_fee:0", 0);
    fork.register_t22_asset(&mint).expect("registered at 0%");
    let tok = fork.fund_t22_tokens(&mint, &alice.pubkey(), 1_000_000).unwrap();
    fork.commit_shield_t22(&alice, &mint, &tok, 800_000, &alice_sh).expect("shield at 0%");
    fork.raise_transfer_fee(&mint, 500, 1_000_000).expect("raise to 5%"); // fee authority acts
    let dest_owner = Keypair::new().pubkey();
    let ata = fork.create_ata_t22(&mint, &dest_owner).unwrap();
    let r = fork
        .simulate_private(&alice, Asset::Spl(mint), 100_000, Target::Public(dest_owner), SimProver)
        .expect("simulate");
    println!("[fee raised 0->5%] ok={} err={:?} shielded {:?} -> {:?}; public at {ata}: {:?} -> {:?}",
        r.sim.success, r.sim.error, r.sender_before, r.sender_after, r.public_before, r.public_after);
    assert!(r.sim.success, "{:?}", r.sim.error);
    assert_eq!(r.sender_after.unwrap().amount, 700_000); // note debited 100_000
    assert_eq!(r.public_after, Some(95_000)); // recipient gets 100_000 minus the 5% fee
}
