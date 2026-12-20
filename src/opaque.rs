//! WALLET MODEL: the simulator receives an OPAQUE private transaction (raw bytes built by a dapp)
//! and shows what the pool program actually does, decrypted with the USER's own key.
//!
//! Inputs of [`SppFork::simulate_opaque`]: tx bytes + the user's shielded keys + chain state (the fork).
//! It never sees the dapp's declared amount, recipient, notes or ConfidentialTransaction object.
//! Effects come only from the pool events the program emitted in the simulation.
//!
//! Commitment check (README, point 3): `spr_transaction::decrypt::verify_owned` recomputes every
//! decrypted note's commitment from its decoded fields and skips notes whose hash differs from the
//! published one, so a wallet never counts a note the chain does not commit to.

use std::collections::BTreeMap;

use solana_address::Address;
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::versioned::VersionedTransaction;
use spr_client::{prover::Prover, SignedPrivateTransaction, SprClient, Submission};
use spr_event_parser::general_event_from_indexed;
use spr_keypair::ShieldedKeypair;
use spr_program_test::{indexed_events_from_meta, indexer::shielded_transaction_from_general_event};
use spr_transaction::{
    decrypt_spendable, instructions::transact::ConfidentialTransaction, select_spend, LocalShieldedKeys, SOL_MINT,
};

use crate::{
    engine::{simulate_on, SimReport},
    spp::SppFork,
    Error,
};

/// Everything the simulation shows for the user, as neutral facts. No verdict.
#[derive(Debug)]
pub struct OpaqueReport {
    pub sim: SimReport,
    /// mint -> shielded amount, decrypted by the user's key, before and after.
    pub before: BTreeMap<Address, u64>,
    pub after: Option<BTreeMap<Address, u64>>,
    /// Notes of the user spent by this tx / new notes the user can decrypt.
    pub notes_spent: usize,
    pub notes_received: usize,
    /// Outputs the program created that this key cannot decrypt (other people's, or not ours).
    pub outputs_not_decryptable: usize,
    pub outputs_total: usize,
    /// Public lamport changes of every writable account (address, delta).
    pub public_lamport_deltas: Vec<(Address, i128)>,
}

impl OpaqueReport {
    pub fn render(&self) -> String {
        use std::fmt::Write;
        let mut o = String::new();
        let _ = writeln!(o, "simulation: {}  CU {}", if self.sim.success { "OK" } else { "FAILED" }, self.sim.compute_units);
        if let Some(a) = &self.after {
            let _ = writeln!(o, "  notes spent by you:    {}", self.notes_spent);
            let _ = writeln!(o, "  notes received by you: {}", self.notes_received);
            let _ = writeln!(o, "  outputs not yours:     {} of {} (cannot be decrypted with your key)", self.outputs_not_decryptable, self.outputs_total);
            for mint in self.before.keys().chain(a.keys()).collect::<std::collections::BTreeSet<_>>() {
                let b = self.before.get(mint).copied().unwrap_or(0) as i128;
                let n = a.get(mint).copied().unwrap_or(0) as i128;
                let _ = writeln!(o, "  net shielded {mint}: {b} -> {n} ({:+})", n - b);
            }
            let _ = writeln!(o, "  network fee: {} lamports (public)", self.sim.fee);
        } else if let Some(err) = &self.sim.error {
            let _ = writeln!(o, "  error: {err}");
        }
        for (a, d) in &self.public_lamport_deltas {
            let _ = writeln!(o, "  public {a}: {d:+} lamports");
        }
        o
    }
}

fn e<T: std::fmt::Debug>(err: T) -> Error {
    Error::Svm(format!("{err:?}"))
}

impl SppFork {
    /// Simulate opaque tx bytes (wincode wire format) and decrypt the effects with `keys`.
    pub fn simulate_opaque(&self, tx_bytes: &[u8], keys: &LocalShieldedKeys) -> Result<OpaqueReport, Error> {
        let tx: VersionedTransaction =
            wincode::deserialize(tx_bytes).map_err(|err| Error::Decode(format!("tx bytes: {err:?}")))?;
        let msg_keys = tx.message.static_account_keys().to_vec();
        let ixs = tx.message.instructions().to_vec();
        let balances = |res: &spr_transaction::SpendableDecryptionResult| -> BTreeMap<Address, u64> {
            res.balances.assets.iter().map(|a| (a.mint, a.amount)).collect()
        };
        let before_res = decrypt_spendable(keys, &self.history, &self.assets).map_err(e)?;
        let before = balances(&before_res);
        let sim = simulate_on(&self.hx().svm, tx);
        let public_lamport_deltas = sim
            .accounts
            .iter()
            .filter_map(|d| {
                let pre = d.pre.as_ref().map_or(0, |p| p.lamports) as i128;
                let delta = d.post.lamports as i128 - pre;
                (delta != 0).then_some((d.address, delta))
            })
            .collect();
        if !sim.success {
            return Ok(OpaqueReport {
                sim, before, after: None, notes_spent: 0, notes_received: 0,
                outputs_not_decryptable: 0, outputs_total: 0, public_lamport_deltas,
            });
        }
        let meta = sim.meta.as_ref().ok_or_else(|| Error::Decode("no meta".into()))?;
        let program_id = self.hx().program_id;
        let events = indexed_events_from_meta(program_id, &msg_keys, &ixs, meta).map_err(e)?;
        let mut history = self.history.clone();
        let mut outputs_total = 0;
        for event in &events {
            let general = general_event_from_indexed(event).map_err(|err| Error::Decode(format!("event: {err:?}")))?;
            outputs_total += general.outputs.len();
            history.push(shielded_transaction_from_general_event(Default::default(), general, false, self.tree_id()?));
        }
        let after_res = decrypt_spendable(keys, &history, &self.assets).map_err(e)?;
        let hashes = |r: &spr_transaction::SpendableDecryptionResult| -> std::collections::BTreeSet<Vec<u8>> {
            r.balances.assets.iter().flat_map(|a| a.utxos.iter()).map(|u| format!("{:?}", u.nullifier).into_bytes()).collect()
        };
        let (hb, ha) = (hashes(&before_res), hashes(&after_res));
        let notes_spent = hb.difference(&ha).count();
        let notes_received = ha.difference(&hb).count();
        Ok(OpaqueReport {
            sim, before, after: Some(balances(&after_res)), notes_spent, notes_received,
            outputs_not_decryptable: outputs_total.saturating_sub(notes_received),
            outputs_total, public_lamport_deltas,
        })
    }

    /// What a wallet SDK holds for `keys`: unspent notes as (nullifier, amount, mint). Test helper for `wallet_notes`.
    pub fn wallet_notes(&self, keys: &LocalShieldedKeys) -> Result<Vec<([u8; 32], u64, Address)>, Error> {
        let res = decrypt_spendable(keys, &self.history, &self.assets).map_err(e)?;
        Ok(res.balances.assets.iter().flat_map(|a| a.utxos.iter().map(move |u| (u.nullifier, u.utxo.amount, a.mint))).collect())
    }

    /// DAPP SIDE (test helper): builds + proves a transfer and returns ONLY the unsigned-for-user wire
    /// bytes. Nothing but bytes crosses to `simulate_opaque`. `outputs` = (recipient, amount) list so
    /// a dapp can also build a malicious multi-output tx.
    pub fn dapp_build_transfer_bytes<P: Prover + 'static>(
        &self,
        owner: &Keypair,
        mint: Address,
        outputs: &[(&ShieldedKeypair, u64)],
        prover: P,
    ) -> Result<Vec<u8>, Error> {
        let sender = ShieldedKeypair::from_keypair(owner).map_err(e)?;
        let keys = LocalShieldedKeys::from_keypair(&sender).map_err(e)?;
        let total: u64 = outputs.iter().map(|o| o.1).sum();
        let spendable = decrypt_spendable(&keys, &self.history, &self.assets).map_err(e)?;
        let inputs = select_spend(spendable.balances.assets.iter().flat_map(|a| &a.utxos), mint, total).map_err(e)?;
        let mut tx = ConfidentialTransaction::new(inputs, owner.pubkey())
            .map_err(e)?
            .with_transaction_signers(&[owner.pubkey()]);
        for (rcpt, amt) in outputs {
            let addr = rcpt.shielded_address().map_err(e)?;
            if mint == SOL_MINT { tx.transfer_sol(&addr, *amt).map_err(e)?; } else { tx.transfer(&addr, mint, *amt).map_err(e)?; }
        }
        let proof_inputs = tx.encrypt(&sender).map_err(e)?;
        let signed = SignedPrivateTransaction { transaction: proof_inputs, settlement_transfers: Vec::new() };
        let client = SprClient::with_prover(self.harness.clone(), self.harness.clone(), prover);
        let unsigned = Submission::new(&signed, owner.pubkey(), &sender)
            .finish_unsigned_sync(&client)
            .map_err(|err| Error::Rpc(format!("prove/build: {err:?}")))?;
        let tx = VersionedTransaction::try_new(unsigned.message, &[owner]).map_err(e)?;
        wincode::serialize(&tx).map_err(|err| Error::Decode(format!("serialize: {err:?}")))
    }
}

/// What the pool events emitted by a simulation hold for ONE user key (no prior history needed).
#[derive(Debug, Default)]
pub struct EventEffects {
    pub outputs_total: usize,
    /// (mint, amount) of every output note this key can decrypt (commitment-verified by the SDK).
    pub received: Vec<(Address, u64)>,
    pub not_decryptable: usize,
}

/// Decrypt the events a simulated tx emitted. Works from the sim meta alone: used by the fork
/// simulator, where only the accounts the tx touches are imported (no indexer history).
pub fn decrypt_sim_events(
    sim: &SimReport,
    tx: &VersionedTransaction,
    program_id: Address,
    tree_id: u16,
    keys: &LocalShieldedKeys,
) -> Result<EventEffects, Error> {
    let meta = sim.meta.as_ref().ok_or_else(|| Error::Decode("no meta".into()))?;
    let msg_keys = tx.message.static_account_keys().to_vec();
    let ixs = tx.message.instructions().to_vec();
    let events = indexed_events_from_meta(program_id, &msg_keys, &ixs, meta).map_err(e)?;
    let mut history = Vec::new();
    let mut total = 0;
    for event in &events {
        let general = general_event_from_indexed(event).map_err(|err| Error::Decode(format!("event: {err:?}")))?;
        total += general.outputs.len();
        history.push(shielded_transaction_from_general_event(Default::default(), general, false, tree_id));
    }
    let res = decrypt_spendable(keys, &history, &Default::default()).map_err(e)?;
    let mut out = EventEffects { outputs_total: total, ..Default::default() };
    for a in &res.balances.assets { out.received.push((a.mint, a.amount)); }
    let n: usize = res.balances.assets.iter().map(|a| a.utxos.len()).sum();
    out.not_decryptable = total.saturating_sub(n);
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// TRACE: every step of the event decrypt, per output, with the commitment recomputed.
// ---------------------------------------------------------------------------------------------

/// One output note of a simulated pool event, as published, and what THIS key makes of it.
#[derive(Debug, Clone)]
pub struct OutputTrace {
    pub event_index: usize,
    pub output_index: usize,
    pub view_tag_hex: String,
    pub ciphertext_len: usize,
    pub ciphertext_prefix_hex: String,
    /// Commitment the program published for this output.
    pub onchain_commitment_hex: String,
    /// Some(..) when this key decrypted it.
    pub decoded: Option<DecodedNote>,
}

#[derive(Debug, Clone)]
pub struct DecodedNote {
    pub mint: Address,
    pub amount: u64,
    /// Commitment recomputed from the decoded fields with this key's nullifier pubkey.
    pub recomputed_commitment_hex: String,
    pub commitment_matches: bool,
    pub owner_is_this_key: bool,
}

#[derive(Debug, Clone, Default)]
pub struct EventTrace {
    pub outputs: Vec<OutputTrace>,
    /// Nullifiers of the inputs the tx spends (hex), as published.
    pub input_nullifiers: Vec<String>,
    /// (is_deposit, amount, mint) public SPL legs of the events.
    pub spl_transfers: Vec<(bool, u64, Option<String>)>,
    /// Outputs that decoded but name an asset id the registry does not know (left out by the SDK).
    pub unknown_asset_ids: Vec<u64>,
}

fn hx(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Parse the pool events of a simulated tx (no history needed) and try to decrypt every output
/// with `keys`. Nothing here depends on anything but the simulated meta and the key.
pub fn trace_events(
    sim: &SimReport,
    tx: &VersionedTransaction,
    program_id: Address,
    tree_id: u16,
    keys: &LocalShieldedKeys,
) -> Result<EventTrace, Error> {
    use spr_transaction::ShieldedKeys;
    let meta = sim.meta.as_ref().ok_or_else(|| Error::Decode("no meta".into()))?;
    let msg_keys = tx.message.static_account_keys().to_vec();
    let ixs = tx.message.instructions().to_vec();
    let events = indexed_events_from_meta(program_id, &msg_keys, &ixs, meta).map_err(e)?;
    let mut history = Vec::new();
    let mut tr = EventTrace::default();
    for (ei, event) in events.iter().enumerate() {
        let general = general_event_from_indexed(event).map_err(|err| Error::Decode(format!("event: {err:?}")))?;
        for (oi, o) in general.outputs.iter().enumerate() {
            tr.outputs.push(OutputTrace {
                event_index: ei,
                output_index: oi,
                view_tag_hex: hx(&o.view_tag),
                ciphertext_len: o.data.len(),
                ciphertext_prefix_hex: hx(&o.data[..o.data.len().min(16)]),
                onchain_commitment_hex: hx(&o.utxo_hash),
                decoded: None,
            });
        }
        for i in &general.inputs { tr.input_nullifiers.push(hx(&i.nullifier)); }
        for s in &general.spl_transfers {
            tr.spl_transfers.push((s.is_deposit, s.amount, s.asset.map(|a| Address::from(a).to_string())));
        }
        history.push(shielded_transaction_from_general_event(Default::default(), &general, false, tree_id));
    }
    let registry = Default::default();
    let res = spr_transaction::decrypt(keys, &history, &registry).map_err(e)?;
    tr.unknown_asset_ids = res.unknown_asset_ids.iter().copied().collect();
    let me = keys.address().map_err(e)?;
    for u in &res.utxos {
        let recomputed = u.utxo.hash(
            &me.nullifier_pubkey,
            &u.data_hash.unwrap_or_default(),
            &u.ring_data_hash.unwrap_or_default(),
            u.tree_id,
        ).map_err(e)?;
        if let Some(o) = tr.outputs.iter_mut().find(|o| o.onchain_commitment_hex == hx(&u.utxo_hash)) {
            o.decoded = Some(DecodedNote {
                mint: u.utxo.asset.asset,
                amount: u.utxo.amount,
                recomputed_commitment_hex: hx(&recomputed),
                commitment_matches: recomputed == u.utxo_hash,
                owner_is_this_key: u.utxo.owner == me.signing_pubkey && u.nullifier_pubkey == me.nullifier_pubkey,
            });
        }
    }
    Ok(tr)
}
