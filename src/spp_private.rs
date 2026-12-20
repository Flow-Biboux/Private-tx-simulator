//! Private (shielded) transfer and unshield, simulated locally.
//!
//! A private transaction carries a Groth16 proof. The proof is produced by
//! whatever prover the wallet already uses (the SDK's `Prover` trait: a remote
//! TEE prover, a local `zolana` prover server, or an in-process one). This
//! module builds the transaction from the user's decrypted notes, gets the
//! proof, then runs the real pool program in the local fork and decrypts the
//! result for the sender and, if given, the recipient.
//!
//! Nothing is sent: the proved message is simulated in LiteSVM only.

use spr_program_test::Rpc;
use solana_keypair::Keypair;
use solana_pubkey::Pubkey;
use solana_signer::Signer;
use solana_transaction::versioned::VersionedTransaction;
use spr_client::{
    prover::Prover, SignedPrivateTransaction, SprClient, Submission,
};
use spr_event_parser::general_event_from_indexed;
use spr_instruction::instruction::{TransactInterfaceTransferAccounts, TransactSolTransferAccounts};
use spr_keypair::ShieldedKeypair;
use spr_program_test::{indexed_events_from_meta, indexer::shielded_transaction_from_general_event};
use spr_transaction::{
    decrypt_spendable, instructions::transact::ConfidentialTransaction, select_spend,
    LocalShieldedKeys, ShieldedTransaction, SOL_MINT,
};

use crate::{
    engine::{simulate_on, SimReport},
    spp::SppFork,
    Error,
};

fn e<T: std::fmt::Debug>(err: T) -> Error {
    Error::Svm(format!("{err:?}"))
}

/// What to move. `mint` is `SOL_MINT` for SOL.
#[derive(Clone, Copy, Debug)]
pub enum Asset {
    Sol,
    Spl(Pubkey),
}

impl Asset {
    fn mint(&self) -> Pubkey {
        match self {
            Asset::Sol => SOL_MINT,
            Asset::Spl(m) => *m,
        }
    }
}

/// One party's shielded balance of the moved asset.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Shielded {
    pub amount: u64,
    pub notes: usize,
}

/// Before/after view for a private transfer or unshield.
#[derive(Debug)]
pub struct PrivateReport {
    pub sim: SimReport,
    pub sender_before: Shielded,
    pub sender_after: Option<Shielded>,
    /// Present when the recipient's keys were supplied (transfer only).
    pub recipient_before: Option<Shielded>,
    pub recipient_after: Option<Option<Shielded>>,
    /// Public lamports / tokens received by the unshield destination.
    pub public_before: Option<u64>,
    pub public_after: Option<u64>,
}

impl PrivateReport {
    /// Everything the simulation shows, as neutral facts: no verdict on
    /// whether the effects are wanted. `unit` is e.g. "tokens".
    pub fn render(&self, unit: &str) -> String {
        use std::fmt::Write;
        let mut o = String::new();
        let delta = |b: u64, a: u64| format!("{b} -> {a} ({:+})", a as i128 - b as i128);
        let _ = writeln!(o, "simulation: {}", if self.sim.success { "OK" } else { "FAILED" });
        if let Some(err) = &self.sim.error {
            let _ = writeln!(o, "  error: {err}");
        }
        match self.sender_after {
            Some(a) => {
                let _ = writeln!(
                    o,
                    "  sender shielded {unit}:    {}   (notes {} -> {})",
                    delta(self.sender_before.amount, a.amount),
                    self.sender_before.notes,
                    a.notes
                );
            }
            None => {
                let _ = writeln!(o, "  sender shielded {unit}:    {} -> (no result)", self.sender_before.amount);
            }
        }
        if let (Some(b), Some(Some(a))) = (self.recipient_before, self.recipient_after) {
            let _ = writeln!(
                o,
                "  recipient shielded {unit}: {}   (notes {} -> {})",
                delta(b.amount, a.amount),
                b.notes,
                a.notes
            );
        }
        if let (Some(b), Some(a)) = (self.public_before, self.public_after) {
            let _ = writeln!(o, "  public destination {unit}: {}", delta(b, a));
        }
        let _ = writeln!(o, "  compute units: {}   fee: {} lamports", self.sim.compute_units, self.sim.fee);
        let changed: Vec<_> = self
            .sim
            .accounts
            .iter()
            .filter(|d| d.pre.as_ref().map_or(true, |p| p.lamports != d.post.lamports || p.data != d.post.data))
            .map(|d| d.address.to_string())
            .collect();
        let _ = writeln!(o, "  public accounts changed: {}", changed.len());
        for c in changed {
            let _ = writeln!(o, "    {c}");
        }
        o
    }
}

/// Who receives a private operation.
pub enum Target<'a> {
    /// Shielded transfer to another user. Pass their keys to see their
    /// decrypted balance too (the recipient's own wallet can do this; a
    /// sender-only wallet passes `None` and only sees its own side).
    Shielded {
        recipient: &'a ShieldedKeypair,
        view_as_recipient: bool,
    },
    /// Unshield to a public account (SOL: the system account; SPL: the
    /// owner, whose associated token account receives; create it with
    /// `SppFork::create_ata`).
    Public(Pubkey),
}

impl SppFork {
    /// Token program (classic or Token-2022) that owns `mint`.
    pub fn token_program_of(&self, mint: &Pubkey) -> Pubkey {
        self.hx()
            .svm
            .get_account(mint)
            .map(|a| a.owner)
            .unwrap_or_else(spr_program_test::SprProgramTest::token_program_id)
    }

    fn shielded_of(
        &self,
        keys: &LocalShieldedKeys,
        history: &[ShieldedTransaction],
        asset: Asset,
    ) -> Result<Shielded, Error> {
        let res = decrypt_spendable(keys, history, &self.assets).map_err(e)?;
        let b = res.balances.get_balance(asset.mint());
        Ok(Shielded {
            amount: b.map_or(0, |b| b.amount),
            notes: b.map_or(0, |b| b.utxos.len()),
        })
    }

    /// Simulate a private transfer or unshield of `amount`.
    ///
    /// `owner` is the sender's ed25519 key (it signs, and derives the
    /// shielded keys). `prover` produces the ZK proof. The proof request
    /// carries the sender's nullifier secret, so a remote prover learns it:
    /// use a prover you trust (TEE-attested or local).
    pub fn simulate_private<P: Prover + 'static>(
        &self,
        owner: &Keypair,
        asset: Asset,
        amount: u64,
        target: Target<'_>,
        prover: P,
    ) -> Result<PrivateReport, Error> {
        self.run_private(owner, asset, amount, target, prover)
            .map(|(report, _)| report)
    }

    /// Simulate, then apply the transfer to the LOCAL fork so the next step
    /// of a multi-transfer plan starts from the resulting state. Nothing is
    /// sent anywhere: the fork is the user's own local copy.
    pub fn simulate_and_apply<P: Prover + 'static>(
        &mut self,
        owner: &Keypair,
        asset: Asset,
        amount: u64,
        target: Target<'_>,
        prover: P,
    ) -> Result<PrivateReport, Error> {
        let (report, applied) = self.run_private(owner, asset, amount, target, prover)?;
        if let Some((tx, simulated)) = applied {
            // goes through the harness RPC so its indexer sees the new outputs
            let client = SprClient::with_prover(
                self.harness.clone(),
                self.harness.clone(),
                crate::simprover::SimProver,
            );
            client
                .process_transaction(tx)
                .map_err(|err| Error::Svm(format!("apply: {err:?}")))?;
            self.history.push(simulated);
        }
        Ok(report)
    }

    fn run_private<P: Prover + 'static>(
        &self,
        owner: &Keypair,
        asset: Asset,
        amount: u64,
        target: Target<'_>,
        prover: P,
    ) -> Result<(PrivateReport, Option<(VersionedTransaction, ShieldedTransaction)>), Error> {
        let sender = ShieldedKeypair::from_keypair(owner).map_err(e)?;
        let keys = LocalShieldedKeys::from_keypair(&sender).map_err(e)?;
        let sender_before = self.shielded_of(&keys, &self.history, asset)?;

        let recipient_keys = match &target {
            Target::Shielded {
                recipient,
                view_as_recipient: true,
            } => Some(LocalShieldedKeys::from_keypair(recipient).map_err(e)?),
            _ => None,
        };
        let recipient_before = match &recipient_keys {
            Some(k) => Some(self.shielded_of(k, &self.history, asset)?),
            None => None,
        };
        // SOL: the destination system account. SPL: the owner's associated
        // token account (where the pool pays out).
        let public_dest = match (&target, asset) {
            (Target::Public(p), Asset::Spl(mint)) => Some(spr_interface::pda::associated_token_address_with_program(
                p,
                &mint,
                &self.token_program_of(&mint),
            )),
            (Target::Public(p), Asset::Sol) => Some(*p),
            _ => None,
        };
        let public_before = public_dest.map(|p| self.public_amount(&p, asset));

        // 1. notes -> transaction
        let spendable = decrypt_spendable(&keys, &self.history, &self.assets).map_err(e)?;
        let inputs = select_spend(spendable.balances.assets.iter().flat_map(|a| &a.utxos), asset.mint(), amount)
            .map_err(e)?;
        let mut tx = ConfidentialTransaction::new(inputs, owner.pubkey())
            .map_err(e)?
            .with_transaction_signers(&[owner.pubkey()]);
        let mut settlements = Vec::new();
        match (&target, asset) {
            (Target::Shielded { recipient, .. }, Asset::Sol) => {
                let addr = recipient.shielded_address().map_err(e)?;
                tx.transfer_sol(&addr, amount).map_err(e)?;
            }
            (Target::Shielded { recipient, .. }, Asset::Spl(mint)) => {
                let addr = recipient.shielded_address().map_err(e)?;
                tx.transfer(&addr, mint, amount).map_err(e)?;
            }
            (Target::Public(dest), Asset::Sol) => {
                tx.withdraw_sol(amount, *dest).map_err(e)?;
                settlements.push(TransactInterfaceTransferAccounts::Sol(
                    TransactSolTransferAccounts { recipient: *dest },
                ));
            }
            (Target::Public(owner_dest), Asset::Spl(mint)) => {
                let token_program = self.token_program_of(&mint);
                settlements.push(
                    tx.withdraw_to(mint, amount, *owner_dest, Some(token_program))
                        .map_err(e)?,
                );
            }
        }
        let proof_inputs = tx.encrypt(&sender).map_err(e)?;
        let signed = SignedPrivateTransaction {
            transaction: proof_inputs,
            settlement_transfers: settlements,
        };

        // 2. prove (the only step that needs a prover) and build the message
        let client = SprClient::with_prover(self.harness.clone(), self.harness.clone(), prover);
        let unsigned = Submission::new(&signed, owner.pubkey(), &sender)
            .finish_unsigned_sync(&client)
            .map_err(|err| Error::Rpc(format!("prove/build: {err:?}")))?;

        // 3. run the real pool program on the local fork (never sent)
        let tx = VersionedTransaction::try_new(unsigned.message, &[owner]).map_err(e)?;
        let msg_keys = tx.message.static_account_keys().to_vec();
        let ixs = tx.message.instructions().to_vec();
        let sim = simulate_on(&self.hx().svm, tx.clone());
        if !sim.success {
            return Ok((PrivateReport {
                sim,
                sender_before,
                sender_after: None,
                recipient_before,
                recipient_after: recipient_keys.as_ref().map(|_| None),
                public_before,
                public_after: None,
            }, None));
        }

        // 4. decrypt the simulated outputs for each party
        let meta = sim.meta.as_ref().ok_or_else(|| Error::Decode("no meta".into()))?;
        let program_id = self.hx().program_id;
        let events = indexed_events_from_meta(program_id, &msg_keys, &ixs, meta).map_err(e)?;
        let event = events
            .first()
            .ok_or_else(|| Error::Decode("no pool event in simulation".into()))?;
        let general = general_event_from_indexed(event)
            .map_err(|err| Error::Decode(format!("event: {err:?}")))?;
        let simulated =
            shielded_transaction_from_general_event(Default::default(), general, false, self.tree_id()?);
        let mut history = self.history.clone();
        history.push(simulated.clone());
        let sender_after = self.shielded_of(&keys, &history, asset)?;
        let recipient_after = match &recipient_keys {
            Some(k) => Some(Some(self.shielded_of(k, &history, asset)?)),
            None => None,
        };
        let public_after = public_dest.map(|p| match asset {
            Asset::Sol => sim.account(&p).map_or(0, |d| d.post.lamports),
            Asset::Spl(_) => sim
                .account(&p)
                .and_then(|d| d.post.data.get(64..72).map(|b| u64::from_le_bytes(b.try_into().unwrap())))
                .unwrap_or(0),
        });
        Ok((PrivateReport {
            sim,
            sender_before,
            sender_after: Some(sender_after),
            recipient_before,
            recipient_after,
            public_before,
            public_after,
        }, Some((tx, simulated))))
    }

    /// The owner's decrypted shielded balance of `asset` from the fork's history.
    pub fn shielded_balance(&self, owner: &Keypair, asset: Asset) -> Result<Shielded, Error> {
        let sender = ShieldedKeypair::from_keypair(owner).map_err(e)?;
        let keys = LocalShieldedKeys::from_keypair(&sender).map_err(e)?;
        self.shielded_of(&keys, &self.history, asset)
    }

    /// Public amount (lamports or tokens) of an account on the fork.
    pub fn public_balance(&self, acct: &Pubkey, asset: Asset) -> u64 {
        self.public_amount(acct, asset)
    }

    fn public_amount(&self, acct: &Pubkey, asset: Asset) -> u64 {
        match asset {
            Asset::Sol => self.hx().svm.get_balance(acct).unwrap_or(0),
            Asset::Spl(_) => self.hx().token_balance(acct).unwrap_or(0),
        }
    }
}

/// One recipient of a multi-output private transfer, with the keys needed to
/// show their side (a sender-only wallet would not have these).
pub struct Output<'a> {
    pub label: &'a str,
    pub recipient: &'a ShieldedKeypair,
    pub amount: u64,
}

/// Result of simulating a multi-output transfer against what the user declared.
#[derive(Debug)]
pub struct SplitReport {
    pub sim: SimReport,
    pub sender_before: Shielded,
    pub sender_after: Option<Shielded>,
    /// (label, before, after) per output, when the simulation succeeded.
    pub outputs: Vec<(String, Shielded, Option<Shielded>)>,
    /// Pool-visible fact: a sender-side wallet sees the sender's balance drop.
    pub spent: Option<u64>,
}

impl SplitReport {
    /// Neutral facts + the one comparison a sender-side wallet can always make:
    /// what the user declared vs what leaves their shielded balance.
    pub fn render(&self, declared: u64, unit: &str) -> String {
        use std::fmt::Write;
        let mut o = String::new();
        let _ = writeln!(o, "  your shielded balance: {} -> {:?} {unit}", self.sender_before.amount, self.sender_after.map(|s| s.amount));
        if let Some(spent) = self.spent {
            let _ = writeln!(o, "  declared by the app: {declared} {unit}; actually leaving your balance: {spent} {unit}");
            if spent != declared {
                let _ = writeln!(o, "  MISMATCH: {} {unit} more than declared", spent as i128 - declared as i128);
            }
        }
        for (label, b, a) in &self.outputs {
            let _ = writeln!(o, "  output {label}: {} -> {:?} {unit}", b.amount, a.map(|s| s.amount));
        }
        o
    }
}

impl SppFork {
    /// Simulate ONE transaction with several shielded outputs (what a dapp that
    /// splits a payment would build). Never sent. Proof from `prover`.
    pub fn simulate_split<P: Prover + 'static>(
        &self,
        owner: &Keypair,
        asset: Asset,
        outputs: &[Output<'_>],
        prover: P,
    ) -> Result<SplitReport, Error> {
        let total: u64 = outputs.iter().map(|o| o.amount).sum();
        let sender = ShieldedKeypair::from_keypair(owner).map_err(e)?;
        let keys = LocalShieldedKeys::from_keypair(&sender).map_err(e)?;
        let sender_before = self.shielded_of(&keys, &self.history, asset)?;
        let out_keys: Vec<LocalShieldedKeys> = outputs
            .iter()
            .map(|o| LocalShieldedKeys::from_keypair(o.recipient).map_err(e))
            .collect::<Result<_, _>>()?;
        let befores: Vec<Shielded> = out_keys
            .iter()
            .map(|k| self.shielded_of(k, &self.history, asset))
            .collect::<Result<_, _>>()?;

        let spendable = decrypt_spendable(&keys, &self.history, &self.assets).map_err(e)?;
        let inputs = select_spend(spendable.balances.assets.iter().flat_map(|a| &a.utxos), asset.mint(), total)
            .map_err(e)?;
        let mut tx = ConfidentialTransaction::new(inputs, owner.pubkey())
            .map_err(e)?
            .with_transaction_signers(&[owner.pubkey()]);
        for o in outputs {
            let addr = o.recipient.shielded_address().map_err(e)?;
            match asset {
                Asset::Sol => tx.transfer_sol(&addr, o.amount).map_err(e)?,
                Asset::Spl(mint) => tx.transfer(&addr, mint, o.amount).map_err(e)?,
            };
        }
        let signed = SignedPrivateTransaction {
            transaction: tx.encrypt(&sender).map_err(e)?,
            settlement_transfers: Vec::new(),
        };
        let client = SprClient::with_prover(self.harness.clone(), self.harness.clone(), prover);
        let unsigned = Submission::new(&signed, owner.pubkey(), &sender)
            .finish_unsigned_sync(&client)
            .map_err(|err| Error::Rpc(format!("prove/build: {err:?}")))?;
        let vtx = VersionedTransaction::try_new(unsigned.message, &[owner]).map_err(e)?;
        let msg_keys = vtx.message.static_account_keys().to_vec();
        let ixs = vtx.message.instructions().to_vec();
        let sim = simulate_on(&self.hx().svm, vtx);
        let labels = |after: Option<&Vec<Shielded>>| -> Vec<(String, Shielded, Option<Shielded>)> {
            outputs
                .iter()
                .enumerate()
                .map(|(i, o)| (o.label.to_string(), befores[i], after.map(|a| a[i])))
                .collect()
        };
        if !sim.success {
            return Ok(SplitReport { sim, sender_before, sender_after: None, outputs: labels(None), spent: None });
        }
        let meta = sim.meta.as_ref().ok_or_else(|| Error::Decode("no meta".into()))?;
        let events = indexed_events_from_meta(self.hx().program_id, &msg_keys, &ixs, meta).map_err(e)?;
        let event = events.first().ok_or_else(|| Error::Decode("no pool event".into()))?;
        let general = general_event_from_indexed(event).map_err(|err| Error::Decode(format!("event: {err:?}")))?;
        let simulated = shielded_transaction_from_general_event(Default::default(), general, false, self.tree_id()?);
        let mut history = self.history.clone();
        history.push(simulated);
        let sender_after = self.shielded_of(&keys, &history, asset)?;
        let afters: Vec<Shielded> = out_keys
            .iter()
            .map(|k| self.shielded_of(k, &history, asset))
            .collect::<Result<_, _>>()?;
        Ok(SplitReport {
            sim,
            sender_before,
            sender_after: Some(sender_after),
            outputs: labels(Some(&afters)),
            spent: Some(sender_before.amount.saturating_sub(sender_after.amount)),
        })
    }
}
