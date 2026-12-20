//! Helius Privacy (Solana Privacy Program, "SPP"): simulate a shield
//! (deposit) locally and decrypt the user's shielded balance before and
//! after, with the user's own keys.
//!
//! The pool program runs for real inside LiteSVM (its ELF comes from
//! `solana program dump`). The user's shielded history is decrypted with
//! `spr_transaction::decrypt_spendable`; the simulated transaction is
//! appended to that history in memory only, so nothing is sent or indexed.

use std::path::Path;

use solana_keypair::Keypair;
use solana_message::{Message, VersionedMessage};
use solana_pubkey::Pubkey;
use solana_signer::Signer;
use solana_transaction::versioned::VersionedTransaction;
use spr_instruction::instruction::{AssetDeposit, Deposit};
use spr_interface::state::{read_tree_id, SplAssetRegistry};
use spr_keypair::ShieldedKeypair;
use std::sync::MutexGuard;
use spr_program_test::{
    ProgramTestHandle,
    deposit_output_from_event, indexed_events_from_meta, SprProgramTest,
};
use spr_transaction::{
    decrypt_spendable, AssetRegistry, LocalShieldedKeys, ShieldedTransaction, SOL_MINT,
};

use crate::{
    engine::{simulate_on, SimReport},
    Error,
};

fn e<T: std::fmt::Debug>(err: T) -> Error {
    Error::Svm(format!("{err:?}"))
}

/// Shielded SOL balance the user would see in a wallet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SppBalances {
    /// Public SOL (lamports) in the depositor's system account.
    pub public_lamports: u64,
    /// Spendable shielded SOL (lamports), decrypted with the user's key.
    pub shielded_lamports: u64,
    /// Number of spendable shielded notes (UTXOs).
    pub notes: usize,
}

/// SPL token balances the user would see for one mint.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SplBalance {
    /// Tokens in the depositor's public token account.
    pub public_amount: u64,
    /// Spendable shielded tokens (base units), decrypted with the user's key.
    pub shielded_amount: u64,
    /// Number of spendable shielded notes (UTXOs) for this mint.
    pub notes: usize,
}

/// What a wallet shows before signing a shield.
#[derive(Debug)]
pub struct SppReport {
    pub sim: SimReport,
    pub before: SppBalances,
    /// `None` if the simulation failed.
    pub after: Option<SppBalances>,
    /// Token balances for SPL shields: (before, after). `after` is `None`
    /// if the simulation failed. `None` overall for SOL shields.
    pub spl: Option<(SplBalance, Option<SplBalance>)>,
}

/// A local fork of the privacy pool plus the user's known shielded history.
pub struct SppFork {
    pub(crate) harness: ProgramTestHandle,
    pub tree: Pubkey,
    authority: Keypair,
    pub(crate) assets: AssetRegistry,
    pub(crate) history: Vec<ShieldedTransaction>,
}

impl SppFork {
    /// The shared local chain (LiteSVM harness).
    pub fn hx(&self) -> MutexGuard<'_, SprProgramTest> {
        self.harness.lock()
    }

    /// Load the pool program ELF and create a protocol config and one tree
    /// locally. A production wallet would instead copy the real
    /// ProtocolConfig and tree accounts (public state) over RPC.
    pub fn new(elf: &Path) -> Result<Self, Error> {
        let mut harness = SprProgramTest::with_program_path(elf).map_err(e)?;
        let authority = Keypair::new();
        harness.create_protocol_config(&authority).map_err(e)?;
        let tree = harness.create_tree(&authority).map_err(e)?;
        Ok(Self {
            harness: harness.into_handle(),
            tree,
            authority,
            assets: AssetRegistry::default(),
            history: Vec::new(),
        })
    }

    /// Like `new`, but then overwrite the local pool accounts with the live
    /// ones from a `scripts/dump_state.py` dump. `with_tree = false` loads the
    /// protocol config and asset counter only (works). `with_tree = true` also
    /// loads the live tree 0, which the pool currently rejects with
    /// InvalidTreeAccounts (7001) for a shield built by the test harness.
    pub fn new_with_live_state(elf: &Path, dump: &Path, with_tree: bool) -> Result<Self, Error> {
        use base64::Engine;
        let fork = Self::new(elf)?;
        let v: serde_json::Value = serde_json::from_slice(
            &std::fs::read(dump).map_err(|x| Error::Decode(x.to_string()))?,
        )
        .map_err(|x| Error::Decode(x.to_string()))?;
        let mut tree_addr = None;
        for (name, t) in v["accounts"].as_object().into_iter().flatten() {
            if name == "tree0" && !with_tree {
                continue;
            }
            let data = base64::engine::general_purpose::STANDARD
                .decode(t["data_b64"].as_str().unwrap_or(""))
                .map_err(|x| Error::Decode(x.to_string()))?;
            let owner: Pubkey = t["owner"].as_str().unwrap_or("").parse().map_err(|_| Error::Decode("owner".into()))?;
            let addr: Pubkey = t["address"].as_str().unwrap_or("").parse().map_err(|_| Error::Decode("addr".into()))?;
            let lamports = t["lamports"].as_u64().unwrap_or(1_000_000_000);
            fork.hx()
                .svm
                .set_account(addr, solana_account::Account { lamports, data, owner, executable: false, rent_epoch: 0 })
                .map_err(|x| Error::Decode(format!("{x:?}")))?;
            if name == "tree0" {
                tree_addr = Some(addr);
            }
        }
        let addr = tree_addr.unwrap_or(fork.tree);
        let mut fork = fork;
        fork.tree = addr;
        Ok(fork)
    }

    /// Create an SPL mint, register it with the pool and remember its asset
    /// id so shielded notes of this mint can be decrypted. A production
    /// wallet reads the pool's SPL registrations over RPC instead.
    pub fn create_spl_asset(&mut self) -> Result<Pubkey, Error> {
        let mint = self.hx().create_mint().map_err(e)?;
        let authority = self.authority.insecure_clone();
        self.hx().ensure_asset_counter(&authority).map_err(e)?;
        let (registry, _vault) = self
            .hx()
            .create_spl_interface(&authority, &mint)
            .map_err(e)?;
        let data = self
            .hx()
            .account_data(&registry)
            .ok_or_else(|| Error::Decode("asset registry missing".into()))?;
        let rec = SplAssetRegistry::from_account_bytes(&data).map_err(e)?;
        self.assets.insert(rec.asset_id, mint).map_err(e)?;
        Ok(mint)
    }

    /// Public token account for `owner` holding `amount` of `mint`.
    pub fn fund_tokens(
        &mut self,
        mint: &Pubkey,
        owner: &Pubkey,
        amount: u64,
    ) -> Result<Pubkey, Error> {
        let acct = self.hx().create_token_account(mint, owner).map_err(e)?;
        self.hx().mint_to(mint, &acct, amount).map_err(e)?;
        Ok(acct)
    }

    /// Seed the fork with an earlier, already confirmed SPL shield.
    pub fn commit_shield_spl(
        &mut self,
        depositor: &Keypair,
        mint: &Pubkey,
        user_token: &Pubkey,
        amount: u64,
        owner: &ShieldedKeypair,
    ) -> Result<(), Error> {
        let deposit =
            SprProgramTest::spl_shield_data(amount, owner_hash(owner)?, mint, user_token);
        let out = self
            .hx()
            .deposit(&self.tree, depositor, &deposit)
            .map_err(e)?;
        let sig = self
            .hx()
            .last_transaction_trace()
            .ok_or_else(|| Error::Decode("no trace".into()))?
            .signature;
        let tree_id = self.tree_id()?;
        self.history.push(out.to_shielded_transaction(sig, tree_id));
        Ok(())
    }


    /// Token-2022 mint with one extension, registered with the pool.
    /// `kind`: "transfer_fee:<bps>" | "permanent_delegate" | "transfer_hook" | "plain".
    pub fn create_t22_mint_pub(&mut self, kind: &str, max_fee: u64) -> Pubkey {
        self.create_t22_asset(kind, max_fee).expect("t22 mint")
    }

    pub fn create_t22_asset(&mut self, kind: &str, max_fee: u64) -> Result<Pubkey, Error> {
        use solana_system_interface::instruction::create_account;
        use spl_token_2022_interface::{
            extension::{transfer_fee::instruction as fee_ix, transfer_hook::instruction as hook_ix, ExtensionType},
            instruction as ti,
            state::Mint,
        };
        let t22 = SprProgramTest::token_2022_program_id();
        let payer = self.hx().payer.insecure_clone();
        let mint_kp = Keypair::new();
        let mint = mint_kp.pubkey();
        let (ext, init) = if let Some(bps) = kind.strip_prefix("transfer_fee:") {
            let bps: u16 = bps.parse().map_err(e)?;
            (
                Some(ExtensionType::TransferFeeConfig),
                Some(fee_ix::initialize_transfer_fee_config(&t22, &mint, Some(&payer.pubkey()), Some(&payer.pubkey()), bps, max_fee).map_err(e)?),
            )
        } else if kind == "permanent_delegate" {
            (Some(ExtensionType::PermanentDelegate), Some(ti::initialize_permanent_delegate(&t22, &mint, &payer.pubkey()).map_err(e)?))
        } else if kind == "transfer_hook" {
            // hook program id = an arbitrary non-existent program: any transfer must fail or ignore it
            let hook = Pubkey::new_unique();
            (Some(ExtensionType::TransferHook), Some(hook_ix::initialize(&t22, &mint, Some(payer.pubkey()), Some(hook)).map_err(e)?))
        } else if kind == "non_transferable" {
            (Some(ExtensionType::NonTransferable), Some(ti::initialize_non_transferable_mint(&t22, &mint).map_err(e)?))
        } else if kind == "mint_close_authority" {
            (Some(ExtensionType::MintCloseAuthority), Some(ti::initialize_mint_close_authority(&t22, &mint, Some(&payer.pubkey())).map_err(e)?))
        } else {
            (None, None)
        };
        let exts: Vec<ExtensionType> = ext.into_iter().collect();
        let len = ExtensionType::try_calculate_account_len::<Mint>(&exts).map_err(e)?;
        let rent = self.hx().svm.minimum_balance_for_rent_exemption(len);
        let mut ixs = vec![create_account(&payer.pubkey(), &mint, rent, len as u64, &t22)];
        ixs.extend(init);
        ixs.push(ti::initialize_mint(&t22, &mint, &payer.pubkey(), None, 6).map_err(e)?);
        self.hx()
            .create_and_send_default_payer_transaction(&ixs, &[&mint_kp])
            .map_err(e)?;
        Ok(mint)
    }

    /// Register a Token-2022 mint with the pool (permissionless `create_spl_interface`).
    pub fn register_t22_asset(&mut self, mint: &Pubkey) -> Result<(), Error> {
        let t22 = SprProgramTest::token_2022_program_id();
        let mint = *mint;
        let authority = self.authority.insecure_clone();
        self.hx().ensure_asset_counter(&authority).map_err(e)?;
        let (registry, _vault) = self
            .hx()
            .create_spl_interface_with_program(&authority, &mint, t22)
            .map_err(e)?;
        let data = self.hx().account_data(&registry).ok_or_else(|| Error::Decode("registry".into()))?;
        let rec = SplAssetRegistry::from_account_bytes(&data).map_err(e)?;
        self.assets.insert(rec.asset_id, mint).map_err(e)?;
        Ok(())
    }

    /// Token-2022 token account (with the account extensions the mint requires), funded with `amount`.
    pub fn fund_t22_tokens(&mut self, mint: &Pubkey, owner: &Pubkey, amount: u64) -> Result<Pubkey, Error> {
        use solana_system_interface::instruction::create_account;
        use spl_token_2022_interface::{
            extension::ExtensionType, instruction as ti,
            state::{Account, Mint},
            extension::{BaseStateWithExtensions, StateWithExtensions},
        };
        let t22 = SprProgramTest::token_2022_program_id();
        let payer = self.hx().payer.insecure_clone();
        let mdata = self.hx().account_data(mint).ok_or_else(|| Error::Decode("mint".into()))?;
        let m = StateWithExtensions::<Mint>::unpack(&mdata).map_err(e)?;
        let mexts = m.get_extension_types().map_err(e)?;
        let aexts = ExtensionType::get_required_init_account_extensions(&mexts);
        let len = ExtensionType::try_calculate_account_len::<Account>(&aexts).map_err(e)?;
        let rent = self.hx().svm.minimum_balance_for_rent_exemption(len);
        let kp = Keypair::new();
        let ixs = vec![
            create_account(&payer.pubkey(), &kp.pubkey(), rent, len as u64, &t22),
            ti::initialize_account3(&t22, &kp.pubkey(), mint, owner).map_err(e)?,
            ti::mint_to(&t22, mint, &kp.pubkey(), &payer.pubkey(), &[], amount).map_err(e)?,
        ];
        self.hx().create_and_send_default_payer_transaction(&ixs, &[&kp]).map_err(e)?;
        Ok(kp.pubkey())
    }

    /// Shield SPL of a Token-2022 mint (simulation, never committed).
    pub fn simulate_shield_t22(
        &self,
        depositor: &Keypair,
        mint: &Pubkey,
        user_token: &Pubkey,
        amount: u64,
        owner: &ShieldedKeypair,
    ) -> Result<SppReport, Error> {
        let deposit = SprProgramTest::spl_shield_data_with_program(
            amount, owner_hash(owner)?, mint, user_token, SprProgramTest::token_2022_program_id());
        self.simulate_deposit(depositor, &deposit, owner, Some((*mint, *user_token)))
    }

    /// Token-2022 amount field of a token account (offset 64, same as classic).
    pub fn t22_balance(&self, acct: &Pubkey) -> u64 {
        self.hx().token_balance(acct).unwrap_or(0)
    }

    /// The pool's vault (SPL interface PDA) for `mint`.
    pub fn vault_of(&self, mint: &Pubkey) -> Pubkey {
        spr_interface::pda::spl_interface(mint)
    }

    /// Earlier confirmed shield of a Token-2022 mint (seeds history).
    pub fn commit_shield_t22(
        &mut self,
        depositor: &Keypair,
        mint: &Pubkey,
        user_token: &Pubkey,
        amount: u64,
        owner: &ShieldedKeypair,
    ) -> Result<(), Error> {
        let deposit = SprProgramTest::spl_shield_data_with_program(
            amount, owner_hash(owner)?, mint, user_token, SprProgramTest::token_2022_program_id());
        let out = self.hx().deposit(&self.tree, depositor, &deposit).map_err(e)?;
        let sig = self.hx().last_transaction_trace().ok_or_else(|| Error::Decode("no trace".into()))?.signature;
        let tree_id = self.tree_id()?;
        self.history.push(out.to_shielded_transaction(sig, tree_id));
        Ok(())
    }

    /// Empty Token-2022 associated token account of `owner` for `mint`
    /// (with the TransferFeeAmount account extension), where an unshield lands.
    pub fn create_ata_t22(&mut self, mint: &Pubkey, owner: &Pubkey) -> Result<Pubkey, Error> {
        use spr_interface::pda::associated_token_address_with_program;
        let t22 = SprProgramTest::token_2022_program_id();
        let ata = associated_token_address_with_program(owner, mint, &t22);
        let mut data = vec![0u8; 165];
        data[0..32].copy_from_slice(&mint.to_bytes());
        data[32..64].copy_from_slice(&owner.to_bytes());
        data[108] = 1;
        data.push(2); // AccountType::Account
        data.extend_from_slice(&2u16.to_le_bytes()); // TransferFeeAmount
        data.extend_from_slice(&8u16.to_le_bytes());
        data.extend_from_slice(&[0u8; 8]);
        let lamports = self.hx().svm.minimum_balance_for_rent_exemption(data.len());
        self.hx().svm.set_account(ata, solana_account::Account { lamports, data, owner: t22, executable: false, rent_epoch: 0 }).map_err(e)?;
        Ok(ata)
    }

    /// The mint's fee authority raises the fee and time passes until it applies.
    pub fn raise_transfer_fee(&mut self, mint: &Pubkey, bps: u16, max_fee: u64) -> Result<(), Error> {
        use spl_token_2022_interface::extension::transfer_fee::instruction as fee_ix;
        let t22 = SprProgramTest::token_2022_program_id();
        let payer = self.hx().payer.insecure_clone();
        let ix = fee_ix::set_transfer_fee(&t22, mint, &payer.pubkey(), &[], bps, max_fee).map_err(e)?;
        self.hx().create_and_send_default_payer_transaction(&[ix], &[]).map_err(e)?;
        let mut clock = self.hx().svm.get_sysvar::<solana_clock::Clock>();
        clock.epoch += 3; // a newer fee takes effect two epochs after it is set
        self.hx().svm.set_sysvar(&clock);
        Ok(())
    }

    pub fn fund(&mut self, who: &Pubkey, lamports: u64) -> Result<(), Error> {
        self.hx().airdrop(who, lamports).map_err(e)
    }

    /// Empty public token account of `owner` at its associated token address
    /// (where a shielded-to-public withdrawal of `mint` lands). Returns it.
    pub fn create_ata(&mut self, mint: &Pubkey, owner: &Pubkey) -> Result<Pubkey, Error> {
        use spr_interface::pda::associated_token_address_with_program;
        let token_program = spr_program_test::SprProgramTest::token_program_id();
        let ata = associated_token_address_with_program(owner, mint, &token_program);
        let mut data = vec![0u8; 165];
        data[0..32].copy_from_slice(&mint.to_bytes());
        data[32..64].copy_from_slice(&owner.to_bytes());
        data[108] = 1; // initialized
        let lamports = self.hx().svm.minimum_balance_for_rent_exemption(165);
        self.hx()
            .svm
            .set_account(
                ata,
                solana_account::Account {
                    lamports,
                    data,
                    owner: token_program,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .map_err(e)?;
        Ok(ata)
    }

    /// Seed the fork with an earlier, already confirmed shield (committed).
    pub fn commit_shield(
        &mut self,
        depositor: &Keypair,
        lamports: u64,
        owner: &ShieldedKeypair,
    ) -> Result<(), Error> {
        let out = self
            .hx()
            .deposit_sol(&self.tree, depositor, lamports, owner_hash(owner)?)
            .map_err(e)?;
        let sig = self
            .hx()
            .last_transaction_trace()
            .ok_or_else(|| Error::Decode("no trace".into()))?
            .signature;
        let tree_id = self.tree_id()?;
        self.history.push(out.to_shielded_transaction(sig, tree_id));
        Ok(())
    }

    pub(crate) fn tree_id(&self) -> Result<u16, Error> {
        let data = self
            .hx()
            .account_data(&self.tree)
            .ok_or_else(|| Error::Decode("tree account missing".into()))?;
        read_tree_id(&data).ok_or_else(|| Error::Decode("bad tree account".into()))
    }

    fn balances(
        &self,
        keys: &LocalShieldedKeys,
        history: &[ShieldedTransaction],
        depositor: &Pubkey,
    ) -> Result<SppBalances, Error> {
        let res = decrypt_spendable(keys, history, &self.assets).map_err(e)?;
        let sol = res.balances.get_balance(SOL_MINT);
        Ok(SppBalances {
            public_lamports: self.hx().svm.get_balance(depositor).unwrap_or(0),
            shielded_lamports: sol.map_or(0, |b| b.amount),
            notes: sol.map_or(0, |b| b.utxos.len()),
        })
    }

    /// Simulate shielding `lamports` SOL. Never committed, never sent.
    pub fn simulate_shield(
        &self,
        depositor: &Keypair,
        lamports: u64,
        owner: &ShieldedKeypair,
    ) -> Result<SppReport, Error> {
        let deposit = SprProgramTest::sol_shield_data(lamports, owner_hash(owner)?);
        self.simulate_deposit(depositor, &deposit, owner, None)
    }

    /// Simulate shielding `amount` base units of an SPL token from the
    /// depositor's public token account `user_token`. Never committed.
    pub fn simulate_shield_spl(
        &self,
        depositor: &Keypair,
        mint: &Pubkey,
        user_token: &Pubkey,
        amount: u64,
        owner: &ShieldedKeypair,
    ) -> Result<SppReport, Error> {
        let deposit =
            SprProgramTest::spl_shield_data(amount, owner_hash(owner)?, mint, user_token);
        self.simulate_deposit(depositor, &deposit, owner, Some((*mint, *user_token)))
    }

    fn spl_balance(
        &self,
        keys: &LocalShieldedKeys,
        history: &[ShieldedTransaction],
        mint: &Pubkey,
        public_amount: u64,
    ) -> Result<SplBalance, Error> {
        let res = decrypt_spendable(keys, history, &self.assets).map_err(e)?;
        let b = res.balances.get_balance(*mint);
        Ok(SplBalance {
            public_amount,
            shielded_amount: b.map_or(0, |b| b.amount),
            notes: b.map_or(0, |b| b.utxos.len()),
        })
    }

    pub fn simulate_deposit(
        &self,
        depositor: &Keypair,
        deposit: &AssetDeposit,
        owner: &ShieldedKeypair,
        spl: Option<(Pubkey, Pubkey)>,
    ) -> Result<SppReport, Error> {
        let keys = LocalShieldedKeys::from_keypair(owner).map_err(e)?;
        let before = self.balances(&keys, &self.history, &depositor.pubkey())?;
        let spl_before = match &spl {
            Some((mint, tok)) => Some(self.spl_balance(
                &keys,
                &self.history,
                mint,
                self.hx().token_balance(tok).unwrap_or(0),
            )?),
            None => None,
        };

        let tx = self.shield_tx(depositor, deposit)?;
        let msg_keys = tx.message.static_account_keys().to_vec();
        let ixs = tx.message.instructions().to_vec();
        let sim = simulate_on(&self.hx().svm, tx);
        if !sim.success {
            return Ok(SppReport {
                sim,
                before,
                after: None,
                spl: spl_before.map(|b| (b, None)),
            });
        }
        let meta = sim.meta.as_ref().ok_or_else(|| Error::Decode("no meta".into()))?;
        let events =
            indexed_events_from_meta(self.hx().program_id, &msg_keys, &ixs, meta).map_err(e)?;
        let event = events
            .first()
            .ok_or_else(|| Error::Decode("no pool event in simulation".into()))?;
        let out = deposit_output_from_event(event).map_err(e)?;
        let mut history = self.history.clone();
        history.push(out.to_shielded_transaction(Default::default(), self.tree_id()?));
        let mut after = self.balances(&keys, &history, &depositor.pubkey())?;
        // Public balance after: read from the simulated post-state.
        if let Some(d) = sim.account(&depositor.pubkey()) {
            after.public_lamports = d.post.lamports;
        }
        let spl_after = match &spl {
            Some((mint, tok)) => {
                let public_after = sim
                    .account(tok)
                    .and_then(|d| d.post.data.get(64..72).map(|b| b.try_into().unwrap()))
                    .map(u64::from_le_bytes)
                    .unwrap_or(0);
                Some(self.spl_balance(&keys, &history, mint, public_after)?)
            }
            None => None,
        };
        Ok(SppReport {
            sim,
            before,
            after: Some(after),
            spl: spl_before.zip(Some(spl_after)),
        })
    }

    fn shield_tx(
        &self,
        depositor: &Keypair,
        deposit: &AssetDeposit,
    ) -> Result<VersionedTransaction, Error> {
        let ix = Deposit {
            tree: self.tree,
            depositor: depositor.pubkey(),
            deposits: vec![deposit.clone()],
        }
        .instruction()
        .map_err(e)?;
        let msg = Message::new_with_blockhash(
            &[ix],
            Some(&depositor.pubkey()),
            &self.hx().svm.latest_blockhash(),
        );
        VersionedTransaction::try_new(VersionedMessage::Legacy(msg), &[depositor])
            .map_err(e)
    }
}

fn owner_hash(owner: &ShieldedKeypair) -> Result<[u8; 32], Error> {
    spr_keypair::hash::owner_hash(
        &owner.signing_pubkey(),
        &owner.nullifier_key.pubkey().map_err(e)?,
    )
    .map_err(e)
}
