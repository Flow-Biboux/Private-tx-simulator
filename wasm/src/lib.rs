//! Browser simulator core. JS fetches the accounts a transaction touches (and the pool program's ELF),
//! this module executes the REAL transaction in LiteSVM and returns logs, compute units, account diffs.
use litesvm::LiteSVM;
use serde::{Deserialize, Serialize};
use solana_account::{Account, ReadableAccount};
use solana_address::Address;
use solana_transaction::versioned::VersionedTransaction;
use std::str::FromStr;
use wasm_bindgen::prelude::*;

#[derive(Deserialize)]
struct InAccount {
    address: String,
    lamports: u64,
    owner: String,
    executable: bool,
    data_b64: String,
}

#[derive(Deserialize)]
struct Input {
    /// base64 wire transaction (legacy, v0 or v1)
    tx: String,
    /// only the accounts the tx touches (null = does not exist)
    accounts: Vec<Option<InAccount>>,
    /// programs to load: address -> base64 ELF
    programs: Vec<(String, String)>,
    slot: u64,
    unix_timestamp: i64,
    /// fund this address inside the fork only (e.g. an unfunded payer)
    fund: Option<String>,
}

#[derive(Serialize)]
struct Diff {
    address: String,
    lamports_before: u64,
    lamports_after: u64,
    data_changed: bool,
}

#[derive(Serialize)]
struct Output {
    success: bool,
    error: Option<String>,
    compute_units: u64,
    logs: Vec<String>,
    diffs: Vec<Diff>,
    /// raw inner-instruction data (base64) emitted by the pool, for event decoding in JS
    inner_instruction_data: Vec<String>,
}

fn b64(s: &str) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(s).unwrap_or_default()
}

#[wasm_bindgen]
pub fn simulate(input_json: &str) -> String {
    console_error_panic_hook::set_once();
    let out = run(input_json).unwrap_or_else(|e| Output {
        success: false,
        error: Some(e),
        compute_units: 0,
        logs: vec![],
        diffs: vec![],
        inner_instruction_data: vec![],
    });
    serde_json::to_string(&out).unwrap()
}

fn run(input_json: &str) -> Result<Output, String> {
    use base64::Engine;
    let input: Input = serde_json::from_str(input_json).map_err(|e| format!("input: {e}"))?;
    let tx_bytes = b64(&input.tx);
    let tx: VersionedTransaction =
        wincode::deserialize(&tx_bytes).map_err(|e| format!("tx parse: {e}"))?;
    let mut svm = LiteSVM::new().with_sigverify(false).with_blockhash_check(false);
    for (addr, elf) in &input.programs {
        let a = Address::from_str(addr).map_err(|e| e.to_string())?;
        svm.add_program(a, &b64(elf)).map_err(|e| format!("add_program: {e:?}"))?;
    }
    let mut before = std::collections::BTreeMap::new();
    for a in input.accounts.iter().flatten() {
        if a.executable {
            continue;
        }
        let addr = Address::from_str(&a.address).map_err(|e| e.to_string())?;
        let acct = Account {
            lamports: a.lamports,
            data: b64(&a.data_b64),
            owner: Address::from_str(&a.owner).map_err(|e| e.to_string())?,
            executable: false,
            rent_epoch: 0,
        };
        before.insert(addr, a.lamports);
        svm.set_account(addr, acct).map_err(|e| format!("{e:?}"))?;
    }
    if let Some(f) = &input.fund {
        let addr = Address::from_str(f).map_err(|e| e.to_string())?;
        if svm.get_account(&addr).is_none() {
            svm.set_account(addr, Account { lamports: 10_000_000_000, data: vec![], owner: Address::default(), executable: false, rent_epoch: 0 })
                .map_err(|e| format!("{e:?}"))?;
            before.insert(addr, 10_000_000_000);
        }
    }
    let mut clock = svm.get_sysvar::<solana_clock::Clock>();
    clock.slot = input.slot;
    clock.unix_timestamp = input.unix_timestamp;
    clock.epoch = input.slot / 432_000;
    svm.set_sysvar(&clock);

    let keys = tx.message.static_account_keys().to_vec();
    let pre: Vec<(Address, Option<Account>)> = keys.iter().map(|k| (*k, svm.get_account(k))).collect();
    match svm.simulate_transaction(tx) {
        Ok(info) => {
            let mut diffs = vec![];
            for (k, post) in info.post_accounts.iter().map(|(k, a)| (*k, a)) {
                let p = pre.iter().find(|(a, _)| *a == k).and_then(|(_, a)| a.clone());
                let lb = p.as_ref().map_or(0, |a| a.lamports);
                let changed = p.as_ref().map_or(true, |a| a.data != post.data());
                diffs.push(Diff { address: k.to_string(), lamports_before: lb, lamports_after: post.lamports(), data_changed: changed });
            }
            let inner: Vec<String> = info
                .meta
                .inner_instructions
                .iter()
                .flatten()
                .map(|i| base64::engine::general_purpose::STANDARD.encode(&i.instruction.data))
                .collect();
            Ok(Output {
                success: true,
                error: None,
                compute_units: info.meta.compute_units_consumed,
                logs: info.meta.logs.clone(),
                diffs,
                inner_instruction_data: inner,
            })
        }
        Err(f) => Ok(Output {
            success: false,
            error: Some(format!("{:?}", f.err)),
            compute_units: f.meta.compute_units_consumed,
            logs: f.meta.logs.clone(),
            diffs: vec![],
            inner_instruction_data: vec![],
        }),
    }
}
