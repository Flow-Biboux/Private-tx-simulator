//! Local simulation engine: a LiteSVM fork that holds only the accounts a
//! transaction needs, runs it without committing, and reports what changed.

use std::collections::BTreeMap;

use litesvm::LiteSVM;
use solana_account::{Account, ReadableAccount};
use solana_address::Address;
use solana_transaction::versioned::VersionedTransaction;

use crate::Error;

/// Where account state comes from before the fork runs: fixtures, an RPC, a cache.
pub trait AccountSource {
    fn fetch(&mut self, keys: &[Address]) -> Result<Vec<Option<Account>>, Error>;
}

/// One account before and after the simulated transaction.
#[derive(Clone, Debug)]
pub struct AccountDiff {
    pub address: Address,
    pub pre: Option<Account>,
    pub post: Account,
}

impl AccountDiff {
    pub fn lamports_delta(&self) -> i128 {
        self.post.lamports as i128 - self.pre.as_ref().map_or(0, |a| a.lamports) as i128
    }
    pub fn data_changed(&self) -> bool {
        self.pre.as_ref().map_or(true, |a| a.data != self.post.data)
    }
}

/// Everything the user sees before signing for real.
#[derive(Clone, Debug)]
pub struct SimReport {
    pub success: bool,
    pub error: Option<String>,
    pub logs: Vec<String>,
    pub compute_units: u64,
    pub fee: u64,
    /// Writable accounts, pre and post. Read-only accounts are left out.
    pub accounts: Vec<AccountDiff>,
    /// Raw metadata, kept for protocol adapters that parse inner instructions.
    pub meta: Option<litesvm::types::TransactionMetadata>,
}

impl SimReport {
    pub fn account(&self, address: &Address) -> Option<&AccountDiff> {
        self.accounts.iter().find(|d| &d.address == address)
    }
}

/// A local fork. Nothing leaves the process: the transaction is never sent.
pub struct Fork {
    pub svm: LiteSVM,
}

impl Default for Fork {
    fn default() -> Self {
        Self::new()
    }
}

impl Fork {
    /// Mainnet feature set, default programs (System, SPL Token, Token-2022,
    /// ATA...) and builtins (ZK ElGamal proof program included). Signature
    /// and blockhash checks are off: a simulation needs no fresh blockhash.
    pub fn new() -> Self {
        let svm = LiteSVM::new()
            .with_sigverify(false)
            .with_blockhash_check(false);
        Self { svm }
    }

    pub fn set_account(&mut self, address: Address, account: Account) -> Result<(), Error> {
        self.svm
            .set_account(address, account)
            .map_err(|e| Error::Svm(format!("{e:?}")))
    }

    pub fn add_program(&mut self, id: Address, elf: &[u8]) -> Result<(), Error> {
        self.svm
            .add_program(id, elf)
            .map_err(|e| Error::Svm(format!("{e:?}")))
    }

    /// Pull every account the message names from `source` and load the ones
    /// the fork does not already hold. Executable program accounts must be
    /// added with [`Fork::add_program`].
    pub fn load_for(
        &mut self,
        tx: &VersionedTransaction,
        source: &mut dyn AccountSource,
    ) -> Result<usize, Error> {
        let keys: Vec<Address> = tx
            .message
            .static_account_keys()
            .iter()
            .filter(|k| self.svm.get_account(k).is_none())
            .copied()
            .collect();
        let fetched = source.fetch(&keys)?;
        let mut loaded = 0;
        for (key, account) in keys.into_iter().zip(fetched) {
            if let Some(account) = account {
                if !account.executable {
                    self.set_account(key, account)?;
                    loaded += 1;
                }
            }
        }
        Ok(loaded)
    }

    /// Run `tx` against the fork without committing any state.
    pub fn simulate(&self, tx: impl Into<VersionedTransaction>) -> SimReport {
        simulate_on(&self.svm, tx)
    }
}

/// Simulate against any LiteSVM without committing (shared by protocol adapters).
pub fn simulate_on(svm: &LiteSVM, tx: impl Into<VersionedTransaction>) -> SimReport {
    {
        let tx: VersionedTransaction = tx.into();
        let keys = tx.message.static_account_keys().to_vec();
        let pre: BTreeMap<Address, Option<Account>> = keys
            .iter()
            .map(|k| (*k, svm.get_account(k)))
            .collect();
        match svm.simulate_transaction(tx) {
            Ok(info) => {
                let accounts = info
                    .post_accounts
                    .into_iter()
                    .map(|(address, post)| AccountDiff {
                        address,
                        pre: pre.get(&address).cloned().flatten(),
                        post: Account {
                            lamports: post.lamports(),
                            data: post.data().to_vec(),
                            owner: *post.owner(),
                            executable: post.executable(),
                            rent_epoch: post.rent_epoch(),
                        },
                    })
                    .collect();
                SimReport {
                    success: true,
                    error: None,
                    logs: info.meta.logs.clone(),
                    compute_units: info.meta.compute_units_consumed,
                    fee: info.meta.fee,
                    accounts,
                    meta: Some(info.meta),
                }
            }
            Err(failed) => SimReport {
                success: false,
                error: Some(format!("{:?}", failed.err)),
                logs: failed.meta.logs.clone(),
                compute_units: failed.meta.compute_units_consumed,
                fee: failed.meta.fee,
                accounts: Vec::new(),
                meta: Some(failed.meta),
            },
        }
    }
}

/// Accounts held in memory, e.g. loaded from `solana account --output json` dumps.
#[derive(Default)]
pub struct Fixtures(pub BTreeMap<Address, Account>);

impl AccountSource for Fixtures {
    fn fetch(&mut self, keys: &[Address]) -> Result<Vec<Option<Account>>, Error> {
        Ok(keys.iter().map(|k| self.0.get(k).cloned()).collect())
    }
}

/// `getMultipleAccounts` over JSON-RPC. Only reads public state: the private
/// transaction itself is never sent.
pub struct Rpc {
    pub url: String,
}

impl AccountSource for Rpc {
    fn fetch(&mut self, keys: &[Address]) -> Result<Vec<Option<Account>>, Error> {
        use base64::Engine;
        let mut out = Vec::with_capacity(keys.len());
        for chunk in keys.chunks(100) {
            let body = serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": "getMultipleAccounts",
                "params": [chunk.iter().map(|k| k.to_string()).collect::<Vec<_>>(),
                           {"encoding": "base64", "commitment": "confirmed"}]
            });
            let resp: serde_json::Value = ureq::post(&self.url)
                .send_json(body)
                .map_err(|e| Error::Rpc(e.to_string()))?
                .into_json()
                .map_err(|e| Error::Rpc(e.to_string()))?;
            let values = resp["result"]["value"]
                .as_array()
                .ok_or_else(|| Error::Rpc(format!("bad response: {resp}")))?;
            for v in values {
                if v.is_null() {
                    out.push(None);
                    continue;
                }
                let data = base64::engine::general_purpose::STANDARD
                    .decode(v["data"][0].as_str().unwrap_or_default())
                    .map_err(|e| Error::Rpc(e.to_string()))?;
                let owner: Address = v["owner"]
                    .as_str()
                    .unwrap_or_default()
                    .parse()
                    .map_err(|_| Error::Rpc("bad owner".into()))?;
                out.push(Some(Account {
                    lamports: v["lamports"].as_u64().unwrap_or(0),
                    data,
                    owner,
                    executable: v["executable"].as_bool().unwrap_or(false),
                    rent_epoch: 0,
                }));
            }
        }
        Ok(out)
    }
}
