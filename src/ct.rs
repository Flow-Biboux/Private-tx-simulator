//! Token-2022 confidential transfers: decrypt a token account's encrypted
//! balances with the owner's keys, before and after a simulated transaction.

use solana_address::Address;
use solana_zk_sdk::encryption::{
    auth_encryption::{AeCiphertext, AeKey},
    elgamal::{ElGamalCiphertext, ElGamalKeypair},
};
use spl_token_2022_interface::{
    extension::{
        confidential_transfer::ConfidentialTransferAccount, BaseStateWithExtensions,
        StateWithExtensions,
    },
    state::Account as TokenAccount,
};

use crate::{engine::SimReport, Error};

/// Clear-text view of one confidential token account.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CtBalances {
    /// Public (non-confidential) token amount.
    pub public: u64,
    /// Pending confidential balance: lo + hi * 2^16, decrypted with ElGamal.
    pub pending: u64,
    /// Available confidential balance, from the AES ciphertext.
    pub available: u64,
    /// Pending credits not yet applied.
    pub pending_credits: u64,
}

impl CtBalances {
    pub fn confidential_total(&self) -> u64 {
        self.pending + self.available
    }
}

/// Before/after for one account, the thing a wallet would show.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CtDelta {
    pub before: CtBalances,
    pub after: CtBalances,
}

impl CtDelta {
    pub fn change(&self) -> (i128, i128, i128) {
        let d = |a: u64, b: u64| b as i128 - a as i128;
        (
            d(self.before.public, self.after.public),
            d(self.before.pending, self.after.pending),
            d(self.before.available, self.after.available),
        )
    }
}

/// The owner's decryption keys. They never leave the process.
pub struct CtKeys {
    pub elgamal: ElGamalKeypair,
    pub ae: AeKey,
}

impl CtKeys {
    /// Decode a Token-2022 account with the ConfidentialTransferAccount extension.
    pub fn decrypt(&self, data: &[u8]) -> Result<CtBalances, Error> {
        let state = StateWithExtensions::<TokenAccount>::unpack(data)
            .map_err(|e| Error::Decode(format!("token account: {e:?}")))?;
        let ext = state
            .get_extension::<ConfidentialTransferAccount>()
            .map_err(|_| Error::Decode("no confidential transfer extension".into()))?;
        let secret = self.elgamal.secret();
        let elgamal = |pod: &[u8]| -> Result<u64, Error> {
            let ct = ElGamalCiphertext::from_bytes(pod)
                .ok_or_else(|| Error::Decode("bad ElGamal ciphertext".into()))?;
            // Pending halves are 16 and 32 bits: the u32 discrete log covers them.
            secret
                .decrypt_u32(&ct)
                .ok_or_else(|| Error::Decode("ElGamal discrete log failed".into()))
        };
        let lo = elgamal(bytemuck::bytes_of(&ext.pending_balance_lo))?;
        let hi = elgamal(bytemuck::bytes_of(&ext.pending_balance_hi))?;
        let ae_bytes = bytemuck::bytes_of(&ext.decryptable_available_balance);
        let available = if ae_bytes.iter().all(|b| *b == 0) {
            0
        } else {
            let ae = AeCiphertext::from_bytes(ae_bytes)
                .ok_or_else(|| Error::Decode("bad AE ciphertext".into()))?;
            self.ae
                .decrypt(&ae)
                .ok_or_else(|| Error::Decode("AE decryption failed (wrong key?)".into()))?
        };
        Ok(CtBalances {
            public: state.base.amount,
            pending: lo + (hi << 16),
            available,
            pending_credits: u64::from(ext.pending_balance_credit_counter),
        })
    }

    /// Decrypted before/after for `account` from a simulation report.
    pub fn delta(&self, report: &SimReport, account: &Address) -> Result<CtDelta, Error> {
        let diff = report
            .account(account)
            .ok_or_else(|| Error::Decode(format!("{account} not written by the tx")))?;
        let pre = diff
            .pre
            .as_ref()
            .ok_or_else(|| Error::Decode("account did not exist before".into()))?;
        Ok(CtDelta {
            before: self.decrypt(&pre.data)?,
            after: self.decrypt(&diff.post.data)?,
        })
    }
}
