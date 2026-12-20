//! Account builders for demos and tests: a Token-2022 mint and token account
//! carrying confidential-transfer extensions, written straight into the fork.

use solana_account::Account;
use solana_address::Address;
use spl_token_2022_interface::{
    extension::{
        confidential_transfer::{ConfidentialTransferAccount, ConfidentialTransferMint},
        BaseStateWithExtensionsMut, ExtensionType, StateWithExtensionsMut,
    },
    state::{Account as TokenAccount, AccountState, Mint},
    ID as TOKEN_2022,
};

use crate::ct::CtKeys;

pub const DECIMALS: u8 = 2;

pub fn mint_account(authority: &Address) -> Account {
    let len = ExtensionType::try_calculate_account_len::<Mint>(&[
        ExtensionType::ConfidentialTransferMint,
    ])
    .unwrap();
    let mut data = vec![0u8; len];
    let mut state = StateWithExtensionsMut::<Mint>::unpack_uninitialized(&mut data).unwrap();
    let ext = state
        .init_extension::<ConfidentialTransferMint>(true)
        .unwrap();
    ext.authority = Some(*authority).try_into().unwrap();
    ext.auto_approve_new_accounts = true.into();
    state.base = Mint {
        mint_authority: Some(*authority).into(),
        supply: 1_000_00,
        decimals: DECIMALS,
        is_initialized: true,
        freeze_authority: None.into(),
    };
    state.pack_base();
    state.init_account_type().unwrap();
    Account { lamports: 1_000_000_000, data, owner: TOKEN_2022, executable: false, rent_epoch: 0 }
}

pub fn token_account(mint: &Address, owner: &Address, keys: &CtKeys, amount: u64) -> Account {
    let len = ExtensionType::try_calculate_account_len::<TokenAccount>(&[
        ExtensionType::ConfidentialTransferAccount,
    ])
    .unwrap();
    let mut data = vec![0u8; len];
    let mut state = StateWithExtensionsMut::<TokenAccount>::unpack_uninitialized(&mut data).unwrap();
    let ext = state
        .init_extension::<ConfidentialTransferAccount>(true)
        .unwrap();
    ext.approved = true.into();
    ext.elgamal_pubkey = bytemuck::cast(keys.elgamal.pubkey().to_bytes());
    ext.decryptable_available_balance = bytemuck::cast(keys.ae.encrypt(0).to_bytes());
    ext.allow_confidential_credits = true.into();
    ext.allow_non_confidential_credits = true.into();
    ext.maximum_pending_balance_credit_counter = 65536u64.into();
    state.base = TokenAccount {
        mint: *mint,
        owner: *owner,
        amount,
        state: AccountState::Initialized,
        ..Default::default()
    };
    state.pack_base();
    state.init_account_type().unwrap();
    Account { lamports: 1_000_000_000, data, owner: TOKEN_2022, executable: false, rent_epoch: 0 }
}

