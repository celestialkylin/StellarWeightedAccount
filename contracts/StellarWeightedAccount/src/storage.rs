use soroban_sdk::{
    address_payload::{AddressPayload, },
    contracttype, contracterror, panic_with_error,
    Env, vec, Vec, Map, Val, IntoVal, TryFromVal, Address, Symbol,
};

use crate::{ PublicKeyHash, PublicKeyData };

#[contracttype]
#[derive(Clone)]
enum DataKey {
    DataVersion,
    ThresholdAdmin,
    ThresholdDefault,
    ThresholdCountingAdmin,
    PubkeyVec,
    PubkeyWeight(PublicKeyHash),
    Pubkey(PublicKeyHash),
    ContractThreshold(Address),
}

#[contracttype]
pub struct ContractMethodThresholdData {
    pub threshold: u32,
    pub params: Vec<(u32/*index*/, Val, u32/*threshold*/)>,
}

#[contracttype]
pub struct ContractThresholdData {
    pub threshold: u32,
    pub methods: Map<Symbol, ContractMethodThresholdData>,
}

#[contracterror]
#[derive(Copy, Clone, Eq, PartialEq)]
#[repr(u32)]
pub enum StorageError {
    PubkeyNotExist = 1,
    PubkeyTypeError = 2,
    PubkeyTypeErrorDelegate = 3,
}


pub fn set_data_version(env: &Env, version: u32) {
    set_persistent(env, &DataKey::DataVersion, &version);
}
pub fn get_data_version(env: &Env) -> u32 {
    get_persistent_default(env, &DataKey::DataVersion, || 0)
}

pub fn set_admin_threshold(env: &Env, threshold: u32) {
    set_instance(env, &DataKey::ThresholdAdmin, &threshold);
}
pub fn get_admin_threshold(env: &Env) -> u32 {
    get_instance(env, &DataKey::ThresholdAdmin)
}

pub fn set_default_threshold(env: &Env, threshold: u32) {
    set_instance(env, &DataKey::ThresholdDefault, &threshold);
}
pub fn get_default_threshold(env: &Env) -> u32 {
    get_instance(env, &DataKey::ThresholdDefault)
}

pub fn set_admin_pubkey_counting(env: &Env, counting: u32) {
    set_instance(env, &DataKey::ThresholdCountingAdmin, &counting);
}
pub fn get_admin_pubkey_counting(env: &Env) -> u32 {
    get_instance(env, &DataKey::ThresholdCountingAdmin)
}

pub fn calc_pubkey_hash(env: &Env, pubkey: &PublicKeyData) -> PublicKeyHash {
    match pubkey {
        PublicKeyData::Delegate(pk) => {
            match pk.to_payload() {
                Some(AddressPayload::ContractIdHash(pl)) | Some(AddressPayload::AccountIdPublicKeyEd25519(pl)) => {
                    return PublicKeyHash::Delegate(pl.clone());
                },
                None => { panic_with_error!(env, StorageError::PubkeyTypeErrorDelegate); }
            }
        },
        PublicKeyData::Ed25519(pk) => {
            return PublicKeyHash::Ed25519(pk.clone());
        },
        PublicKeyData::MlDsa65(pk) => {
            let hash = env.crypto().sha256(pk.as_bytes());
            return PublicKeyHash::MlDsa65(hash.to_bytes());
        },
    }
}
pub fn add_to_pubkeys(env: &Env, pubkey_hash: &PublicKeyHash) -> Result<(), StorageError> {
    let mut pubkeys = get_persistent_default(env, &DataKey::PubkeyVec, || vec!(env));
    let mut found = false;
    for i in 0..pubkeys.len() {
        let each = pubkeys.get_unchecked(i);
        if each == *pubkey_hash {
            found = true;
            break;
        }
    }
    if !found {
        pubkeys.push_back(pubkey_hash.clone());
        set_persistent(env, &DataKey::PubkeyVec, &pubkeys);
    }
    Ok(())
}
pub fn load_pubkeys(env: &Env) -> Vec<PublicKeyHash> {
    get_persistent_default(env, &DataKey::PubkeyVec, || vec!(env))
}
pub fn remove_from_pubkeys(env: &Env, pubkey_hash: &PublicKeyHash) -> Result<(), StorageError> {
    let mut pubkeys = get_persistent_default(env, &DataKey::PubkeyVec, || vec!(env));
    for i in 0..pubkeys.len() {
        let each: PublicKeyHash = pubkeys.get_unchecked(i);
        if each == *pubkey_hash {
            pubkeys.remove_unchecked(i);
            set_persistent(env, &DataKey::PubkeyVec, &pubkeys);
            return Ok(())
        }
    }
    Err(StorageError::PubkeyNotExist)
}
pub fn add_pubkey(env: &Env, pubkey: &PublicKeyData, weight: u32) -> Result<(), StorageError> {
    let pubkey_hash = calc_pubkey_hash(env, pubkey);
    let _ = add_to_pubkeys(env, &pubkey_hash)?;
    set_persistent(env, &DataKey::PubkeyWeight(pubkey_hash.clone()), &weight);
    match load_pubkey(env, &pubkey_hash) {
        Some(_) => {
            extend_pubkey(env, &pubkey_hash);
        },
        None => {
            set_pubkey(env, &pubkey_hash, &pubkey);
            set_pubkey_backup(env, &pubkey_hash, &pubkey);
        }
    }
    Ok(())
}
pub fn remove_pubkey(env: &Env, pubkey: &PublicKeyData) -> Result<(), StorageError> {
    let pubkey_hash = calc_pubkey_hash(env, pubkey);
    remove_pubkey_by_hash(env, &pubkey_hash)
}
pub fn remove_pubkey_by_hash(env: &Env, pubkey_hash: &PublicKeyHash) -> Result<(), StorageError> {
    remove_from_pubkeys(env, pubkey_hash)?;
    remove_temporary(env, &DataKey::Pubkey(pubkey_hash.clone()));
    remove_persistent(env, &DataKey::Pubkey(pubkey_hash.clone()));
    remove_persistent(env, &DataKey::PubkeyWeight(pubkey_hash.clone()));
    Ok(())
}
pub fn load_pubkey_weight(env: &Env, pubkey_hash: &PublicKeyHash) -> Option<u32> {
    get_persistent_default(env, &DataKey::PubkeyWeight(pubkey_hash.clone()), || None)
}
pub fn set_pubkey(env: &Env, pubkey_hash: &PublicKeyHash, pubkey_data: &PublicKeyData) {
    set_temporary(env, &DataKey::Pubkey(pubkey_hash.clone()), pubkey_data);
}
pub fn load_pubkey(env: &Env, pubkey_hash: &PublicKeyHash) -> Option<PublicKeyData> {
    get_temporary_default(env, &DataKey::Pubkey(pubkey_hash.clone()), || None)
}
pub fn set_pubkey_backup(env: &Env, pubkey_hash: &PublicKeyHash, pubkey_data: &PublicKeyData) {
    set_persistent_no_extend(env, &DataKey::Pubkey(pubkey_hash.clone()), pubkey_data);
}
pub fn load_pubkey_backup(env: &Env, pubkey_hash: &PublicKeyHash) -> PublicKeyData {
    get_persistent_no_extend(env, &DataKey::Pubkey(pubkey_hash.clone()))
}
pub fn extend_pubkey(env: &Env, pubkey_hash: &PublicKeyHash) {
    extend_temporary(env, &DataKey::Pubkey(pubkey_hash.clone()));
}

pub fn set_contract_threshold(env: &Env, contract_address: &Address, threshold_data: &ContractThresholdData) {
    set_persistent(env, &DataKey::ContractThreshold(contract_address.clone()), &threshold_data);
}
pub fn get_contract_threshold(env: &Env, contract_address: &Address) -> Option<ContractThresholdData> {
    get_persistent_default(env, &DataKey::ContractThreshold(contract_address.clone()), || None)
}
pub fn remove_contract_threshold(env: &Env, contract_address: &Address) {
    remove_persistent(env, &DataKey::ContractThreshold(contract_address.clone()));
}

const SOME_DAY_LEDGERS: u32 = 172_800;

fn extend_instance(env: &Env) {
    let extent_ttl = env.storage().max_ttl();
    let threshold = extent_ttl.saturating_sub(SOME_DAY_LEDGERS);
    env.storage().instance().extend_ttl(threshold, extent_ttl);
}
fn extend_persistent<K: IntoVal<Env, Val>>(env: &Env, key: &K) {
    let extent_ttl = env.storage().max_ttl();
    let threshold = extent_ttl.saturating_sub(SOME_DAY_LEDGERS);
    env.storage().persistent().extend_ttl(key, threshold, extent_ttl);
}
fn extend_temporary<K: IntoVal<Env, Val>>(env: &Env, key: &K) {
    let extent_ttl = env.storage().max_ttl();
    let threshold = extent_ttl.saturating_sub(SOME_DAY_LEDGERS);
    env.storage().temporary().extend_ttl(key, threshold, extent_ttl);
}

fn set_instance<K: IntoVal<Env, Val>, V: IntoVal<Env, Val> >(
    env: &Env,
    key: &K,
    value: &V
) {
    env.storage().instance().set::<K, V>(key, value);
    extend_instance(env);
}
fn get_instance<K: IntoVal<Env, Val>, V: TryFromVal<Env, Val> >(
    env: &Env,
    key: &K
) -> V {
    let result = env.storage().instance().get::<K, V>(key).unwrap();
    extend_instance(env);
    result
}

fn set_persistent<K: IntoVal<Env, Val>, V: IntoVal<Env, Val>>(
    env: &Env,
    key: &K,
    value: &V
) {
    env.storage().persistent().set::<K, V>(key, value);
    extend_persistent(env, key);
}
/*fn get_persistent<K: IntoVal<Env, Val>, V: TryFromVal<Env, Val>>(
    env: &Env,
    key: &K
) -> V {
    let result = env.storage().persistent().get::<K, V>(key).unwrap();
    extend_persistent(env, key);
    result
}*/
fn get_persistent_default<K: IntoVal<Env, Val>, V: TryFromVal<Env, Val>, F: FnOnce() -> V>(
    env: &Env,
    key: &K,
    default: F,
) -> V {
    if let Some(result) = env.storage().persistent().get::<K, V>(key) {
        extend_persistent(env, key);
        result
    } else {
        default()
    }
}
fn remove_persistent<K: IntoVal<Env, Val>>(
    env: &Env,
    key: &K
) {
    env.storage().persistent().remove::<K>(key);
}
fn set_persistent_no_extend<K: IntoVal<Env, Val>, V: IntoVal<Env, Val>>(
    env: &Env,
    key: &K,
    value: &V
) {
    env.storage().persistent().set::<K, V>(key, value);
}
fn get_persistent_no_extend<K: IntoVal<Env, Val>, V: TryFromVal<Env, Val>>(
    env: &Env,
    key: &K
) -> V {
    let result = env.storage().persistent().get::<K, V>(key).unwrap();
    result
}

fn set_temporary<K: IntoVal<Env, Val>, V: IntoVal<Env, Val>>(
    env: &Env,
    key: &K,
    value: &V
) {
    env.storage().temporary().set::<K, V>(key, value);
    extend_temporary(env, key);
}
/*fn get_temporary<K: IntoVal<Env, Val>, V: TryFromVal<Env, Val>>(
    env: &Env,
    key: &K
) -> V {
    let result = env.storage().temporary().get::<K, V>(key).unwrap();
    extend_temporary(env, key);
    result
}*/
fn get_temporary_default<K: IntoVal<Env, Val>, V: TryFromVal<Env, Val>, F: FnOnce() -> V>(
    env: &Env,
    key: &K,
    default: F,
) -> V {
    if let Some(result) = env.storage().temporary().get::<K, V>(key) {
        extend_temporary(env, key);
        result
    } else {
        default()
    }
}
fn remove_temporary<K: IntoVal<Env, Val>>(
    env: &Env,
    key: &K
) {
    env.storage().temporary().remove::<K>(key);
}
