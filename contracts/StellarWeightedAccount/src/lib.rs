#![no_std]

use soroban_sdk::{
    auth::{Context, ContractContext, CustomAccountInterface},
    crypto::{Hash},
    ContractExecutable,
    contract, contracterror, contractimpl, contracttype, contractevent, Address,
    BytesN, Env, Val, Vec, vec, Map, map, Bytes,
};
use soroban_env_common::Env as HostEnv;

#[contract]
pub struct SorobanAccount;

#[contracttype]
#[derive(Clone, PartialEq)]
pub enum PublicKeyData {
    Delegate(Address),
    Ed25519(BytesN<32>),
    MlDsa65(BytesN<1952>),
}

#[contracttype]
#[derive(Clone, PartialEq)]
pub enum PublicKeyHash {
    Delegate(BytesN<32>),
    Ed25519(BytesN<32>),
    MlDsa65(BytesN<32>),
}

#[contracttype]
pub enum SignatureData {
    Ed25519(BytesN<64>),
    MlDsa65(BytesN<3309>),
}

#[contracttype]
pub struct CustomAccSignature {
    pub public_key: PublicKeyHash,
    pub signature: SignatureData,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum ContractError {
    ChangeThisContractNotAllowed = 1,

    EnsureAdminThresholdNotEnough = 11,
    EnsureThredholdPubkeyTooMuch = 12,
    EnsureThredholdNotEnough = 13,
    PubkeyNotExist = 21,
    PubkeyTypeError = 22,
    PubkeyTypeErrorDelegate = 23,

    AuthContextNotContract = 101,
    AuthUnknownSigner = 102,
    AuthDuplicateSigner = 103,
    AuthThresholdNotReach = 104,
    AuthPublicKeyTypeNotMatch = 105,
    AuthOperationNotAllowed = 106,
    AuthPublicKeyNeedActivate = 107,
}

impl From<storage::StorageError> for ContractError {
    fn from(err: storage::StorageError) -> Self {
        match err {
            storage::StorageError::PubkeyNotExist => ContractError::PubkeyNotExist,
            storage::StorageError::PubkeyTypeError => ContractError::PubkeyTypeError,
            storage::StorageError::PubkeyTypeErrorDelegate => ContractError::PubkeyTypeErrorDelegate,
        }
    }
}

pub const DOMAIN_CONTEXT: &[u8] = b"";

#[contractevent]
pub struct EventUpgrade {
    #[topic]
    pub hash: BytesN<32>,
}

#[contractevent]
pub struct EventMigrateData {
    #[topic]
    pub from: u32,
    #[topic]
    pub to: u32,
}

#[contractevent]
pub struct EventSetAdminThreshold {
    #[topic]
    pub counting: u32,
    #[topic]
    pub threshold: u32,
}

#[contractevent]
pub struct EventSetDefaultThreshold {
    #[topic]
    pub threshold: u32,
}

#[contractevent]
pub struct EventAddPubkey {
    #[topic]
    pub pubkey: PublicKeyData,
    pub weight: u32,
}

#[contractevent]
pub struct EventRemovePubkey {
    #[topic]
    pub pubkey: PublicKeyData,
}

#[contractevent]
pub struct EventRemovePubkeyByHash {
    #[topic]
    pub hash: PublicKeyHash,
}

#[contractevent]
pub struct EventActivatePubkey {
    #[topic]
    pub pubkey: PublicKeyData,
}

#[contractevent]
pub struct EventSetContractThreshold {
    #[topic]
    pub contract: Address,
}

#[contractevent]
pub struct EventRemoveContractThreshold {
    #[topic]
    pub contract: Address,
}

#[contractimpl]
impl SorobanAccount {
    pub fn __constructor(env: Env, admin: PublicKeyData, weight: u32) {
        if weight < 1 {
            let _ = storage::add_pubkey(&env, &admin, 1);
            storage::set_admin_threshold(&env, 1);
            storage::set_default_threshold(&env, 1);
        } else {
            let max = if weight < 100 {weight} else {100};
            let _ = storage::add_pubkey(&env, &admin, max);
            storage::set_admin_threshold(&env, max);
            storage::set_default_threshold(&env, max);
        }
        storage::set_admin_pubkey_counting(&env, 1);
    }

    pub fn version() -> u32 {
        1
    }

    pub fn upgrade(env: Env, new_wasm_hash: BytesN<32>) -> Result<(), ContractError> {
        env.current_contract_address().require_auth();

        env.deployer()
            .update_current_contract(ContractExecutable::Wasm(new_wasm_hash.clone()));
        EventUpgrade { hash: new_wasm_hash }.publish(&env);
        Ok(())
    }

    pub fn migrate_data(env: Env) -> Result<(), ContractError> {
        let data_version = storage::get_data_version(&env);
        let cur_version = Self::version();
        if data_version < cur_version {
            storage::set_data_version(&env, cur_version);
            EventMigrateData { from: data_version, to: cur_version }.publish(&env);
        }
        Ok(())
    }

    pub fn set_admin_threshold(env: Env, pubkey_counting: u32, threshold: u32) -> Result<(), ContractError> {
        env.current_contract_address().require_auth();

        let min = if threshold > 0 {threshold} else {1};
        storage::set_admin_pubkey_counting(&env, pubkey_counting);
        storage::set_admin_threshold(&env, min);
        EventSetAdminThreshold { counting: pubkey_counting, threshold: min }.publish(&env);
        ensure_admin_threshold(&env)
    }

    pub fn set_default_threshold(env: Env, threshold: u32) -> Result<(), ContractError> {
        env.current_contract_address().require_auth();

        let min = if threshold > 0 {threshold} else {1};
        storage::set_default_threshold(&env, min );
        EventSetDefaultThreshold { threshold: min }.publish(&env);
        Ok(())
    }

    pub fn add_pubkey(env: Env, pubkey: PublicKeyData, weight: u32) -> Result<(), ContractError> {
        env.current_contract_address().require_auth();

        let max = if weight < 100 {weight} else {100};
        storage::add_pubkey(&env, &pubkey, max)?;
        EventAddPubkey { pubkey, weight: max }.publish(&env);
        ensure_admin_threshold(&env)
    }
    pub fn remove_pubkey(env: Env, pubkey: PublicKeyData) -> Result<(), ContractError> {
        env.current_contract_address().require_auth();

        storage::remove_pubkey(&env, &pubkey)?;
        EventRemovePubkey { pubkey }.publish(&env);
        ensure_admin_threshold(&env)
    }
    pub fn remove_pubkey_hash(env: Env, pubkey_hash: PublicKeyHash) -> Result<(), ContractError> {
        env.current_contract_address().require_auth();

        storage::remove_pubkey_by_hash(&env, &pubkey_hash)?;
        EventRemovePubkeyByHash { hash: pubkey_hash }.publish(&env);
        ensure_admin_threshold(&env)
    }
    pub fn activate_pubkey(env: Env, pubkey: PublicKeyData) -> Result<(), ContractError> {
        let pubkey_hash = storage::calc_pubkey_hash(&env, &pubkey);
        Self::activate_pubkey_hash(env, pubkey_hash)
    }
    pub fn activate_pubkey_hash(env: Env, pubkey_hash: PublicKeyHash) -> Result<(), ContractError> {
        match storage::load_pubkey(&env, &pubkey_hash) {
            Some(_) => storage::extend_pubkey(&env, &pubkey_hash),
            None => {
                match storage::load_pubkey_weight(&env, &pubkey_hash) {
                    Some(_) => {
                        let pubkey_backup = storage::load_pubkey_backup(&env, &pubkey_hash);
                        storage::set_pubkey(&env, &pubkey_hash, &pubkey_backup);
                        EventActivatePubkey { pubkey: pubkey_backup }.publish(&env);
                    },
                    None => {
                        return Err(ContractError::PubkeyNotExist);
                    }
                }
            }
        }
        Ok(())
    }

    pub fn set_contract_threshold(env: Env, contract_address: Address, threshold_data: storage::ContractThresholdData) -> Result<(), ContractError> {
        if contract_address == env.current_contract_address() {
            return Err(ContractError::ChangeThisContractNotAllowed);
        }
        env.current_contract_address().require_auth();

        storage::set_contract_threshold(&env, &contract_address, &threshold_data);
        EventSetContractThreshold { contract: contract_address }.publish(&env);
        Ok(())
    }
    pub fn remove_contract_threshold(env: Env, contract_address: Address) -> Result<(), ContractError> {
        env.current_contract_address().require_auth();

        storage::remove_contract_threshold(&env, &contract_address);
        EventRemoveContractThreshold { contract: contract_address }.publish(&env);
        Ok(())
    }
}

fn ensure_admin_threshold(env: &Env) -> Result<(), ContractError> {
    let admin_counting = storage::get_admin_pubkey_counting(&env);
    let admin_threshold = storage::get_admin_threshold(&env);
    ensure_threshold(env, admin_counting, admin_threshold)
}

fn ensure_threshold(env: &Env, counting_pubkey: u32, threshold: u32) -> Result<(), ContractError> {
    let pubkeys = storage::load_pubkeys(env);
    if counting_pubkey > 32 {
        return Err(ContractError::EnsureThredholdPubkeyTooMuch);
    }
    let mut accounts_weight = [0; 32];
    let mut weight_total = 0u32;
    for i in 0..pubkeys.len() {
        let each_pubkey = pubkeys.get_unchecked(i);
        let weight_pubkey = storage::load_pubkey_weight(env, &each_pubkey).unwrap();
        if weight_pubkey > 0 {
            let mut min_index = 0usize;
            let mut min_weight = weight_pubkey;
            for j in 0..counting_pubkey {
                let each_weight = accounts_weight[j as usize];
                if each_weight == 0 {
                    min_index = j as usize;
                    min_weight = 0;
                    break;
                } else if each_weight < min_weight {
                    min_index = j as usize;
                    min_weight = each_weight;
                }
            }
            if min_weight < weight_pubkey {
                accounts_weight[min_index] = weight_pubkey;
                weight_total += weight_pubkey - min_weight;
                if weight_total >= threshold {
                    return Ok(());
                }
            }
        }
    }
    Err(ContractError::EnsureThredholdNotEnough)
}

#[contractimpl(contracttrait)]
impl CustomAccountInterface for SorobanAccount {
    type Signature = Vec<CustomAccSignature>;
    type Error = ContractError;

    #[allow(non_snake_case)]
    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        signatures: Self::Signature,
        auth_context: Vec<Context>,
    ) -> Result<(), Self::Error> {
        if auth_context.is_empty() {
            return Err(ContractError::AuthContextNotContract);
        }
        let weight_threshold = get_context_threshold(&env, &auth_context);
        if weight_threshold == 0 {
            return Err(Self::Error::AuthOperationNotAllowed);
        }

        let mut checked_pubkey: Map<PublicKeyHash, bool> = map![&env];
        let mut weight_total = 0u32;
        for i in 0..signatures.len() {
            let eachSignature = signatures.get_unchecked(i);
            if checked_pubkey.contains_key(eachSignature.public_key.clone()) {
                return Err(Self::Error::AuthDuplicateSigner);
            }
            match eachSignature.signature {
                SignatureData::Ed25519(sig) => {
                    match get_valid_pubkey(&env, &eachSignature.public_key) {
                        Ok(pubkey_data) => {
                            let PublicKeyData::Ed25519(ref pubkey) = pubkey_data else {
                                return Err(Self::Error::AuthPublicKeyTypeNotMatch);
                            };
                            env.crypto().ed25519_verify(
                                &pubkey,
                                &signature_payload.clone().into(),
                                &sig,
                            );
                            let pubkey_weight = storage::load_pubkey_weight(&env, &eachSignature.public_key);
                            if let Some(weight) = pubkey_weight {
                                weight_total += weight;
                                checked_pubkey.set(eachSignature.public_key, true);
                            } else {
                                return Err(Self::Error::AuthUnknownSigner);
                            }
                        },
                        Err(err) => {
                            return Err(err);
                        }
                    }
                },
                SignatureData::MlDsa65(sig) => {
                    match get_valid_pubkey(&env, &eachSignature.public_key) {
                        Ok(pubkey_data) => {
                            let PublicKeyData::MlDsa65(ref pubkey) = pubkey_data else {
                                return Err(Self::Error::AuthPublicKeyTypeNotMatch);
                            };
                            let domain = Bytes::from_slice(&env, DOMAIN_CONTEXT);
                            env.crypto()
                                .ml_dsa_65_verify(&pubkey, &signature_payload.clone().into(), &sig, &domain);
                            let pubkey_weight = storage::load_pubkey_weight(&env, &eachSignature.public_key);
                            if let Some(weight) = pubkey_weight {
                                weight_total += weight;
                                checked_pubkey.set(eachSignature.public_key, true);
                            } else {
                                return Err(Self::Error::AuthUnknownSigner);
                            }
                        },
                        Err(err) => {
                            return Err(err);
                        }
                    }
                },
            }
        }
        let delegates = env.custom_account().get_delegated_signers();
        for i in 0..delegates.len() {
            let delegate_signer_address = delegates.get_unchecked(i);
            let delegate_signer_hash = storage::calc_pubkey_hash(&env, &PublicKeyData::Delegate(delegate_signer_address.clone()));
            if checked_pubkey.contains_key(delegate_signer_hash.clone()) {
                return Err(Self::Error::AuthDuplicateSigner);
            }
            let pubkey_weight = storage::load_pubkey_weight(&env, &delegate_signer_hash);
            if let Some(weight) = pubkey_weight {
                if weight > 0 {
                    env.custom_account().delegate_auth(&delegate_signer_address);
                    weight_total += weight;
                }
                checked_pubkey.set(delegate_signer_hash, true);
            } else {
                return Err(Self::Error::AuthUnknownSigner);
            }
        }
        if weight_total < weight_threshold {
            return Err(Self::Error::AuthThresholdNotReach);
        }
        Ok(())
    }
}

fn get_valid_pubkey(env: &Env, pubkey_hash: &PublicKeyHash) -> Result<PublicKeyData, ContractError> {
    let is_pubkey_data = storage::load_pubkey(env, pubkey_hash);
    match is_pubkey_data {
        Some(pubkey_data) => {
            return Ok(pubkey_data);
        },
        None => {
            match storage::load_pubkey_weight(env, pubkey_hash) {
                Some(_) => Err(ContractError::AuthPublicKeyNeedActivate),
                None => Err(ContractError::AuthUnknownSigner),
            }
        }
    }
}

fn get_context_threshold(env: &Env, auth_context: &Vec<Context>) -> u32 {
    let mut threshold = 0;
    for i in 0..auth_context.len() {
        match auth_context.get(i).unwrap() {
            Context::Contract(call) => {
                let sub_threshold = get_contract_threshold(env, &call);
                if sub_threshold > threshold {
                    threshold = sub_threshold;
                }
            },
            _ => {
                let sub_threshold = storage::get_admin_threshold(env);
                if sub_threshold > threshold {
                    threshold = sub_threshold;
                }
            }
        }
    }
    threshold
}

fn get_contract_threshold(env: &Env, contract_context: &ContractContext) -> u32 {
    let mut threshold = 0;
    let contract_threshold_data = storage::get_contract_threshold(env, &contract_context.contract);
    match contract_threshold_data {
        Some(data) => {
            threshold = get_contract_method_threshold(env, &data, &contract_context);
        },
        None => {}
    }
    if threshold == 0 {
        if contract_context.contract == env.current_contract_address() {
            threshold = storage::get_admin_threshold(env);
        } else {
            threshold = storage::get_default_threshold(env);
        }
    }
    threshold
}

fn get_contract_method_threshold(env: &Env, contract_data: &storage::ContractThresholdData, contract_context: &ContractContext) -> u32 {
    match contract_data.methods.get(contract_context.fn_name.clone()) {
        Some(method_data) => {
            if !method_data.params.is_empty() {
                let mut param_threshold = 0;
                let args_len = contract_context.args.len();
                let mut checked: Vec<bool> = vec![env];
                for _i in 0..args_len {
                    checked.push_back(false);
                }
                let mut fullfiled = checked.clone();
                for i in 0..method_data.params.len() {
                    let each_param = method_data.params.get_unchecked(i);
                    if each_param.0 < args_len {
                        checked.set(each_param.0, true);
                        if vals_eq(env, &each_param.1, &contract_context.args.get_unchecked(each_param.0)) {
                            fullfiled.set(each_param.0, true);
                            if param_threshold < each_param.2 {
                                param_threshold = each_param.2;
                            }
                        }
                    } else {
                        param_threshold = 0;
                        break;
                    }
                }
                for i in 0..args_len {
                    if checked.get_unchecked(i) && !fullfiled.get_unchecked(i) {
                        param_threshold = 0;
                        break;
                    }
                }
                if param_threshold > 0 {
                    return param_threshold;
                }
            }
            if method_data.threshold > 0 {
                return method_data.threshold;
            }
        },
        None => {}
    }
    contract_data.threshold
}

/// Host object handles differ after a storage round-trip. Compare contents.
fn vals_eq(env: &Env, a: &Val, b: &Val) -> bool {
    if a.get_payload() == b.get_payload() {
        return true;
    }
    if a.is_object() || b.is_object() {
        return HostEnv::obj_cmp(env, *a, *b).unwrap_or(1) == 0;
    }
    false
}

mod storage;
mod test;
