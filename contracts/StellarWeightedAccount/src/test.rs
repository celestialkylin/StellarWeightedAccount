#![cfg(test)]
extern crate std;

use ed25519_dalek::{Signer, SigningKey};
use ml_dsa::{MlDsa65, SigningKey as MlSigningKey};
use soroban_sdk::{
    address_payload::AddressPayload,
    auth::{Context, ContractContext, CustomAccountInterface},
    symbol_short,
    testutils::{
        storage::{Instance as _, Persistent as _, Temporary as _},
        Address as _, AuthorizedFunction, EnvTestConfig, Events as _, Ledger as _,
    },
    vec, xdr, Address, Bytes, BytesN, ContractExecutable, ConversionError, Env, Error, Event,
    IntoVal, InvokeError, Map, Symbol, TryFromVal, Val, Vec,
};
use soroban_sdk::xdr::ToXdr;
use soroban_sdk::{contract, contracterror, contractimpl};

use super::storage::{self, ContractMethodThresholdData, ContractThresholdData};
use super::{
    ContractError, CustomAccSignature, EventAddPubkey, EventMigrateData,
    EventActivatePubkey, EventRemoveContractThreshold, EventRemovePubkey, EventRemovePubkeyByHash,
    EventSetAdminThreshold,
    EventSetContractThreshold, EventSetDefaultThreshold, EventUpgrade, PublicKeyData,
    PublicKeyHash, SignatureData, SorobanAccount, SorobanAccountClient,
};

const SIG_EXPIRATION: u32 = 1_000;
const NEW_WASM: &[u8] = include_bytes!("../testdata/contract.wasm");

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
enum ApproverError {
    Rejected = 77,
}

#[contract]
struct Approver;

#[contractimpl]
impl CustomAccountInterface for Approver {
    type Signature = ();
    type Error = ApproverError;

    #[allow(non_snake_case)]
    fn __check_auth(
        env: Env,
        _signature_payload: soroban_sdk::crypto::Hash<32>,
        _signatures: (),
        _auth_contexts: Vec<Context>,
    ) -> Result<(), ApproverError> {
        let reject: bool = env
            .storage()
            .instance()
            .get(&symbol_short!("reject"))
            .unwrap_or(false);
        if reject {
            Err(ApproverError::Rejected)
        } else {
            Ok(())
        }
    }
}

#[contract]
struct Probe;

#[contractimpl]
impl Probe {
    pub fn ping(account: Address) {
        account.require_auth();
    }

    pub fn pay(account: Address, _amount: u32) {
        account.require_auth();
    }

    pub fn nums(a: u32, b: u32, account: Address) {
        let _ = (a, b);
        account.require_auth();
    }

    pub fn wide(a: u32, b: u32, c: u32, account: Address) {
        let _ = (a, b, c);
        account.require_auth();
    }

    pub fn one(account: Address) {
        account.require_auth();
    }

    pub fn blob(_tag: u32, _body: Bytes, account: Address) {
        account.require_auth();
    }

    pub fn token(_tag: u32, _token: Address, account: Address) {
        account.require_auth();
    }
}

#[contract]
struct Relay;

#[contractimpl]
impl Relay {
    pub fn enter(env: Env, account: Address, next: Address) {
        account.require_auth();
        RelayClient::new(&env, &next).leaf(&account);
    }

    pub fn leaf(account: Address) {
        account.require_auth();
    }

    pub fn enter_self(env: Env, account: Address, victim: Address) {
        account.require_auth();
        SorobanAccountClient::new(&env, &account).remove_contract_threshold(&victim);
    }

    pub fn spawn(env: Env, account: Address, wasm_hash: BytesN<32>, salt: BytesN<32>) {
        account.require_auth();
        env.deployer()
            .with_address(account, salt)
            .deploy_contract(ContractExecutable::Wasm(wasm_hash), ());
    }
}

struct EdSigner {
    sk: SigningKey,
    pk: PublicKeyData,
}

struct MlSigner {
    sk: MlSigningKey<MlDsa65>,
    pk: PublicKeyData,
}

fn test_env() -> Env {
    Env::new_with_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    })
}

fn ed_signer(env: &Env, seed: u8) -> EdSigner {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    let bytes = sk.verifying_key().to_bytes();
    EdSigner {
        pk: PublicKeyData::Ed25519(BytesN::from_array(env, &bytes)),
        sk,
    }
}

fn ml_signer(env: &Env, seed: u8) -> MlSigner {
    let seed_bytes: ml_dsa::Seed = [seed; 32].into();
    let sk = MlSigningKey::<MlDsa65>::from_seed(&seed_bytes);
    let vk: &ml_dsa::VerifyingKey<MlDsa65> = sk.as_ref();
    let bytes: [u8; 1952] = vk.encode().as_slice().try_into().unwrap();
    MlSigner {
        pk: PublicKeyData::MlDsa65(BytesN::from_array(env, &bytes)),
        sk,
    }
}

fn open(weight: u32) -> (Env, EdSigner, Address) {
    let env = test_env();
    let signer = ed_signer(&env, 1);
    let id = env.register(SorobanAccount, (signer.pk.clone(), weight));
    (env, signer, id)
}

fn client<'a>(env: &'a Env, id: &Address) -> SorobanAccountClient<'a> {
    SorobanAccountClient::new(env, id)
}

fn payload_bytes(env: &Env, byte: u8) -> BytesN<32> {
    BytesN::from_array(env, &[byte; 32])
}

fn ed_signature(env: &Env, signer: &EdSigner, payload: &[u8]) -> SignatureData {
    SignatureData::Ed25519(BytesN::from_array(env, &signer.sk.sign(payload).to_bytes()))
}

fn ml_signature(env: &Env, signer: &MlSigner, payload: &[u8], context: &[u8]) -> SignatureData {
    let signature = signer
        .sk
        .expanded_key()
        .sign_deterministic(payload, context)
        .unwrap()
        .encode();
    let bytes: [u8; 3309] = signature.as_slice().try_into().unwrap();
    SignatureData::MlDsa65(BytesN::from_array(env, &bytes))
}

fn pubkey_hash(env: &Env, pk: &PublicKeyData) -> PublicKeyHash {
    storage::calc_pubkey_hash(env, pk)
}

fn acc_sig(env: &Env, pk: &PublicKeyData, signature: SignatureData) -> CustomAccSignature {
    CustomAccSignature {
        public_key: pubkey_hash(env, pk),
        signature,
    }
}

fn sig(env: &Env, pk: PublicKeyData, signature: SignatureData) -> Vec<CustomAccSignature> {
    vec![env, acc_sig(env, &pk, signature)]
}

fn admin_state(env: &Env, id: &Address) -> (u32, u32, u32) {
    env.as_contract(id, || {
        (
            storage::get_admin_pubkey_counting(env),
            storage::get_admin_threshold(env),
            storage::get_default_threshold(env),
        )
    })
}

fn assert_stored(got: Option<PublicKeyData>, expected: Option<PublicKeyData>) {
    match (&got, &expected) {
        (Some(left), Some(right)) if left == right => {}
        (None, None) => {}
        (None, Some(_)) => panic!("temporary pubkey is missing"),
        (Some(_), None) => panic!("temporary pubkey is still present"),
        _ => panic!("temporary pubkey does not match"),
    }
}

fn key_weight(env: &Env, id: &Address, pk: &PublicKeyData) -> Option<u32> {
    env.as_contract(id, || storage::load_pubkey_weight(env, &pubkey_hash(env, pk)))
}

fn stored_pubkey(env: &Env, id: &Address, pk: &PublicKeyData) -> Option<PublicKeyData> {
    env.as_contract(id, || storage::load_pubkey(env, &pubkey_hash(env, pk)))
}

fn key_list(env: &Env, id: &Address) -> Vec<PublicKeyHash> {
    env.as_contract(id, || storage::load_pubkeys(env))
}

fn list_contains(env: &Env, list: &Vec<PublicKeyHash>, pk: &PublicKeyData) -> bool {
    let hash = pubkey_hash(env, pk);
    for i in 0..list.len() {
        if list.get_unchecked(i) == hash {
            return true;
        }
    }
    false
}

fn data_version(env: &Env, id: &Address) -> u32 {
    env.as_contract(id, || storage::get_data_version(env))
}

fn store_key(env: &Env, id: &Address, pk: &PublicKeyData, weight: u32) {
    env.as_contract(id, || {
        storage::add_pubkey(env, pk, weight).unwrap_or_else(|_| panic!("add_pubkey failed"));
    });
}

fn store_default(env: &Env, id: &Address, threshold: u32) {
    env.as_contract(id, || storage::set_default_threshold(env, threshold));
}

fn store_admin(env: &Env, id: &Address, counting: u32, threshold: u32) {
    env.as_contract(id, || {
        storage::set_admin_pubkey_counting(env, counting);
        storage::set_admin_threshold(env, threshold);
    });
}

fn store_policy(env: &Env, id: &Address, target: &Address, data: &ContractThresholdData) {
    env.as_contract(id, || storage::set_contract_threshold(env, target, data));
}

fn stored_policy(env: &Env, id: &Address, target: &Address) -> Option<ContractThresholdData> {
    env.as_contract(id, || storage::get_contract_threshold(env, target))
}

fn empty_policy(env: &Env, threshold: u32) -> ContractThresholdData {
    ContractThresholdData {
        threshold,
        methods: Map::new(env),
    }
}

fn method_policy(
    env: &Env,
    contract_threshold: u32,
    fn_name: &str,
    fn_threshold: u32,
    params: Vec<(u32, Val, u32)>,
) -> ContractThresholdData {
    let mut methods = Map::new(env);
    methods.set(
        Symbol::new(env, fn_name),
        ContractMethodThresholdData {
            threshold: fn_threshold,
            params,
        },
    );
    ContractThresholdData {
        threshold: contract_threshold,
        methods,
    }
}

fn call_ctx(env: &Env, contract: &Address, name: &str, args: &[Val]) -> Context {
    let mut stored = vec![env];
    for arg in args {
        stored.push_back(arg.clone());
    }
    Context::Contract(ContractContext {
        contract: contract.clone(),
        fn_name: Symbol::new(env, name),
        args: stored,
    })
}

fn contexts(env: &Env, items: &[Context]) -> Vec<Context> {
    let mut out = vec![env];
    for item in items {
        out.push_back(item.clone());
    }
    out
}

fn auth_sigs(
    env: &Env,
    id: &Address,
    payload: &BytesN<32>,
    sigs: Vec<CustomAccSignature>,
    ctx: &Vec<Context>,
) -> Result<(), Result<ContractError, InvokeError>> {
    let val: Val = sigs.into();
    env.try_invoke_contract_check_auth::<ContractError>(id, payload, val, ctx)
}

fn auth_ed(
    env: &Env,
    id: &Address,
    signer: &EdSigner,
    payload: &BytesN<32>,
    ctx: &Vec<Context>,
) -> Result<(), Result<ContractError, InvokeError>> {
    let signature = ed_signature(env, signer, &payload.to_array());
    auth_sigs(
        env,
        id,
        payload,
        sig(env, signer.pk.clone(), signature),
        ctx,
    )
}

fn expect_auth_err(
    res: Result<(), Result<ContractError, InvokeError>>,
    err: ContractError,
    msg: &str,
) {
    assert_eq!(res, Err(Ok(err)), "{msg}: {res:?}");
}

fn expect_auth_abort(res: Result<(), Result<ContractError, InvokeError>>, msg: &str) {
    assert!(
        matches!(res, Err(Err(InvokeError::Abort))),
        "{msg}: {res:?}"
    );
}

fn expect_returned(
    res: Result<Result<(), ConversionError>, Result<ContractError, InvokeError>>,
    err: ContractError,
) {
    match res {
        Err(Ok(got)) => assert_eq!(got, err, "{got:?}"),
        other => panic!("expected returned {err:?}, got {other:?}"),
    }
}

fn expect_abort(res: Result<Result<(), ConversionError>, Result<ContractError, InvokeError>>) {
    match res {
        Err(Err(InvokeError::Abort)) => {}
        other => panic!("expected host abort, got {other:?}"),
    }
}

fn expect_probe_ok<T: core::fmt::Debug>(
    res: Result<Result<T, ConversionError>, Result<Error, InvokeError>>,
) {
    match res {
        Ok(Ok(_)) => {}
        other => panic!("expected probe success, got {other:?}"),
    }
}

fn assert_only_event<E: Event>(env: &Env, id: &Address, event: &E) {
    assert_eq!(env.events().all(), std::vec![event.to_xdr(env, id)]);
}

fn assert_no_events(env: &Env) {
    assert_eq!(env.events().all(), std::vec![]);
}

fn assert_self_auth(env: &Env, id: &Address, fn_name: &str, args: Option<&Vec<Val>>) {
    let auths = env.auths();
    assert_eq!(auths.len(), 1, "auth entries: {auths:?}");
    assert_eq!(auths[0].0, id.clone());
    match &auths[0].1.function {
        AuthorizedFunction::Contract((contract, name, call_args)) => {
            assert_eq!(contract, id);
            assert_eq!(name, &Symbol::new(env, fn_name));
            if let Some(args) = args {
                assert_eq!(call_args, args);
            }
        }
        other => panic!("expected contract auth, got {other:?}"),
    }
    assert!(auths[0].1.sub_invocations.is_empty());
}

fn invocation(
    contract: &Address,
    fn_name: &str,
    args: std::vec::Vec<xdr::ScVal>,
) -> xdr::SorobanAuthorizedInvocation {
    xdr::SorobanAuthorizedInvocation {
        function: xdr::SorobanAuthorizedFunction::ContractFn(xdr::InvokeContractArgs {
            contract_address: xdr::ScAddress::from(contract),
            function_name: xdr::StringM::try_from(fn_name).unwrap().into(),
            args: args.try_into().unwrap(),
        }),
        sub_invocations: xdr::VecM::default(),
    }
}

fn signature_payload(
    env: &Env,
    account: &Address,
    root: &xdr::SorobanAuthorizedInvocation,
    nonce: i64,
    expiration: u32,
    with_address: bool,
) -> [u8; 32] {
    let network_id = xdr::Hash(env.ledger().network_id().to_array());
    let preimage = if with_address {
        xdr::HashIdPreimage::SorobanAuthorizationWithAddress(
            xdr::HashIdPreimageSorobanAuthorizationWithAddress {
                network_id,
                nonce,
                signature_expiration_ledger: expiration,
                address: xdr::ScAddress::from(account),
                invocation: root.clone(),
            },
        )
    } else {
        xdr::HashIdPreimage::SorobanAuthorization(xdr::HashIdPreimageSorobanAuthorization {
            network_id,
            nonce,
            signature_expiration_ledger: expiration,
            invocation: root.clone(),
        })
    };
    env.host().metered_hash_xdr(&preimage).unwrap()
}

fn delegate_vec(delegates: &[Address]) -> xdr::VecM<xdr::SorobanDelegateSignature> {
    let mut sorted = delegates.to_vec();
    sorted.sort();
    let entries: std::vec::Vec<_> = sorted
        .iter()
        .map(|delegate| xdr::SorobanDelegateSignature {
            address: xdr::ScAddress::from(delegate),
            signature: xdr::ScVal::Void,
            nested_delegates: xdr::VecM::default(),
        })
        .collect();
    entries.try_into().unwrap()
}

fn install_auth(
    env: &Env,
    account: &Address,
    root: &xdr::SorobanAuthorizedInvocation,
    signers: &[&EdSigner],
    ml_signers: &[&MlSigner],
    delegates: &[Address],
    nonce: i64,
) {
    install_auth_exp(
        env,
        account,
        root,
        signers,
        ml_signers,
        delegates,
        nonce,
        SIG_EXPIRATION,
    );
}

fn install_auth_exp(
    env: &Env,
    account: &Address,
    root: &xdr::SorobanAuthorizedInvocation,
    signers: &[&EdSigner],
    ml_signers: &[&MlSigner],
    delegates: &[Address],
    nonce: i64,
    expiration: u32,
) {
    let with_address = !delegates.is_empty();
    let payload = signature_payload(env, account, root, nonce, expiration, with_address);
    let mut sigs: Vec<CustomAccSignature> = vec![env];
    for signer in signers {
        sigs.push_back(acc_sig(
            env,
            &signer.pk,
            ed_signature(env, signer, &payload),
        ));
    }
    for signer in ml_signers {
        sigs.push_back(acc_sig(
            env,
            &signer.pk,
            ml_signature(env, signer, &payload, b""),
        ));
    }
    let address_credentials = xdr::SorobanAddressCredentials {
        address: xdr::ScAddress::from(account),
        nonce,
        signature_expiration_ledger: expiration,
        signature: xdr::ScVal::from(&sigs),
    };
    let credentials = if delegates.is_empty() {
        xdr::SorobanCredentials::Address(address_credentials)
    } else {
        xdr::SorobanCredentials::AddressWithDelegates(xdr::SorobanAddressCredentialsWithDelegates {
            address_credentials,
            delegates: delegate_vec(delegates),
        })
    };
    env.set_auths(&[xdr::SorobanAuthorizationEntry {
        credentials,
        root_invocation: root.clone(),
    }]);
}

fn with_sub(
    mut root: xdr::SorobanAuthorizedInvocation,
    sub: xdr::SorobanAuthorizedInvocation,
) -> xdr::SorobanAuthorizedInvocation {
    root.sub_invocations = std::vec![sub].try_into().unwrap();
    root
}

fn create_invocation(
    account: &Address,
    wasm_hash: &BytesN<32>,
    salt: &[u8; 32],
) -> xdr::SorobanAuthorizedInvocation {
    xdr::SorobanAuthorizedInvocation {
        function: xdr::SorobanAuthorizedFunction::CreateContractV2HostFn(
            xdr::CreateContractArgsV2 {
                contract_id_preimage: xdr::ContractIdPreimage::Address(
                    xdr::ContractIdPreimageFromAddress {
                        address: xdr::ScAddress::from(account),
                        salt: xdr::Uint256(*salt),
                    },
                ),
                executable: xdr::ContractExecutable::Wasm(xdr::Hash(wasm_hash.to_array())),
                constructor_args: xdr::VecM::default(),
            },
        ),
        sub_invocations: xdr::VecM::default(),
    }
}

fn sc_args(env: &Env, args: &[Val]) -> std::vec::Vec<xdr::ScVal> {
    args.iter()
        .map(|arg| xdr::ScVal::try_from_val(env, arg).unwrap())
        .collect()
}

fn returned_contract_codes(env: &Env) -> std::vec::Vec<u32> {
    let events = env.host().get_diagnostic_events().unwrap();
    let mut codes = std::vec::Vec::new();
    for host_event in &events.0 {
        if host_event.event.type_ != xdr::ContractEventType::Diagnostic {
            continue;
        }
        let xdr::ContractEventBody::V0(body) = &host_event.event.body;
        let Some(xdr::ScVal::Symbol(name)) = body.topics.get(0) else {
            continue;
        };
        if name.0.to_utf8_string_lossy() != "error" {
            continue;
        }
        if let Some(xdr::ScVal::Error(xdr::ScError::Contract(code))) = body.topics.get(1) {
            codes.push(*code);
        }
    }
    codes
}

fn expect_rejected(env: &Env, failed: bool, err: ContractError, msg: &str) {
    assert!(failed, "{msg}: authenticated call succeeded");
    let codes = returned_contract_codes(env);
    assert!(
        codes.contains(&(err as u32)),
        "{msg}: expected {err:?} in {codes:?}"
    );
}

fn external_ctx(env: &Env, name: &str, args: &[Val]) -> (Address, Vec<Context>) {
    let target = Address::generate(env);
    let ctx = contexts(env, &[call_ctx(env, &target, name, args)]);
    (target, ctx)
}

#[test]
fn constructor_clamps_weight_and_stores_admin() {
    for (input, stored) in [
        (0, 1),
        (1, 1),
        (99, 99),
        (100, 100),
        (101, 100),
        (u32::MAX, 100),
    ] {
        let env = test_env();
        let signer = ed_signer(&env, 1);
        let id = env.register(SorobanAccount, (signer.pk.clone(), input));
        assert_no_events(&env);
        assert_eq!(client(&env, &id).version(), 1);
        assert_eq!(data_version(&env, &id), 0);
        assert_eq!(admin_state(&env, &id), (1, stored, stored));
        assert_eq!(key_weight(&env, &id, &signer.pk), Some(stored));
        let keys = key_list(&env, &id);
        assert_eq!(keys.len(), 1);
        assert!(list_contains(&env, &keys, &signer.pk));
        assert_stored(stored_pubkey(&env, &id, &signer.pk), Some(signer.pk.clone()));
    }
}

#[test]
fn constructor_accepts_delegate_admin() {
    let env = test_env();
    let delegate = Address::generate(&env);
    let pk = PublicKeyData::Delegate(delegate);
    let id = env.register(SorobanAccount, (pk.clone(), 40u32));
    assert_eq!(key_weight(&env, &id, &pk), Some(40));
    assert_eq!(admin_state(&env, &id), (1, 40, 40));
}

#[test]
fn migrate_is_permissionless_and_only_the_first_call_changes_state() {
    let (env, _admin, id) = open(10);
    let account = client(&env, &id);

    account.migrate_data();
    assert_only_event(&env, &id, &EventMigrateData { from: 0, to: 1 });
    assert!(env.auths().is_empty(), "migrate must not require auth");
    assert_eq!(data_version(&env, &id), 1);

    account.migrate_data();
    assert_no_events(&env);
    assert_eq!(data_version(&env, &id), 1);

    // A newer stored version is left alone. migrate_data must not downgrade it.
    env.as_contract(&id, || storage::set_data_version(&env, 7));
    account.migrate_data();
    assert_no_events(&env);
    assert!(env.auths().is_empty());
    assert_eq!(data_version(&env, &id), 7);
}

#[test]
fn setters_without_auth_do_not_change_state() {
    let (env, admin, id) = open(25);
    let account = client(&env, &id);
    let other = Address::generate(&env);
    let policy = empty_policy(&env, 3);
    let stranger = ed_signer(&env, 2);

    expect_abort(account.try_set_default_threshold(&3));
    expect_abort(account.try_set_admin_threshold(&2, &4));
    expect_abort(account.try_add_pubkey(&stranger.pk, &9));
    expect_abort(account.try_remove_pubkey(&admin.pk));
    expect_abort(account.try_remove_pubkey_hash(&pubkey_hash(&env, &admin.pk)));
    expect_abort(account.try_set_contract_threshold(&other, &policy));
    expect_abort(account.try_remove_contract_threshold(&other));
    expect_abort(account.try_upgrade(&BytesN::from_array(&env, &[1; 32])));
    expect_returned(
        account.try_set_contract_threshold(&id, &policy),
        ContractError::ChangeThisContractNotAllowed,
    );
    expect_returned(
        account.try_activate_pubkey(&stranger.pk),
        ContractError::PubkeyNotExist,
    );
    assert_no_events(&env);
    assert!(env.auths().is_empty());
    assert_eq!(admin_state(&env, &id), (1, 25, 25));
    assert_eq!(key_list(&env, &id).len(), 1);
    assert_eq!(key_weight(&env, &id, &admin.pk), Some(25));
    assert!(stored_policy(&env, &id, &id).is_none());
    assert!(stored_policy(&env, &id, &other).is_none());
}

#[test]
fn set_admin_threshold_tracks_top_n_not_signer_count() {
    let (env, _admin, id) = open(10);
    let account = client(&env, &id);
    env.mock_all_auths();
    account.add_pubkey(&ed_signer(&env, 2).pk, &20);
    account.add_pubkey(&ed_signer(&env, 3).pk, &30);
    account.add_pubkey(&ed_signer(&env, 4).pk, &5);
    account.add_pubkey(&ed_signer(&env, 5).pk, &0);

    account.set_admin_threshold(&2, &50);
    assert_only_event(
        &env,
        &id,
        &EventSetAdminThreshold {
            counting: 2,
            threshold: 50,
        },
    );
    assert_self_auth(
        &env,
        &id,
        "set_admin_threshold",
        Some(&(2u32, 50u32).into_val(&env)),
    );
    assert_eq!(admin_state(&env, &id).0, 2);
    assert_eq!(admin_state(&env, &id).1, 50);

    expect_returned(
        account.try_set_admin_threshold(&2, &51),
        ContractError::EnsureThredholdNotEnough,
    );
    assert_no_events(&env);
    assert_eq!(
        (admin_state(&env, &id).0, admin_state(&env, &id).1),
        (2, 50)
    );

    account.set_admin_threshold(&3, &60);
    expect_returned(
        account.try_set_admin_threshold(&3, &61),
        ContractError::EnsureThredholdNotEnough,
    );
    account.set_admin_threshold(&4, &65);
    expect_returned(
        account.try_set_admin_threshold(&4, &66),
        ContractError::EnsureThredholdNotEnough,
    );
    account.set_admin_threshold(&1, &30);
    expect_returned(
        account.try_set_admin_threshold(&1, &31),
        ContractError::EnsureThredholdNotEnough,
    );
    // One heavy key satisfies a large counting window. Empty slots are not extra signers.
    account.set_admin_threshold(&32, &30);
    assert_eq!(
        (admin_state(&env, &id).0, admin_state(&env, &id).1),
        (32, 30)
    );

    expect_returned(
        account.try_set_admin_threshold(&33, &1),
        ContractError::EnsureThredholdPubkeyTooMuch,
    );
    assert_no_events(&env);
    assert_eq!(
        (admin_state(&env, &id).0, admin_state(&env, &id).1),
        (32, 30)
    );

    expect_returned(
        account.try_set_admin_threshold(&0, &1),
        ContractError::EnsureThredholdNotEnough,
    );
    assert_eq!(
        (admin_state(&env, &id).0, admin_state(&env, &id).1),
        (32, 30)
    );

    account.set_admin_threshold(&4, &0);
    assert_only_event(
        &env,
        &id,
        &EventSetAdminThreshold {
            counting: 4,
            threshold: 1,
        },
    );
    assert_eq!((admin_state(&env, &id).0, admin_state(&env, &id).1), (4, 1));
}

#[test]
fn ensure_replaces_the_minimum_without_double_counting() {
    let (env, _admin, id) = open(10);
    let account = client(&env, &id);
    env.mock_all_auths();
    account.add_pubkey(&ed_signer(&env, 2).pk, &20);
    expect_returned(
        account.try_set_admin_threshold(&2, &40),
        ContractError::EnsureThredholdNotEnough,
    );
    account.set_admin_threshold(&2, &30);

    let (env, _admin, id) = open(10);
    let account = client(&env, &id);
    env.mock_all_auths();
    account.add_pubkey(&ed_signer(&env, 2).pk, &10);
    account.set_admin_threshold(&2, &20);
    expect_returned(
        account.try_set_admin_threshold(&2, &21),
        ContractError::EnsureThredholdNotEnough,
    );
    account.set_admin_threshold(&1, &10);

    let (env, _admin, id) = open(10);
    let account = client(&env, &id);
    env.mock_all_auths();
    account.add_pubkey(&ed_signer(&env, 2).pk, &11);
    account.add_pubkey(&ed_signer(&env, 3).pk, &12);
    account.set_admin_threshold(&2, &23);
    expect_returned(
        account.try_set_admin_threshold(&2, &24),
        ContractError::EnsureThredholdNotEnough,
    );

    // One key still covers counting 4 when its weight meets the threshold.
    let (env, _admin, id) = open(10);
    let account = client(&env, &id);
    env.mock_all_auths();
    account.set_admin_threshold(&4, &10);
    expect_returned(
        account.try_set_admin_threshold(&4, &11),
        ContractError::EnsureThredholdNotEnough,
    );
}

#[test]
fn set_default_threshold_clamps_zero_and_can_exceed_weight() {
    let (env, _admin, id) = open(20);
    let account = client(&env, &id);
    expect_abort(account.try_set_default_threshold(&0));
    assert_eq!(admin_state(&env, &id).2, 20);

    env.mock_all_auths();
    account.set_default_threshold(&0);
    assert_only_event(&env, &id, &EventSetDefaultThreshold { threshold: 1 });
    assert_self_auth(
        &env,
        &id,
        "set_default_threshold",
        Some(&(0u32,).into_val(&env)),
    );
    assert_eq!(admin_state(&env, &id).2, 1);

    account.set_default_threshold(&500);
    assert_only_event(&env, &id, &EventSetDefaultThreshold { threshold: 500 });
    assert_eq!(admin_state(&env, &id), (1, 20, 500));
}

#[test]
fn add_pubkey_clamps_upserts_and_rolls_back_a_broken_admin_set() {
    let (env, admin, id) = open(40);
    let account = client(&env, &id);
    env.mock_all_auths();
    let extra = ed_signer(&env, 2);

    account.add_pubkey(&extra.pk, &150);
    assert_only_event(
        &env,
        &id,
        &EventAddPubkey {
            pubkey: extra.pk.clone(),
            weight: 100,
        },
    );
    assert_self_auth(&env, &id, "add_pubkey", None);
    assert_eq!(key_weight(&env, &id, &extra.pk), Some(100));
    assert_eq!(key_list(&env, &id).len(), 2);

    account.add_pubkey(&extra.pk, &7);
    assert_only_event(
        &env,
        &id,
        &EventAddPubkey {
            pubkey: extra.pk.clone(),
            weight: 7,
        },
    );
    assert_eq!(key_list(&env, &id).len(), 2);
    assert_eq!(key_weight(&env, &id, &extra.pk), Some(7));

    expect_returned(
        account.try_add_pubkey(&admin.pk, &3),
        ContractError::EnsureThredholdNotEnough,
    );
    assert_no_events(&env);
    assert_eq!(key_weight(&env, &id, &admin.pk), Some(40));

    let zero = ed_signer(&env, 3);
    account.add_pubkey(&zero.pk, &0);
    assert_only_event(
        &env,
        &id,
        &EventAddPubkey {
            pubkey: zero.pk.clone(),
            weight: 0,
        },
    );
    assert_eq!(key_weight(&env, &id, &zero.pk), Some(0));

    let maxed = ed_signer(&env, 4);
    account.add_pubkey(&maxed.pk, &u32::MAX);
    assert_eq!(key_weight(&env, &id, &maxed.pk), Some(100));
}

#[test]
fn remove_pubkey_deletes_the_weight_key_and_rolls_back() {
    let (env, admin, id) = open(40);
    let account = client(&env, &id);
    env.mock_all_auths();
    let extra = ed_signer(&env, 2);
    let absent = ed_signer(&env, 3);
    account.add_pubkey(&extra.pk, &15);

    expect_returned(
        account.try_remove_pubkey(&absent.pk),
        ContractError::PubkeyNotExist,
    );
    expect_returned(
        account.try_remove_pubkey(&admin.pk),
        ContractError::EnsureThredholdNotEnough,
    );
    assert_no_events(&env);
    assert_eq!(key_weight(&env, &id, &admin.pk), Some(40));
    assert!(list_contains(&env, &key_list(&env, &id), &admin.pk));

    account.remove_pubkey(&extra.pk);
    assert_only_event(
        &env,
        &id,
        &EventRemovePubkey {
            pubkey: extra.pk.clone(),
        },
    );
    assert_self_auth(&env, &id, "remove_pubkey", None);
    assert_eq!(key_weight(&env, &id, &extra.pk), None);
    assert!(!list_contains(&env, &key_list(&env, &id), &extra.pk));
    assert_stored(stored_pubkey(&env, &id, &extra.pk), None);
    expect_returned(
        account.try_remove_pubkey(&extra.pk),
        ContractError::PubkeyNotExist,
    );

    let payload = payload_bytes(&env, 4);
    let (_target, ctx) = external_ctx(&env, "transfer", &[]);
    expect_auth_err(
        auth_ed(&env, &id, &extra, &payload, &ctx),
        ContractError::AuthUnknownSigner,
        "removed key",
    );
    let probe_id = env.register(Probe, ());
    let probe = ProbeClient::new(&env, &probe_id);
    let root = invocation(
        &probe_id,
        "ping",
        std::vec![xdr::ScVal::Address(xdr::ScAddress::from(&id))],
    );
    install_auth(&env, &id, &root, &[&admin], &[], &[], 1);
    expect_probe_ok(probe.try_ping(&id));
}

#[test]
fn add_and_remove_delegate_and_mldsa_keys() {
    let (env, _admin, id) = open(20);
    let account = client(&env, &id);
    env.mock_all_auths();
    let delegate = PublicKeyData::Delegate(Address::generate(&env));
    account.add_pubkey(&delegate, &5);
    assert_eq!(key_weight(&env, &id, &delegate), Some(5));

    let ml = ml_signer(&env, 6);
    account.add_pubkey(&ml.pk, &120);
    assert_only_event(
        &env,
        &id,
        &EventAddPubkey {
            pubkey: ml.pk.clone(),
            weight: 100,
        },
    );
    assert_eq!(key_weight(&env, &id, &ml.pk), Some(100));

    account.remove_pubkey(&delegate);
    account.remove_pubkey(&ml.pk);
    assert_eq!(key_weight(&env, &id, &delegate), None);
    assert_eq!(key_weight(&env, &id, &ml.pk), None);
    assert_eq!(key_list(&env, &id).len(), 1);
}

#[test]
fn contract_threshold_cannot_target_self_and_events_carry_the_address() {
    let (env, _admin, id) = open(20);
    let account = client(&env, &id);
    let policy = method_policy(
        &env,
        12,
        "pay",
        30,
        vec![&env, (1u32, 5u32.into_val(&env), 9u32)],
    );
    expect_returned(
        account.try_set_contract_threshold(&id, &policy),
        ContractError::ChangeThisContractNotAllowed,
    );
    assert_no_events(&env);
    assert!(env.auths().is_empty());
    assert!(stored_policy(&env, &id, &id).is_none());

    env.mock_all_auths();
    let target = Address::generate(&env);
    account.set_contract_threshold(&target, &policy);
    assert_only_event(
        &env,
        &id,
        &EventSetContractThreshold {
            contract: target.clone(),
        },
    );
    assert_self_auth(&env, &id, "set_contract_threshold", None);
    let stored = stored_policy(&env, &id, &target).unwrap();
    assert_eq!(stored.threshold, 12);
    let method = stored.methods.get(Symbol::new(&env, "pay")).unwrap();
    assert_eq!(method.threshold, 30);
    assert_eq!(method.params.len(), 1);

    account.remove_contract_threshold(&target);
    assert_only_event(
        &env,
        &id,
        &EventRemoveContractThreshold {
            contract: target.clone(),
        },
    );
    assert!(stored_policy(&env, &id, &target).is_none());

    // Removing a missing policy, including this contract, is still a successful auth call.
    account.remove_contract_threshold(&id);
    assert_only_event(
        &env,
        &id,
        &EventRemoveContractThreshold {
            contract: id.clone(),
        },
    );
    assert!(stored_policy(&env, &id, &id).is_none());
}

#[test]
fn upgrade_requires_auth_and_an_uploaded_wasm() {
    let (env, _admin, id) = open(20);
    let account = client(&env, &id);
    let missing = BytesN::from_array(&env, &[9; 32]);
    expect_abort(account.try_upgrade(&missing));

    env.mock_all_auths();
    expect_abort(account.try_upgrade(&missing));
    assert_no_events(&env);
    assert_eq!(account.version(), 1);

    let hash = env
        .deployer()
        .upload_contract_wasm(Bytes::from_slice(&env, NEW_WASM));
    account.upgrade(&hash);
    assert_only_event(&env, &id, &EventUpgrade { hash: hash.clone() });
    assert_self_auth(&env, &id, "upgrade", Some(&(hash.clone(),).into_val(&env)));
}

#[test]
fn ttl_is_extended_toward_the_maximum() {
    let (env, _admin, id) = open(10);
    let max_ttl = env.storage().max_ttl();
    env.as_contract(&id, || {
        let instance_ttl = env.storage().instance().get_ttl();
        assert!(
            instance_ttl + 1 >= max_ttl,
            "instance ttl {instance_ttl} max {max_ttl}"
        );
        let entries = env.storage().persistent().all();
        assert!(entries.len() >= 3, "persistent entries {}", entries.len());
        let keys = entries.keys();
        let mut extended = 0u32;
        let mut cold = 0u32;
        for i in 0..keys.len() {
            let ttl = env.storage().persistent().get_ttl(&keys.get_unchecked(i));
            if ttl + 1 >= max_ttl {
                extended += 1;
            } else {
                cold += 1;
                assert!(ttl > 0, "pubkey archive ttl {ttl}");
            }
        }
        assert!(
            extended >= 2,
            "extended persistent entries {extended}"
        );
        assert_eq!(cold, 1, "the pubkey archive is not extended");
        let temporary = env.storage().temporary().all();
        assert!(
            temporary.len() >= 1,
            "temporary pubkey entries {}",
            temporary.len()
        );
        let temporary_keys = temporary.keys();
        for i in 0..temporary_keys.len() {
            let ttl = env
                .storage()
                .temporary()
                .get_ttl(&temporary_keys.get_unchecked(i));
            assert!(ttl + 1 >= max_ttl, "temporary ttl {ttl} max {max_ttl}");
        }
    });
}

#[test]
fn vals_eq_matches_contents_after_a_storage_round_trip() {
    let env = test_env();
    let id = env.register(SorobanAccount, (ed_signer(&env, 1).pk, 1u32));
    let left = 5u32.into_val(&env);
    let right = 5u32.into_val(&env);
    let other = 6u32.into_val(&env);
    assert!(super::vals_eq(&env, &left, &right));
    assert!(!super::vals_eq(&env, &left, &other));

    let original = Bytes::from_slice(&env, &[1, 2, 3]);
    let copy = Bytes::from_slice(&env, &[1, 2, 3]);
    let different = Bytes::from_slice(&env, &[1, 2, 4]);
    assert!(super::vals_eq(&env, &original.to_val(), &copy.to_val()));
    assert!(!super::vals_eq(
        &env,
        &original.to_val(),
        &different.to_val()
    ));

    env.as_contract(&id, || {
        env.storage()
            .persistent()
            .set(&symbol_short!("tmp"), &original);
    });
    let loaded: Bytes = env.as_contract(&id, || {
        env.storage()
            .persistent()
            .get(&symbol_short!("tmp"))
            .unwrap()
    });
    assert!(super::vals_eq(&env, &original.to_val(), &loaded.to_val()));
}

#[test]
fn check_auth_verifies_signers_before_adding_weight() {
    let (env, admin, id) = open(30);
    let mid = ed_signer(&env, 2);
    let zero = ed_signer(&env, 3);
    let unknown = ed_signer(&env, 4);
    store_key(&env, &id, &mid.pk, 20);
    store_key(&env, &id, &zero.pk, 0);
    store_default(&env, &id, 50);
    let payload = payload_bytes(&env, 8);
    let other_payload = payload_bytes(&env, 9);
    let (_target, ctx) = external_ctx(&env, "transfer", &[]);
    let empty = contexts(&env, &[]);

    expect_auth_err(
        auth_ed(&env, &id, &admin, &payload, &empty),
        ContractError::AuthContextNotContract,
        "empty context is rejected before the signature is used",
    );
    let bad = SignatureData::Ed25519(BytesN::from_array(&env, &[2; 64]));
    expect_auth_err(
        auth_sigs(
            &env,
            &id,
            &payload,
            sig(&env, admin.pk.clone(), bad),
            &empty,
        ),
        ContractError::AuthContextNotContract,
        "empty context wins over a bad signature",
    );

    let probe_id = env.register(Probe, ());
    let probe = ProbeClient::new(&env, &probe_id);
    let root = invocation(
        &probe_id,
        "ping",
        std::vec![xdr::ScVal::Address(xdr::ScAddress::from(&id))],
    );
    let mut nonce = 1i64;
    let ping = |nonce: &mut i64, signers: &[&EdSigner]| {
        install_auth(&env, &id, &root, signers, &[], &[], *nonce);
        *nonce += 1;
        probe.try_ping(&id)
    };
    expect_rejected(
        &env,
        ping(&mut nonce, &[]).is_err(),
        ContractError::AuthThresholdNotReach,
        "no signers",
    );
    expect_rejected(
        &env,
        ping(&mut nonce, &[&admin]).is_err(),
        ContractError::AuthThresholdNotReach,
        "30 < 50",
    );
    expect_rejected(
        &env,
        ping(&mut nonce, &[&mid]).is_err(),
        ContractError::AuthThresholdNotReach,
        "20 < 50",
    );
    expect_probe_ok(ping(&mut nonce, &[&admin, &mid]));
    expect_rejected(
        &env,
        ping(&mut nonce, &[&admin, &zero]).is_err(),
        ContractError::AuthThresholdNotReach,
        "weight 0 does not close the gap",
    );

    store_default(&env, &id, 30);
    expect_probe_ok(ping(&mut nonce, &[&zero, &admin]));
    expect_rejected(
        &env,
        ping(&mut nonce, &[&zero]).is_err(),
        ContractError::AuthThresholdNotReach,
        "weight 0 alone",
    );

    expect_auth_err(
        auth_ed(&env, &id, &unknown, &payload, &ctx),
        ContractError::AuthUnknownSigner,
        "unknown",
    );
    expect_auth_err(
        auth_sigs(
            &env,
            &id,
            &payload,
            sig(
                &env,
                unknown.pk.clone(),
                SignatureData::Ed25519(BytesN::from_array(&env, &[3; 64])),
            ),
            &ctx,
        ),
        ContractError::AuthUnknownSigner,
        "unknown key is rejected before the signature is verified",
    );
    expect_auth_abort(
        auth_sigs(
            &env,
            &id,
            &payload,
            sig(
                &env,
                admin.pk.clone(),
                ed_signature(&env, &admin, &other_payload.to_array()),
            ),
            &ctx,
        ),
        "signature is over the host payload",
    );
    expect_auth_err(
        auth_sigs(
            &env,
            &id,
            &payload,
            vec![
                &env,
                acc_sig(
                    &env,
                    &admin.pk,
                    ed_signature(&env, &admin, &payload.to_array()),
                ),
                acc_sig(
                    &env,
                    &admin.pk,
                    SignatureData::Ed25519(BytesN::from_array(&env, &[4; 64])),
                ),
            ],
            &ctx,
        ),
        ContractError::AuthDuplicateSigner,
        "duplicate is rejected before the second signature is verified",
    );
    expect_auth_err(
        auth_sigs(
            &env,
            &id,
            &payload,
            vec![
                &env,
                acc_sig(
                    &env,
                    &unknown.pk,
                    ed_signature(&env, &unknown, &payload.to_array()),
                ),
                acc_sig(
                    &env,
                    &admin.pk,
                    ed_signature(&env, &admin, &payload.to_array()),
                ),
            ],
            &ctx,
        ),
        ContractError::AuthUnknownSigner,
        "an unknown signer fails the whole set",
    );
}

#[test]
fn ml_dsa_uses_the_empty_context_and_sums_with_ed25519() {
    let (env, admin, id) = open(30);
    let ml = ml_signer(&env, 5);
    store_key(&env, &id, &ml.pk, 20);
    store_default(&env, &id, 50);
    let payload = payload_bytes(&env, 11);
    let (_target, ctx) = external_ctx(&env, "transfer", &[]);
    let bytes = payload.to_array();
    let probe_id = env.register(Probe, ());
    let probe = ProbeClient::new(&env, &probe_id);
    let root = invocation(
        &probe_id,
        "ping",
        std::vec![xdr::ScVal::Address(xdr::ScAddress::from(&id))],
    );
    install_auth(&env, &id, &root, &[], &[&ml], &[], 1);
    expect_rejected(
        &env,
        probe.try_ping(&id).is_err(),
        ContractError::AuthThresholdNotReach,
        "ml-dsa weight 20",
    );
    install_auth(&env, &id, &root, &[&admin], &[&ml], &[], 2);
    expect_probe_ok(probe.try_ping(&id));
    expect_auth_abort(
        auth_sigs(
            &env,
            &id,
            &payload,
            sig(&env, ml.pk.clone(), ml_signature(&env, &ml, &bytes, b"ctx")),
            &ctx,
        ),
        "non-empty ml-dsa context does not verify",
    );
    expect_auth_err(
        auth_sigs(
            &env,
            &id,
            &payload,
            sig(&env, ml.pk.clone(), ed_signature(&env, &admin, &bytes)),
            &ctx,
        ),
        ContractError::AuthPublicKeyTypeNotMatch,
        "ed25519 signature with ml-dsa key",
    );
    expect_auth_err(
        auth_sigs(
            &env,
            &id,
            &payload,
            sig(&env, admin.pk.clone(), ml_signature(&env, &ml, &bytes, b"")),
            &ctx,
        ),
        ContractError::AuthPublicKeyTypeNotMatch,
        "ml-dsa signature with ed25519 key",
    );

    let (env, ml_admin, id) = {
        let env = test_env();
        let signer = ml_signer(&env, 12);
        let id = env.register(SorobanAccount, (signer.pk.clone(), 15u32));
        (env, signer, id)
    };
    assert_eq!(key_weight(&env, &id, &ml_admin.pk), Some(15));
    let probe_id = env.register(Probe, ());
    let probe = ProbeClient::new(&env, &probe_id);
    let root = invocation(
        &probe_id,
        "ping",
        std::vec![xdr::ScVal::Address(xdr::ScAddress::from(&id))],
    );
    install_auth(&env, &id, &root, &[], &[&ml_admin], &[], 1);
    expect_probe_ok(probe.try_ping(&id));
}

#[test]
fn zero_configured_threshold_rejects_before_signatures() {
    let (env, admin, id) = open(10);
    store_admin(&env, &id, 1, 0);
    store_default(&env, &id, 0);
    let payload = payload_bytes(&env, 3);
    let (_target, ctx) = external_ctx(&env, "ping", &[]);
    expect_auth_err(
        auth_ed(&env, &id, &admin, &payload, &ctx),
        ContractError::AuthOperationNotAllowed,
        "valid signature",
    );
    expect_auth_err(
        auth_sigs(
            &env,
            &id,
            &payload,
            sig(
                &env,
                admin.pk.clone(),
                SignatureData::Ed25519(BytesN::from_array(&env, &[2; 64])),
            ),
            &ctx,
        ),
        ContractError::AuthOperationNotAllowed,
        "bad signature is not verified once the threshold is zero",
    );
}

#[test]
fn auth_uses_admin_default_contract_function_and_param_rules() {
    let (env, admin, id) = open(50);
    let account = client(&env, &id);
    let mid = ed_signer(&env, 2);
    let light = ed_signer(&env, 3);
    store_key(&env, &id, &mid.pk, 20);
    store_key(&env, &id, &light.pk, 10);
    store_default(&env, &id, 15);
    let probe_id = env.register(Probe, ());
    let probe = ProbeClient::new(&env, &probe_id);
    let account_val = id.to_val();
    let mut nonce = 1i64;

    #[derive(Clone, Copy)]
    enum Call {
        Ping,
        Pay(u32),
        Nums(u32, u32),
        Wide(u32, u32, u32),
        One,
    }
    let exec = |nonce: &mut i64, signers: &[&EdSigner], call: Call| {
        let (name, args) = match call {
            Call::Ping => ("ping", std::vec![account_val]),
            Call::Pay(amount) => ("pay", std::vec![account_val, amount.into_val(&env)]),
            Call::Nums(a, b) => (
                "nums",
                std::vec![a.into_val(&env), b.into_val(&env), account_val],
            ),
            Call::Wide(a, b, c) => (
                "wide",
                std::vec![
                    a.into_val(&env),
                    b.into_val(&env),
                    c.into_val(&env),
                    account_val,
                ],
            ),
            Call::One => ("one", std::vec![account_val]),
        };
        let root = invocation(&probe_id, name, sc_args(&env, &args));
        install_auth(&env, &id, &root, signers, &[], &[], *nonce);
        *nonce += 1;
        match call {
            Call::Ping => probe.try_ping(&id),
            Call::Pay(amount) => probe.try_pay(&id, &amount),
            Call::Nums(a, b) => probe.try_nums(&a, &b, &id),
            Call::Wide(a, b, c) => probe.try_wide(&a, &b, &c, &id),
            Call::One => probe.try_one(&id),
        }
    };
    macro_rules! reject {
        ($signer:expr, $call:expr, $msg:expr) => {{
            let failed = exec(&mut nonce, &[$signer], $call).is_err();
            expect_rejected(&env, failed, ContractError::AuthThresholdNotReach, $msg);
        }};
    }

    reject!(&light, Call::Ping, "default 15");
    expect_probe_ok(exec(&mut nonce, &[&mid], Call::Ping));

    let self_root = invocation(&id, "set_default_threshold", std::vec![xdr::ScVal::U32(15)]);
    install_auth(&env, &id, &self_root, &[&mid], &[], &[], nonce);
    nonce += 1;
    expect_rejected(
        &env,
        account.try_set_default_threshold(&15).is_err(),
        ContractError::AuthThresholdNotReach,
        "self uses admin 50",
    );
    install_auth(&env, &id, &self_root, &[&admin], &[], &[], nonce);
    nonce += 1;
    assert_eq!(account.try_set_default_threshold(&15), Ok(Ok(())));

    store_policy(&env, &id, &probe_id, &empty_policy(&env, 12));
    reject!(&light, Call::Ping, "contract 12");
    expect_probe_ok(exec(&mut nonce, &[&mid], Call::Ping));

    store_policy(&env, &id, &probe_id, &empty_policy(&env, 0));
    reject!(&light, Call::Ping, "contract 0 falls to default");
    expect_probe_ok(exec(&mut nonce, &[&mid], Call::Ping));

    store_policy(
        &env,
        &id,
        &probe_id,
        &method_policy(&env, 12, "ping", 25, vec![&env]),
    );
    reject!(&mid, Call::Ping, "function 25");
    expect_probe_ok(exec(&mut nonce, &[&admin], Call::Ping));
    expect_probe_ok(exec(&mut nonce, &[&mid, &light], Call::Ping));
    expect_probe_ok(exec(&mut nonce, &[&mid], Call::Pay(0)));

    store_policy(
        &env,
        &id,
        &probe_id,
        &method_policy(&env, 18, "ping", 0, vec![&env]),
    );
    reject!(&light, Call::Ping, "function 0 falls to contract 18");
    expect_probe_ok(exec(&mut nonce, &[&mid], Call::Ping));

    let params = vec![
        &env,
        (1u32, 5u32.into_val(&env), 8u32),
        (1u32, 7u32.into_val(&env), 28u32),
    ];
    store_policy(
        &env,
        &id,
        &probe_id,
        &method_policy(&env, 12, "pay", 40, params),
    );
    expect_probe_ok(exec(&mut nonce, &[&light], Call::Pay(5)));
    reject!(&mid, Call::Pay(7), "matched value 7 uses 28, not the sum");
    expect_probe_ok(exec(&mut nonce, &[&admin], Call::Pay(7)));
    reject!(&mid, Call::Pay(6), "no value match uses function 40");
    expect_probe_ok(exec(&mut nonce, &[&admin], Call::Pay(6)));

    let both = vec![
        &env,
        (0u32, 1u32.into_val(&env), 10u32),
        (1u32, 2u32.into_val(&env), 18u32),
    ];
    store_policy(
        &env,
        &id,
        &probe_id,
        &method_policy(&env, 12, "nums", 40, both),
    );
    reject!(&light, Call::Nums(1, 2), "max matched param is 18");
    expect_probe_ok(exec(&mut nonce, &[&mid], Call::Nums(1, 2)));
    reject!(&mid, Call::Nums(1, 9), "index 1 missed");
    reject!(&mid, Call::Nums(8, 2), "index 0 missed");

    store_policy(
        &env,
        &id,
        &probe_id,
        &method_policy(
            &env,
            12,
            "one",
            40,
            vec![
                &env,
                (0u32, 1u32.into_val(&env), 10u32),
                (1u32, 2u32.into_val(&env), 18u32),
            ],
        ),
    );
    reject!(
        &mid,
        Call::One,
        "out of range index falls back to the function threshold"
    );

    store_policy(
        &env,
        &id,
        &probe_id,
        &method_policy(
            &env,
            12,
            "wide",
            40,
            vec![&env, (1u32, 5u32.into_val(&env), 9u32)],
        ),
    );
    expect_probe_ok(exec(&mut nonce, &[&light], Call::Wide(999, 5, 999)));

    let tied = vec![
        &env,
        (1u32, 5u32.into_val(&env), 10u32),
        (1u32, 5u32.into_val(&env), 22u32),
    ];
    store_policy(
        &env,
        &id,
        &probe_id,
        &method_policy(&env, 12, "pay", 40, tied),
    );
    reject!(&mid, Call::Pay(5), "same value takes the larger threshold");
    expect_probe_ok(exec(&mut nonce, &[&admin], Call::Pay(5)));

    store_policy(
        &env,
        &id,
        &probe_id,
        &method_policy(
            &env,
            12,
            "pay",
            17,
            vec![&env, (1u32, 5u32.into_val(&env), 0u32)],
        ),
    );
    reject!(&light, Call::Pay(5), "param 0 falls through to function 17");
    expect_probe_ok(exec(&mut nonce, &[&mid], Call::Pay(5)));

    store_policy(
        &env,
        &id,
        &probe_id,
        &method_policy(
            &env,
            12,
            "pay",
            33,
            vec![&env, (5u32, 1u32.into_val(&env), 1u32)],
        ),
    );
    reject!(
        &mid,
        Call::Pay(1),
        "out of range does not fall through to default 15"
    );
    expect_probe_ok(exec(&mut nonce, &[&admin], Call::Pay(1)));

    store_policy(
        &env,
        &id,
        &probe_id,
        &method_policy(
            &env,
            21,
            "pay",
            0,
            vec![&env, (5u32, 1u32.into_val(&env), 1u32)],
        ),
    );
    reject!(
        &mid,
        Call::Pay(1),
        "out of range with function 0 uses contract 21"
    );
    expect_probe_ok(exec(&mut nonce, &[&admin], Call::Pay(1)));

    store_policy(
        &env,
        &id,
        &probe_id,
        &method_policy(
            &env,
            12,
            "pay",
            40,
            vec![&env, (1u32, 5u32.into_val(&env), 9u32)],
        ),
    );
    expect_probe_ok(exec(&mut nonce, &[&light], Call::Pay(5)));

    store_policy(
        &env,
        &id,
        &probe_id,
        &method_policy(
            &env,
            12,
            "nums",
            40,
            vec![
                &env,
                (0u32, 1u32.into_val(&env), 10u32),
                (9u32, 1u32.into_val(&env), 99u32),
            ],
        ),
    );
    reject!(
        &mid,
        Call::Nums(1, 2),
        "one out-of-range position drops the param rule"
    );
}

#[test]
fn stored_object_params_match_by_contents() {
    let (env, admin, id) = open(90);
    let light = ed_signer(&env, 2);
    store_key(&env, &id, &light.pk, 10);
    store_default(&env, &id, 15);
    let probe_id = env.register(Probe, ());
    let probe = ProbeClient::new(&env, &probe_id);
    let stored = Bytes::from_slice(&env, &[9, 8, 7]);
    store_policy(
        &env,
        &id,
        &probe_id,
        &method_policy(
            &env,
            12,
            "blob",
            80,
            vec![&env, (1u32, stored.to_val(), 5u32)],
        ),
    );
    let mut nonce = 1i64;
    let blob = |nonce: &mut i64, signer: &EdSigner, body: &Bytes| {
        let args = sc_args(&env, &[0u32.into_val(&env), body.to_val(), id.to_val()]);
        let root = invocation(&probe_id, "blob", args);
        install_auth(&env, &id, &root, &[signer], &[], &[], *nonce);
        *nonce += 1;
        probe.try_blob(&0, body, &id)
    };
    let same = Bytes::from_slice(&env, &[9, 8, 7]);
    let different = Bytes::from_slice(&env, &[9, 8, 6]);
    expect_probe_ok(blob(&mut nonce, &light, &same));
    expect_rejected(
        &env,
        blob(&mut nonce, &light, &different).is_err(),
        ContractError::AuthThresholdNotReach,
        "different bytes fall back to function 80",
    );
    expect_probe_ok(blob(&mut nonce, &admin, &different));

    let token = Address::generate(&env);
    store_policy(
        &env,
        &id,
        &probe_id,
        &method_policy(
            &env,
            12,
            "token",
            80,
            vec![&env, (1u32, token.to_val(), 5u32)],
        ),
    );
    let route = |nonce: &mut i64, signer: &EdSigner, which: &Address| {
        let args = sc_args(&env, &[0u32.into_val(&env), which.to_val(), id.to_val()]);
        let root = invocation(&probe_id, "token", args);
        install_auth(&env, &id, &root, &[signer], &[], &[], *nonce);
        *nonce += 1;
        probe.try_token(&0, which, &id)
    };
    expect_probe_ok(route(&mut nonce, &light, &token));
    let other = Address::generate(&env);
    expect_rejected(
        &env,
        route(&mut nonce, &light, &other).is_err(),
        ContractError::AuthThresholdNotReach,
        "different address",
    );
}

#[test]
fn context_threshold_is_the_maximum_across_the_tree() {
    let (env, admin, id) = open(80);
    store_admin(&env, &id, 1, 50);
    let mid = ed_signer(&env, 2);
    let heavy = ed_signer(&env, 3);
    let forty = ed_signer(&env, 4);
    store_key(&env, &id, &mid.pk, 60);
    store_key(&env, &id, &heavy.pk, 80);
    store_key(&env, &id, &forty.pk, 40);
    let high = env.register(Relay, ());
    let low = env.register(Relay, ());
    store_policy(&env, &id, &high, &empty_policy(&env, 80));
    store_policy(&env, &id, &low, &empty_policy(&env, 30));
    let mut nonce = 1i64;

    for (root_id, next) in [(&high, &low), (&low, &high)] {
        let call = |nonce: &mut i64, signer: &EdSigner| {
            let root = with_sub(
                invocation(
                    root_id,
                    "enter",
                    sc_args(&env, &[id.to_val(), next.to_val()]),
                ),
                invocation(next, "leaf", sc_args(&env, &[id.to_val()])),
            );
            install_auth(&env, &id, &root, &[signer], &[], &[], *nonce);
            *nonce += 1;
            RelayClient::new(&env, root_id).try_enter(&id, next)
        };
        expect_rejected(
            &env,
            call(&mut nonce, &mid).is_err(),
            ContractError::AuthThresholdNotReach,
            "60 does not meet max(80, 30)",
        );
        expect_probe_ok(call(&mut nonce, &heavy));
    }

    let hash = env
        .deployer()
        .upload_contract_wasm(Bytes::from_slice(&env, NEW_WASM));
    let spawn = |nonce: &mut i64, relay: &Address, salt: [u8; 32], signer: &EdSigner| {
        let salt_val = BytesN::from_array(&env, &salt);
        let root = with_sub(
            invocation(
                relay,
                "spawn",
                sc_args(&env, &[id.to_val(), hash.to_val(), salt_val.to_val()]),
            ),
            create_invocation(&id, &hash, &salt),
        );
        install_auth(&env, &id, &root, &[signer], &[], &[], *nonce);
        *nonce += 1;
        RelayClient::new(&env, relay).try_spawn(&id, &hash, &salt_val)
    };
    expect_rejected(
        &env,
        spawn(&mut nonce, &high, [1; 32], &mid).is_err(),
        ContractError::AuthThresholdNotReach,
        "later create context does not replace contract 80",
    );
    expect_probe_ok(spawn(&mut nonce, &high, [2; 32], &heavy));
    expect_rejected(
        &env,
        spawn(&mut nonce, &low, [3; 32], &forty).is_err(),
        ContractError::AuthThresholdNotReach,
        "later create context keeps admin 50 in the max",
    );
    expect_probe_ok(spawn(&mut nonce, &low, [4; 32], &admin));

    let victim = Address::generate(&env);
    let enter_self = |nonce: &mut i64, signer: &EdSigner| {
        let root = with_sub(
            invocation(
                &high,
                "enter_self",
                sc_args(&env, &[id.to_val(), victim.to_val()]),
            ),
            invocation(
                &id,
                "remove_contract_threshold",
                sc_args(&env, &[victim.to_val()]),
            ),
        );
        install_auth(&env, &id, &root, &[signer], &[], &[], *nonce);
        *nonce += 1;
        RelayClient::new(&env, &high).try_enter_self(&id, &victim)
    };
    expect_rejected(
        &env,
        enter_self(&mut nonce, &mid).is_err(),
        ContractError::AuthThresholdNotReach,
        "a later self call does not replace contract 80",
    );
    expect_probe_ok(enter_self(&mut nonce, &heavy));

    store_policy(&env, &id, &high, &empty_policy(&env, 10));
    expect_rejected(
        &env,
        enter_self(&mut nonce, &forty).is_err(),
        ContractError::AuthThresholdNotReach,
        "a self call keeps the admin threshold in the max",
    );
    expect_probe_ok(enter_self(&mut nonce, &admin));
}

#[test]
fn default_threshold_does_not_replace_the_admin_route() {
    let (env, admin, id) = open(50);
    let account = client(&env, &id);
    store_default(&env, &id, 90);
    let probe_id = env.register(Probe, ());
    let probe = ProbeClient::new(&env, &probe_id);
    let ping = invocation(
        &probe_id,
        "ping",
        std::vec![xdr::ScVal::Address(xdr::ScAddress::from(&id))],
    );
    install_auth(&env, &id, &ping, &[&admin], &[], &[], 1);
    expect_rejected(
        &env,
        probe.try_ping(&id).is_err(),
        ContractError::AuthThresholdNotReach,
        "external uses default 90",
    );

    let root = invocation(&id, "set_default_threshold", std::vec![xdr::ScVal::U32(90)]);
    install_auth(&env, &id, &root, &[&admin], &[], &[], 2);
    assert_eq!(account.try_set_default_threshold(&90), Ok(Ok(())));

    store_policy(&env, &id, &probe_id, &empty_policy(&env, u32::MAX));
    install_auth(&env, &id, &ping, &[&admin], &[], &[], 3);
    expect_rejected(
        &env,
        probe.try_ping(&id).is_err(),
        ContractError::AuthThresholdNotReach,
        "an unreachable contract policy does not block admin auth",
    );
    install_auth(&env, &id, &root, &[&admin], &[], &[], 4);
    assert_eq!(account.try_set_default_threshold(&90), Ok(Ok(())));
}

#[test]
fn delegated_signers_add_weight_only_when_registered() {
    let (env, _admin, id) = open(30);
    let probe_id = env.register(Probe, ());
    let probe = ProbeClient::new(&env, &probe_id);
    let approver = env.register(Approver, ());
    let other = env.register(Approver, ());
    store_key(&env, &id, &PublicKeyData::Delegate(approver.clone()), 12);
    store_key(&env, &id, &PublicKeyData::Delegate(other.clone()), 18);
    store_default(&env, &id, 30);
    let root = invocation(
        &probe_id,
        "ping",
        std::vec![xdr::ScVal::Address(xdr::ScAddress::from(&id))],
    );

    install_auth(&env, &id, &root, &[], &[], &[approver.clone()], 1);
    expect_rejected(
        &env,
        probe.try_ping(&id).is_err(),
        ContractError::AuthThresholdNotReach,
        "one delegate",
    );

    install_auth(
        &env,
        &id,
        &root,
        &[],
        &[],
        &[approver.clone(), other.clone()],
        2,
    );
    expect_probe_ok(probe.try_ping(&id));
    let auths = env.auths();
    assert_eq!(auths.len(), 1);
    assert_eq!(auths[0].0, id.clone());

    let stranger = Address::generate(&env);
    install_auth(&env, &id, &root, &[], &[], &[stranger], 3);
    expect_rejected(
        &env,
        probe.try_ping(&id).is_err(),
        ContractError::AuthUnknownSigner,
        "unregistered delegate",
    );

    env.as_contract(&approver, || {
        env.storage()
            .instance()
            .set(&symbol_short!("reject"), &true);
    });
    store_key(&env, &id, &PublicKeyData::Delegate(approver.clone()), 0);
    install_auth(&env, &id, &root, &[], &[], &[approver.clone()], 4);
    expect_rejected(
        &env,
        probe.try_ping(&id).is_err(),
        ContractError::AuthThresholdNotReach,
        "weight 0 does not ask the delegate",
    );
    assert!(
        !returned_contract_codes(&env).contains(&77),
        "weight 0 must not surface the delegate rejection"
    );

    store_key(&env, &id, &PublicKeyData::Delegate(approver.clone()), 30);
    install_auth(&env, &id, &root, &[], &[], &[approver], 5);
    let failed = probe.try_ping(&id).is_err();
    assert!(failed, "rejecting delegate authenticated");
    let codes = returned_contract_codes(&env);
    assert!(
        codes.contains(&77),
        "rejecting delegate should surface 77, got {codes:?}"
    );
}

#[test]
fn end_to_end_signature_uses_admin_contract_and_param_thresholds() {
    let (env, admin, id) = open(40);
    let light = ed_signer(&env, 2);
    store_key(&env, &id, &light.pk, 10);
    let account = client(&env, &id);

    let root = invocation(&id, "set_default_threshold", std::vec![xdr::ScVal::U32(7)]);
    install_auth(&env, &id, &root, &[&admin], &[], &[], 1);
    assert_eq!(account.try_set_default_threshold(&7), Ok(Ok(())));
    assert_only_event(&env, &id, &EventSetDefaultThreshold { threshold: 7 });
    assert_eq!(admin_state(&env, &id).2, 7);

    let root = invocation(&id, "set_default_threshold", std::vec![xdr::ScVal::U32(8)]);
    install_auth(&env, &id, &root, &[&light], &[], &[], 2);
    expect_rejected(
        &env,
        account.try_set_default_threshold(&8).is_err(),
        ContractError::AuthThresholdNotReach,
        "light key cannot meet the admin threshold",
    );
    assert_eq!(admin_state(&env, &id).2, 7);

    let probe_id = env.register(Probe, ());
    let probe = ProbeClient::new(&env, &probe_id);
    store_policy(
        &env,
        &id,
        &probe_id,
        &method_policy(
            &env,
            40,
            "pay",
            35,
            vec![&env, (1u32, 5u32.into_val(&env), 10u32)],
        ),
    );
    let matched = invocation(
        &probe_id,
        "pay",
        std::vec![
            xdr::ScVal::Address(xdr::ScAddress::from(&id)),
            xdr::ScVal::U32(5),
        ],
    );
    install_auth(&env, &id, &matched, &[&light], &[], &[], 3);
    expect_probe_ok(probe.try_pay(&id, &5));

    let missed = invocation(
        &probe_id,
        "pay",
        std::vec![
            xdr::ScVal::Address(xdr::ScAddress::from(&id)),
            xdr::ScVal::U32(6),
        ],
    );
    install_auth(&env, &id, &missed, &[&light], &[], &[], 4);
    expect_rejected(
        &env,
        probe.try_pay(&id, &6).is_err(),
        ContractError::AuthThresholdNotReach,
        "unmatched param uses the function threshold",
    );
    install_auth(&env, &id, &missed, &[&admin], &[], &[], 5);
    expect_probe_ok(probe.try_pay(&id, &6));

    let delegate = env.register(Approver, ());
    store_key(&env, &id, &PublicKeyData::Delegate(delegate.clone()), 15);
    store_policy(&env, &id, &probe_id, &empty_policy(&env, 50));
    let ping = invocation(
        &probe_id,
        "ping",
        std::vec![xdr::ScVal::Address(xdr::ScAddress::from(&id))],
    );
    install_auth(&env, &id, &ping, &[&admin], &[], &[], 6);
    expect_rejected(
        &env,
        probe.try_ping(&id).is_err(),
        ContractError::AuthThresholdNotReach,
        "admin alone is short of 50",
    );
    install_auth(&env, &id, &ping, &[], &[], &[delegate.clone()], 7);
    expect_rejected(
        &env,
        probe.try_ping(&id).is_err(),
        ContractError::AuthThresholdNotReach,
        "delegate alone is short of 50",
    );
    install_auth(&env, &id, &ping, &[&admin], &[], &[delegate], 8);
    expect_probe_ok(probe.try_ping(&id));
}

fn xdr_bytes(env: &Env, val: &Val) -> std::vec::Vec<u8> {
    let scv = xdr::ScVal::try_from_val(env, val).unwrap();
    let bytes = scv.to_xdr(env);
    let mut raw = std::vec::Vec::with_capacity(bytes.len() as usize);
    for i in 0..bytes.len() {
        raw.push(bytes.get(i).unwrap());
    }
    raw
}

fn storage_entries(env: &Env, id: &Address, temporary: bool) -> std::vec::Vec<(std::vec::Vec<u8>, std::vec::Vec<u8>)> {
    env.as_contract(id, || {
        let entries = if temporary {
            env.storage().temporary().all()
        } else {
            env.storage().persistent().all()
        };
        let keys = entries.keys();
        let values = entries.values();
        let mut out = std::vec::Vec::new();
        for i in 0..keys.len() {
            out.push((
                xdr_bytes(env, &keys.get_unchecked(i)),
                xdr_bytes(env, &values.get_unchecked(i)),
            ));
        }
        out
    })
}

fn assert_keys_fit_mainnet(env: &Env, id: &Address) {
    for temporary in [false, true] {
        for (key, _) in storage_entries(env, id, temporary) {
            assert!(
                key.len() <= 250,
                "{} key is {} bytes",
                if temporary { "temporary" } else { "persistent" },
                key.len()
            );
        }
    }
}

fn storage_contains(env: &Env, id: &Address, temporary: bool, needle: &[u8]) -> bool {
    storage_entries(env, id, temporary)
        .into_iter()
        .any(|(key, value)| {
            key.windows(needle.len()).any(|w| w == needle)
                || value.windows(needle.len()).any(|w| w == needle)
        })
}

fn min_temporary_ttl(env: &Env, id: &Address) -> u32 {
    env.as_contract(id, || {
        let keys = env.storage().temporary().all().keys();
        assert!(keys.len() > 0, "temporary pubkey storage is empty");
        let mut min = u32::MAX;
        for i in 0..keys.len() {
            let ttl = env.storage().temporary().get_ttl(&keys.get_unchecked(i));
            if ttl < min {
                min = ttl;
            }
        }
        min
    })
}

fn expire_temporary_pubkeys(env: &Env, id: &Address) {
    let ttl = min_temporary_ttl(env, id);
    let seq = env.ledger().sequence();
    env.ledger().set_sequence_number(seq + ttl + 1);
    // `all()` still lists an expired temporary entry until a read observes it.
    // A read deletes it, which is how the ledger treats a passed temporary ttl.
    env.as_contract(id, || {
        let keys = env.storage().temporary().all().keys();
        assert!(keys.len() > 0, "temporary pubkey was not stored");
        for i in 0..keys.len() {
            let key = keys.get_unchecked(i);
            let value: Option<Val> = env.storage().temporary().get(&key);
            assert!(value.is_none(), "expired temporary pubkey is still readable");
        }
    });
}

fn ping_root(_env: &Env, probe_id: &Address, id: &Address) -> xdr::SorobanAuthorizedInvocation {
    invocation(
        probe_id,
        "ping",
        std::vec![xdr::ScVal::Address(xdr::ScAddress::from(id))],
    )
}

fn fresh_expiration(env: &Env) -> u32 {
    env.ledger().sequence().saturating_add(100)
}

#[test]
fn pubkey_hashes_match_the_key_type() {
    let (env, admin, _id) = open(20);
    let PublicKeyData::Ed25519(raw) = &admin.pk else {
        panic!("admin is ed25519");
    };
    assert!(pubkey_hash(&env, &admin.pk) == PublicKeyHash::Ed25519(raw.clone()));
    let digest = env.crypto().sha256(raw.as_bytes()).to_bytes();
    assert!(pubkey_hash(&env, &admin.pk) != PublicKeyHash::Ed25519(digest));

    let account_addr =
        AddressPayload::AccountIdPublicKeyEd25519(BytesN::from_array(&env, &[7; 32]))
            .to_address(&env);
    let account_key = PublicKeyData::Delegate(account_addr.clone());
    let PublicKeyHash::Delegate(hash) = pubkey_hash(&env, &account_key) else {
        panic!("account delegate hash");
    };
    match account_addr.to_payload() {
        Some(AddressPayload::AccountIdPublicKeyEd25519(payload)) => assert!(hash == payload),
        other => panic!("expected an account payload, got {other:?}"),
    }

    let contract_addr = env.register(Approver, ());
    let contract_key = PublicKeyData::Delegate(contract_addr.clone());
    let PublicKeyHash::Delegate(hash) = pubkey_hash(&env, &contract_key) else {
        panic!("contract delegate hash");
    };
    match contract_addr.to_payload() {
        Some(AddressPayload::ContractIdHash(payload)) => assert_eq!(hash, payload),
        other => panic!("expected a contract payload, got {other:?}"),
    }

    let ml = ml_signer(&env, 4);
    let PublicKeyData::MlDsa65(ml_raw) = &ml.pk else {
        panic!("ml-dsa key");
    };
    let ml_digest = env.crypto().sha256(ml_raw.as_bytes()).to_bytes();
    assert!(pubkey_hash(&env, &ml.pk) == PublicKeyHash::MlDsa65(ml_digest));
}

#[test]
fn hash_tag_keeps_ed25519_and_delegate_weights_apart() {
    let (env, _admin, id) = open(20);
    let account = client(&env, &id);
    let delegate_addr = env.register(Approver, ());
    let delegate = PublicKeyData::Delegate(delegate_addr);
    env.mock_all_auths();
    account.add_pubkey(&delegate, &9);

    let PublicKeyHash::Delegate(payload) = pubkey_hash(&env, &delegate) else {
        panic!("delegate hash");
    };
    let lookalike = PublicKeyData::Ed25519(payload);
    expect_returned(
        account.try_activate_pubkey(&lookalike),
        ContractError::PubkeyNotExist,
    );
    assert!(env.auths().is_empty(), "activate does not require auth");
    assert_no_events(&env);
    assert_eq!(key_weight(&env, &id, &delegate), Some(9));
    assert_eq!(key_weight(&env, &id, &lookalike), None);
    assert_stored(stored_pubkey(&env, &id, &delegate), Some(delegate.clone()));

    account.add_pubkey(&lookalike, &4);
    assert_eq!(key_weight(&env, &id, &delegate), Some(9));
    assert_eq!(key_weight(&env, &id, &lookalike), Some(4));
    assert_eq!(key_list(&env, &id).len(), 3);
}

#[test]
fn mldsa_pubkey_is_stored_by_hash_under_the_mainnet_key_limit() {
    let env = test_env();
    let signer = ml_signer(&env, 4);
    let id = env.register(SorobanAccount, (signer.pk.clone(), 25u32));
    let account = client(&env, &id);
    let PublicKeyData::MlDsa65(raw) = signer.pk.clone() else {
        panic!("ml-dsa key");
    };
    let needle = raw.to_array()[80..128].to_vec();

    assert_stored(stored_pubkey(&env, &id, &signer.pk), Some(signer.pk.clone()));
    assert_eq!(key_weight(&env, &id, &signer.pk), Some(25));
    assert_eq!(storage_entries(&env, &id, false).len(), 3);
    assert_eq!(storage_entries(&env, &id, true).len(), 1);
    assert_keys_fit_mainnet(&env, &id);
    assert!(
        storage_contains(&env, &id, false, &needle),
        "persistent archive keeps the ml-dsa public key"
    );
    assert!(
        storage_contains(&env, &id, true, &needle),
        "temporary storage keeps the ml-dsa public key"
    );
    let persistent_value = storage_entries(&env, &id, false)
        .into_iter()
        .map(|(_, value)| value.len())
        .max()
        .unwrap();
    let temporary_value = storage_entries(&env, &id, true)
        .into_iter()
        .map(|(_, value)| value.len())
        .max()
        .unwrap();
    assert!(
        persistent_value > 1952,
        "persistent value is {persistent_value}"
    );
    assert!(temporary_value > 1952, "temporary value is {temporary_value}");

    let other = ml_signer(&env, 5);
    expect_returned(
        account.try_activate_pubkey(&other.pk),
        ContractError::PubkeyNotExist,
    );
    assert_eq!(key_list(&env, &id).len(), 1);
    assert_eq!(key_weight(&env, &id, &other.pk), None);
    assert!(env.auths().is_empty());

    let mut prefix = [0u8; 32];
    prefix.copy_from_slice(&raw.to_array()[0..32]);
    let payload = payload_bytes(&env, 6);
    let (_target, ctx) = external_ctx(&env, "ping", &[]);
    expect_auth_err(
        auth_sigs(
            &env,
            &id,
            &payload,
            vec![
                &env,
                CustomAccSignature {
                    public_key: PublicKeyHash::MlDsa65(BytesN::from_array(&env, &prefix)),
                    signature: ml_signature(&env, &signer, &payload.to_array(), b""),
                },
            ],
            &ctx,
        ),
        ContractError::AuthUnknownSigner,
        "an ml-dsa hash is sha256 of the key, not its prefix",
    );

    let signer_hash = pubkey_hash(&env, &signer.pk);
    expire_temporary_pubkeys(&env, &id);
    assert_stored(stored_pubkey(&env, &id, &signer.pk), None);
    assert_eq!(key_weight(&env, &id, &signer.pk), Some(25));

    account.activate_pubkey_hash(&signer_hash);
    assert!(env.auths().is_empty(), "activate stays permissionless after expiry");
    assert_only_event(
        &env,
        &id,
        &EventActivatePubkey {
            pubkey: signer.pk.clone(),
        },
    );
    assert_eq!(key_weight(&env, &id, &signer.pk), Some(25));
    assert_stored(stored_pubkey(&env, &id, &signer.pk), Some(signer.pk.clone()));
    assert_keys_fit_mainnet(&env, &id);

    let probe_id = env.register(Probe, ());
    let probe = ProbeClient::new(&env, &probe_id);
    let root = ping_root(&env, &probe_id, &id);
    install_auth_exp(
        &env,
        &id,
        &root,
        &[],
        &[&signer],
        &[],
        1,
        fresh_expiration(&env),
    );
    expect_probe_ok(probe.try_ping(&id));
}

#[test]
fn expired_temporary_pubkey_blocks_signatures_until_activate() {
    let (env, admin, id) = open(30);
    let account = client(&env, &id);
    expire_temporary_pubkeys(&env, &id);
    assert_eq!(key_weight(&env, &id, &admin.pk), Some(30));
    assert_stored(stored_pubkey(&env, &id, &admin.pk), None);
    assert!(list_contains(&env, &key_list(&env, &id), &admin.pk));

    let probe_id = env.register(Probe, ());
    let probe = ProbeClient::new(&env, &probe_id);
    let root = ping_root(&env, &probe_id, &id);
    let expiration = fresh_expiration(&env);
    install_auth_exp(&env, &id, &root, &[&admin], &[], &[], 1, expiration);
    expect_rejected(
        &env,
        probe.try_ping(&id).is_err(),
        ContractError::AuthPublicKeyNeedActivate,
        "a valid signature cannot skip the missing temporary key",
    );

    let payload = payload_bytes(&env, 4);
    let (_target, ctx) = external_ctx(&env, "transfer", &[]);
    expect_auth_err(
        auth_sigs(
            &env,
            &id,
            &payload,
            sig(
                &env,
                admin.pk.clone(),
                SignatureData::Ed25519(BytesN::from_array(&env, &[9; 64])),
            ),
            &ctx,
        ),
        ContractError::AuthPublicKeyNeedActivate,
        "a bad signature is not verified while the temporary key is missing",
    );

    let stranger = ed_signer(&env, 9);
    expect_returned(
        account.try_activate_pubkey(&stranger.pk),
        ContractError::PubkeyNotExist,
    );
    assert!(env.auths().is_empty());
    assert_no_events(&env);
    assert_stored(stored_pubkey(&env, &id, &admin.pk), None);
    assert_eq!(key_weight(&env, &id, &stranger.pk), None);

    let admin_hash = pubkey_hash(&env, &admin.pk);
    account.activate_pubkey_hash(&admin_hash);
    assert!(env.auths().is_empty());
    assert_only_event(
        &env,
        &id,
        &EventActivatePubkey {
            pubkey: admin.pk.clone(),
        },
    );
    assert_eq!(key_weight(&env, &id, &admin.pk), Some(30));
    assert_stored(stored_pubkey(&env, &id, &admin.pk), Some(admin.pk.clone()));

    account.activate_pubkey_hash(&admin_hash);
    assert!(env.auths().is_empty());
    assert_no_events(&env);
    assert_eq!(key_weight(&env, &id, &admin.pk), Some(30));
    assert_eq!(key_list(&env, &id).len(), 1);

    install_auth_exp(&env, &id, &root, &[&admin], &[], &[], 2, expiration);
    expect_probe_ok(probe.try_ping(&id));
}

#[test]
fn missing_temporary_pubkey_still_counts_and_can_be_removed() {
    let (env, admin, id) = open(40);
    let extra = ed_signer(&env, 2);
    store_key(&env, &id, &extra.pk, 10);
    expire_temporary_pubkeys(&env, &id);
    assert_stored(stored_pubkey(&env, &id, &admin.pk), None);
    assert_stored(stored_pubkey(&env, &id, &extra.pk), None);
    assert_eq!(key_weight(&env, &id, &admin.pk), Some(40));
    assert_eq!(key_weight(&env, &id, &extra.pk), Some(10));

    let account = client(&env, &id);
    env.mock_all_auths();
    account.set_admin_threshold(&1, &40);
    expect_returned(
        account.try_set_admin_threshold(&1, &41),
        ContractError::EnsureThredholdNotEnough,
    );
    account.set_admin_threshold(&1, &10);
    account.remove_pubkey(&admin.pk);
    assert_only_event(
        &env,
        &id,
        &EventRemovePubkey {
            pubkey: admin.pk.clone(),
        },
    );
    assert_eq!(key_weight(&env, &id, &admin.pk), None);
    assert_stored(stored_pubkey(&env, &id, &admin.pk), None);
    assert_eq!(key_list(&env, &id).len(), 1);
    expect_returned(
        account.try_activate_pubkey_hash(&pubkey_hash(&env, &admin.pk)),
        ContractError::PubkeyNotExist,
    );
    assert_no_events(&env);
    assert_eq!(key_weight(&env, &id, &extra.pk), Some(10));
}

#[test]
fn delegate_auth_survives_temporary_expiry() {
    let (env, admin, id) = open(10);
    let approver = env.register(Approver, ());
    let delegate = PublicKeyData::Delegate(approver.clone());
    store_key(&env, &id, &delegate, 30);
    store_default(&env, &id, 30);
    expire_temporary_pubkeys(&env, &id);
    assert_stored(stored_pubkey(&env, &id, &delegate), None);
    assert_stored(stored_pubkey(&env, &id, &admin.pk), None);
    assert_eq!(key_weight(&env, &id, &delegate), Some(30));

    let probe_id = env.register(Probe, ());
    let probe = ProbeClient::new(&env, &probe_id);
    let root = ping_root(&env, &probe_id, &id);
    let expiration = fresh_expiration(&env);
    install_auth_exp(
        &env,
        &id,
        &root,
        &[],
        &[],
        &[approver.clone()],
        1,
        expiration,
    );
    expect_probe_ok(probe.try_ping(&id));

    install_auth_exp(&env, &id, &root, &[&admin], &[], &[], 2, expiration);
    expect_rejected(
        &env,
        probe.try_ping(&id).is_err(),
        ContractError::AuthPublicKeyNeedActivate,
        "ed25519 still needs the temporary public key",
    );
}

#[test]
fn signature_hash_variant_cannot_select_another_signer() {
    let (env, admin, id) = open(20);
    let PublicKeyHash::Ed25519(raw) = pubkey_hash(&env, &admin.pk) else {
        panic!("ed25519 hash");
    };
    let payload = payload_bytes(&env, 2);
    let (_target, ctx) = external_ctx(&env, "ping", &[]);
    let signature = || ed_signature(&env, &admin, &payload.to_array());
    expect_auth_err(
        auth_sigs(
            &env,
            &id,
            &payload,
            vec![
                &env,
                CustomAccSignature {
                    public_key: PublicKeyHash::MlDsa65(raw.clone()),
                    signature: signature(),
                },
            ],
            &ctx,
        ),
        ContractError::AuthUnknownSigner,
        "ml-dsa tag does not read the ed25519 weight",
    );
    expect_auth_err(
        auth_sigs(
            &env,
            &id,
            &payload,
            vec![
                &env,
                CustomAccSignature {
                    public_key: PublicKeyHash::Delegate(raw),
                    signature: signature(),
                },
            ],
            &ctx,
        ),
        ContractError::AuthUnknownSigner,
        "delegate tag does not read the ed25519 weight",
    );
}

#[test]
fn successful_auth_extends_the_temporary_pubkey() {
    let (env, admin, id) = open(20);
    let max_ttl = env.storage().max_ttl();
    let before = min_temporary_ttl(&env, &id);
    assert!(before + 1 >= max_ttl, "ttl {before} max {max_ttl}");

    let age = 200_000;
    env.ledger().set_sequence_number(env.ledger().sequence() + age);
    let aged = min_temporary_ttl(&env, &id);
    assert!(aged < before, "ttl did not age: {aged} -> {before}");
    assert!(aged + 1 < env.storage().max_ttl());

    let probe_id = env.register(Probe, ());
    let probe = ProbeClient::new(&env, &probe_id);
    let root = ping_root(&env, &probe_id, &id);
    install_auth_exp(
        &env,
        &id,
        &root,
        &[&admin],
        &[],
        &[],
        1,
        fresh_expiration(&env),
    );
    expect_probe_ok(probe.try_ping(&id));
    let after = min_temporary_ttl(&env, &id);
    assert!(
        after + 1 >= env.storage().max_ttl(),
        "auth should extend the temporary pubkey, ttl {after}"
    );
}

#[test]
fn activate_does_not_duplicate_or_reweight_a_live_key() {
    let (env, _admin, id) = open(40);
    let account = client(&env, &id);
    let extra = ed_signer(&env, 2);
    let zero = ed_signer(&env, 3);
    store_key(&env, &id, &extra.pk, 15);
    store_key(&env, &id, &zero.pk, 0);

    account.activate_pubkey_hash(&pubkey_hash(&env, &extra.pk));
    assert!(env.auths().is_empty());
    assert_no_events(&env);
    assert_eq!(key_list(&env, &id).len(), 3);
    assert_eq!(key_weight(&env, &id, &extra.pk), Some(15));
    assert_stored(stored_pubkey(&env, &id, &extra.pk), Some(extra.pk.clone()));

    account.activate_pubkey_hash(&pubkey_hash(&env, &zero.pk));
    assert_no_events(&env);
    assert_eq!(key_weight(&env, &id, &zero.pk), Some(0));
    assert_eq!(key_list(&env, &id).len(), 3);
    assert_stored(stored_pubkey(&env, &id, &zero.pk), Some(zero.pk.clone()));

    let probe_id = env.register(Probe, ());
    let probe = ProbeClient::new(&env, &probe_id);
    let root = ping_root(&env, &probe_id, &id);
    install_auth(&env, &id, &root, &[&zero], &[], &[], 1);
    expect_rejected(
        &env,
        probe.try_ping(&id).is_err(),
        ContractError::AuthThresholdNotReach,
        "activating a zero-weight key does not give it weight",
    );
    install_auth(&env, &id, &root, &[&extra], &[], &[], 2);
    expect_rejected(
        &env,
        probe.try_ping(&id).is_err(),
        ContractError::AuthThresholdNotReach,
        "activate leaves the stored weight at 15",
    );
}

fn touch_temporary_pubkeys(env: &Env, id: &Address) {
    env.as_contract(id, || {
        let keys = env.storage().temporary().all().keys();
        for i in 0..keys.len() {
            let _: Option<Val> = env.storage().temporary().get(&keys.get_unchecked(i));
        }
    });
}

fn age_past_extend_threshold(env: &Env, id: &Address) {
    let ttl = min_temporary_ttl(env, id);
    let advance = 200_000u32;
    assert!(
        ttl > advance + 20,
        "temporary ttl {ttl} is too short to age by {advance}"
    );
    env.ledger()
        .set_sequence_number(env.ledger().sequence() + advance);
}

fn expire_unextended_temporary_pubkeys(env: &Env, id: &Address) {
    let ttl = min_temporary_ttl(env, id);
    env.ledger()
        .set_sequence_number(env.ledger().sequence() + ttl + 1);
    touch_temporary_pubkeys(env, id);
}

fn mldsa_hash_from_list(list: &Vec<PublicKeyHash>) -> PublicKeyHash {
    let mut found: Option<PublicKeyHash> = None;
    for i in 0..list.len() {
        let each = list.get_unchecked(i);
        if matches!(&each, PublicKeyHash::MlDsa65(_)) {
            assert!(found.is_none(), "expected one ml-dsa signer");
            found = Some(each);
        }
    }
    match found {
        Some(hash) => hash,
        None => panic!("ml-dsa hash is not in persistent storage"),
    }
}

fn remove_hash_root(
    env: &Env,
    id: &Address,
    hash: &PublicKeyHash,
) -> xdr::SorobanAuthorizedInvocation {
    invocation(
        id,
        "remove_pubkey_hash",
        sc_args(env, &[hash.into_val(env)]),
    )
}

#[test]
fn remove_pubkey_hash_deletes_an_expired_signer_without_its_bytes() {
    let (env, admin, id) = open(40);
    let account = client(&env, &id);
    let extra = ed_signer(&env, 2);
    let ml = ml_signer(&env, 6);
    store_key(&env, &id, &extra.pk, 25);
    store_key(&env, &id, &ml.pk, 30);
    let ml_hash = mldsa_hash_from_list(&key_list(&env, &id));
    assert!(ml_hash == pubkey_hash(&env, &ml.pk));
    let extra_hash = pubkey_hash(&env, &extra.pk);
    let admin_hash = pubkey_hash(&env, &admin.pk);

    // Refresh the signers the admin can still use. The ML-DSA entry keeps the
    // older temporary ttl and is the abandoned key.
    age_past_extend_threshold(&env, &id);
    account.activate_pubkey_hash(&admin_hash);
    account.activate_pubkey_hash(&extra_hash);
    assert!(env.auths().is_empty(), "activate stays permissionless");
    assert_no_events(&env);
    expire_unextended_temporary_pubkeys(&env, &id);

    assert_stored(stored_pubkey(&env, &id, &admin.pk), Some(admin.pk.clone()));
    assert_stored(stored_pubkey(&env, &id, &extra.pk), Some(extra.pk.clone()));
    assert_stored(stored_pubkey(&env, &id, &ml.pk), None);
    assert_eq!(key_weight(&env, &id, &ml.pk), Some(30));
    assert_eq!(key_list(&env, &id).len(), 3);

    let expiration = fresh_expiration(&env);
    let mut nonce = 1i64;
    let authorize = |nonce: &mut i64, signer: &EdSigner, root: &xdr::SorobanAuthorizedInvocation| {
        install_auth_exp(&env, &id, root, &[signer], &[], &[], *nonce, expiration);
        *nonce += 1;
    };

    // Admin weight 40 still meets the admin threshold. Removing that signer
    // would leave a top weight of 30, so the deletion rolls back.
    let remove_admin = remove_hash_root(&env, &id, &admin_hash);
    authorize(&mut nonce, &admin, &remove_admin);
    expect_returned(
        account.try_remove_pubkey_hash(&admin_hash),
        ContractError::EnsureThredholdNotEnough,
    );
    assert_no_events(&env);
    assert_eq!(key_weight(&env, &id, &admin.pk), Some(40));
    assert_eq!(key_weight(&env, &id, &ml.pk), Some(30));
    assert!(list_contains(&env, &key_list(&env, &id), &ml.pk));

    let remove_ml = remove_hash_root(&env, &id, &ml_hash);
    authorize(&mut nonce, &extra, &remove_ml);
    expect_rejected(
        &env,
        account.try_remove_pubkey_hash(&ml_hash).is_err(),
        ContractError::AuthThresholdNotReach,
        "weight 25 cannot remove a signer",
    );
    assert_eq!(key_weight(&env, &id, &ml.pk), Some(30));

    let PublicKeyHash::Ed25519(raw) = extra_hash.clone() else {
        panic!("extra hash is ed25519");
    };
    let disguised = PublicKeyHash::Delegate(raw);
    let remove_disguised = remove_hash_root(&env, &id, &disguised);
    authorize(&mut nonce, &admin, &remove_disguised);
    expect_returned(
        account.try_remove_pubkey_hash(&disguised),
        ContractError::PubkeyNotExist,
    );
    assert_no_events(&env);
    assert_eq!(key_weight(&env, &id, &extra.pk), Some(25));

    let unknown = pubkey_hash(&env, &ed_signer(&env, 9).pk);
    let remove_unknown = remove_hash_root(&env, &id, &unknown);
    authorize(&mut nonce, &admin, &remove_unknown);
    expect_returned(
        account.try_remove_pubkey_hash(&unknown),
        ContractError::PubkeyNotExist,
    );
    assert_eq!(key_list(&env, &id).len(), 3);

    authorize(&mut nonce, &admin, &remove_ml);
    account.remove_pubkey_hash(&ml_hash);
    assert_only_event(
        &env,
        &id,
        &EventRemovePubkeyByHash {
            hash: ml_hash.clone(),
        },
    );
    assert_self_auth(
        &env,
        &id,
        "remove_pubkey_hash",
        Some(&(ml_hash.clone(),).into_val(&env)),
    );
    assert_eq!(key_weight(&env, &id, &ml.pk), None);
    assert_stored(stored_pubkey(&env, &id, &ml.pk), None);
    assert!(!list_contains(&env, &key_list(&env, &id), &ml.pk));
    assert_eq!(key_weight(&env, &id, &admin.pk), Some(40));
    assert_eq!(key_weight(&env, &id, &extra.pk), Some(25));
    assert_eq!(key_list(&env, &id).len(), 2);

    expect_returned(
        account.try_activate_pubkey_hash(&ml_hash),
        ContractError::PubkeyNotExist,
    );
    assert!(env.auths().is_empty());
    assert_no_events(&env);
    authorize(&mut nonce, &admin, &remove_ml);
    expect_returned(
        account.try_remove_pubkey_hash(&ml_hash),
        ContractError::PubkeyNotExist,
    );

    let probe_id = env.register(Probe, ());
    let probe = ProbeClient::new(&env, &probe_id);
    let ping = ping_root(&env, &probe_id, &id);
    install_auth_exp(
        &env,
        &id,
        &ping,
        &[],
        &[&ml],
        &[],
        nonce,
        expiration,
    );
    nonce += 1;
    expect_rejected(
        &env,
        probe.try_ping(&id).is_err(),
        ContractError::AuthUnknownSigner,
        "a removed hash is not a signer that needs activating",
    );
    install_auth_exp(&env, &id, &ping, &[&admin], &[], &[], nonce, expiration);
    nonce += 1;
    expect_probe_ok(probe.try_ping(&id));

    // A signer whose temporary key is still present is deleted the same way.
    assert_stored(stored_pubkey(&env, &id, &extra.pk), Some(extra.pk.clone()));
    let remove_extra = remove_hash_root(&env, &id, &extra_hash);
    authorize(&mut nonce, &admin, &remove_extra);
    account.remove_pubkey_hash(&extra_hash);
    assert_only_event(
        &env,
        &id,
        &EventRemovePubkeyByHash {
            hash: extra_hash.clone(),
        },
    );
    assert_eq!(key_weight(&env, &id, &extra.pk), None);
    assert_stored(stored_pubkey(&env, &id, &extra.pk), None);
    install_auth_exp(&env, &id, &ping, &[&extra], &[], &[], nonce, expiration);
    nonce += 1;
    expect_rejected(
        &env,
        probe.try_ping(&id).is_err(),
        ContractError::AuthUnknownSigner,
        "deleted live signer",
    );

    let remove_admin = remove_hash_root(&env, &id, &admin_hash);
    authorize(&mut nonce, &admin, &remove_admin);
    expect_returned(
        account.try_remove_pubkey_hash(&admin_hash),
        ContractError::EnsureThredholdNotEnough,
    );
    assert_no_events(&env);
    assert_eq!(key_weight(&env, &id, &admin.pk), Some(40));
    assert_eq!(key_list(&env, &id).len(), 1);
}

#[test]
fn expired_signer_blocks_admin_calls_until_it_is_activated() {
    let (env, admin, id) = open(40);
    let account = client(&env, &id);
    let ml = ml_signer(&env, 8);
    store_key(&env, &id, &ml.pk, 30);
    let ml_hash = mldsa_hash_from_list(&key_list(&env, &id));

    let raise = invocation(
        &id,
        "set_admin_threshold",
        std::vec![xdr::ScVal::U32(2), xdr::ScVal::U32(70)],
    );
    install_auth(&env, &id, &raise, &[&admin], &[&ml], &[], 1);
    assert_eq!(account.try_set_admin_threshold(&2, &70), Ok(Ok(())));

    age_past_extend_threshold(&env, &id);
    account.activate_pubkey_hash(&pubkey_hash(&env, &admin.pk));
    expire_unextended_temporary_pubkeys(&env, &id);
    assert_stored(stored_pubkey(&env, &id, &ml.pk), None);
    assert_eq!(key_weight(&env, &id, &ml.pk), Some(30));

    let expiration = fresh_expiration(&env);
    let lower = invocation(
        &id,
        "set_admin_threshold",
        std::vec![xdr::ScVal::U32(1), xdr::ScVal::U32(40)],
    );
    install_auth_exp(&env, &id, &lower, &[&admin], &[], &[], 2, expiration);
    expect_rejected(
        &env,
        account.try_set_admin_threshold(&1, &40).is_err(),
        ContractError::AuthThresholdNotReach,
        "the live admin no longer reaches 70",
    );
    let remove_ml = remove_hash_root(&env, &id, &ml_hash);
    install_auth_exp(&env, &id, &remove_ml, &[&admin], &[], &[], 3, expiration);
    expect_rejected(
        &env,
        account.try_remove_pubkey_hash(&ml_hash).is_err(),
        ContractError::AuthThresholdNotReach,
        "deletion still needs the current admin threshold",
    );
    assert_eq!((admin_state(&env, &id).0, admin_state(&env, &id).1), (2, 70));
    assert_eq!(key_weight(&env, &id, &ml.pk), Some(30));

    account.activate_pubkey_hash(&ml_hash);
    assert_only_event(
        &env,
        &id,
        &EventActivatePubkey {
            pubkey: ml.pk.clone(),
        },
    );
    assert!(env.auths().is_empty());
    install_auth_exp(&env, &id, &lower, &[&admin], &[&ml], &[], 4, expiration);
    assert_eq!(account.try_set_admin_threshold(&1, &40), Ok(Ok(())));
    install_auth_exp(&env, &id, &remove_ml, &[&admin], &[], &[], 5, expiration);
    account.remove_pubkey_hash(&ml_hash);
    assert_eq!(key_weight(&env, &id, &ml.pk), None);
    assert!(!list_contains(&env, &key_list(&env, &id), &ml.pk));
}
