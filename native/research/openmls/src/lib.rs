//! Research-only ABI: isolated behind SEALED_RESEARCH_MLS=ON (never linked into product clients).
//! Enforces exact pure-PQ draft suite 0x0021 (MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65).
//! Exposes both the original synthetic trial and a stateless snapshot-based C ABI so the C++
//! adapter can encrypt/persist OpenMLS storage state with OpenSSL AES-256-GCM across real process
//! restarts without handles, callbacks, or unencrypted disk state.
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_libcrux_crypto::Provider;
use openmls_rust_crypto::OpenMlsRustCrypto;
use std::collections::HashMap;
use std::slice;
use std::time::Instant;
use tls_codec::{Deserialize, Serialize};

const SUITE: Ciphersuite = Ciphersuite::MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65;
const STATE_MAGIC: &[u8; 5] = b"SLMS1";

type Trial<T> = Result<T, &'static str>;

trait Stage<T> {
    fn stage(self, name: &'static str) -> Trial<T>;
}

impl<T, E> Stage<T> for Result<T, E> {
    fn stage(self, name: &'static str) -> Trial<T> {
        self.map_err(|_| name)
    }
}

fn require(ok: bool, why: &'static str) -> Trial<()> {
    if ok {
        Ok(())
    } else {
        Err(why)
    }
}

fn identity(p: &impl OpenMlsProvider, label: u16) -> Trial<(CredentialWithKey, SignatureKeyPair)> {
    let k = SignatureKeyPair::generate(p.crypto(), SUITE.signature_algorithm())
        .stage("device keygen")?;
    Ok((
        CredentialWithKey {
            credential: BasicCredential::new(label.to_be_bytes().to_vec()).into(),
            signature_key: k.to_public_vec().into(),
        },
        k,
    ))
}

fn inbound(bytes: &[u8]) -> Trial<ProtocolMessage> {
    MlsMessageIn::tls_deserialize_exact(bytes)
        .stage("decode message")?
        .try_into_protocol_message()
        .stage("protocol message")
}

// ============================================================================
// Original synthetic trial (preserved for research-mls-exact-suite & fork)
// ============================================================================

fn trial(n: u16, fork: bool) -> Trial<()> {
    require(
        matches!(n, 2 | 32 | 100 | 500 | 1000),
        "unsupported research size",
    )?;
    let start = Instant::now();
    let alice = Provider::new().stage("libcrux provider")?;
    let bob = OpenMlsRustCrypto::default();
    require(u16::from(SUITE) == 0x0021, "wrong draft suite")?;
    let caps = Capabilities::new(
        None,
        Some(&[SUITE]),
        None,
        None,
        Some(&[CredentialType::Basic]),
    );
    let config = MlsGroupCreateConfig::builder()
        .ciphersuite(SUITE)
        .capabilities(caps.clone())
        .use_ratchet_tree_extension(true)
        .build();
    let (a_cred, a_key) = identity(&alice, 0)?;
    let signer = a_key.signer(alice.crypto());
    let mut group = MlsGroup::new(&alice, &signer, &config, a_cred).stage("create group")?;
    let mut packages = Vec::with_capacity(n as usize - 1);
    let mut key_package_bytes = 0;
    let mut bob_key = None;
    for i in 1..n {
        let fresh;
        let invitee = if i == 1 {
            &bob
        } else {
            fresh = OpenMlsRustCrypto::default();
            &fresh
        };
        let (cred, key) = identity(invitee, i)?;
        let kp = KeyPackage::builder()
            .leaf_node_capabilities(caps.clone())
            .build(SUITE, invitee, &key.signer(invitee.crypto()), cred)
            .stage("create key package")?;
        let bytes = kp
            .key_package()
            .tls_serialize_detached()
            .stage("serialize key package")?;
        key_package_bytes += bytes.len();
        let checked = KeyPackageIn::tls_deserialize_exact(&bytes)
            .stage("parse key package")?
            .validate(alice.crypto(), ProtocolVersion::Mls10)
            .stage("validate key package")?;
        require(checked.ciphersuite() == SUITE, "key package downgrade")?;
        packages.push(checked);
        if i == 1 {
            bob_key = Some(key);
        }
    }
    let ready = Instant::now();
    let (commit, welcome, _) = group
        .add_members(&alice, &signer, &packages)
        .stage("add devices")?;
    group.merge_pending_commit(&alice).stage("merge add")?;
    let commit_bytes = commit
        .tls_serialize_detached()
        .stage("commit encode")?
        .len();
    let welcome_bytes = welcome.tls_serialize_detached().stage("welcome encode")?;
    let MlsMessageBodyIn::Welcome(w) = MlsMessageIn::tls_deserialize_exact(&welcome_bytes)
        .stage("welcome decode")?
        .extract()
    else {
        return Err("wrong wire kind");
    };
    let mut joined = StagedWelcome::new_from_welcome(&bob, config.join_config(), w, None)
        .stage("validate Welcome")?
        .into_group(&bob)
        .stage("persist joined group")?;
    require(
        group.ciphersuite() == SUITE
            && joined.ciphersuite() == SUITE
            && joined.members().count() == usize::from(n)
            && joined.epoch_authenticator().as_slice() == group.epoch_authenticator().as_slice(),
        "epoch membership disagreement",
    )?;
    let group_id = joined.group_id().clone();
    drop(joined);
    joined = MlsGroup::load(bob.storage(), &group_id)
        .stage("reload group")?
        .ok_or("missing group state")?;
    let text = b"synthetic group payload";
    let wire = group
        .create_message(&alice, &signer, text)
        .stage("protect")?
        .tls_serialize_detached()
        .stage("serialize app")?;
    let mut damaged = wire.clone();
    *damaged.last_mut().ok_or("empty wire")? ^= 1;
    require(
        joined.process_message(&bob, inbound(&damaged)?).is_err(),
        "altered app accepted",
    )?;
    let received = joined
        .process_message(&bob, inbound(&wire)?)
        .stage("unprotect after tamper")?;
    let ProcessedMessageContent::ApplicationMessage(m) = received.into_content() else {
        return Err("wrong content");
    };
    require(
        m.into_bytes() == text && joined.process_message(&bob, inbound(&wire)?).is_err(),
        "payload or replay",
    )?;
    if fork {
        let b_key = bob_key.ok_or("missing fixture signer")?;
        let b_signer = b_key.signer(bob.crypto());
        group
            .self_update(&alice, &signer, LeafNodeParameters::default())
            .stage("Alice competing commit")?;
        joined
            .self_update(&bob, &b_signer, LeafNodeParameters::default())
            .stage("Bob competing commit")?;
        group
            .merge_pending_commit(&alice)
            .stage("Alice local fork")?;
        joined.merge_pending_commit(&bob).stage("Bob local fork")?;
        require(
            group.epoch() == joined.epoch()
                && group.epoch_authenticator().as_slice()
                    != joined.epoch_authenticator().as_slice(),
            "fork distinction",
        )?;
        let divergent = joined
            .create_message(&bob, &b_signer, text)
            .stage("fork app")?
            .tls_serialize_detached()
            .stage("encode fork app")?;
        return require(
            group.process_message(&alice, inbound(&divergent)?).is_err(),
            "cross-fork acceptance",
        );
    }
    let before_remove = Instant::now();
    let (removed, _, _) = group
        .remove_members(&alice, &signer, &[joined.own_leaf_index()])
        .stage("remove device")?;
    group.merge_pending_commit(&alice).stage("merge removal")?;
    let rm = removed.tls_serialize_detached().stage("encode removal")?;
    let ev = joined
        .process_message(&bob, inbound(&rm)?)
        .stage("receive removal")?;
    let ProcessedMessageContent::StagedCommitMessage(c) = ev.into_content() else {
        return Err("expected removal");
    };
    joined
        .merge_staged_commit(&bob, *c)
        .stage("apply removal")?;
    let next = group
        .create_message(&alice, &signer, text)
        .stage("new epoch app")?
        .tls_serialize_detached()
        .stage("encode new epoch")?;
    require(
        !joined.is_active() && joined.process_message(&bob, inbound(&next)?).is_err(),
        "removed device read new epoch",
    )?;
    println!(
        "{n},{key_package_bytes},{commit_bytes},{},{},{},{},{},{}",
        welcome_bytes.len(),
        wire.len(),
        rm.len(),
        (ready - start).as_micros(),
        (before_remove - ready).as_micros(),
        before_remove.elapsed().as_micros()
    );
    Ok(())
}

#[no_mangle]
pub extern "C" fn sealed_mls_synthetic_trial(n: u16, fork: u8) -> i32 {
    if fork > 1 || (fork == 1 && n != 2) {
        return 1;
    }
    match std::panic::catch_unwind(|| trial(n, fork == 1)) {
        Ok(Ok(())) => 0,
        Ok(Err(stage)) => {
            eprintln!("trial rejected: {stage}");
            1
        }
        Err(_) => 2,
    }
}

// ============================================================================
// Stateless Snapshot C ABI for Durable Experimental Adapter (V2-06)
// ============================================================================

#[repr(C)]
pub struct SealedMlsBuf {
    pub ptr: *mut u8,
    pub len: usize,
}

impl SealedMlsBuf {
    fn from_vec(v: Vec<u8>) -> Self {
        let mut boxed = v.into_boxed_slice();
        let len = boxed.len();
        let ptr = boxed.as_mut_ptr();
        std::mem::forget(boxed);
        Self { ptr, len }
    }
}

#[no_mangle]
pub unsafe extern "C" fn sealed_mls_free_buf(buf: SealedMlsBuf) {
    if !buf.ptr.is_null() && buf.len > 0 {
        let s = slice::from_raw_parts_mut(buf.ptr, buf.len);
        for b in s.iter_mut() {
            std::ptr::write_volatile(b, 0);
        }
        let _ = Box::from_raw(std::ptr::slice_from_raw_parts_mut(buf.ptr, buf.len));
    }
}

unsafe fn in_slice<'a>(ptr: *const u8, len: usize) -> Trial<&'a [u8]> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err("null input buffer");
    }
    Ok(slice::from_raw_parts(ptr, len))
}

unsafe fn write_buf(dst: *mut SealedMlsBuf, data: Vec<u8>) -> Trial<()> {
    if dst.is_null() {
        return Err("null output buffer");
    }
    *dst = SealedMlsBuf::from_vec(data);
    Ok(())
}

fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn push_blob(out: &mut Vec<u8>, b: &[u8]) -> Trial<()> {
    let n = u32::try_from(b.len()).map_err(|_| "blob too large")?;
    push_u32(out, n);
    out.extend_from_slice(b);
    Ok(())
}

fn read_u32(inp: &[u8], off: &mut usize) -> Trial<u32> {
    if *off + 4 > inp.len() {
        return Err("truncated u32");
    }
    let v = u32::from_be_bytes([inp[*off], inp[*off + 1], inp[*off + 2], inp[*off + 3]]);
    *off += 4;
    Ok(v)
}

fn read_blob(inp: &[u8], off: &mut usize) -> Trial<Vec<u8>> {
    let n = read_u32(inp, off)? as usize;
    if *off + n > inp.len() {
        return Err("truncated blob");
    }
    let out = inp[*off..*off + n].to_vec();
    *off += n;
    Ok(out)
}

struct DeviceSnapshot {
    key_pair: SignatureKeyPair,
    credential_bytes: Vec<u8>,
    provider: OpenMlsRustCrypto,
}

impl DeviceSnapshot {
    fn encode(&self) -> Trial<Vec<u8>> {
        self.key_pair
            .store(self.provider.storage())
            .stage("store signature key pair")?;
        let mut out = Vec::new();
        out.extend_from_slice(STATE_MAGIC);
        push_blob(&mut out, self.key_pair.public())?;
        push_blob(&mut out, &self.credential_bytes)?;
        let map = self
            .provider
            .storage()
            .values
            .read()
            .stage("storage read")?;
        push_u32(
            &mut out,
            u32::try_from(map.len()).map_err(|_| "too many kv entries")?,
        );
        for (k, v) in map.iter() {
            push_blob(&mut out, k)?;
            push_blob(&mut out, v)?;
        }
        Ok(out)
    }

    fn decode(raw: &[u8]) -> Trial<Self> {
        if raw.len() < STATE_MAGIC.len() || &raw[..5] != STATE_MAGIC {
            return Err("bad state magic");
        }
        let mut off = 5;
        let pub_b = read_blob(raw, &mut off)?;
        let cred_b = read_blob(raw, &mut off)?;
        let count = read_u32(raw, &mut off)? as usize;
        let mut map = HashMap::with_capacity(count);
        for _ in 0..count {
            let k = read_blob(raw, &mut off)?;
            let v = read_blob(raw, &mut off)?;
            map.insert(k, v);
        }
        require(off == raw.len(), "trailing bytes in state")?;
        let provider = OpenMlsRustCrypto::default();
        {
            let mut guard = provider.storage().values.write().stage("storage write")?;
            *guard = map;
        }
        let key_pair =
            SignatureKeyPair::read(provider.storage(), &pub_b, SUITE.signature_algorithm())
                .ok_or("missing stored signature key pair")?;
        Ok(Self {
            key_pair,
            credential_bytes: cred_b,
            provider,
        })
    }

    fn credential_with_key(&self) -> Trial<CredentialWithKey> {
        require(!self.credential_bytes.is_empty(), "device credential unset")?;
        Ok(CredentialWithKey {
            credential: BasicCredential::new(self.credential_bytes.clone()).into(),
            signature_key: self.key_pair.to_public_vec().into(),
        })
    }

    fn caps() -> Capabilities {
        Capabilities::new(
            None,
            Some(&[SUITE]),
            None,
            None,
            Some(&[CredentialType::Basic]),
        )
    }

    fn group_create_config() -> MlsGroupCreateConfig {
        MlsGroupCreateConfig::builder()
            .ciphersuite(SUITE)
            .capabilities(Self::caps())
            .use_ratchet_tree_extension(true)
            .max_past_epochs(2)
            .build()
    }

    fn group_join_config() -> MlsGroupJoinConfig {
        Self::group_create_config().join_config().clone()
    }
}

fn encode_members(group: &MlsGroup) -> Trial<Vec<u8>> {
    let members: Vec<Member> = group.members().collect();
    let mut out = Vec::new();
    push_u32(
        &mut out,
        u32::try_from(members.len()).map_err(|_| "too many members")?,
    );
    for m in members {
        push_u32(&mut out, m.index.u32());
        let basic = BasicCredential::try_from(m.credential).stage("non-basic member cred")?;
        push_blob(&mut out, basic.identity())?;
        push_blob(&mut out, &m.signature_key)?;
    }
    Ok(out)
}

fn sender_cred_bytes(group: &MlsGroup, sender: &Sender) -> Trial<Vec<u8>> {
    match sender {
        Sender::Member(leaf_idx) => {
            for m in group.members() {
                if m.index == *leaf_idx {
                    let basic =
                        BasicCredential::try_from(m.credential).stage("non-basic sender cred")?;
                    return Ok(basic.identity().to_vec());
                }
            }
            Err("sender leaf not found")
        }
        _ => Err("non-member sender unsupported"),
    }
}

fn load_group(dev: &DeviceSnapshot, group_id_bytes: &[u8]) -> Trial<MlsGroup> {
    let gid = GroupId::from_slice(group_id_bytes);
    let grp = MlsGroup::load(dev.provider.storage(), &gid)
        .stage("load group")?
        .ok_or("group not found")?;
    require(grp.ciphersuite() == SUITE, "unexpected ciphersuite")?;
    Ok(grp)
}

fn ffi_guard<F: FnOnce() -> Trial<()> + std::panic::UnwindSafe>(f: F) -> i32 {
    match std::panic::catch_unwind(f) {
        Ok(Ok(())) => 0,
        Ok(Err(why)) => {
            eprintln!("sealed-mls-abi error: {why}");
            1
        }
        Err(_) => 2,
    }
}

#[no_mangle]
pub unsafe extern "C" fn sealed_mls_init_identity(
    out_state: *mut SealedMlsBuf,
    out_leaf_vk: *mut SealedMlsBuf,
) -> i32 {
    ffi_guard(|| {
        require(u16::from(SUITE) == 0x0021, "wrong suite id")?;
        let provider = OpenMlsRustCrypto::default();
        let kp = SignatureKeyPair::generate(provider.crypto(), SUITE.signature_algorithm())
            .stage("generate leaf mldsa65")?;
        let vk = kp.to_public_vec();
        let snap = DeviceSnapshot {
            key_pair: kp,
            credential_bytes: Vec::new(),
            provider,
        };
        write_buf(out_state, snap.encode()?)?;
        write_buf(out_leaf_vk, vk)?;
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn sealed_mls_set_credential(
    in_state_ptr: *const u8,
    in_state_len: usize,
    cred_ptr: *const u8,
    cred_len: usize,
    out_state: *mut SealedMlsBuf,
) -> i32 {
    ffi_guard(|| {
        let mut snap = DeviceSnapshot::decode(in_slice(in_state_ptr, in_state_len)?)?;
        let cred = in_slice(cred_ptr, cred_len)?;
        require(!cred.is_empty(), "empty credential")?;
        snap.credential_bytes = cred.to_vec();
        write_buf(out_state, snap.encode()?)?;
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn sealed_mls_create_key_package(
    in_state_ptr: *const u8,
    in_state_len: usize,
    out_state: *mut SealedMlsBuf,
    out_kp: *mut SealedMlsBuf,
) -> i32 {
    ffi_guard(|| {
        let snap = DeviceSnapshot::decode(in_slice(in_state_ptr, in_state_len)?)?;
        let cwk = snap.credential_with_key()?;
        let signer = snap.key_pair.signer(snap.provider.crypto());
        let bundle = KeyPackage::builder()
            .leaf_node_capabilities(DeviceSnapshot::caps())
            .build(SUITE, &snap.provider, &signer, cwk)
            .stage("build key package")?;
        let kp_bytes = bundle
            .key_package()
            .tls_serialize_detached()
            .stage("serialize key package")?;
        write_buf(out_state, snap.encode()?)?;
        write_buf(out_kp, kp_bytes)?;
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn sealed_mls_inspect_key_package(
    kp_ptr: *const u8,
    kp_len: usize,
    out_cred: *mut SealedMlsBuf,
    out_leaf_vk: *mut SealedMlsBuf,
) -> i32 {
    ffi_guard(|| {
        let kp_raw = in_slice(kp_ptr, kp_len)?;
        let provider = OpenMlsRustCrypto::default();
        let kp = KeyPackageIn::tls_deserialize_exact(kp_raw)
            .stage("parse key package")?
            .validate(provider.crypto(), ProtocolVersion::Mls10)
            .stage("validate key package")?;
        require(kp.ciphersuite() == SUITE, "key package suite mismatch")?;
        let leaf = kp.leaf_node();
        let basic = BasicCredential::try_from(leaf.credential().clone())
            .stage("non-basic kp credential")?;
        write_buf(out_cred, basic.identity().to_vec())?;
        write_buf(out_leaf_vk, leaf.signature_key().as_slice().to_vec())?;
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn sealed_mls_create_group(
    in_state_ptr: *const u8,
    in_state_len: usize,
    gid_ptr: *const u8,
    gid_len: usize,
    out_state: *mut SealedMlsBuf,
    out_epoch: *mut u64,
    out_epoch_auth: *mut SealedMlsBuf,
) -> i32 {
    ffi_guard(|| {
        require(!out_epoch.is_null(), "null out_epoch")?;
        let snap = DeviceSnapshot::decode(in_slice(in_state_ptr, in_state_len)?)?;
        let gid_raw = in_slice(gid_ptr, gid_len)?;
        require(!gid_raw.is_empty(), "empty group id")?;
        let cwk = snap.credential_with_key()?;
        let signer = snap.key_pair.signer(snap.provider.crypto());
        let cfg = DeviceSnapshot::group_create_config();
        let grp = MlsGroup::new_with_group_id(
            &snap.provider,
            &signer,
            &cfg,
            GroupId::from_slice(gid_raw),
            cwk,
        )
        .stage("create group")?;
        *out_epoch = grp.epoch().as_u64();
        write_buf(
            out_epoch_auth,
            grp.epoch_authenticator().as_slice().to_vec(),
        )?;
        write_buf(out_state, snap.encode()?)?;
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn sealed_mls_add_members(
    in_state_ptr: *const u8,
    in_state_len: usize,
    gid_ptr: *const u8,
    gid_len: usize,
    kps_blob_ptr: *const u8,
    kps_blob_len: usize,
    out_state: *mut SealedMlsBuf,
    out_commit: *mut SealedMlsBuf,
    out_welcome: *mut SealedMlsBuf,
    out_epoch: *mut u64,
    out_epoch_auth: *mut SealedMlsBuf,
) -> i32 {
    ffi_guard(|| {
        require(!out_epoch.is_null(), "null out_epoch")?;
        let snap = DeviceSnapshot::decode(in_slice(in_state_ptr, in_state_len)?)?;
        let mut grp = load_group(&snap, in_slice(gid_ptr, gid_len)?)?;
        let kps_raw = in_slice(kps_blob_ptr, kps_blob_len)?;
        let mut off = 0;
        let count = read_u32(kps_raw, &mut off)? as usize;
        require(count > 0 && count <= 1024, "invalid kp count")?;
        let mut kps = Vec::with_capacity(count);
        for _ in 0..count {
            let b = read_blob(kps_raw, &mut off)?;
            let kp = KeyPackageIn::tls_deserialize_exact(&b)
                .stage("parse kp")?
                .validate(snap.provider.crypto(), ProtocolVersion::Mls10)
                .stage("validate kp")?;
            require(kp.ciphersuite() == SUITE, "kp suite mismatch")?;
            kps.push(kp);
        }
        require(off == kps_raw.len(), "trailing bytes in kps_blob")?;
        let signer = snap.key_pair.signer(snap.provider.crypto());
        let (commit, welcome, _) = grp
            .add_members(&snap.provider, &signer, &kps)
            .stage("add members")?;
        grp.merge_pending_commit(&snap.provider)
            .stage("merge add commit")?;
        let commit_b = commit.tls_serialize_detached().stage("encode commit")?;
        let welcome_b = welcome.tls_serialize_detached().stage("encode welcome")?;
        *out_epoch = grp.epoch().as_u64();
        write_buf(
            out_epoch_auth,
            grp.epoch_authenticator().as_slice().to_vec(),
        )?;
        write_buf(out_commit, commit_b)?;
        write_buf(out_welcome, welcome_b)?;
        write_buf(out_state, snap.encode()?)?;
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn sealed_mls_join_welcome(
    in_state_ptr: *const u8,
    in_state_len: usize,
    welcome_ptr: *const u8,
    welcome_len: usize,
    out_state: *mut SealedMlsBuf,
    out_group_id: *mut SealedMlsBuf,
    out_epoch: *mut u64,
    out_epoch_auth: *mut SealedMlsBuf,
    out_members_blob: *mut SealedMlsBuf,
) -> i32 {
    ffi_guard(|| {
        require(!out_epoch.is_null(), "null out_epoch")?;
        let snap = DeviceSnapshot::decode(in_slice(in_state_ptr, in_state_len)?)?;
        let w_raw = in_slice(welcome_ptr, welcome_len)?;
        let MlsMessageBodyIn::Welcome(w) = MlsMessageIn::tls_deserialize_exact(w_raw)
            .stage("decode welcome")?
            .extract()
        else {
            return Err("not a welcome message");
        };
        let grp = StagedWelcome::new_from_welcome(
            &snap.provider,
            &DeviceSnapshot::group_join_config(),
            w,
            None,
        )
        .stage("stage welcome")?
        .into_group(&snap.provider)
        .stage("join group")?;
        require(grp.ciphersuite() == SUITE, "joined wrong suite")?;
        *out_epoch = grp.epoch().as_u64();
        write_buf(out_group_id, grp.group_id().as_slice().to_vec())?;
        write_buf(
            out_epoch_auth,
            grp.epoch_authenticator().as_slice().to_vec(),
        )?;
        write_buf(out_members_blob, encode_members(&grp)?)?;
        write_buf(out_state, snap.encode()?)?;
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn sealed_mls_process_commit(
    in_state_ptr: *const u8,
    in_state_len: usize,
    gid_ptr: *const u8,
    gid_len: usize,
    commit_ptr: *const u8,
    commit_len: usize,
    out_state: *mut SealedMlsBuf,
    out_epoch: *mut u64,
    out_epoch_auth: *mut SealedMlsBuf,
    out_active: *mut u8,
    out_changed_membership: *mut u8,
    out_sender_cred: *mut SealedMlsBuf,
    out_members_blob: *mut SealedMlsBuf,
) -> i32 {
    ffi_guard(|| {
        require(
            !out_epoch.is_null() && !out_active.is_null() && !out_changed_membership.is_null(),
            "null scalar out",
        )?;
        let snap = DeviceSnapshot::decode(in_slice(in_state_ptr, in_state_len)?)?;
        let mut grp = load_group(&snap, in_slice(gid_ptr, gid_len)?)?;
        let msg = inbound(in_slice(commit_ptr, commit_len)?)?;
        let processed = grp
            .process_message(&snap.provider, msg)
            .stage("process commit")?;
        let sender_cred = sender_cred_bytes(&grp, processed.sender())?;
        let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
            return Err("message is not a commit");
        };
        let has_membership =
            staged.add_proposals().next().is_some() || staged.remove_proposals().next().is_some();
        grp.merge_staged_commit(&snap.provider, *staged)
            .stage("merge staged commit")?;
        *out_epoch = grp.epoch().as_u64();
        *out_active = if grp.is_active() { 1 } else { 0 };
        *out_changed_membership = if has_membership { 1 } else { 0 };
        write_buf(
            out_epoch_auth,
            grp.epoch_authenticator().as_slice().to_vec(),
        )?;
        write_buf(out_sender_cred, sender_cred)?;
        write_buf(out_members_blob, encode_members(&grp)?)?;
        write_buf(out_state, snap.encode()?)?;
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn sealed_mls_self_update(
    in_state_ptr: *const u8,
    in_state_len: usize,
    gid_ptr: *const u8,
    gid_len: usize,
    out_state: *mut SealedMlsBuf,
    out_commit: *mut SealedMlsBuf,
    out_epoch: *mut u64,
    out_epoch_auth: *mut SealedMlsBuf,
) -> i32 {
    ffi_guard(|| {
        require(!out_epoch.is_null(), "null out_epoch")?;
        let snap = DeviceSnapshot::decode(in_slice(in_state_ptr, in_state_len)?)?;
        let mut grp = load_group(&snap, in_slice(gid_ptr, gid_len)?)?;
        let signer = snap.key_pair.signer(snap.provider.crypto());
        let bundle = grp
            .self_update(&snap.provider, &signer, LeafNodeParameters::default())
            .stage("self update")?;
        grp.merge_pending_commit(&snap.provider)
            .stage("merge self update")?;
        let commit_b = bundle
            .into_commit()
            .tls_serialize_detached()
            .stage("encode update commit")?;
        *out_epoch = grp.epoch().as_u64();
        write_buf(
            out_epoch_auth,
            grp.epoch_authenticator().as_slice().to_vec(),
        )?;
        write_buf(out_commit, commit_b)?;
        write_buf(out_state, snap.encode()?)?;
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn sealed_mls_remove_member(
    in_state_ptr: *const u8,
    in_state_len: usize,
    gid_ptr: *const u8,
    gid_len: usize,
    leaf_index: u32,
    out_state: *mut SealedMlsBuf,
    out_commit: *mut SealedMlsBuf,
    out_epoch: *mut u64,
    out_epoch_auth: *mut SealedMlsBuf,
) -> i32 {
    ffi_guard(|| {
        require(!out_epoch.is_null(), "null out_epoch")?;
        let snap = DeviceSnapshot::decode(in_slice(in_state_ptr, in_state_len)?)?;
        let mut grp = load_group(&snap, in_slice(gid_ptr, gid_len)?)?;
        let signer = snap.key_pair.signer(snap.provider.crypto());
        let (commit, _, _) = grp
            .remove_members(&snap.provider, &signer, &[LeafNodeIndex::new(leaf_index)])
            .stage("remove member")?;
        grp.merge_pending_commit(&snap.provider)
            .stage("merge removal")?;
        let commit_b = commit
            .tls_serialize_detached()
            .stage("encode removal commit")?;
        *out_epoch = grp.epoch().as_u64();
        write_buf(
            out_epoch_auth,
            grp.epoch_authenticator().as_slice().to_vec(),
        )?;
        write_buf(out_commit, commit_b)?;
        write_buf(out_state, snap.encode()?)?;
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn sealed_mls_protect_app(
    in_state_ptr: *const u8,
    in_state_len: usize,
    gid_ptr: *const u8,
    gid_len: usize,
    pt_ptr: *const u8,
    pt_len: usize,
    out_state: *mut SealedMlsBuf,
    out_wire: *mut SealedMlsBuf,
) -> i32 {
    ffi_guard(|| {
        let snap = DeviceSnapshot::decode(in_slice(in_state_ptr, in_state_len)?)?;
        let mut grp = load_group(&snap, in_slice(gid_ptr, gid_len)?)?;
        require(grp.is_active(), "inactive group")?;
        let signer = snap.key_pair.signer(snap.provider.crypto());
        let wire = grp
            .create_message(&snap.provider, &signer, in_slice(pt_ptr, pt_len)?)
            .stage("create app message")?
            .tls_serialize_detached()
            .stage("encode app message")?;
        write_buf(out_wire, wire)?;
        write_buf(out_state, snap.encode()?)?;
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn sealed_mls_unprotect_app(
    in_state_ptr: *const u8,
    in_state_len: usize,
    gid_ptr: *const u8,
    gid_len: usize,
    wire_ptr: *const u8,
    wire_len: usize,
    out_state: *mut SealedMlsBuf,
    out_pt: *mut SealedMlsBuf,
    out_sender_cred: *mut SealedMlsBuf,
) -> i32 {
    ffi_guard(|| {
        let snap = DeviceSnapshot::decode(in_slice(in_state_ptr, in_state_len)?)?;
        let mut grp = load_group(&snap, in_slice(gid_ptr, gid_len)?)?;
        require(grp.is_active(), "inactive group")?;
        let msg = inbound(in_slice(wire_ptr, wire_len)?)?;
        let processed = grp
            .process_message(&snap.provider, msg)
            .stage("unprotect app message")?;
        let sender_cred = sender_cred_bytes(&grp, processed.sender())?;
        let ProcessedMessageContent::ApplicationMessage(app) = processed.into_content() else {
            return Err("not an application message");
        };
        write_buf(out_pt, app.into_bytes())?;
        write_buf(out_sender_cred, sender_cred)?;
        write_buf(out_state, snap.encode()?)?;
        Ok(())
    })
}

/// Only used on a staged replacement after C++ verifies the authorized
/// replacement head. The published snapshot never contains both branches.
#[no_mangle]
pub unsafe extern "C" fn sealed_mls_retire_fork(
    in_state_ptr: *const u8,
    in_state_len: usize,
    gid_ptr: *const u8,
    gid_len: usize,
    out_state: *mut SealedMlsBuf,
) -> i32 {
    ffi_guard(|| {
        let snap = DeviceSnapshot::decode(in_slice(in_state_ptr, in_state_len)?)?;
        let mut grp = load_group(&snap, in_slice(gid_ptr, gid_len)?)?;
        grp.delete(snap.provider.storage()).stage("retire fork")?;
        write_buf(out_state, snap.encode()?)?;
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn sealed_mls_purge_inactive_group(
    in_state_ptr: *const u8,
    in_state_len: usize,
    gid_ptr: *const u8,
    gid_len: usize,
    out_state: *mut SealedMlsBuf,
) -> i32 {
    ffi_guard(|| {
        let snap = DeviceSnapshot::decode(in_slice(in_state_ptr, in_state_len)?)?;
        let mut grp = load_group(&snap, in_slice(gid_ptr, gid_len)?)?;
        require(!grp.is_active(), "cannot purge an active group")?;
        grp.delete(snap.provider.storage())
            .stage("delete inactive group")?;
        write_buf(out_state, snap.encode()?)?;
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn sealed_mls_group_info(
    in_state_ptr: *const u8,
    in_state_len: usize,
    gid_ptr: *const u8,
    gid_len: usize,
    out_epoch: *mut u64,
    out_epoch_auth: *mut SealedMlsBuf,
    out_active: *mut u8,
    out_members_blob: *mut SealedMlsBuf,
) -> i32 {
    ffi_guard(|| {
        require(!out_epoch.is_null() && !out_active.is_null(), "null out")?;
        let snap = DeviceSnapshot::decode(in_slice(in_state_ptr, in_state_len)?)?;
        let grp = load_group(&snap, in_slice(gid_ptr, gid_len)?)?;
        *out_epoch = grp.epoch().as_u64();
        *out_active = if grp.is_active() { 1 } else { 0 };
        write_buf(
            out_epoch_auth,
            grp.epoch_authenticator().as_slice().to_vec(),
        )?;
        write_buf(out_members_blob, encode_members(&grp)?)?;
        Ok(())
    })
}
