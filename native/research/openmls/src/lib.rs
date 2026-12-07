//! Research-only ABI: a bounded synthetic workload, no handles, network input,
//! key buffers or group state cross the language boundary.
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_libcrux_crypto::Provider;
use openmls_rust_crypto::OpenMlsRustCrypto;
use std::time::Instant;
use tls_codec::{Deserialize, Serialize};

const SUITE: Ciphersuite = Ciphersuite::MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65;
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
        // Distinct device credentials. Only device 1 is subsequently run as a
        // receiving client. Do not equate this with n networked clients.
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
