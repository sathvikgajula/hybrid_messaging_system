// Isolated draft 0x0021 interoperability test. Credentials and payloads are
// synthetic. The optional adapter supervisor also manages test-only setup.
use mls_rs::{
    client_builder::{MlsConfig, PaddingMode},
    group::{CommitEffect, ReceivedMessage},
    identity::{
        basic::{BasicCredential as RsCredential, BasicIdentityProvider},
        SigningIdentity,
    },
    mls_rules::{DefaultMlsRules, EncryptionOptions},
    Client, Group, MlsMessage,
};
use mls_rs_core::crypto::{CipherSuite, CipherSuiteProvider, CryptoProvider};
use mls_rs_crypto_awslc::AwsLcCryptoProvider;
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use tls_codec::{Deserialize, Serialize};

#[cfg(unix)]
mod adapter;
mod isolated;
mod scale;
mod wire;

const OPEN: Ciphersuite = Ciphersuite::MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65;
const RS: CipherSuite = CipherSuite::MLKEM768_AES256_MLDSA65;

fn reference(name: &[u8]) -> Client<impl MlsConfig> {
    reference_with(&mut |_| name.to_vec())
}

fn reference_with(binding: &mut dyn FnMut(&[u8]) -> Vec<u8>) -> Client<impl MlsConfig> {
    use mls_rs::storage_provider::in_memory::InMemoryGroupStateStorage;
    let provider = AwsLcCryptoProvider::new();
    let suite = provider
        .cipher_suite_provider(RS)
        .expect("AWS-LC draft suite");
    let (sk, pk) = suite.signature_key_generate().expect("reference identity");
    let cred = RsCredential::new(binding(pk.as_ref())).into_credential();
    let policy = DefaultMlsRules::default()
        .with_encryption_options(EncryptionOptions::new(true, PaddingMode::None));
    Client::builder()
        .identity_provider(BasicIdentityProvider)
        .crypto_provider(provider)
        .group_state_storage(
            InMemoryGroupStateStorage::new()
                .with_max_epoch_retention(2)
                .unwrap(),
        )
        .mls_rules(policy)
        .signing_identity(SigningIdentity::new(cred, pk), sk, RS)
        .build()
}

fn read_open(msg: &MlsMessage) -> MlsMessageIn {
    let bytes = msg.to_bytes().unwrap();
    MlsMessageIn::tls_deserialize_exact(bytes).expect("OpenMLS decode")
}

fn read_rs(msg: MlsMessageOut) -> MlsMessage {
    decode_rs(&msg.tls_serialize_detached().unwrap())
}

fn decode_rs(bytes: &[u8]) -> MlsMessage {
    let m = MlsMessage::from_bytes(bytes).expect("reference decode");
    assert!(m.to_bytes().unwrap() == bytes, "noncanonical encoding");
    m
}

fn check<C: MlsConfig>(p: &OpenMlsRustCrypto, o: &MlsGroup, r: &Group<C>, epoch: u64) {
    assert!(o.is_active() && o.ciphersuite() == OPEN && r.cipher_suite() == RS);
    assert_eq!(o.epoch().as_u64(), epoch);
    assert_eq!(r.current_epoch(), epoch);
    assert_eq!(o.group_id().as_slice(), r.group_id());
    assert_eq!(o.members().count(), 2);
    assert_eq!(r.roster().members_iter().count(), 2);
    assert!(
        o.epoch_authenticator().as_slice() == r.epoch_authenticator().unwrap().as_bytes(),
        "epoch disagreement"
    );
    let os = o
        .export_secret(p.crypto(), "sealed-interop", b"fixture", 32)
        .unwrap();
    let rs = r.export_secret(b"sealed-interop", b"fixture", 32).unwrap();
    assert!(os.as_slice() == rs.as_bytes(), "exporter disagreement");
}

fn exchange<C: MlsConfig>(
    p: &OpenMlsRustCrypto,
    key: &SignatureKeyPair,
    o: &mut MlsGroup,
    r: &mut Group<C>,
) {
    let to_r = read_rs(
        o.create_message(p, &key.signer(p.crypto()), b"from OpenMLS")
            .unwrap(),
    );
    let ReceivedMessage::ApplicationMessage(m) = r.process_incoming_message(to_r.clone()).unwrap()
    else {
        panic!("reference app")
    };
    assert_eq!(m.data(), b"from OpenMLS");
    assert!(
        r.process_incoming_message(to_r).is_err(),
        "reference accepted replay"
    );
    let to_o = r
        .encrypt_application_message(b"from mls-rs", vec![])
        .unwrap();
    let incoming = || read_open(&to_o).try_into_protocol_message().unwrap();
    let ProcessedMessageContent::ApplicationMessage(m) =
        o.process_message(p, incoming()).unwrap().into_content()
    else {
        panic!("OpenMLS app")
    };
    assert_eq!(m.into_bytes(), b"from mls-rs");
    assert!(
        o.process_message(p, incoming()).is_err(),
        "OpenMLS accepted replay"
    );
}

fn apply_open(o: &mut MlsGroup, p: &OpenMlsRustCrypto, wire: &MlsMessage) {
    merge_open(o, p, read_open(wire));
}

fn merge_open(o: &mut MlsGroup, p: &OpenMlsRustCrypto, wire: MlsMessageIn) {
    let msg = wire.try_into_protocol_message().unwrap();
    let ProcessedMessageContent::StagedCommitMessage(c) = o
        .process_message(p, msg)
        .expect("OpenMLS commit")
        .into_content()
    else {
        panic!("expected Commit")
    };
    o.merge_staged_commit(p, *c).unwrap();
}

fn open_config(key: &SignatureKeyPair) -> (CredentialWithKey, Capabilities, MlsGroupCreateConfig) {
    let cred = CredentialWithKey {
        credential: BasicCredential::new(b"openmls".to_vec()).into(),
        signature_key: key.to_public_vec().into(),
    };
    let caps = Capabilities::new(
        None,
        Some(&[OPEN]),
        None,
        None,
        Some(&[CredentialType::Basic]),
    );
    let cfg = MlsGroupCreateConfig::builder()
        .ciphersuite(OPEN)
        .capabilities(caps.clone())
        .max_past_epochs(2)
        .use_ratchet_tree_extension(true)
        .build();
    (cred, caps, cfg)
}

fn lifecycle(open_creates: bool, open_wins: bool) {
    let p = OpenMlsRustCrypto::default();
    let key = SignatureKeyPair::generate(p.crypto(), OPEN.signature_algorithm()).unwrap();
    let signer = key.signer(p.crypto());
    let (cred, caps, cfg) = open_config(&key);
    let client = reference(b"reference");
    let (mut o, mut r) = if open_creates {
        let mut o = MlsGroup::new(&p, &signer, &cfg, cred).unwrap();
        let kp = client
            .generate_key_package_message(Default::default(), Default::default(), None)
            .unwrap();
        let MlsMessageBodyIn::KeyPackage(k) = read_open(&kp).extract() else {
            panic!("expected reference KeyPackage")
        };
        let checked = k
            .validate(p.crypto(), ProtocolVersion::Mls10)
            .expect("reference KeyPackage validation");
        assert_eq!(checked.ciphersuite(), OPEN);
        let (_, welcome, _) = o.add_members(&p, &signer, &[checked]).unwrap();
        o.merge_pending_commit(&p).unwrap();
        let (r, _) = client
            .join_group(None, &read_rs(welcome), None)
            .expect("reference join");
        (o, r)
    } else {
        let mut r = client.group_builder().unwrap().build().unwrap();
        let kp = KeyPackage::builder()
            .leaf_node_capabilities(caps)
            .build(OPEN, &p, &signer, cred)
            .unwrap();
        let c = r
            .commit_builder()
            .add_member(read_rs(kp.into()))
            .expect("OpenMLS KeyPackage validation")
            .build()
            .unwrap();
        r.apply_pending_commit().unwrap();
        let MlsMessageBodyIn::Welcome(w) = read_open(&c.welcome_messages[0]).extract() else {
            panic!("expected reference Welcome")
        };
        let o = StagedWelcome::new_from_welcome(&p, cfg.join_config(), w, None)
            .expect("OpenMLS join")
            .into_group(&p)
            .unwrap();
        (o, r)
    };
    check(&p, &o, &r, 1);
    exchange(&p, &key, &mut o, &mut r);
    // Each engine independently rotates its leaf using an UpdatePath.
    let first = read_rs(
        o.self_update(&p, &signer, LeafNodeParameters::default())
            .unwrap()
            .into_commit(),
    );
    o.merge_pending_commit(&p).unwrap();
    assert!(matches!(
        r.process_incoming_message(first).unwrap(),
        ReceivedMessage::Commit(_)
    ));
    check(&p, &o, &r, 2);
    let second = r.commit_builder().build().unwrap().commit_message;
    r.apply_pending_commit().unwrap();
    apply_open(&mut o, &p, &second);
    check(&p, &o, &r, 3);
    // Both proposals share one parent. The fixture supplies a total order,
    // never an assumption that a delivery service actually supplies consensus.
    let a = read_rs(
        o.self_update(&p, &signer, LeafNodeParameters::default())
            .unwrap()
            .into_commit(),
    );
    let b = r.commit_builder().build().unwrap().commit_message;
    if open_wins {
        r.clear_pending_commit();
        o.merge_pending_commit(&p).unwrap();
        assert!(matches!(
            r.process_incoming_message(a).unwrap(),
            ReceivedMessage::Commit(_)
        ));
        assert!(o
            .process_message(&p, read_open(&b).try_into_protocol_message().unwrap())
            .is_err());
    } else {
        o.clear_pending_commit(p.storage()).unwrap();
        r.apply_pending_commit().unwrap();
        apply_open(&mut o, &p, &b);
        assert!(r.process_incoming_message(a).is_err());
    }
    check(&p, &o, &r, 4);
    exchange(&p, &key, &mut o, &mut r);
    if open_creates {
        let (c, _, _) = o
            .remove_members(&p, &signer, &[LeafNodeIndex::new(r.current_member_index())])
            .unwrap();
        o.merge_pending_commit(&p).unwrap();
        let ReceivedMessage::Commit(out) = r.process_incoming_message(read_rs(c)).unwrap() else {
            panic!("expected removal")
        };
        assert!(matches!(out.effect, CommitEffect::Removed { .. }));
        assert_eq!(o.epoch().as_u64(), 5);
        assert_eq!(o.members().count(), 1);
        let post = read_rs(o.create_message(&p, &signer, b"after removal").unwrap());
        assert!(r.process_incoming_message(post).is_err());
    } else {
        let c = r
            .commit_builder()
            .remove_member(o.own_leaf_index().u32())
            .unwrap()
            .build()
            .unwrap();
        r.apply_pending_commit().unwrap();
        apply_open(&mut o, &p, &c.commit_message);
        assert!(!o.is_active());
        assert_eq!(r.current_epoch(), 5);
        let post = r
            .encrypt_application_message(b"after removal", vec![])
            .unwrap();
        assert!(o
            .process_message(&p, read_open(&post).try_into_protocol_message().unwrap())
            .is_err());
    }
    println!("PASS suite=0x0021 openmls_creator={open_creates} openmls_commit_first={open_wins} final_epoch=5");
}

fn main() {
    assert_eq!(u16::from(OPEN), 0x0021);
    assert_eq!(RS.raw_value(), 0x0021);
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [] => (),
        [mode, n] if mode == "--scale" => return scale::run(n.parse().expect("roster size")),
        [mode] if mode == "--isolated" => return isolated::run(),
        [mode, role] if mode == "--reference-worker" => return isolated::worker(role),
        #[cfg(unix)]
        [mode, path] if mode == "--adapter" => return adapter::run(path),
        #[cfg(unix)]
        [mode, path] if mode == "--reciprocal" => return adapter::reciprocal::run(path),
        #[cfg(unix)]
        [mode, path] if mode == "--token-reciprocal" => {
            adapter::custody::enable();
            adapter::reciprocal::run(path);
            println!("PASS reciprocal workers with token-held wrapping keys");
            return;
        }
        #[cfg(unix)]
        [mode, path, phase] if mode == "--cold-guest" => {
            adapter::custody::enable();
            return adapter::reciprocal::cold_guest(path, phase);
        }
        #[cfg(unix)]
        [mode, op, fault] if mode == "--bound-worker" => {
            return adapter::reciprocal::worker(op, fault)
        }
        _ => panic!("expected no arguments or --isolated"),
    }
    for creator in [true, false] {
        for winner in [true, false] {
            lifecycle(creator, winner);
        }
    }
}
