// Two active endpoints, with a distinct signed KeyPackage per roster entry.
// The other invitees do not join. No keys or messages are written to disk.
use super::*;
use std::time::Instant;

pub(super) fn run(n: usize) {
    assert!(matches!(n, 32 | 100 | 500 | 1000));
    let start = Instant::now();
    let p = OpenMlsRustCrypto::default();
    let key = SignatureKeyPair::generate(p.crypto(), OPEN.signature_algorithm()).unwrap();
    let signer = key.signer(p.crypto());
    let (cred, _, cfg) = open_config(&key);
    let mut o = MlsGroup::new(&p, &signer, &cfg, cred).unwrap();
    let first = reference(b"first");
    let mut packages = Vec::with_capacity(n - 1);
    let mut kp_bytes = 0usize;
    for i in 1..n {
        let fresh;
        let client = if i == 1 {
            &first
        } else {
            fresh = reference(&i.to_be_bytes());
            &fresh
        };
        let msg = client
            .generate_key_package_message(Default::default(), Default::default(), None)
            .unwrap();
        kp_bytes += msg.to_bytes().unwrap().len();
        let MlsMessageBodyIn::KeyPackage(kp) = read_open(&msg).extract() else {
            panic!("expected reference KeyPackage");
        };
        let kp = kp.validate(p.crypto(), ProtocolVersion::Mls10).unwrap();
        assert_eq!(kp.ciphersuite(), OPEN);
        packages.push(kp);
    }
    let ready = Instant::now();
    let (commit, welcome, _) = o.add_members(&p, &signer, &packages).unwrap();
    o.merge_pending_commit(&p).unwrap();
    let commit_bytes = commit.tls_serialize_detached().unwrap().len();
    let welcome_bytes = welcome.tls_serialize_detached().unwrap().len();
    let built = Instant::now();
    let (mut r, _) = first.join_group(None, &read_rs(welcome), None).unwrap();
    let joined = Instant::now();
    assert_eq!(o.members().count(), n);
    assert_eq!(r.roster().members_iter().count(), n);
    assert_eq!(o.group_id().as_slice(), r.group_id());
    assert_eq!(r.current_epoch(), 1);
    assert_eq!(o.epoch().as_u64(), 1);
    assert!(o.epoch_authenticator().as_slice() == r.epoch_authenticator().unwrap().as_bytes());
    exchange(&p, &key, &mut o, &mut r);
    let before_update = Instant::now();
    let update = r.commit_builder().build().unwrap().commit_message;
    let update_bytes = update.to_bytes().unwrap().len();
    r.apply_pending_commit().unwrap();
    apply_open(&mut o, &p, &update);
    assert_eq!(o.epoch().as_u64(), 2);
    assert_eq!(r.current_epoch(), 2);
    assert!(o.epoch_authenticator().as_slice() == r.epoch_authenticator().unwrap().as_bytes());
    let updated = Instant::now();
    exchange(&p, &key, &mut o, &mut r);
    println!(
        "{n},{kp_bytes},{commit_bytes},{welcome_bytes},{update_bytes},{},{},{},{},{}",
        (ready - start).as_micros(),
        (built - ready).as_micros(),
        (joined - built).as_micros(),
        (before_update - joined).as_micros(),
        (updated - before_update).as_micros()
    );
}
