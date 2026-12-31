//! This fixture has exactly two enrolled devices. The test supervisor provides
//! their public enrollment records, an ordered commit decision and storage keys.
//! The two engines never exchange private MLS state.
use super::*;
use binding::Pins;
use mls_rs::{
    group::{proposal::Proposal, Sender as Origin},
    storage_provider::in_memory::InMemoryGroupStateStorage,
};
use mls_rs_core::crypto::SignatureSecretKey;
use snapshot::{Disk, PENDING, STATE};
use std::{
    io::{self, Read},
    os::unix::process::ExitStatusExt,
    path::Path,
};

fn client(
    pins: &Pins,
    store: InMemoryGroupStateStorage,
    sk: Option<SignatureSecretKey>,
) -> Client<impl MlsConfig> {
    let builder = Client::builder()
        .identity_provider(pins.clone())
        .crypto_provider(AwsLcCryptoProvider::new())
        .group_state_storage(store)
        .mls_rules(
            DefaultMlsRules::default()
                .with_encryption_options(EncryptionOptions::new(true, PaddingMode::None)),
        );
    match sk {
        Some(key) => builder
            .signing_identity(pins.members[1].clone(), key, RS)
            .build(),
        None => builder.build(),
    }
}

fn ordered<C: MlsConfig>(pins: &Pins, g: &mut Group<C>, wire: MlsMessage, removal: bool) {
    let previous = g.current_epoch();
    assert_eq!(wire.epoch(), Some(previous));
    let ReceivedMessage::Commit(out) = g.process_incoming_message(wire).unwrap() else {
        panic!("expected commit")
    };
    assert!(!out.is_external && out.committer == 0);
    let state = match out.effect {
        CommitEffect::NewEpoch(state) if !removal => {
            assert!(state.applied_proposals.is_empty());
            state
        }
        CommitEffect::Removed {
            new_epoch,
            remover: Origin::Member(0),
        } if removal => {
            let [only] = new_epoch.applied_proposals.as_slice() else {
                panic!("expected one removal")
            };
            assert!(matches!(&only.proposal,Proposal::Remove(r) if r.to_remove()==1));
            assert_eq!(only.sender, Origin::Member(0));
            new_epoch
        }
        _ => panic!("unexpected commit effect"),
    };
    assert!(state.unused_proposals.is_empty());
    assert_eq!(state.epoch, previous + 1);
    assert_eq!(state.prior_state.context().epoch(), previous);
    assert!(
        state
            .prior_state
            .member_at_index(0)
            .unwrap()
            .signing_identity
            == pins.members[0]
    );
    if !removal {
        assert_eq!(g.current_epoch(), state.epoch);
    }
}

fn output(data: &[u8]) {
    send(io::stdout().lock(), data).unwrap();
}

pub(crate) fn worker(op: &str, fault: &str) {
    let mut input = io::stdin().lock();
    let mut current = Zeroizing::new([0u8; 32]);
    let mut next = Zeroizing::new([0u8; 32]);
    input.read_exact(current.as_mut()).unwrap();
    input.read_exact(next.as_mut()).unwrap();
    let joining = op == "join";
    let generated = joining.then(|| {
        let c = AwsLcCryptoProvider::new()
            .cipher_suite_provider(RS)
            .unwrap();
        let pair = c.signature_key_generate().unwrap();
        output(pair.1.as_ref());
        pair
    });
    let frames: Vec<_> = (0..6).map(|_| receive(&mut input).unwrap()).collect();
    let Ok(pins) = Pins::new(&frames) else {
        std::process::exit(73)
    };
    let disk = Disk::open(&frames, current, next);
    if op == "resolve" {
        eof(input);
        output(&[disk.resolve()]);
        return;
    }
    if let Some((sk, pk)) = generated {
        assert!(
            !Path::new(STATE).try_exists().unwrap() && !Path::new(PENDING).try_exists().unwrap()
        );
        assert!(pk == pins.members[1].signature_key);
        let c = client(&pins, snapshot::empty(), Some(sk));
        let kp = c
            .generate_key_package_message(Default::default(), Default::default(), None)
            .unwrap()
            .into_key_package()
            .unwrap()
            .mls_encode_to_vec()
            .unwrap();
        output(&kp);
        let welcome = decode_rs(&receive(&mut input).unwrap());
        eof(input);
        let (mut group, _) = c.join_group(None, &welcome, None).unwrap();
        assert_eq!(group.current_epoch(), 1);
        disk.active(&c, &mut group, &pins, None, fault);
        return;
    }

    let incoming = matches!(
        op,
        "prefer-admin" | "remove" | "app" | "replay" | "expired" | "advance"
    )
    .then(|| receive(&mut input).unwrap());
    eof(input);
    let state = disk.read();
    if state.retired {
        assert!(state.store.stored_groups().is_empty() && state.pending.is_none());
        if op != "status" {
            std::process::exit(74);
        }
        output(&[state.epoch.try_into().unwrap(), 0]);
        return;
    }
    let c = client(&pins, state.store, None);
    let mut group = c.load_group(GID).unwrap();
    pins.roster(&group).expect("enrolled roster on restart");
    let epoch = group.current_epoch();
    assert_eq!(state.epoch, epoch);
    assert_eq!(group.has_pending_commit(), state.pending.is_some());
    if let Some(ref wire) = state.pending {
        let msg = decode_rs(wire);
        assert_eq!(msg.epoch(), Some(epoch));
        assert_eq!(msg.group_id(), Some(GID));
    }
    if op == "status" {
        output(&[
            epoch.try_into().unwrap(),
            if state.pending.is_some() { 2 } else { 1 },
        ]);
        return;
    }
    // No application output while an ordered transition is unresolved.
    if state.pending.is_some() && !matches!(op, "pending" | "confirm" | "prefer-admin") {
        std::process::exit(75);
    }
    let incoming = incoming.map(|wire| decode_rs(&wire));
    let mut outbound = None;
    match op {
        "send" => {
            outbound = Some(
                group
                    .encrypt_application_message(&[1, 2, 3], vec![])
                    .unwrap()
                    .to_bytes()
                    .unwrap(),
            )
        }
        "stage" => {
            let wire = group
                .commit_builder()
                .build()
                .unwrap()
                .commit_message
                .to_bytes()
                .unwrap();
            disk.active(&c, &mut group, &pins, Some(&wire), fault);
            output(&wire);
            return;
        }
        "pending" => {
            output(state.pending.as_ref().unwrap());
            return;
        }
        "confirm" => {
            assert!(state.pending.is_some());
            group.apply_pending_commit().unwrap();
            assert_eq!(group.current_epoch(), epoch + 1);
        }
        "advance" | "prefer-admin" | "remove" => {
            if op == "prefer-admin" {
                assert!(state.pending.is_some());
                group.clear_pending_commit();
            }
            ordered(&pins, &mut group, incoming.unwrap(), op == "remove");
            if op == "remove" {
                disk.retire(epoch + 1, fault);
                return;
            }
        }
        "app" => {
            // Both leaves are pinned unchanged throughout the retained window.
            accept(&mut group, incoming.unwrap(), &[4, 5, 6]);
            outbound = Some(vec![1]);
        }
        "replay" => {
            assert!(matches!(
                group.process_incoming_message(incoming.unwrap()),
                Err(MlsError::KeyMissing(_))
            ));
            return;
        }
        "expired" => {
            assert!(matches!(
                group.process_incoming_message(incoming.unwrap()),
                Err(MlsError::EpochNotFound)
            ));
            return;
        }
        _ => panic!("unexpected reference command"),
    }
    disk.active(&c, &mut group, &pins, None, fault);
    if let Some(wire) = outbound {
        output(&wire);
    }
}

struct Supervisor {
    admin: Fixture,
    key: Zeroizing<Vec<u8>>,
}

fn random_key() -> Zeroizing<Vec<u8>> {
    let c = AwsLcCryptoProvider::new()
        .cipher_suite_provider(RS)
        .unwrap();
    Zeroizing::new(c.random_bytes_vec(c.aead_key_size()).unwrap())
}

impl Supervisor {
    fn file(&self) -> PathBuf {
        self.admin.dir.join(STATE)
    }
    fn published(&self, next: &[u8]) -> bool {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .current_dir(&self.admin.dir)
            .args(["--bound-worker", "resolve", "ok"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        input.write_all(&self.key).unwrap();
        input.write_all(next).unwrap();
        for frame in &self.admin.pins {
            send(&mut input, frame).unwrap();
        }
        drop(input);
        let result = child.wait_with_output().unwrap();
        assert!(result.status.success(), "unresolved publication");
        let mut buf = result.stdout.as_slice();
        let choice = receive(&mut buf).unwrap();
        eof(buf);
        match choice.as_slice() {
            [0] => false,
            [1] => true,
            _ => panic!("ambiguous snapshot"),
        }
    }
    fn request(
        &mut self,
        op: &str,
        wire: Option<&[u8]>,
        fault: &str,
        expected: i32,
    ) -> Option<Vec<u8>> {
        let kill = fault.starts_with("kill-");
        let mut child = Command::new(std::env::current_exe().unwrap())
            .current_dir(&self.admin.dir)
            .args(["--bound-worker", op, fault])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(if kill {
                Stdio::piped()
            } else {
                Stdio::inherit()
            })
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        let next = random_key();
        input.write_all(&self.key).unwrap();
        input.write_all(&next).unwrap();
        if op == "join" {
            let vk = receive(child.stdout.as_mut().unwrap()).unwrap();
            self.admin.pins = self.admin.call("enroll", Some(&vk), 6);
            binding::controls(&self.admin.pins);
        }
        for frame in &self.admin.pins {
            send(&mut input, frame).unwrap();
        }
        if op == "join" {
            let package = receive(child.stdout.as_mut().unwrap()).unwrap();
            let welcome = self.admin.one("add", Some(&package));
            send(&mut input, &welcome).unwrap();
        }
        if let Some(bytes) = wire {
            send(&mut input, bytes).unwrap();
        }
        drop(input);
        if kill {
            let mut ready = [0];
            child
                .stderr
                .as_mut()
                .unwrap()
                .read_exact(&mut ready)
                .unwrap();
            assert_eq!(ready, *b"K");
            child.kill().unwrap();
        }
        let result = child.wait_with_output().unwrap();
        let mutating = matches!(
            op,
            "join" | "advance" | "prefer-admin" | "confirm" | "stage" | "remove" | "app" | "send"
        );
        // Reconcile using the encrypted file, independently of the worker's
        // exit status. Check the test oracle only after key selection.
        if mutating {
            let published = self.published(&next);
            if published {
                self.key = next;
            }
            let changed = matches!(expected, 0 | 71) && !fault.ends_with("before-rename");
            assert_eq!(published, changed, "publication boundary");
        }
        if kill {
            assert_eq!(expected, 71);
            assert_eq!(result.status.signal(), Some(9));
            assert!(result.stderr.is_empty());
        } else {
            assert_eq!(
                result.status.code(),
                Some(expected),
                "worker {op} at {fault}"
            );
        }
        if result.stdout.is_empty() {
            return None;
        }
        assert_eq!(expected, 0, "output before durability");
        let mut buf = result.stdout.as_slice();
        let reply = receive(&mut buf).unwrap();
        eof(buf);
        Some(reply)
    }

    fn ask(&mut self, op: &str) -> Vec<u8> {
        self.request(op, None, "ok", 0).unwrap()
    }
    fn act(&mut self, op: &str, wire: Option<&[u8]>) {
        assert!(self.request(op, wire, "ok", 0).is_none());
    }
    fn status(&mut self, epoch: u8, mode: u8) {
        assert_eq!(self.ask("status"), [epoch, mode]);
        assert!(!self.admin.dir.join(PENDING).try_exists().unwrap());
    }
    fn refuse(&mut self, op: &str, wire: Option<&[u8]>, expected: i32) {
        let before = fs::read(self.file()).unwrap();
        assert!(self.request(op, wire, "ok", expected).is_none());
        assert!(before == fs::read(self.file()).unwrap());
        assert!(!self.admin.dir.join(PENDING).try_exists().unwrap());
    }
    fn interrupt(&mut self, op: &str, wire: Option<&[u8]>, point: &str) {
        let before = fs::read(self.file()).unwrap();
        assert!(self.request(op, wire, point, 71).is_none());
        let earlier = point.ends_with("before-rename");
        assert_eq!(earlier, before == fs::read(self.file()).unwrap());
        assert_eq!(earlier, self.admin.dir.join(PENDING).try_exists().unwrap());
    }
    fn stale_copy(&mut self, other: &[u8]) {
        let live = fs::read(self.file()).unwrap();
        fs::write(self.file(), other).unwrap();
        self.refuse("status", None, snapshot::INVALID);
        fs::write(self.file(), live).unwrap();
    }
}

pub(crate) fn run(path: &str) {
    let mut s = Supervisor {
        admin: Fixture::new(path),
        key: random_key(),
    };
    s.act("join", None);
    s.status(1, 1);
    s.admin.epoch(1, 2);
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(s.admin.dir.join("reference.lock"))
        .unwrap();
    lock.lock().unwrap();
    s.refuse("status", None, 76);
    drop(lock);
    // Wrong root and changed role must fail before reading or writing state.
    s.admin.pins.swap(0, 1);
    s.refuse("status", None, 73);
    s.admin.pins.swap(0, 1);
    s.admin.pins[2][5] ^= 1;
    s.refuse("status", None, 73);
    s.admin.pins[2][5] ^= 1;
    let original = fs::read(s.file()).unwrap();
    let mut changed = original.clone();
    *changed.last_mut().unwrap() ^= 1;
    s.stale_copy(&changed);
    s.stale_copy(&original[..16]);
    let late = s.ask("send");
    let expired = s.ask("send");
    let a = s.admin.one("send", None);
    let b = s.admin.one("send", None);
    s.stale_copy(&original);
    s.interrupt("stage", None, "before-rename");
    s.status(1, 1);
    s.interrupt("stage", None, "after-sync");
    s.status(1, 2);
    s.refuse("send", None, 75);
    s.refuse("app", Some(&a), 75);
    let proposed = s.ask("pending");
    assert!(proposed == s.ask("pending"));
    s.admin.unchanged("refuse-position", &proposed);
    s.admin.unchanged("before-rename", &proposed);
    s.admin.epoch(1, 2);
    s.admin.call("after-sync", Some(&proposed), 0);
    s.admin.epoch(2, 2);
    s.admin.unchanged("refuse-replay", &proposed);
    s.interrupt("confirm", None, "before-rename");
    s.status(1, 2);
    assert!(proposed == s.ask("pending"));
    s.interrupt("confirm", None, "after-rename");
    s.status(2, 1);

    // Both commit to the same parent. The fixture selects the administrator.
    let competing = s.ask("stage");
    let admin = s.admin.one("rotate", None);
    s.admin.unchanged("refuse-replay", &competing);
    s.interrupt("prefer-admin", Some(&admin), "before-rename");
    s.status(2, 2);
    assert!(competing == s.ask("pending"));
    s.interrupt("prefer-admin", Some(&admin), "after-sync");
    s.status(3, 1);
    s.admin.epoch(3, 2);
    s.admin.unchanged("refuse-unpinned", &late);
    s.admin.call("receive", Some(&late), 0);
    s.admin.unchanged("refuse", &late);
    s.interrupt("app", Some(&a), "before-rename");
    s.status(3, 1);
    assert_eq!(s.request("app", Some(&a), "ok", 0).unwrap(), [1]);
    s.refuse("replay", Some(&a), 0);

    let update = s.admin.one("rotate", None);
    s.act("advance", Some(&update));
    s.status(4, 1);
    s.refuse("expired", Some(&b), 0);
    s.admin.unchanged("refuse", &expired);
    // Actual OS termination after writing the temporary file, after the
    // rename and after directory sync. No worker returns ciphertext.
    for boundary in ["kill-before-rename", "kill-after-rename", "kill-after-sync"] {
        let before = fs::read(s.file()).unwrap();
        s.interrupt("send", None, boundary);
        s.status(4, 1);
        if boundary != "kill-before-rename" {
            s.stale_copy(&before);
        }
    }
    let current = s.ask("send");
    s.admin.call("receive", Some(&current), 0);
    let current = s.admin.one("send", None);
    s.interrupt("app", Some(&current), "after-sync");
    s.refuse("replay", Some(&current), 0);
    let old = fs::read(s.file()).unwrap();
    let removal = s.admin.one("remove", None);
    s.interrupt("remove", Some(&removal), "before-rename");
    s.status(4, 1);
    s.interrupt("remove", Some(&removal), "after-sync");
    s.status(5, 0);
    s.stale_copy(&old);
    s.refuse("send", None, 74);
    let post = s.admin.one("send", None);
    s.refuse("app", Some(&post), 74);
    s.status(5, 0);
    s.admin.epoch(5, 1);
    let dir = s.admin.dir.clone();
    drop(s);
    assert!(!dir.try_exists().unwrap());
    println!("PASS reciprocal suite=0x0021 both_stores=true pending_restored=true retired_epoch=5");
}
