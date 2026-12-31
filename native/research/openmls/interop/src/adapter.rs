//! Test supervisor for the actual Sealed OpenMLS adapter. Every C++ call
//! starts a clean process. Synthetic setup goes over anonymous pipes. Only the
//! encrypted adapter snapshot, its publication file and lock enter the fixture.
use super::isolated::{accept, advance, eof, receive, reload_rs, send};
use super::*;
use mls_rs::{error::MlsError, mls_rs_codec::MlsEncode};
use std::{
    fs,
    io::Write,
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    process::{Command, Stdio},
};
use zeroize::Zeroizing;

struct Fixture {
    exe: PathBuf,
    dir: PathBuf,
    key: Zeroizing<Vec<u8>>,
    pins: Vec<Vec<u8>>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl Fixture {
    fn new(path: &str) -> Self {
        let exe = fs::canonicalize(path).unwrap();
        let suite = AwsLcCryptoProvider::new()
            .cipher_suite_provider(RS)
            .unwrap();
        let key = Zeroizing::new(suite.random_bytes_vec(32).unwrap());
        let suffix = u64::from_be_bytes(suite.random_bytes_vec(8).unwrap().try_into().unwrap());
        let dir = std::env::current_dir()
            .unwrap()
            .join(format!("mls-fixture-{suffix:016x}"));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        Self {
            exe,
            dir,
            key,
            pins: vec![],
        }
    }

    fn call(&self, operation: &str, wire: Option<&[u8]>, frames: usize) -> Vec<Vec<u8>> {
        let mut child = Command::new(&self.exe)
            .current_dir(&self.dir)
            .arg(operation)
            .env_remove("SEALED_MLS_TEST_EXIT")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start durable adapter");
        let mut input = child.stdin.take().unwrap();
        input.write_all(&self.key).unwrap();
        for pin in &self.pins {
            send(&mut input, pin).unwrap();
        }
        if let Some(msg) = wire {
            send(&mut input, msg).unwrap();
        }
        drop(input);
        // Read and wait before checking the exit code, including forced exits.
        let result = child.wait_with_output().unwrap();
        let crash = matches!(operation, "before-rename" | "after-sync");
        assert_eq!(
            result.status.code(),
            Some(if crash { 71 } else { 0 }),
            "{operation}"
        );
        let mut buf = result.stdout.as_slice();
        let replies = (0..frames).map(|_| receive(&mut buf).unwrap()).collect();
        eof(buf);
        replies
    }

    fn one(&self, operation: &str, wire: Option<&[u8]>) -> Vec<u8> {
        self.call(operation, wire, 1).pop().unwrap()
    }

    fn snapshot(&self) -> Vec<u8> {
        fs::read(self.dir.join("admin.slgs")).unwrap()
    }

    fn unchanged(&self, operation: &str, wire: &[u8]) {
        let old = self.snapshot();
        self.call(operation, Some(wire), 0);
        assert!(
            old == self.snapshot(),
            "committed snapshot changed on {operation}"
        );
        let pending = self.dir.join("admin.slgs.pending");
        if operation == "before-rename" {
            assert!(pending.is_file());
        } else {
            assert!(
                !pending.try_exists().unwrap(),
                "pending write on {operation}"
            );
        }
    }

    fn epoch(&self, epoch: u8, count: u8) {
        assert_eq!(self.one("epoch", None), [epoch, count]);
        assert!(!self.dir.join("admin.slgs.pending").try_exists().unwrap());
    }
}

pub(super) fn run(path: &str) {
    let mut f = Fixture::new(path);
    let client = reference_with(&mut |pk| {
        let setup = f.call("enroll", Some(pk), 6);
        let credential = setup[4].clone();
        assert!(credential.starts_with(b"SLML1"));
        assert_ne!(setup[0], setup[1]);
        f.pins = setup;
        credential
    });
    let package = client
        .generate_key_package_message(Default::default(), Default::default(), None)
        .unwrap()
        .into_key_package()
        .unwrap()
        .mls_encode_to_vec()
        .unwrap();
    let welcome = decode_rs(&f.one("add", Some(&package)));
    let (mut g, _) = client.join_group(None, &welcome, None).unwrap();
    assert_eq!(g.group_id(), b"Sealed-RES");
    g = reload_rs(&client, g, 1, 2, false);
    f.epoch(1, 2);

    // Removing the admin is a valid MLS operation but outside this member's role.
    let forbidden = g
        .commit_builder()
        .remove_member(0)
        .unwrap()
        .build()
        .unwrap()
        .commit_message;
    f.unchanged("refuse-membership", &forbidden.to_bytes().unwrap());
    g.clear_pending_commit();
    let late = g
        .encrypt_application_message(&[1, 2, 3], vec![])
        .unwrap()
        .to_bytes()
        .unwrap();
    let expired = g
        .encrypt_application_message(&[7], vec![])
        .unwrap()
        .to_bytes()
        .unwrap();
    let from_admin = decode_rs(&f.one("send", None));

    let commit = g
        .commit_builder()
        .build()
        .unwrap()
        .commit_message
        .to_bytes()
        .unwrap();
    g = reload_rs(&client, g, 1, 2, true);
    f.unchanged("before-rename", &commit);
    f.epoch(1, 2);
    f.call("after-sync", Some(&commit), 0);
    f.epoch(2, 2);
    f.unchanged("refuse-replay", &commit);
    g.apply_pending_commit().unwrap();
    g = reload_rs(&client, g, 2, 2, false);

    advance(&mut g, decode_rs(&f.one("rotate", None)));
    g = reload_rs(&client, g, 3, 2, false);
    f.epoch(3, 2);
    f.call("receive", Some(&late), 0);
    f.unchanged("refuse", &late);
    accept(&mut g, from_admin.clone(), &[4, 5, 6]);
    g = reload_rs(&client, g, 3, 2, false);
    assert!(matches!(
        g.process_incoming_message(from_admin),
        Err(MlsError::KeyMissing(0))
    ));
    advance(&mut g, decode_rs(&f.one("rotate", None)));
    g = reload_rs(&client, g, 4, 2, false);
    f.epoch(4, 2);
    f.unchanged("refuse", &expired);
    let current = g.encrypt_application_message(&[1, 2, 3], vec![]).unwrap();
    f.call("receive", Some(&current.to_bytes().unwrap()), 0);
    accept(&mut g, decode_rs(&f.one("send", None)), &[4, 5, 6]);
    let ReceivedMessage::Commit(out) = g
        .process_incoming_message(decode_rs(&f.one("remove", None)))
        .unwrap()
    else {
        panic!("missing removal");
    };
    assert!(matches!(out.effect, CommitEffect::Removed { .. }));
    f.epoch(5, 1);
    assert!(matches!(
        g.process_incoming_message(decode_rs(&f.one("send", None))),
        Err(MlsError::EpochNotFound)
    ));
    let dir = f.dir.clone();
    drop(f);
    assert!(!dir.exists(), "fixture cleanup failed");
    println!("PASS adapter suite=0x0021 verified_binding=true before_rename=1 after_sync=2 final_epoch=5");
}

mod binding;
const GID: &[u8] = b"Sealed-RES";
pub(crate) mod reciprocal;
mod snapshot;
