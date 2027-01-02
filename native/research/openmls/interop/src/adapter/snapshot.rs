//! One encrypted file per synthetic mls-rs peer. The supervisor keeps the
//! current wrapping key in RAM in the baseline. In the token trial only a
//! public selector and a sealed data-key capsule reach the supervisor.
use super::*;
use crate::wire::{snapshot, LIMIT};
use mls_rs::storage_provider::in_memory::InMemoryGroupStateStorage;
use mls_rs_core::group::{EpochRecord, GroupState, GroupStateStorage};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::Read,
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

pub(super) const STATE: &str = "reference.bin";
pub(super) const PENDING: &str = "reference.pending";
pub(super) const INVALID: i32 = 72;

pub(super) struct Disk {
    _lock: File,
    aad: [u8; 32],
    current: Zeroizing<[u8; 32]>,
    next: Zeroizing<[u8; 32]>,
}

pub(super) struct Record {
    pub epoch: u64,
    pub store: InMemoryGroupStateStorage,
    pub pending: Option<Vec<u8>>,
    pub retired: bool,
}

pub(super) fn empty() -> InMemoryGroupStateStorage {
    InMemoryGroupStateStorage::new()
        .with_max_epoch_retention(2)
        .unwrap()
}

fn suite() -> impl CipherSuiteProvider {
    AwsLcCryptoProvider::new()
        .cipher_suite_provider(RS)
        .unwrap()
}

impl Disk {
    pub fn open(pins: &[Vec<u8>], current: Zeroizing<[u8; 32]>, next: Zeroizing<[u8; 32]>) -> Self {
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open("reference.lock")
            .unwrap();
        match lock.try_lock() {
            Ok(()) => (),
            Err(std::fs::TryLockError::WouldBlock) => std::process::exit(76),
            Err(_) => panic!("reference lock failure"),
        }
        let mut aad = Sha256::new();
        aad.update(b"Sealed research mls-rs snapshot v1");
        aad.update(RS.raw_value().to_be_bytes());
        aad.update(GID);
        for pin in pins {
            aad.update((pin.len() as u64).to_be_bytes());
            aad.update(pin);
        }
        assert!(*current != *next);
        Self {
            _lock: lock,
            aad: aad.finalize().into(),
            current,
            next,
        }
    }

    fn committed(&self) -> Vec<u8> {
        let file = File::open(STATE).unwrap();
        let mut wire = Vec::new();
        file.take(LIMIT as u64 + 1).read_to_end(&mut wire).unwrap();
        let c = suite();
        if wire.len() > LIMIT || wire.len() <= c.aead_nonce_size() {
            std::process::exit(INVALID);
        }
        wire
    }

    // A fresh worker has no knowledge of the interrupted operation or its
    // fault location. Only the committed file can resolve the two live keys.
    pub fn resolve(&self) -> u8 {
        let c = suite();
        let wire = self.committed();
        let (nonce, body) = wire.split_at(c.aead_nonce_size());
        let authentic = |key: &[u8]| c.aead_open(key, body, Some(&self.aad), nonce).is_ok();
        let selected = match (
            authentic(self.current.as_ref()),
            authentic(self.next.as_ref()),
        ) {
            (true, false) => 0,
            (false, true) => 1,
            _ => std::process::exit(INVALID),
        };
        // If the writer died just after rename, finish the directory sync
        // before telling the supervisor to erase the other wrapping key.
        File::open(".").unwrap().sync_all().unwrap();
        selected
    }

    pub fn read(&self) -> Record {
        let c = suite();
        let wire = self.committed();
        let (nonce, body) = wire.split_at(c.aead_nonce_size());
        let Ok(bytes) = c.aead_open(self.current.as_ref(), body, Some(&self.aad), nonce) else {
            std::process::exit(INVALID);
        };
        // Validate all lengths and trailing data before allocating records
        // or touching the store. Do not leave plaintext live on rejection.
        let Ok(parsed) = snapshot(bytes.as_slice()) else {
            drop(bytes);
            std::process::exit(INVALID);
        };
        let epoch = parsed.epoch;
        let mut store = empty();
        if let Some(group_bytes) = parsed.group {
            let group = GroupState {
                id: GID.to_vec(),
                data: Zeroizing::new(group_bytes.to_vec()),
            };
            let epochs = parsed
                .previous
                .into_iter()
                .flatten()
                .map(|(id, data)| EpochRecord::new(id, Zeroizing::new(data.to_vec())))
                .collect();
            if store.write(group, epochs, vec![]).is_err() {
                drop(bytes);
                std::process::exit(INVALID);
            }
        }
        let pending = parsed.pending.map(<[u8]>::to_vec);
        if Path::new(PENDING).try_exists().unwrap() {
            fs::remove_file(PENDING).unwrap();
            File::open(".").unwrap().sync_all().unwrap();
        }
        Record {
            epoch,
            store,
            pending,
            retired: parsed.group.is_none(),
        }
    }

    pub fn active<C: MlsConfig>(
        &self,
        client: &Client<C>,
        g: &mut Group<C>,
        pins: &binding::Pins,
        pending: Option<&[u8]>,
        fault: &str,
    ) {
        pins.roster(g).expect("verified before persistence");
        assert_eq!(g.has_pending_commit(), pending.is_some());
        let epoch = g.current_epoch();
        g.write_to_storage().unwrap();
        let store = client.group_state_storage();
        // Pre-allocate the bound. The application never serializes an unbounded
        // list or a second copy of the signer outside the library snapshot.
        let mut plain = Zeroizing::new(Vec::with_capacity(LIMIT));
        plain.extend_from_slice(&epoch.to_be_bytes());
        plain.push(if pending.is_some() { 2 } else { 1 });
        let mut append = |data: &[u8]| {
            assert!(plain.len() + 4 + data.len() <= LIMIT - 64);
            send(&mut *plain, data).unwrap();
        };
        append(&store.state(GID).unwrap().unwrap());
        for id in epoch.saturating_sub(2).max(1)..epoch {
            append(&store.epoch(GID, id).unwrap().expect("missing past epoch"));
        }
        if epoch > 3 {
            assert!(store.epoch(GID, epoch - 3).unwrap().is_none());
        }
        if let Some(wire) = pending {
            append(wire);
        }
        self.publish(&plain, fault);
    }

    pub fn retire(&self, epoch: u64, fault: &str) {
        let mut header = [0; 9];
        header[..8].copy_from_slice(&epoch.to_be_bytes());
        self.publish(&header, fault);
    }

    fn publish(&self, plain: &[u8], fault: &str) {
        let stop = |boundary: &str| {
            if fault == boundary {
                std::process::exit(71);
            }
            if fault.strip_prefix("kill-") == Some(boundary) {
                // Test-only rendezvous over a separate pipe. No operation
                // result or secret is sent. Bound the wait if the parent dies.
                std::io::stderr().write_all(b"K").unwrap();
                std::thread::sleep(std::time::Duration::from_secs(30));
                std::process::exit(77);
            }
        };
        assert!(
            fault == "ok"
                || matches!(
                    fault.strip_prefix("kill-").unwrap_or(fault),
                    "before-rename" | "after-rename" | "after-sync"
                )
        );
        let c = suite();
        assert_eq!(c.aead_key_size(), self.next.len());
        let nonce = c.random_bytes_vec(c.aead_nonce_size()).unwrap();
        let wire = c
            .aead_seal(self.next.as_ref(), plain, Some(&self.aad), &nonce)
            .unwrap();
        assert!(nonce.len() + wire.len() <= LIMIT);
        let mut tmp = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(PENDING)
            .unwrap();
        tmp.write_all(&nonce).unwrap();
        tmp.write_all(&wire).unwrap();
        tmp.sync_all().unwrap();
        drop(tmp);
        stop("before-rename");
        fs::rename(PENDING, STATE).unwrap();
        stop("after-rename");
        File::open(".").unwrap().sync_all().unwrap();
        stop("after-sync");
    }
}
