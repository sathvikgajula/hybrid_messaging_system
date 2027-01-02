//! Opt-in research path. The supervisor keeps a public object ID and an
//! authenticated capsule. The token helper delivers the ephemeral data key
//! directly to each fresh worker's anonymous pipe. No raw key return channel
//! goes to the supervisor. This is process separation, not sandboxing.
use super::*;
use sha2::{Digest, Sha256};
use std::{os::fd::AsFd, process::ChildStdin, sync::OnceLock};

static TOKEN: OnceLock<PathBuf> = OnceLock::new();

pub(crate) fn enable() {
    assert_eq!(std::env::var("SEALED_TEST_TOKEN").unwrap(), "isolated");
    let bin = PathBuf::from(std::env::var_os("SEALED_TRIAL_PROVIDER").unwrap());
    assert!(bin.is_absolute() && bin.is_file());
    TOKEN.set(bin).unwrap();
}

pub(super) struct Slot {
    value: Zeroizing<Vec<u8>>,
    protected: Option<([u8; 32], Vec<u8>)>,
}

impl Slot {
    pub(super) fn new(role: &[u8]) -> Self {
        let suite = AwsLcCryptoProvider::new()
            .cipher_suite_provider(RS)
            .unwrap();
        assert_eq!(suite.aead_key_size(), 32);
        let value = Zeroizing::new(suite.random_bytes_vec(32).unwrap());
        let mut slot = Self {
            value,
            protected: None,
        };
        if TOKEN.get().is_some() {
            let ad = slot.context(role);
            slot.op("create", &[], Stdio::null());
            let capsule = slot.op("mint", &[&ad], Stdio::piped());
            assert_eq!(capsule.len(), 60);
            slot.protected = Some((ad, capsule));
        }
        slot
    }
    fn context(&self, role: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"Sealed synthetic snapshot capsule v1");
        h.update(RS.raw_value().to_be_bytes());
        h.update(GID);
        h.update(role);
        h.update(&*self.value);
        h.finalize().into()
    }
    // Only token selectors and sealed capsules cross a guest shutdown.
    // There is deliberately no serialization path for RAM-only group keys.
    pub(super) fn checkpoint(&self) -> Vec<u8> {
        let (_, wire) = self.protected.as_ref().expect("disposable token required");
        assert!(TOKEN.get().is_some());
        [self.value.as_slice(), wire.as_slice()].concat()
    }
    pub(super) fn restore(role: &[u8], record: &[u8]) -> Self {
        assert!(TOKEN.get().is_some());
        assert_eq!(record.len(), 32 + 60);
        let mut slot = Self {
            value: Zeroizing::new(record[..32].to_vec()),
            protected: None,
        };
        slot.protected = Some((slot.context(role), record[32..].to_vec()));
        slot
    }
    fn op(&self, op: &str, parts: &[&[u8]], out: Stdio) -> Vec<u8> {
        let mut helper = Command::new(TOKEN.get().unwrap())
            .arg(op)
            .stdin(Stdio::piped())
            .stdout(out)
            .spawn()
            .unwrap();
        let mut pipe = helper.stdin.take().unwrap();
        pipe.write_all(&self.value).unwrap();
        for p in parts {
            pipe.write_all(p).unwrap();
        }
        drop(pipe);
        let result = helper.wait_with_output().unwrap();
        assert!(result.status.success(), "token operation refused: {op}");
        result.stdout
    }
    pub(super) fn deliver(&self, input: &mut ChildStdin) {
        if let Some((aad, wire)) = &self.protected {
            let worker = input.as_fd().try_clone_to_owned().unwrap();
            assert!(self
                .op("open", &[aad, wire], Stdio::from(worker))
                .is_empty());
        } else {
            assert!(TOKEN.get().is_none());
            input.write_all(&self.value).unwrap();
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        if self.protected.is_some() {
            self.op("retire", &[], Stdio::null());
        }
    }
}
