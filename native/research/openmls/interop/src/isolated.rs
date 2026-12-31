//! Fixed, synthetic local schedule. Piped frames carry only MLS wire messages.
//! Each peer uses its own provider. Group reloads keep the provider in memory.
use super::*;
use mls_rs::error::MlsError;
use openmls::framing::errors::{MessageDecryptionError, SecretTreeError};
use std::io::{self, Read, Write};
use std::process::{Child, Command, Stdio};

const LIMIT: usize = 1024 * 1024;

pub(super) fn send(mut out: impl Write, bytes: &[u8]) -> io::Result<()> {
    if !(1..=LIMIT).contains(&bytes.len()) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    out.write_all(&(bytes.len() as u32).to_be_bytes())?;
    out.write_all(bytes)?;
    out.flush()
}

pub(super) fn receive(mut input: impl Read) -> io::Result<Vec<u8>> {
    let mut header = [0; 4];
    input.read_exact(&mut header)?;
    let size = u32::from_be_bytes(header) as usize;
    if !(1..=LIMIT).contains(&size) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut frame = vec![0; size];
    input.read_exact(&mut frame)?;
    Ok(frame)
}

pub(super) fn eof(mut input: impl Read) {
    assert_eq!(
        input.read(&mut [0]).unwrap(),
        0,
        "unexpected trailing output"
    );
}

struct Peer(Child);

impl Peer {
    fn start(role: &str) -> Self {
        Self(
            Command::new(std::env::current_exe().unwrap())
                .args(["--reference-worker", role])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .expect("start mls-rs worker"),
        )
    }

    fn put(&mut self, msg: &MlsMessageOut) {
        send(
            self.0.stdin.as_mut().unwrap(),
            &msg.tls_serialize_detached().unwrap(),
        )
        .unwrap();
    }

    fn get(&mut self) -> MlsMessageIn {
        let frame = receive(self.0.stdout.as_mut().unwrap()).unwrap();
        MlsMessageIn::tls_deserialize_exact(frame).expect("complete MLS message")
    }

    fn key_package(&mut self, p: &OpenMlsRustCrypto, expected: &[u8]) -> KeyPackage {
        let MlsMessageBodyIn::KeyPackage(k) = self.get().extract() else {
            panic!("reference KeyPackage expected")
        };
        let checked = k.validate(p.crypto(), ProtocolVersion::Mls10).unwrap();
        assert_eq!(checked.ciphersuite(), OPEN);
        assert_eq!(
            checked.leaf_node().credential().serialized_content(),
            expected
        );
        checked
    }

    fn finish(mut self) {
        drop(self.0.stdin.take());
        eof(self.0.stdout.take().unwrap());
        assert!(self.0.wait().unwrap().success(), "reference worker failed");
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        // Also reap the child when a parent assertion fails mid-schedule.
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

pub(super) fn reload_rs<C: MlsConfig>(
    client: &Client<C>,
    mut group: Group<C>,
    epoch: u64,
    count: usize,
    pending: bool,
) -> Group<C> {
    let id = group.group_id().to_vec();
    group.write_to_storage().unwrap();
    drop(group);
    let g = client.load_group(&id).unwrap();
    assert_eq!(g.cipher_suite(), RS);
    assert_eq!(g.current_epoch(), epoch);
    assert_eq!(g.roster().members_iter().count(), count);
    assert_eq!(g.has_pending_commit(), pending);
    g
}

fn reload_open(
    p: &OpenMlsRustCrypto,
    group: MlsGroup,
    epoch: u64,
    count: usize,
    pending: bool,
) -> MlsGroup {
    let id = group.group_id().clone();
    drop(group);
    let g = MlsGroup::load(p.storage(), &id)
        .unwrap()
        .expect("stored OpenMLS group");
    assert!(g.is_active());
    assert_eq!(g.ciphersuite(), OPEN);
    assert_eq!(g.epoch().as_u64(), epoch);
    assert_eq!(g.members().count(), count);
    assert_eq!(g.pending_commit().is_some(), pending);
    g
}

fn put(msg: &MlsMessage) {
    send(io::stdout().lock(), &msg.to_bytes().unwrap()).unwrap();
}

fn get() -> MlsMessage {
    decode_rs(&receive(io::stdin().lock()).unwrap())
}

pub(super) fn accept<C: MlsConfig>(g: &mut Group<C>, msg: MlsMessage, expected: &[u8]) {
    let ReceivedMessage::ApplicationMessage(m) = g.process_incoming_message(msg).unwrap() else {
        panic!("expected application message")
    };
    assert_eq!(m.sender_index, 0);
    assert_eq!(m.data(), expected);
}

pub(super) fn advance<C: MlsConfig>(g: &mut Group<C>, msg: MlsMessage) {
    let ReceivedMessage::Commit(c) = g.process_incoming_message(msg).unwrap() else {
        panic!("expected reference commit")
    };
    assert_eq!(c.committer, 0);
    assert!(!c.is_external);
    assert!(!matches!(c.effect, CommitEffect::Removed { .. }));
}

fn reply<C: MlsConfig>(g: &mut Group<C>, data: &[u8]) {
    put(&g.encrypt_application_message(data, vec![]).unwrap());
}

fn original<C: MlsConfig>(client: &Client<C>, mut g: Group<C>, open_first: bool) {
    g = reload_rs(client, g, 1, 2, false);
    let expired = get();
    reply(&mut g, b"old from reference");
    advance(&mut g, get());
    g = reload_rs(client, g, 2, 2, false);
    let late = get();
    reply(&mut g, b"late from reference");
    let update = g.commit_builder().build().unwrap().commit_message;
    g.apply_pending_commit().unwrap();
    put(&update);
    g = reload_rs(client, g, 3, 2, false);

    // Stage the sibling independently before receiving the other commit.
    let sibling = g.commit_builder().build().unwrap().commit_message;
    g = reload_rs(client, g, 3, 2, true);
    let other = get();
    put(&sibling);
    if open_first {
        g.clear_pending_commit();
        advance(&mut g, other);
    } else {
        g.apply_pending_commit().unwrap();
        assert!(matches!(
            g.process_incoming_message(other),
            Err(MlsError::InvalidEpoch)
        ));
    }
    g = reload_rs(client, g, 4, 2, false);
    assert!(
        matches!(
            g.process_incoming_message(expired),
            Err(MlsError::EpochNotFound)
        ),
        "retention exceeded"
    );
    accept(&mut g, late.clone(), b"late from OpenMLS");
    g = reload_rs(client, g, 4, 2, false);
    assert!(
        matches!(
            g.process_incoming_message(late),
            Err(MlsError::KeyMissing(0))
        ),
        "late replay accepted"
    );
    accept(&mut g, get(), b"ordered");
    reply(&mut g, b"confirmed");

    advance(&mut g, get());
    g = reload_rs(client, g, 5, 3, false);
    accept(&mut g, get(), b"three");
    reply(&mut g, b"original present");
    let ReceivedMessage::Commit(out) = g.process_incoming_message(get()).unwrap() else {
        panic!("missing removal")
    };
    assert_eq!(out.committer, 0);
    assert!(!out.is_external);
    assert!(matches!(out.effect, CommitEffect::Removed { .. }));
    assert!(
        matches!(
            g.process_incoming_message(get()),
            Err(MlsError::EpochNotFound)
        ),
        "removed member read new data"
    );
    assert!(matches!(
        g.process_incoming_message(get()),
        Err(MlsError::EpochNotFound)
    ));
}

fn survivor<C: MlsConfig>(client: &Client<C>, mut g: Group<C>) {
    g = reload_rs(client, g, 5, 3, false);
    assert!(
        matches!(
            g.process_incoming_message(get()),
            Err(MlsError::EpochNotFound)
        ),
        "read pre-join data"
    );
    accept(&mut g, get(), b"three");
    reply(&mut g, b"survivor present");
    advance(&mut g, get());
    g = reload_rs(client, g, 6, 2, false);
    accept(&mut g, get(), b"after removal");
    let rotation = g.commit_builder().build().unwrap().commit_message;
    g.apply_pending_commit().unwrap();
    g = reload_rs(client, g, 7, 2, false);
    put(&rotation);
    accept(&mut g, get(), b"rotated");
    reply(&mut g, b"survived");
    advance(&mut g, get());
    g = reload_rs(client, g, 8, 3, false);
    accept(&mut g, get(), b"new roster");
    reply(&mut g, b"roster confirmed");
}

pub(super) fn worker(role: &str) {
    let name: &[u8] = match role {
        "open-first" | "reference-first" | "replacement" => b"reference",
        "survivor" => b"survivor",
        _ => panic!("invalid role"),
    };
    let client = reference(name);
    let kp = client
        .generate_key_package_message(Default::default(), Default::default(), None)
        .unwrap();
    put(&kp);
    let (mut g, _) = client.join_group(None, &get(), None).unwrap();
    match role {
        "replacement" => {
            g = reload_rs(&client, g, 8, 3, false);
            assert!(
                matches!(
                    g.process_incoming_message(get()),
                    Err(MlsError::EpochNotFound)
                ),
                "history inherited"
            );
            let current = get();
            accept(&mut g, current.clone(), b"new roster");
            g = reload_rs(&client, g, 8, 3, false);
            assert!(matches!(
                g.process_incoming_message(current),
                Err(MlsError::KeyMissing(0))
            ));
            reply(&mut g, b"fresh join");
        }
        "survivor" => survivor(&client, g),
        _ => original(&client, g, role == "open-first"),
    }
    eof(io::stdin().lock());
}

fn open_app(
    p: &OpenMlsRustCrypto,
    g: &mut MlsGroup,
    msg: MlsMessageIn,
    sender: u32,
    expected: &[u8],
) {
    let m = g
        .process_message(p, msg.try_into_protocol_message().unwrap())
        .unwrap();
    assert_eq!(m.sender(), &Sender::Member(LeafNodeIndex::new(sender)));
    let ProcessedMessageContent::ApplicationMessage(data) = m.into_content() else {
        panic!("expected OpenMLS application message")
    };
    assert_eq!(data.into_bytes(), expected);
}

fn reject(p: &OpenMlsRustCrypto, g: &mut MlsGroup, msg: MlsMessageIn, expected: ValidationError) {
    let result = g.process_message(p, msg.try_into_protocol_message().unwrap());
    assert!(
        matches!(result,Err(ProcessMessageError::ValidationError(e)) if e==expected),
        "unexpected acceptance or rejection reason"
    );
}

fn schedule(open_first: bool) {
    let p = OpenMlsRustCrypto::default();
    let key = SignatureKeyPair::generate(p.crypto(), OPEN.signature_algorithm()).unwrap();
    let signer = key.signer(p.crypto());
    let (cred, _, cfg) = open_config(&key);
    let mut g = MlsGroup::new(&p, &signer, &cfg, cred).unwrap();
    let mut first = Peer::start(if open_first {
        "open-first"
    } else {
        "reference-first"
    });
    let kp = first.key_package(&p, b"reference");
    let old_key = kp.leaf_node().signature_key().clone();
    let (_, welcome, _) = g.add_members(&p, &signer, &[kp]).unwrap();
    g.merge_pending_commit(&p).unwrap();
    g = reload_open(&p, g, 1, 2, false);
    first.put(&welcome);
    first.put(&g.create_message(&p, &signer, b"old from OpenMLS").unwrap());
    let expired = first.get();

    let update = g
        .self_update(&p, &signer, LeafNodeParameters::default())
        .unwrap()
        .into_commit();
    g.merge_pending_commit(&p).unwrap();
    g = reload_open(&p, g, 2, 2, false);
    first.put(&update);
    first.put(&g.create_message(&p, &signer, b"late from OpenMLS").unwrap());
    let late = first.get();
    merge_open(&mut g, &p, first.get());
    g = reload_open(&p, g, 3, 2, false);

    let ours = g
        .self_update(&p, &signer, LeafNodeParameters::default())
        .unwrap()
        .into_commit();
    g = reload_open(&p, g, 3, 2, true);
    first.put(&ours);
    let theirs = first.get();
    if open_first {
        g.merge_pending_commit(&p).unwrap();
        reject(&p, &mut g, theirs, ValidationError::WrongEpoch);
    } else {
        g.clear_pending_commit(p.storage()).unwrap();
        merge_open(&mut g, &p, theirs);
    }
    g = reload_open(&p, g, 4, 2, false);
    reject(
        &p,
        &mut g,
        expired,
        ValidationError::UnableToDecrypt(MessageDecryptionError::SecretTreeError(
            SecretTreeError::TooDistantInThePast,
        )),
    );
    open_app(&p, &mut g, late.clone(), 1, b"late from reference");
    g = reload_open(&p, g, 4, 2, false);
    reject(
        &p,
        &mut g,
        late,
        ValidationError::UnableToDecrypt(MessageDecryptionError::SecretTreeError(
            SecretTreeError::SecretReuseError,
        )),
    );
    let before_join = g.create_message(&p, &signer, b"ordered").unwrap();
    first.put(&before_join);
    open_app(&p, &mut g, first.get(), 1, b"confirmed");

    let mut second = Peer::start("survivor");
    let kp = second.key_package(&p, b"survivor");
    let (add, welcome, _) = g.add_members(&p, &signer, &[kp]).unwrap();
    g.merge_pending_commit(&p).unwrap();
    g = reload_open(&p, g, 5, 3, false);
    first.put(&add);
    second.put(&welcome);
    second.put(&before_join);
    let three = g.create_message(&p, &signer, b"three").unwrap();
    first.put(&three);
    second.put(&three);
    open_app(&p, &mut g, first.get(), 1, b"original present");
    open_app(&p, &mut g, second.get(), 2, b"survivor present");

    let (remove, _, _) = g
        .remove_members(&p, &signer, &[LeafNodeIndex::new(1)])
        .unwrap();
    g.merge_pending_commit(&p).unwrap();
    g = reload_open(&p, g, 6, 2, false);
    first.put(&remove);
    second.put(&remove);
    let post = g.create_message(&p, &signer, b"after removal").unwrap();
    first.put(&post);
    second.put(&post);

    merge_open(&mut g, &p, second.get());
    g = reload_open(&p, g, 7, 2, false);
    let previous = g.create_message(&p, &signer, b"rotated").unwrap();
    second.put(&previous);
    open_app(&p, &mut g, second.get(), 2, b"survived");

    // A new process with the same synthetic label has a different key. The
    // fixture explicitly authorizes a new Add, never implicit identity recovery.
    let mut replacement = Peer::start("replacement");
    let kp = replacement.key_package(&p, b"reference");
    assert!(kp.leaf_node().signature_key() != &old_key);
    let (add, welcome, _) = g.add_members(&p, &signer, &[kp]).unwrap();
    g.merge_pending_commit(&p).unwrap();
    g = reload_open(&p, g, 8, 3, false);
    second.put(&add);
    replacement.put(&welcome);
    replacement.put(&previous);
    let roster = g.create_message(&p, &signer, b"new roster").unwrap();
    first.put(&roster);
    first.finish();
    second.put(&roster);
    replacement.put(&roster);
    open_app(&p, &mut g, second.get(), 2, b"roster confirmed");
    open_app(&p, &mut g, replacement.get(), 1, b"fresh join");
    second.finish();
    replacement.finish();
    println!(
        "PASS isolated suite=0x0021 openmls_commit_first={open_first} final_epoch=8 members=3"
    );
}

pub(super) fn run() {
    for first in [true, false] {
        schedule(first);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_frames() {
        let bytes = vec![17; LIMIT];
        let mut pipe = vec![];
        send(&mut pipe, &bytes).unwrap();
        send(&mut pipe, &[2]).unwrap();
        let mut stream = pipe.as_slice();
        assert_eq!(receive(&mut stream).unwrap(), bytes);
        assert_eq!(receive(&mut stream).unwrap(), [2]);
        eof(stream);
    }

    #[test]
    fn incomplete_or_invalid_frames() {
        for bytes in [&[][..], &[0, 0, 0], &[0, 0, 0, 2, 1]] {
            assert_eq!(
                receive(bytes).unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
        }
        for size in [0, LIMIT as u32 + 1, u32::MAX] {
            assert_eq!(
                receive(&size.to_be_bytes()[..]).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
        for bytes in [vec![], vec![0; LIMIT + 1]] {
            assert_eq!(
                send(io::sink(), &bytes).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }
}
