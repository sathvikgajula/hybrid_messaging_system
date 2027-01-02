//! Two clean kernel boots of an isolated test guest. The controller pins
//! one checkpoint digest off the guest disk. This does not supply a hardware
//! counter or protect against restoring the entire controller.
use super::*;
use sha2::{Digest, Sha256};
use std::{fs::File, os::unix::fs::OpenOptionsExt};

const NAME: &str = "handoff.bin";
const MAGIC: &[u8] = b"Sealed-RES:0021:cold-v1";

fn anchor(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn prepare(path: &str) -> ! {
    let mut s = Supervisor {
        admin: Fixture::new(path),
        key: custody::Slot::new(b"mls-rs"),
    };
    s.act("join", None);
    s.admin.epoch(1, 2);
    s.status(1, 1);
    let from_rs = s.ask("send");
    let from_open = s.admin.one("send", None);
    let proposal = s.ask("stage");
    s.status(1, 2);
    s.refuse("send", None, 75);
    assert_eq!(s.admin.pins.len(), 6);
    let mut checkpoint = Vec::new();
    send(&mut checkpoint, MAGIC).unwrap();
    for field in &s.admin.pins {
        send(&mut checkpoint, field).unwrap();
    }
    for field in [
        s.admin.key.checkpoint(),
        s.key.checkpoint(),
        s.admin.snapshot(),
        fs::read(s.file()).unwrap(),
        from_rs,
        from_open,
        proposal,
    ] {
        send(&mut checkpoint, &field).unwrap();
    }
    let mut file = File::options()
        .write(true)
        .mode(0o600)
        .create_new(true)
        .open(NAME)
        .unwrap();
    file.write_all(&checkpoint).unwrap();
    file.sync_all().unwrap();
    File::open(".").unwrap().sync_all().unwrap();
    println!("SEALED_ANCHOR={}", anchor(&checkpoint));
    std::io::stdout().flush().unwrap();
    // Keep both token objects. No process or in-memory provider survives.
    std::process::exit(0);
}

fn resume(path: &str) {
    let file = File::open(NAME).unwrap();
    let mut checkpoint = Vec::new();
    let limit = 14 * (crate::wire::LIMIT + 4);
    file.take(limit as u64 + 1)
        .read_to_end(&mut checkpoint)
        .unwrap();
    assert!(checkpoint.len() <= limit);
    // Authenticate the whole journal before interpreting any key selector.
    if anchor(&checkpoint) != std::env::var("SEALED_ANCHOR").unwrap() {
        std::process::exit(72);
    }
    let mut input = checkpoint.as_slice();
    assert_eq!(receive(&mut input).unwrap(), MAGIC);
    let pins: Vec<_> = (0..6).map(|_| receive(&mut input).unwrap()).collect();
    let mut fields: Vec<_> = (0..7).map(|_| receive(&mut input).unwrap()).collect();
    eof(input);
    let proposal = fields.pop().unwrap();
    let from_open = fields.pop().unwrap();
    let from_rs = fields.pop().unwrap();
    // Use a fresh scratch directory. Never trust a path from the disk.
    let mut admin = Fixture::new(path);
    admin.pins = pins;
    admin.key = custody::Slot::restore(b"openmls", &fields[0]);
    let mut s = Supervisor {
        admin,
        key: custody::Slot::restore(b"mls-rs", &fields[1]),
    };
    fs::write(s.admin.dir.join("admin.slgs"), &fields[2]).unwrap();
    fs::write(s.file(), &fields[3]).unwrap();
    s.admin.epoch(1, 2);
    s.status(1, 2);
    assert_eq!(proposal, s.ask("pending"));
    s.refuse("send", None, 75);
    s.refuse("app", Some(&from_open), 75);
    s.admin.call("after-sync", Some(&proposal), 0);
    s.admin.unchanged("refuse-replay", &proposal);
    s.act("confirm", None);
    s.status(2, 1);
    s.admin.epoch(2, 2);
    s.admin.call("receive", Some(&from_rs), 0);
    s.admin.unchanged("refuse", &from_rs);
    assert_eq!(s.request("app", Some(&from_open), "ok", 0).unwrap(), [1]);
    s.refuse("replay", Some(&from_open), 0);
    let fresh = s.ask("send");
    s.admin.call("receive", Some(&fresh), 0);
    let fresh = s.admin.one("send", None);
    assert_eq!(s.request("app", Some(&fresh), "ok", 0).unwrap(), [1]);
    drop(s);
    println!("SEALED_RESUMED=0021 epoch=2 prior=2 fresh=2 replays_refused=3");
}

pub(crate) fn cold_guest(path: &str, phase: &str) {
    assert_eq!(std::env::var("SEALED_DISPOSABLE_VM").unwrap(), "two-boots");
    match phase {
        "prepare" => prepare(path),
        "resume" => resume(path),
        _ => panic!("unknown guest phase"),
    }
}
