//! Verification entry point for the exact RES interop parser.
#[path = "../../../openmls/interop/src/wire.rs"]
pub mod wire;

#[cfg(kani)]
mod proofs {
    use super::wire::*;

    #[kani::proof]
    fn every_frame_header() {
        let raw: u32 = kani::any();
        match frame_len(raw.to_be_bytes()) {
            Ok(n) => {
                assert!(n >= 1 && n <= LIMIT);
                assert!(n as u32 == raw);
            }
            Err(_) => assert!(raw == 0 || raw > LIMIT as u32),
        }
    }

    // 29 bytes suffice to exercise all four frame slots with nonempty data.
    // Explore all shorter inputs, all epoch/tag values and arbitrary lengths.
    #[kani::proof]
    fn snapshot_prefixes_up_to_32() {
        let data: [u8; 32] = kani::any();
        let count: usize = kani::any();
        kani::assume(count <= data.len());
        if let Ok(s) = snapshot(&data[..count]) {
            assert!(count >= 9);
            assert!(s.epoch > 0 && data[8] <= 2);
            assert!(s.group.is_some() == (data[8] != 0));
            assert!(s.pending.is_some() == (data[8] == 2));
            assert!(s.previous[0].is_some() == (s.group.is_some() && s.epoch > 2));
            assert!(s.previous[1].is_some() == (s.group.is_some() && s.epoch > 1));
            let span = |body: &[u8]| {
                assert!(!body.is_empty() && body.len() <= LIMIT);
                4 + body.len()
            };
            let total = 9
                + s.group.map_or(0, span)
                + s.previous[0].map_or(0, |(_, b)| span(b))
                + s.previous[1].map_or(0, |(_, b)| span(b))
                + s.pending.map_or(0, span);
            assert!(total == count);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::wire::*;

    fn encode(epoch: u64, status: u8, body: &[u8]) -> Vec<u8> {
        let mut bytes = epoch.to_be_bytes().to_vec();
        bytes.push(status);
        let mut append = |payload: &[u8]| {
            bytes.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            bytes.extend_from_slice(payload);
        };
        if status != 0 {
            append(body);
            for id in epoch.saturating_sub(2).max(1)..epoch {
                append(&id.to_be_bytes());
            }
            if status == 2 {
                append(b"pending");
            }
        }
        bytes
    }

    fn check(epoch: u64, status: u8, body: &[u8]) {
        let mut bytes = encode(epoch, status, body);
        let s = snapshot(&bytes).unwrap();
        assert_eq!(s.epoch, epoch);
        assert_eq!(s.group, (status != 0).then_some(body));
        assert_eq!(s.pending, (status == 2).then_some(&b"pending"[..]));
        let mut prior = s.previous.into_iter().flatten();
        if status != 0 {
            for id in epoch.saturating_sub(2).max(1)..epoch {
                assert_eq!(prior.next(), Some((id, &id.to_be_bytes()[..])));
            }
        }
        assert_eq!(prior.count(), 0);
        for n in 0..bytes.len() {
            assert!(snapshot(&bytes[..n]).is_err());
        }
        bytes.push(0);
        assert_eq!(snapshot(&bytes).err(), Some(Invalid::Trailing));
    }

    #[test]
    fn every_transition_including_max_epoch() {
        for epoch in [1, 2, 3, 4, u64::MAX] {
            for status in 0..=2 {
                check(epoch, status, b"group");
            }
        }
    }

    #[test]
    fn noncanonical_and_incomplete() {
        for (epoch, tag) in [(0, 0), (0, 1), (1, 3), (1, 255)] {
            assert_eq!(
                snapshot(&encode(epoch, tag, &[1])).err(),
                Some(Invalid::Header)
            );
        }
        for n in [0, LIMIT as u32 + 1, u32::MAX] {
            let mut bytes = encode(1, 1, &[1]);
            bytes[9..13].copy_from_slice(&n.to_be_bytes());
            assert_eq!(snapshot(&bytes).err(), Some(Invalid::Length));
        }
        assert_eq!(frame_len((LIMIT as u32).to_be_bytes()), Ok(LIMIT));
        let mut bytes = encode(1, 1, &[1]);
        bytes[9..13].copy_from_slice(&(LIMIT as u32).to_be_bytes());
        assert_eq!(snapshot(&bytes).err(), Some(Invalid::Truncated));
    }

    #[test]
    fn total_size_limit_includes_metadata() {
        let mut bytes = encode(1, 1, &vec![1; LIMIT - 13]);
        assert_eq!(snapshot(&bytes).unwrap().group.unwrap().len(), LIMIT - 13);
        bytes.push(1);
        assert_eq!(snapshot(&bytes).err(), Some(Invalid::Length));
    }

    #[cfg(feature = "properties")]
    mod generated {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #[test]
            fn roundtrip_and_all_prefixes(
                epoch in 1..=u64::MAX,
                status in 0..=2u8,
                body in prop::collection::vec(any::<u8>(), 1..=256)
            ) {
                check(epoch, status, &body);
            }

            #[test]
            fn arbitrary_body_and_frame_headers(
                bytes in prop::collection::vec(any::<u8>(), 0..512),
                raw in any::<u32>()
            ) {
                let decoded = frame_len(raw.to_be_bytes());
                prop_assert_eq!(decoded.ok(), (1..=LIMIT as u32).contains(&raw).then_some(raw as usize));
                if let Ok(s) = snapshot(&bytes) {
                    let frames = [s.group, s.previous[0].map(|p| p.1),
                                  s.previous[1].map(|p| p.1), s.pending];
                    let mut consumed = 9;
                    for frame in frames.into_iter().flatten() {
                        prop_assert!(!frame.is_empty() && frame.len() <= LIMIT);
                        consumed += 4 + frame.len();
                    }
                    prop_assert_eq!(consumed, bytes.len());
                }
            }
        }
    }
}
