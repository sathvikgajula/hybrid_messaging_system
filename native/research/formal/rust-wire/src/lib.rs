//! Verification entry point for the exact RES interop parser.
#[path = "../../../openmls/interop/src/wire.rs"]
pub mod wire;
#[path = "../../../bundles/fragment.rs"]
pub mod fragment;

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

    #[kani::proof]
    fn sparse_bounds() {
        use super::fragment::{fits, HEADER, MAX_WIRE};
        let mtu = usize::from(kani::any::<u16>());
        let total = usize::from(kani::any::<u16>());
        let offset = usize::from(kani::any::<u16>());
        let length: usize = kani::any();
        if fits(mtu, total, offset, length) {
            assert!(mtu >= 104 && mtu <= 192 && total <= MAX_WIRE);
            assert!(length > HEADER && length <= mtu && offset < total);
            assert!(offset + (length - HEADER) <= total);
            assert!(length == mtu || offset + (length - HEADER) == total);
        }
    }

    // All headers and payload tails up to four bytes, including short
    // outputs. Check an arbitrary byte to cover the entire destination.
    #[kani::proof]
    fn sparse_tail_roundtrip() {
        let bytes: [u8; 40] = kani::any();
        let n = usize::from(kani::any::<u8>());
        let cap = usize::from(kani::any::<u8>());
        let i = usize::from(kani::any::<u8>());
        kani::assume(n <= 40 && cap <= 40 && i < 40);
        if let Some(f) = super::fragment::parse(&bytes[..n], 120) {
            let mut out = [0x5a; 40];
            let len = f.encode(120, &mut out[..cap]);
            if cap < n {
                assert!(len.is_none());
                assert!(out[i] == 0x5a);
            } else {
                assert!(len == Some(n));
                assert!(out[i] == if i < n { bytes[i] } else { 0x5a });
            }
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

    fn reencode(s: &Snapshot<'_>) -> Vec<u8> {
        let mut bytes = s.epoch.to_be_bytes().to_vec();
        bytes.push(u8::from(s.group.is_some()) + u8::from(s.pending.is_some()));
        for data in [s.group, s.previous[0].map(|x| x.1),
                     s.previous[1].map(|x| x.1), s.pending].into_iter().flatten() {
            bytes.extend_from_slice(&(data.len() as u32).to_be_bytes());
            bytes.extend_from_slice(data);
        }
        bytes
    }

    #[test]
    fn sparse_partial_tail_and_all_prefixes() {
        use super::fragment::*;
        let mut frame = [1u8; 39];
        frame[32..34].copy_from_slice(&87u16.to_be_bytes());
        frame[34..36].copy_from_slice(&84u16.to_be_bytes());
        let parsed = parse(&frame, 120).unwrap();
        let mut out = [0u8; 39];
        for n in 0..frame.len() {
            assert!(parse(&frame[..n], 120).is_none());
            assert!(parsed.encode(120, &mut out[..n]).is_none());
            assert_eq!(out, [0; 39]);
        }
        assert_eq!(parsed.encode(120, &mut out), Some(39));
        assert_eq!(out, frame);
    }

    fn check(epoch: u64, status: u8, body: &[u8]) {
        let mut bytes = encode(epoch, status, body);
        let s = snapshot(&bytes).unwrap();
        assert_eq!(reencode(&s), bytes);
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
            fn sparse_canonical_wire(
                mtu in 104..=192usize, size in 1..=4096usize,
                index in 0..=63usize, digest in any::<[u8;32]>(), byte in any::<u8>()
            ) {
                use super::super::fragment::*;
                let stride = mtu - HEADER;
                let at = index % size.div_ceil(stride) * stride;
                let body = vec![byte; stride.min(size-at)];
                let p = Fragment { digest: &digest, total: size as u16, offset: at as u16, data: &body };
                let mut out = [0u8;193];
                let n = p.encode(mtu, &mut out).unwrap();
                prop_assert_eq!(parse(&out[..n], mtu), Some(p));
                prop_assert_eq!(parse(&out[..n+1], mtu), None);
                for len in 0..n { prop_assert_eq!(parse(&out[..len], mtu), None); }
            }

            #[test]
            fn sparse_tail_arbitrary_origin(
                digest in any::<[u8;32]>(), blocks in 0..=47u16,
                data in prop::collection::vec(any::<u8>(), 1..=84), cap in 0..=120usize
            ) {
                use super::super::fragment::*;
                let offset = blocks * 84;
                let total = offset + data.len() as u16;
                let part = Fragment { digest: &digest, total, offset, data: &data };
                let mut out = [0x5a;120];
                let len = HEADER + data.len();
                if cap < len {
                    prop_assert!(part.encode(120, &mut out[..cap]).is_none());
                    prop_assert_eq!(out, [0x5a;120]);
                } else {
                    prop_assert_eq!(part.encode(120, &mut out[..cap]), Some(len));
                    prop_assert_eq!(parse(&out[..len], 120), Some(part));
                    prop_assert!(out[len..].iter().all(|&b| b == 0x5a));
                }
            }

            #[test]
            fn arbitrary_body_and_frame_headers(
                bytes in prop::collection::vec(any::<u8>(), 0..512),
                raw in any::<u32>()
            ) {
                let decoded = frame_len(raw.to_be_bytes());
                prop_assert_eq!(decoded.ok(), (1..=LIMIT as u32).contains(&raw).then_some(raw as usize));
                if let Ok(s) = snapshot(&bytes) {
                    prop_assert_eq!(reencode(&s), bytes.clone());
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
