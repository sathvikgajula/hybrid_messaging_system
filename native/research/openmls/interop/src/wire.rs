//! RES interop framing and the plaintext format inside an authenticated
//! reference snapshot. No provider or I/O is needed to validate the layout.
pub const LIMIT: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Invalid {
    Length,
    Header,
    Truncated,
    Trailing,
}

pub fn frame_len(header: [u8; 4]) -> Result<usize, Invalid> {
    let n = usize::try_from(u32::from_be_bytes(header)).map_err(|_| Invalid::Length)?;
    if n == 0 || n > LIMIT {
        return Err(Invalid::Length);
    }
    Ok(n)
}

fn take_frame<'a>(cursor: &mut &'a [u8]) -> Result<&'a [u8], Invalid> {
    let (len, body) = cursor.split_first_chunk::<4>().ok_or(Invalid::Truncated)?;
    let (frame, rest) = body
        .split_at_checked(frame_len(*len)?)
        .ok_or(Invalid::Truncated)?;
    *cursor = rest;
    Ok(frame)
}

// Retired snapshots carry no frames. Active snapshots retain at most two
// preceding epochs, oldest first, and optionally one pending wire message.
pub struct Snapshot<'a> {
    pub epoch: u64,
    pub group: Option<&'a [u8]>,
    pub previous: [Option<(u64, &'a [u8])>; 2],
    pub pending: Option<&'a [u8]>,
}

pub fn snapshot(bytes: &[u8]) -> Result<Snapshot<'_>, Invalid> {
    if bytes.len() > LIMIT {
        return Err(Invalid::Length);
    }
    let (raw, rest) = bytes.split_first_chunk::<8>().ok_or(Invalid::Truncated)?;
    let (&status, mut input) = rest.split_first().ok_or(Invalid::Truncated)?;
    let epoch = u64::from_be_bytes(*raw);
    if epoch == 0 || status > 2 {
        return Err(Invalid::Header);
    }
    let mut parsed = Snapshot {
        epoch,
        group: None,
        previous: [None, None],
        pending: None,
    };
    if status != 0 {
        parsed.group = Some(take_frame(&mut input)?);
        if epoch > 2 {
            parsed.previous[0] = Some((epoch - 2, take_frame(&mut input)?));
        }
        if epoch > 1 {
            parsed.previous[1] = Some((epoch - 1, take_frame(&mut input)?));
        }
        if status == 2 {
            parsed.pending = Some(take_frame(&mut input)?);
        }
    }
    if !input.is_empty() {
        return Err(Invalid::Trailing);
    }
    Ok(parsed)
}
