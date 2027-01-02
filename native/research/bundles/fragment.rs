//! Independent RES decoder for the exact 36-byte sparse envelope.
//! A parsed fragment is unauthenticated until full D2b verification.
pub const HEADER: usize = 36;
pub const MAX_WIRE: usize = 4096;

#[derive(Debug, PartialEq, Eq)]
pub struct Fragment<'a> {
    pub digest: &'a [u8; 32],
    pub total: u16,
    pub offset: u16,
    pub data: &'a [u8],
}

pub fn fits(mtu: usize, total: usize, offset: usize, size: usize) -> bool {
    if !(104..=192).contains(&mtu) || total > MAX_WIRE || offset >= total {
        return false;
    }
    let stride = mtu - HEADER;
    offset % stride == 0 && size == HEADER + stride.min(total - offset)
}

pub fn parse(bytes: &[u8], mtu: usize) -> Option<Fragment<'_>> {
    let (head, data) = bytes.split_first_chunk::<HEADER>()?;
    let total = u16::from_be_bytes([head[32], head[33]]);
    let offset = u16::from_be_bytes([head[34], head[35]]);
    if !fits(mtu, total.into(), offset.into(), bytes.len()) {
        return None;
    }
    Some(Fragment { digest: head.first_chunk()?, total, offset, data })
}

impl Fragment<'_> {
    pub fn encode(&self, mtu: usize, out: &mut [u8]) -> Option<usize> {
        let size = HEADER.checked_add(self.data.len())?;
        if !fits(mtu, self.total.into(), self.offset.into(), size) {
            return None;
        }
        let target = out.get_mut(..size)?;
        target[..32].copy_from_slice(self.digest);
        target[32..34].copy_from_slice(&self.total.to_be_bytes());
        target[34..36].copy_from_slice(&self.offset.to_be_bytes());
        target[HEADER..].copy_from_slice(self.data);
        Some(size)
    }
}
