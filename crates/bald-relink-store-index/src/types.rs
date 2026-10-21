pub type Key = [u8; 16];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Location {
    pub offset: usize,
    pub len: usize,
    pub digest: Key,
}
impl Location {
    pub fn new(offset: usize, bytes: &[u8]) -> Self {
        Self {
            offset,
            len: bytes.len(),
            digest: twox_hash::XxHash3_128::oneshot(bytes).to_le_bytes(),
        }
    }
    pub fn end(self) -> Option<usize> {
        self.offset.checked_add(self.len)
    }
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 32 {
            return None;
        }
        Some(Self {
            offset: usize::try_from(u64::from_le_bytes(bytes[..8].try_into().ok()?)).ok()?,
            len: usize::try_from(u64::from_le_bytes(bytes[8..16].try_into().ok()?)).ok()?,
            digest: bytes[16..].try_into().ok()?,
        })
    }
    pub fn encode(self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.offset as u64).to_le_bytes());
        out.extend_from_slice(&(self.len as u64).to_le_bytes());
        out.extend_from_slice(&self.digest);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Entry {
    pub key: Key,
    pub value: Location,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Page {
    pub first: Key,
    pub last: Key,
    pub location: Location,
    pub count: usize,
    /// Original store accounting: 48 metadata bytes plus each payload length.
    pub logical: usize,
}
impl Page {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 80 {
            return None;
        }
        let result = Self {
            first: bytes[..16].try_into().ok()?,
            last: bytes[16..32].try_into().ok()?,
            location: Location::decode(&bytes[32..64])?,
            count: usize::try_from(u64::from_le_bytes(bytes[64..72].try_into().ok()?)).ok()?,
            logical: usize::try_from(u64::from_le_bytes(bytes[72..80].try_into().ok()?)).ok()?,
        };
        (result.first <= result.last
            && (64..=64 << 10).contains(&result.location.len)
            && result.location.end().is_some()
            && result.count != 0
            && result.logical >= result.count.checked_mul(49)?)
        .then_some(result)
    }
    pub fn encode(self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.first);
        out.extend_from_slice(&self.last);
        self.location.encode(out);
        out.extend_from_slice(&(self.count as u64).to_le_bytes());
        out.extend_from_slice(&(self.logical as u64).to_le_bytes());
    }
}
