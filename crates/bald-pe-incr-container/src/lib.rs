//! A PE32 state's small auxiliary records share its atomic publication.
//! Fixed prefix capacities let ordinary patches keep the immutable name table
//! and update counts without moving it. Oversized counts spill to side files.
/// Raw state version shared by the encoder and its optional PE32 container.
pub const STATE_MAGIC: &[u8; 8] = b"BPEINC13";
pub const PSEUDO_STATE_MAGIC: &[u8; 8] = b"BPEINC14";
pub const ORDERED_STATE_MAGIC: &[u8; 8] = b"BPEINC15";
pub const ORDERED_PSEUDO_STATE_MAGIC: &[u8; 8] = b"BPEINC16";
pub fn has_order(bytes: &[u8]) -> bool {
    matches!(bytes.get(..8), Some(magic) if magic == ORDERED_STATE_MAGIC || magic == ORDERED_PSEUDO_STATE_MAGIC)
}
pub fn has_pseudo(bytes: &[u8]) -> Option<bool> {
    match bytes.get(..8)? {
        magic if magic == STATE_MAGIC || magic == ORDERED_STATE_MAGIC => Some(false),
        magic if magic == PSEUDO_STATE_MAGIC || magic == ORDERED_PSEUDO_STATE_MAGIC => Some(true),
        _ => None,
    }
}
/// Read the capability tag through either a raw state or its PE32 prefix,
/// without copying or decoding the immutable name table.
pub fn recorded_pseudo(bytes: &[u8]) -> Option<bool> {
    let (state, _) = payload(bytes)?;
    has_pseudo(state)
}
const MAGIC: &[u8; 8] = b"BPEBNDL1";
const HEADER: usize = 72;
fn number(bytes: &[u8], at: usize) -> Option<usize> {
    usize::try_from(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?)).ok()
}
fn put(bytes: &mut [u8], at: usize, n: usize) {
    bytes[at..at + 8].copy_from_slice(&(n as u64).to_le_bytes());
}

pub struct View<'a> {
    bytes: &'a [u8],
    pub state_at: usize,
    snapshot_len: usize,
    sizes: [usize; 2],
    capacities: [usize; 2],
    flags: usize,
}
impl<'a> View<'a> {
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        if bytes.get(..8)? != MAGIC {
            return None;
        }
        let state_at = number(bytes, 8)?;
        let snapshot_len = number(bytes, 16)?;
        let sizes = [number(bytes, 24)?, number(bytes, 32)?];
        let capacities = [number(bytes, 40)?, number(bytes, 48)?];
        let flags = number(bytes, 56)?;
        let end = HEADER
            .checked_add(snapshot_len)?
            .checked_add(capacities[0])?
            .checked_add(capacities[1])?;
        if flags > 3
            || state_at != end
            || end > bytes.len()
            || sizes.iter().zip(capacities).any(|(&len, cap)| len > cap)
        {
            return None;
        }
        Some(Self {
            bytes,
            state_at,
            snapshot_len,
            sizes,
            capacities,
            flags,
        })
    }
    pub fn snapshot(&self) -> Option<&'a [u8]> {
        (self.flags & 1 != 0).then(|| &self.bytes[HEADER..HEADER + self.snapshot_len])
    }
    pub fn counts(&self) -> Option<[&'a [u8]; 2]> {
        if self.flags & 2 == 0 {
            return None;
        }
        let at = HEADER + self.snapshot_len;
        Some([
            &self.bytes[at..at + self.sizes[0]],
            &self.bytes[at + self.capacities[0]..at + self.capacities[0] + self.sizes[1]],
        ])
    }
    pub fn churn(&self) -> [u8; 8] {
        self.bytes[64..72].try_into().unwrap()
    }

    /// Prefix edits, and full tables to publish separately if either outgrows
    /// its prefix capacity. The ordinary state tail follows the fixed prefix.
    pub fn update(
        &self,
        snapshot: Option<&[u8]>,
        counts: Option<&[FileWrites; 2]>,
    ) -> Option<Updates> {
        let mut flags = self.flags & 2;
        let mut writes = Vec::new();
        if let Some(snapshot) = snapshot {
            if snapshot.len() != self.snapshot_len {
                return None;
            }
            writes.push((HEADER as u64, snapshot.to_vec()));
            flags |= 1;
        }
        let mut spill = None;
        if let Some(counts) = counts
            && self.flags & 2 != 0
        {
            let mut header = self.bytes[..HEADER].to_vec();
            let at = HEADER + self.snapshot_len;
            let offsets = [at, at + self.capacities[0]];
            if counts
                .iter()
                .zip(self.capacities)
                .all(|(c, cap)| c.1 <= cap as u64)
            {
                for (i, (edits, len)) in counts.iter().enumerate() {
                    put(&mut header, 24 + i * 8, *len as usize);
                    for (offset, bytes) in edits {
                        let end = offset.checked_add(bytes.len() as u64)?;
                        if end > *len {
                            return None;
                        }
                        writes.push(((offsets[i] as u64).checked_add(*offset)?, bytes.clone()));
                    }
                }
            } else {
                let old = self.counts()?;
                let mut tables = [Vec::new(), Vec::new()];
                for (i, (edits, len)) in counts.iter().enumerate() {
                    let len = usize::try_from(*len).ok()?;
                    if len > 1 << 30 {
                        return None;
                    }
                    tables[i] = old[i].to_vec();
                    tables[i].resize(len, 0);
                    for (offset, bytes) in edits {
                        let offset = usize::try_from(*offset).ok()?;
                        tables[i]
                            .get_mut(offset..offset.checked_add(bytes.len())?)?
                            .copy_from_slice(bytes);
                    }
                }
                spill = Some(tables);
                flags &= !2;
            }
            put(&mut header, 56, flags);
            writes.push((0, header));
        }
        // A narrow snapshot remains active; any general replacement retires it.
        if flags != self.flags && !writes.iter().any(|w| w.0 == 0) {
            writes.push((56, (flags as u64).to_le_bytes().to_vec()));
        }
        Some(Updates { writes, spill })
    }
}
pub type FileWrites = (Vec<(u64, Vec<u8>)>, u64);
pub struct Updates {
    pub writes: Vec<(u64, Vec<u8>)>,
    pub spill: Option<[Vec<u8>; 2]>,
}

/// Raw states have no prefix. Reject an unreadable packed prefix rather than
/// interpreting its bytes as a raw state.
pub fn payload(bytes: &[u8]) -> Option<(&[u8], usize)> {
    if bytes.get(..8) != Some(MAGIC) {
        return Some((bytes, 0));
    }
    let view = View::parse(bytes)?;
    Some((&bytes[view.state_at..], view.state_at))
}

/// Bound packing to small metadata. Existing large-image stores retain their
/// independently mapped tables, so a patch never copies them to grow a prefix.
pub fn pack(
    state: &[u8],
    snapshot: &[u8],
    counts: Option<&[Vec<u8>; 2]>,
    churn: u64,
) -> Option<Vec<u8>> {
    let machine_at = 16usize.checked_add(number(state, 8)?)?;
    if has_pseudo(state).is_none()
        || number(state, machine_at)? != 0x14c
        || state.len() > 1 << 20
        || snapshot.len() > 1 << 16
        || counts.is_some_and(|c| c.iter().any(|v| v.len() > 1 << 16))
    {
        return None;
    }
    let sizes = counts.map_or([0, 0], |c| [c[0].len(), c[1].len()]);
    let caps = sizes.map(|len| {
        if len == 0 {
            0
        } else {
            len.next_multiple_of(4096)
        }
    });
    let start = HEADER + snapshot.len() + caps[0] + caps[1];
    let mut bytes = vec![0; start];
    bytes[..8].copy_from_slice(MAGIC);
    for (at, n) in [
        (8, start),
        (16, snapshot.len()),
        (24, sizes[0]),
        (32, sizes[1]),
        (40, caps[0]),
        (48, caps[1]),
        (56, if counts.is_some() { 3 } else { 1 }),
    ] {
        put(&mut bytes, at, n);
    }
    bytes[64..72].copy_from_slice(&churn.to_le_bytes());
    bytes[HEADER..HEADER + snapshot.len()].copy_from_slice(snapshot);
    if let Some(counts) = counts {
        let at = HEADER + snapshot.len();
        bytes[at..at + sizes[0]].copy_from_slice(&counts[0]);
        let at = at + caps[0];
        bytes[at..at + sizes[1]].copy_from_slice(&counts[1]);
    }
    bytes.extend_from_slice(state);
    Some(bytes)
}
