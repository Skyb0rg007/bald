use crate::{Id, empty};
pub(super) struct Page<'a> {
    rows: &'a [[u8; 24]],
    data: &'a [u8],
}
impl<'a> Page<'a> {
    fn key(row: &[u8; 24]) -> u128 {
        u128::from_le_bytes(row[..16].try_into().expect("fixed row"))
    }
    fn value(&self, row: &[u8; 24]) -> Option<&'a [u8]> {
        let start = u32::from_le_bytes(row[16..20].try_into().ok()?) as usize;
        let size = u32::from_le_bytes(row[20..].try_into().ok()?) as usize;
        if size == 0 {
            return None;
        }
        self.data.get(start..start.checked_add(size)?)
    }
    pub(super) fn get(&self, key: u128) -> Option<Option<&'a [u8]>> {
        match self.rows.binary_search_by_key(&key, Self::key) {
            Ok(i) => Some(Some(self.value(&self.rows[i])?)),
            Err(_) => Some(None),
        }
    }
    pub(super) fn first(&self) -> Option<(u128, &'a [u8])> {
        let row = self.rows.first()?;
        Some((Self::key(row), self.value(row)?))
    }
    pub(super) fn rows(&self) -> Option<Vec<(u128, Vec<u8>)>> {
        self.rows
            .iter()
            .map(|r| Some((Self::key(r), self.value(r)?.to_vec())))
            .collect()
    }
}
pub(super) enum Node<'a> {
    Page(Page<'a>),
    Branch {
        at: u8,
        representative: u128,
        left: Id,
        right: Id,
    },
}
impl<'a> Node<'a> {
    pub(super) fn new(bytes: &'a [u8]) -> Option<Self> {
        match *bytes.first()? {
            1 => {
                let count = u32::from_le_bytes(bytes.get(1..5)?.try_into().ok()?) as usize;
                if count == 0 {
                    return None;
                }
                let end = 5usize.checked_add(count.checked_mul(24)?)?;
                let (rows, rest) = bytes.get(5..end)?.as_chunks::<24>();
                // Initial construction sorts and rejects duplicates; each point
                // update preserves that order. The committed content hash
                // authenticates those immutable rows, like state-map bases.
                if !rest.is_empty() {
                    return None;
                }
                Some(Self::Page(Page {
                    rows,
                    data: bytes.get(end..)?,
                }))
            }
            2 if bytes.len() == 50 && bytes[1] < 128 => {
                let left = bytes[18..34].try_into().ok()?;
                let right = bytes[34..50].try_into().ok()?;
                if left == empty() || right == empty() || left == [0; 16] || right == [0; 16] {
                    return None;
                }
                Some(Self::Branch {
                    at: bytes[1],
                    representative: u128::from_le_bytes(bytes[2..18].try_into().ok()?),
                    left,
                    right,
                })
            }
            _ => None,
        }
    }
}
pub(super) fn page(rows: &[(u128, Vec<u8>)]) -> Option<Vec<u8>> {
    let mut bytes = vec![1];
    bytes.extend_from_slice(&u32::try_from(rows.len()).ok()?.to_le_bytes());
    let mut data = Vec::new();
    for (key, value) in rows {
        bytes.extend_from_slice(&key.to_le_bytes());
        bytes.extend_from_slice(&u32::try_from(data.len()).ok()?.to_le_bytes());
        bytes.extend_from_slice(&u32::try_from(value.len()).ok()?.to_le_bytes());
        data.extend_from_slice(value);
    }
    bytes.extend_from_slice(&data);
    Some(bytes)
}
pub(super) fn branch(at: u8, representative: u128, left: Id, right: Id) -> Vec<u8> {
    let mut bytes = vec![2, at];
    bytes.extend_from_slice(&representative.to_le_bytes());
    bytes.extend_from_slice(&left);
    bytes.extend_from_slice(&right);
    bytes
}
