//! Bounded source-owner and name-definer rows, authenticated by the derived store.
use bald_cache_codec::{Cursor, write_u64, write_usize};
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    pub key: u128,
    pub value: u32,
    pub ty: u16,
    pub kind: u8,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Owner {
    pub guard: u64,
    pub fixed: u64,
    pub bindings: Vec<Binding>,
    pub alignments: Vec<Alignment>,
}
impl Owner {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(40 + 23 * self.bindings.len() + 24 * self.alignments.len());
        b.extend_from_slice(b"PEABSOW3");
        write_u64(&mut b, self.guard);
        write_u64(&mut b, self.fixed);
        write_usize(&mut b, self.bindings.len());
        for binding in &self.bindings {
            b.extend_from_slice(&binding.key.to_le_bytes());
            b.extend_from_slice(&binding.value.to_le_bytes());
            b.extend_from_slice(&binding.ty.to_le_bytes());
            b.push(binding.kind);
        }
        write_usize(&mut b, self.alignments.len());
        for row in &self.alignments {
            b.extend_from_slice(&row.key.to_le_bytes());
            write_u64(&mut b, row.value);
        }
        b
    }
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut c = Cursor::new(bytes);
        if c.take(8)? != b"PEABSOW3" {
            return None;
        }
        let row = Self {
            guard: c.word()?,
            fixed: c.word()?,
            bindings: c.list(23, |c| {
                Some(Binding {
                    key: u128::from_le_bytes(c.array()?),
                    value: u32::from_le_bytes(c.array()?),
                    ty: u16::from_le_bytes(c.array()?),
                    kind: c.take(1)?[0],
                })
            })?,
            alignments: c.list(24, |c| {
                let row = Alignment {
                    key: u128::from_le_bytes(c.array()?),
                    value: c.word()?,
                };
                valid_alignment(row.value).then_some(row)
            })?,
        };
        (c.is_done()
            && !row.alignments.windows(2).any(|p| p[0].key >= p[1].key)
            && row.bindings.iter().all(|b| matches!(b.kind, 1 | 3))
            && !row.bindings.windows(2).any(|p| p[0].key >= p[1].key))
        .then_some(row)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Definer {
    pub owner: u32,
    pub guard: u64,
    pub kind: u8,
    pub value: u32,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Alignment {
    pub key: u128,
    pub value: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Aligner {
    pub owner: u32,
    pub guard: u64,
    pub value: u64,
}
fn valid_alignment(value: u64) -> bool {
    value.is_power_of_two() && value < (1u64 << 32)
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Selection {
    pub alignment: u64,
    pub rows: Vec<Definer>,
    pub aligners: Vec<Aligner>,
}
pub fn encode_definers(rows: &[Definer]) -> Vec<u8> {
    encode_selection(1, rows, &[])
}
pub fn encode_selection(alignment: u64, rows: &[Definer], aligners: &[Aligner]) -> Vec<u8> {
    let mut b = Vec::with_capacity(32 + 17 * rows.len() + 20 * aligners.len());
    b.extend_from_slice(b"PEABSDF4");
    write_u64(&mut b, alignment);
    write_usize(&mut b, rows.len());
    for row in rows {
        b.extend_from_slice(&row.owner.to_le_bytes());
        b.push(row.kind);
        b.extend_from_slice(&row.value.to_le_bytes());
        write_u64(&mut b, row.guard);
    }
    write_usize(&mut b, aligners.len());
    for row in aligners {
        b.extend_from_slice(&row.owner.to_le_bytes());
        write_u64(&mut b, row.value);
        write_u64(&mut b, row.guard);
    }
    b
}
pub fn decode_definers(bytes: &[u8]) -> Option<Vec<Definer>> {
    Some(decode_selection(bytes)?.rows)
}
pub fn decode_selection(bytes: &[u8]) -> Option<Selection> {
    let mut c = Cursor::new(bytes);
    if c.take(8)? != b"PEABSDF4" {
        return None;
    }
    let alignment = c.word()?;
    if alignment != 0 && !alignment.is_power_of_two() {
        return None;
    }
    let rows = c.list(17, |c| {
        let row = Definer {
            owner: u32::from_le_bytes(c.array()?),
            kind: c.take(1)?[0],
            value: u32::from_le_bytes(c.array()?),
            guard: c.word()?,
        };
        matches!(row.kind, 1..=3).then_some(row)
    })?;
    let aligners = c.list(20, |c| {
        let row = Aligner {
            owner: u32::from_le_bytes(c.array()?),
            value: c.word()?,
            guard: c.word()?,
        };
        valid_alignment(row.value).then_some(row)
    })?;
    (c.is_done()
        && !rows.windows(2).any(|p| p[0].owner >= p[1].owner)
        && !aligners.windows(2).any(|p| p[0].owner >= p[1].owner))
    .then_some(Selection {
        alignment,
        rows,
        aligners,
    })
}

impl Owner {
    pub fn indexed(&self, generation: [u8; 16], owner: u32) -> Option<Vec<crate::Record>> {
        crate::encode(
            generation,
            owner,
            self.guard,
            self.bindings
                .iter()
                .map(|b| crate::Fact {
                    name: b.key,
                    kind: b.kind,
                    value: u64::from(b.value),
                })
                .chain(self.alignments.iter().map(|a| crate::Fact {
                    name: a.key,
                    kind: 4,
                    value: a.value,
                }))
                .collect(),
        )
    }
}
