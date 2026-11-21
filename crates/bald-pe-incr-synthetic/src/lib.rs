//! Current linker-owned PE metadata, independent of user load-config fields.
use bald_cache_codec::{Cursor, write_blob, write_usize};
use bald_pe_guard_proof::{Bytes, Proof, Rows};
use std::collections::BTreeMap;

pub const TABLE_NAMES: [&[u8]; 5] = [
    b"___guard_fids_table",
    b"___guard_iat_table",
    b"___guard_longjmp_table",
    b"___guard_eh_cont_table",
    b"___safe_se_handler_table",
];
pub const COUNT_NAMES: [&[u8]; 5] = [
    b"___guard_fids_count",
    b"___guard_iat_count",
    b"___guard_longjmp_count",
    b"___guard_eh_cont_count",
    b"___safe_se_handler_count",
];
pub const FLAGS_NAME: &[u8] = b"___guard_flags";
pub const FLAGS_OWNED: u16 = 1 << 10;
pub fn mangle(name: &[u8], pe32: bool) -> &[u8] {
    if pe32 { name } else { &name[1..] }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Table {
    pub rva: u32,
    pub count: u32,
    pub capacity: u32,
}

/// The guard policies a link enabled: one per table of `Guard::tables`,
/// in its order, and whether SafeSEH was forced off. The state file stores
/// them as one byte, bit `kind` for each table and bit 5 for no-SEH.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Policies(u8);

impl Policies {
    pub(crate) const FIDS: usize = 0;
    pub(crate) const IAT: usize = 1;
    pub const LONGJMP: usize = 2;
    pub const EHCONT: usize = 3;
    pub const SAFESEH: usize = 4;
    const NO_SEH: u8 = 1 << 5;
    const TABLES: u8 = (1 << 5) - 1;

    /// Control flow guard enables the FID and IAT tables, and with them
    /// optionally the longjmp and EH continuation tables.
    pub fn new(cf: Option<(bool, bool)>, safe_seh: bool) -> Self {
        let tables = [
            (cf.is_some(), Self::FIDS),
            (cf.is_some(), Self::IAT),
            (cf.is_some_and(|(longjmp, _)| longjmp), Self::LONGJMP),
            (cf.is_some_and(|(_, ehcont)| ehcont), Self::EHCONT),
            (safe_seh, Self::SAFESEH),
        ];
        Self(tables.into_iter().filter(|&(on, _)| on).fold(0, |bits, (_, kind)| bits | 1 << kind))
    }

    /// Decode the stored byte, rejecting unknown bits.
    pub fn from_bits(bits: u8) -> Option<Self> {
        (bits & !(Self::TABLES | Self::NO_SEH) == 0).then_some(Self(bits))
    }

    pub fn bits(self) -> u8 {
        self.0
    }

    /// Whether table `kind` (`Policies::FIDS`..=`Policies::SAFESEH`) is enabled.
    pub fn table(self, kind: usize) -> bool {
        self.0 & (1 << kind) != 0
    }

    /// Whether control flow guard is on: its FID table is enabled.
    pub fn cf(self) -> bool {
        self.table(Self::FIDS)
    }

    pub fn any_table(self) -> bool {
        self.0 & Self::TABLES != 0
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Whether the link forced SafeSEH off.
    pub fn no_seh(self) -> bool {
        self.0 & Self::NO_SEH != 0
    }

    pub fn force_no_seh(&mut self) {
        self.0 |= Self::NO_SEH;
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Guard<'a> {
    /// Enabled policies.
    pub active: Policies,
    /// Table/count globals owned by the linker, plus GuardFlags bit 10.
    pub owned: u16,
    pub flags: u32,
    pub tables: [Table; 5],
    /// Input definitions visible before each canonical table is generated:
    /// (owner, RVA, output). Empty tables reveal these definitions again.
    pub origins: [Option<(u32, u32, u32)>; 5],
    pub cf_owners: Vec<u32>,
    pub delay: Vec<(u32, u32)>,
    pub slots: Vec<(u32, u32)>,
    pub proof: Proof<'a>,
    pub owners: [BTreeMap<u32, Rows<'a>>; 5],
    pub counts: [BTreeMap<u32, u32>; 5],
    pub pending: BTreeMap<u128, Vec<u32>>,
    /// Sorted name keys of the definitions in executable sections that are
    /// not an input's COFF function: an address an uninstrumented object
    /// takes of one is no FID, as lld-link decides.
    pub untyped: Vec<u128>,
}
impl<'a> Guard<'a> {
    /// Remove one proven loader cell, preserving the alignment origins of
    /// surviving cells on both sides of a coalesced range.
    pub fn retire_slot(&mut self, rva: u32, width: u32) -> Option<()> {
        if !matches!(width, 4 | 8) {
            return None;
        }
        let end = rva.checked_add(width)?;
        let at = self.slots.partition_point(|row| row.0 <= rva).checked_sub(1)?;
        let (first, last) = self.slots[at];
        if end > last || !(rva - first).is_multiple_of(width) {
            return None;
        }
        match (first < rva, end < last) {
            (true, true) => {
                self.slots[at].1 = rva;
                self.slots.insert(at + 1, (end, last));
            }
            (true, false) => self.slots[at].1 = rva,
            (false, true) => self.slots[at].0 = end,
            (false, false) => {
                self.slots.remove(at);
            }
        }
        Some(())
    }
    pub fn valid_indices(&self, objects: usize, outputs: usize) -> bool {
        self.origins.iter().flatten().all(|&(owner, _, out)| (owner as usize) < objects && (out as usize) < outputs)
            && self.cf_owners.last().is_none_or(|&owner| (owner as usize) < objects)
            && self.pending.values().all(|users| users.last().is_none_or(|&owner| (owner as usize) < objects))
            && self.owners.iter().enumerate().all(|(kind, owners)| {
                owners.range(..u32::MAX).next_back().is_none_or(|(&owner, _)| (owner as usize) < objects)
                    && (kind == 0 || !owners.contains_key(&u32::MAX))
            })
    }
    pub fn merge_slots(&mut self) {
        self.slots.sort_unstable();
        let mut len = 0;
        for i in 0..self.slots.len() {
            let row = self.slots[i];
            if len != 0 && row.0 <= self.slots[len - 1].1 {
                self.slots[len - 1].1 = self.slots[len - 1].1.max(row.1);
            } else {
                self.slots[len] = row;
                len += 1;
            }
        }
        self.slots.truncate(len);
    }
    pub fn encode_option(value: Option<&Self>, out: &mut Vec<u8>) {
        write_usize(out, usize::from(value.is_some()));
        let Some(value) = value else {
            return;
        };
        out.push(value.active.bits());
        out.extend_from_slice(&value.owned.to_le_bytes());
        out.extend_from_slice(&value.flags.to_le_bytes());
        for table in value.tables {
            out.extend_from_slice(&table.rva.to_le_bytes());
            out.extend_from_slice(&table.count.to_le_bytes());
            out.extend_from_slice(&table.capacity.to_le_bytes());
        }
        for origin in value.origins {
            write_usize(out, usize::from(origin.is_some()));
            if let Some((owner, rva, output)) = origin {
                out.extend_from_slice(&owner.to_le_bytes());
                out.extend_from_slice(&rva.to_le_bytes());
                out.extend_from_slice(&output.to_le_bytes());
            }
        }
        write_usize(out, value.slots.len());
        for &(start, end) in &value.slots {
            out.extend_from_slice(&start.to_le_bytes());
            out.extend_from_slice(&end.to_le_bytes());
        }
        write_usize(out, value.delay.len());
        for &(iat, thunk) in &value.delay {
            out.extend_from_slice(&iat.to_le_bytes());
            out.extend_from_slice(&thunk.to_le_bytes());
        }
        for kind in 0..5 {
            write_usize(out, value.owners[kind].len());
            for (&owner, rows) in &value.owners[kind] {
                out.extend_from_slice(&owner.to_le_bytes());
                out.extend_from_slice(&rows.hash);
                out.extend_from_slice(&rows.count.to_le_bytes());
                write_blob(out, rows.data.bytes());
            }
            write_usize(out, value.counts[kind].len());
            for (&rva, &count) in &value.counts[kind] {
                out.extend_from_slice(&rva.to_le_bytes());
                out.extend_from_slice(&count.to_le_bytes());
            }
        }
        write_usize(out, value.pending.len());
        for (key, owners) in &value.pending {
            out.extend_from_slice(&key.to_le_bytes());
            write_usize(out, owners.len());
            for owner in owners {
                out.extend_from_slice(&owner.to_le_bytes());
            }
        }
        write_usize(out, value.cf_owners.len());
        for owner in &value.cf_owners {
            out.extend_from_slice(&owner.to_le_bytes());
        }
        write_usize(out, value.untyped.len());
        for key in &value.untyped {
            out.extend_from_slice(&key.to_le_bytes());
        }
    }
    pub fn decode_option(c: &mut Cursor<'a>, seed: &'a [u8]) -> Option<Option<Self>> {
        if !c.flag()? {
            return Some(None);
        }
        let active = Policies::from_bits(c.array::<1>()?[0])?;
        let owned = u16::from_le_bytes(c.array()?);
        let flags = u32::from_le_bytes(c.array()?);
        if owned & !2047 != 0 {
            return None;
        }
        let mut tables = [Table::default(); 5];
        for table in &mut tables {
            table.rva = u32::from_le_bytes(c.array()?);
            table.count = u32::from_le_bytes(c.array()?);
            table.capacity = u32::from_le_bytes(c.array()?);
            if (table.rva == 0) != (table.capacity == 0) || table.count > table.capacity {
                return None;
            }
        }
        let mut origins = [None; 5];
        for origin in &mut origins {
            if c.flag()? {
                *origin = Some((
                    u32::from_le_bytes(c.array()?),
                    u32::from_le_bytes(c.array()?),
                    u32::from_le_bytes(c.array()?),
                ));
            }
        }
        let mut slots = Vec::new();
        for _ in 0..c.count(8)? {
            let start = u32::from_le_bytes(c.array()?);
            let end = u32::from_le_bytes(c.array()?);
            if start == 0 || start >= end {
                return None;
            }
            slots.push((start, end));
        }
        if slots.windows(2).any(|w| w[0].1 >= w[1].0) {
            return None;
        }
        let mut delay = Vec::new();
        for _ in 0..c.count(8)? {
            let row = (u32::from_le_bytes(c.array()?), u32::from_le_bytes(c.array()?));
            if row.0 == 0 || row.1 == 0 {
                return None;
            }
            delay.push(row);
        }
        if delay.windows(2).any(|w| w[0].0 >= w[1].0) {
            return None;
        }
        let proof = Proof::borrowed(seed)?;
        let mut owners: [BTreeMap<u32, Rows<'a>>; 5] = std::array::from_fn(|_| BTreeMap::new());
        let mut counts: [BTreeMap<u32, u32>; 5] = std::array::from_fn(|_| BTreeMap::new());
        for kind in 0..5 {
            for _ in 0..c.count(32)? {
                let owner = u32::from_le_bytes(c.array()?);
                let hash = c.array()?;
                let count = u32::from_le_bytes(c.array()?);
                let data = Bytes::Borrowed(c.blob()?);
                if owners[kind].last_key_value().is_some_and(|(&old, _)| old >= owner) {
                    return None;
                }
                owners[kind].insert(owner, Rows { hash, count, data });
            }
            for _ in 0..c.count(8)? {
                let rva = u32::from_le_bytes(c.array()?);
                let count = u32::from_le_bytes(c.array()?);
                if counts[kind].last_key_value().is_some_and(|(&old, _)| old >= rva) {
                    return None;
                }
                counts[kind].insert(rva, count);
            }
        }
        let mut pending = BTreeMap::new();
        for _ in 0..c.count(24)? {
            let key = u128::from_le_bytes(c.array()?);
            let mut users = Vec::new();
            for _ in 0..c.count(4)? {
                users.push(u32::from_le_bytes(c.array()?));
            }
            if users.is_empty()
                || users.windows(2).any(|w| w[0] >= w[1])
                || pending.last_key_value().is_some_and(|(&old, _)| old >= key)
            {
                return None;
            }
            pending.insert(key, users);
        }
        let mut cf_owners = Vec::new();
        for _ in 0..c.count(4)? {
            cf_owners.push(u32::from_le_bytes(c.array()?));
        }
        if cf_owners.windows(2).any(|w| w[0] >= w[1]) {
            return None;
        }
        let mut untyped = Vec::new();
        for _ in 0..c.count(16)? {
            untyped.push(u128::from_le_bytes(c.array()?));
        }
        if untyped.windows(2).any(|w| w[0] >= w[1]) {
            return None;
        }
        Some(Some(Self {
            active,
            owned,
            flags,
            tables,
            origins,
            cf_owners,
            delay,
            slots,
            proof,
            owners,
            counts,
            pending,
            untyped,
        }))
    }
}
