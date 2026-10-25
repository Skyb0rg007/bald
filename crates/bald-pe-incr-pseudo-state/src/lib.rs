//! Exact source ownership for MinGW runtime pseudo-relocation tables.
//! Only auto-import links construct this ledger; unchanged owners remain borrowed.
#![forbid(unsafe_code)]
use std::collections::BTreeMap;

pub mod aliases;
pub mod candidates;
pub mod providers;
const MAGIC: &[u8; 8] = b"BPEPSEU4";
const HEADER: usize = 96;
const DIRECTORY: usize = 40;
const ROW: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Table {
    pub output: u32,
    pub rva: u32,
    pub used: u32,
    pub capacity: u32,
}
impl Table {
    pub fn end(self) -> Option<u32> {
        self.rva
            .checked_add(12)?
            .checked_add(self.used.checked_mul(12)?)
    }
    fn valid(self) -> bool {
        self.used <= self.capacity
            && self.end().is_some()
            && self
                .rva
                .checked_add(12)
                .and_then(|start| start.checked_add(self.capacity.checked_mul(12)?))
                .is_some()
    }
}

/// Canonical IAT identity and exact source spelling stay distinct: a real
/// definition overriding the source alias removes its runtime relocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Site {
    pub import: u128,
    pub source: u128,
    pub section: u128,
    pub offset: u32,
    pub bits: u32,
    pub rva: u32,
    pub ordinal: u32,
}
impl Site {
    fn valid(self) -> bool {
        matches!(self.bits, 32 | 64)
            && self.offset.checked_add(self.bits / 8).is_some()
            && self.rva.checked_add(self.bits / 8).is_some()
    }
    fn encode(self, out: &mut Vec<u8>) {
        for key in [self.import, self.source, self.section] {
            out.extend_from_slice(&key.to_le_bytes());
        }
        for word in [self.offset, self.bits, self.rva, self.ordinal] {
            out.extend_from_slice(&word.to_le_bytes());
        }
    }
    fn decode(bytes: &[u8]) -> Option<Self> {
        let key = |at| {
            Some(u128::from_le_bytes(
                bytes.get(at..at + 16)?.try_into().ok()?,
            ))
        };
        let site = Self {
            import: key(0)?,
            source: key(16)?,
            section: key(32)?,
            offset: word(bytes, 48)?,
            bits: word(bytes, 52)?,
            rva: word(bytes, 56)?,
            ordinal: word(bytes, 60)?,
        };
        site.valid().then_some(site)
    }
}

/// Directory checks cover ownership and coordinates without decoding unrelated
/// source rows. Each owner's payload is independently checked on first use.
#[derive(Clone, Copy)]
pub struct View<'a> {
    bytes: &'a [u8],
    pub table: Table,
    pub bounds: [u128; 2],
    /// Four forced raw-bound spellings, GNU start/end, then GNU size.
    /// Input definitions can retain ownership of the three GNU spellings.
    pub owned: u8,
    owners: usize,
    aliases: aliases::View<'a>,
    providers: providers::View<'a>,
}
impl<'a> View<'a> {
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        if bytes.get(..8)? != MAGIC {
            return None;
        }
        let table = Table {
            output: word(bytes, 8)?,
            rva: word(bytes, 12)?,
            used: word(bytes, 16)?,
            capacity: word(bytes, 20)?,
        };
        if !table.valid() {
            return None;
        }
        let flags = word(bytes, 24)?;
        if flags & !127 != 0 {
            return None;
        }
        let owned = (flags & 127) as u8;
        if owned > 127 || owned & 15 != 15 {
            return None;
        }
        let bounds = [
            u128::from_le_bytes(bytes.get(32..48)?.try_into().ok()?),
            u128::from_le_bytes(bytes.get(48..64)?.try_into().ok()?),
        ];
        let owners = number(bytes, 64)?;
        let end = HEADER.checked_add(owners.checked_mul(DIRECTORY)?)?;
        let directory = bytes.get(HEADER..end)?;
        let (aliases, alias_end) = aliases::View::parse(bytes, end, word(bytes, 28)? as usize)?;
        let end = alias_end.checked_add(number(bytes, 88)?)?;
        let providers = providers::View::parse(bytes.get(alias_end..end)?)?;
        if directory_checksum(
            bytes,
            end - providers.encoded().len() + providers.authenticated_len(),
        )? != bytes.get(72..88)?
        {
            return None;
        }
        let mut last = None;
        let mut next = end;
        let mut total = 0u32;
        for row in directory.as_chunks::<DIRECTORY>().0 {
            let owner = word(row, 0)?;
            let count = word(row, 4)?;
            let offset = number(row, 8)?;
            let len = number(row, 16)?;
            if owner == u32::MAX
                || last.is_some_and(|old| old >= owner)
                || count == 0
                || offset != next
                || len != (count as usize).checked_mul(ROW)?
            {
                return None;
            }
            next = next.checked_add(len)?;
            if next > bytes.len() {
                return None;
            }
            total = total.checked_add(count)?;
            last = Some(owner);
        }
        if next != bytes.len() || total != table.used {
            return None;
        }
        Some(Self {
            bytes,
            table,
            bounds,
            owned,
            owners,
            aliases,
            providers,
        })
    }
    pub fn aliases(self) -> aliases::View<'a> {
        self.aliases
    }
    pub fn provider_name(self, key: u128) -> Option<&'a [u8]> {
        self.providers.get(key)
    }
    /// Update generator ownership without decoding unrelated source payloads.
    /// Their independent checksums remain attached to their unchanged bytes.
    pub fn rebind(self, aliases: &[aliases::Alias]) -> Option<Vec<u8>> {
        self.metadata(aliases, self.providers.encoded())
    }
    pub fn rebind_providers<'n>(
        self,
        aliases: &[aliases::Alias],
        providers: impl Iterator<Item = (u128, &'n [u8])>,
    ) -> Option<Vec<u8>> {
        self.metadata(aliases, &providers::encode(providers, self.providers)?)
    }
    pub fn scopes(self) -> Option<bald_pe_incr_pseudo_scopes::View<'a>> {
        self.providers.scopes()
    }
    pub fn rebind_scopes(self, scopes: &[u8]) -> Option<Vec<u8>> {
        let aliases = self.aliases.rows().collect::<Vec<_>>();
        self.metadata(&aliases, &self.providers.replace_scopes(scopes)?)
    }
    fn metadata(self, aliases: &[aliases::Alias], providers: &[u8]) -> Option<Vec<u8>> {
        let encoded = aliases::encode(aliases)?;
        let provider_len = u64::try_from(providers.len()).ok()?;
        let directory = HEADER.checked_add(self.owners.checked_mul(DIRECTORY)?)?;
        let previous = directory
            .checked_add(self.aliases.encoded_len())?
            .checked_add(self.providers.encoded().len())?;
        let payload = directory
            .checked_add(encoded.len())?
            .checked_add(providers.len())?;
        let rows = self.bytes.get(previous..)?;
        let mut out = Vec::with_capacity(payload.checked_add(rows.len())?);
        out.extend_from_slice(self.bytes.get(..directory)?);
        out[24..28].copy_from_slice(&u32::from(self.owned).to_le_bytes());
        out[88..96].copy_from_slice(&provider_len.to_le_bytes());
        out[28..32].copy_from_slice(&u32::try_from(aliases.len()).ok()?.to_le_bytes());
        for row in out[HEADER..].as_chunks_mut::<DIRECTORY>().0 {
            let offset = number(row, 8)?
                .checked_sub(previous)?
                .checked_add(payload)?;
            row[8..16].copy_from_slice(&(offset as u64).to_le_bytes());
        }
        out.extend_from_slice(&encoded);
        out.extend_from_slice(providers);
        out.extend_from_slice(rows);
        let checksum = directory_checksum(
            &out,
            payload - providers.len() + providers::View::parse(providers)?.authenticated_len(),
        )?;
        out[72..88].copy_from_slice(&checksum);
        Some(out)
    }
    pub fn owners(self) -> impl ExactSizeIterator<Item = u32> + 'a {
        self.bytes[HEADER..HEADER + self.owners * DIRECTORY]
            .as_chunks::<DIRECTORY>()
            .0
            .iter()
            .map(|row| word(row, 0).unwrap())
    }
    /// Absence means no sites; corrupt rows are distinct from absence.
    pub fn sites(self, owner: u32) -> Option<Vec<Site>> {
        let rows = self.bytes[HEADER..HEADER + self.owners * DIRECTORY]
            .as_chunks::<DIRECTORY>()
            .0;
        let Ok(index) = rows.binary_search_by_key(&owner, |row| word(row, 0).unwrap()) else {
            return Some(Vec::new());
        };
        let row = &rows[index];
        let at = number(row, 8)?;
        let len = number(row, 16)?;
        let bytes = self.bytes.get(at..at.checked_add(len)?)?;
        if checksum(bytes) != row.get(24..40)? {
            return None;
        }
        bytes
            .as_chunks::<ROW>()
            .0
            .iter()
            .map(|row| Site::decode(row))
            .collect()
    }
    pub fn valid_indices(self, objects: usize, outputs: usize) -> bool {
        (self.table.output as usize) < outputs
            && self
                .owners()
                .last()
                .is_none_or(|owner| (owner as usize) < objects)
    }
    pub fn valid_extent(self, output_rva: u64, size: u64) -> bool {
        u64::from(self.table.rva)
            .checked_sub(output_rva)
            .and_then(|at| {
                at.checked_add(12)?
                    .checked_add(u64::from(self.table.capacity).checked_mul(12)?)
            })
            .is_some_and(|end| end <= size)
    }
    /// Replace only completed source owners, including explicit empty rows for
    /// retired owners. Verify old ownership before dropping superseded records.
    pub fn replace(self, table: Table, replacements: &BTreeMap<u32, Vec<Site>>) -> Option<Vec<u8>> {
        let mut owners = BTreeMap::new();
        for owner in self.owners() {
            owners.insert(owner, self.sites(owner)?);
        }
        for (&owner, rows) in replacements {
            owners.insert(owner, rows.clone());
        }
        record_metadata(
            table,
            self.bounds,
            self.owned,
            &owners,
            &self.aliases.rows().collect::<Vec<_>>(),
            self.providers.encoded(),
        )
    }
    /// A patch first compares affected owners. Ordinary body edits need no
    /// regeneration or scan of other owners' runtime records.
    pub fn changed(self, replacements: &BTreeMap<u32, Vec<Site>>) -> Option<bool> {
        let mut changed = false;
        for (&owner, rows) in replacements {
            if owner == u32::MAX || rows.iter().any(|site| !site.valid()) {
                return None;
            }
            changed |= self.sites(owner)? != *rows;
        }
        Some(changed)
    }
}

/// Preserve full-writer object/section/relocation order, including duplicate
/// records. Neither sorting by RVA nor deduplicating changes runtime ordering.
pub fn record(
    table: Table,
    bounds: [u128; 2],
    owned: u8,
    owners: &BTreeMap<u32, Vec<Site>>,
) -> Option<Vec<u8>> {
    record_with_aliases(table, bounds, owned, owners, &[])
}
pub fn record_with_aliases(
    table: Table,
    bounds: [u128; 2],
    owned: u8,
    owners: &BTreeMap<u32, Vec<Site>>,
    aliases: &[aliases::Alias],
) -> Option<Vec<u8>> {
    record_metadata(table, bounds, owned, owners, aliases, &[])
}
fn record_metadata(
    table: Table,
    bounds: [u128; 2],
    owned: u8,
    owners: &BTreeMap<u32, Vec<Site>>,
    aliases: &[aliases::Alias],
    providers: &[u8],
) -> Option<Vec<u8>> {
    providers::View::parse(providers)?;
    let provider_len = u64::try_from(providers.len()).ok()?;
    if !table.valid() || owned > 127 || owned & 15 != 15 || owners.contains_key(&u32::MAX) {
        return None;
    }
    let nonempty: Vec<_> = owners.iter().filter(|(_, rows)| !rows.is_empty()).collect();
    let total = nonempty.iter().try_fold(0u32, |n, (_, rows)| {
        n.checked_add(u32::try_from(rows.len()).ok()?)
    })?;
    if total != table.used {
        return None;
    }
    let directory_end = HEADER.checked_add(nonempty.len().checked_mul(DIRECTORY)?)?;
    let alias_bytes = aliases::encode(aliases)?;
    let payload = directory_end
        .checked_add(alias_bytes.len())?
        .checked_add(providers.len())?;
    let size = payload.checked_add(usize::try_from(total).ok()?.checked_mul(ROW)?)?;
    let mut out = Vec::new();
    out.try_reserve_exact(size).ok()?;
    out.resize(directory_end, 0);
    out.extend_from_slice(&alias_bytes);
    out.extend_from_slice(providers);
    out[..8].copy_from_slice(MAGIC);
    for (at, value) in [
        (8, table.output),
        (12, table.rva),
        (16, table.used),
        (20, table.capacity),
    ] {
        out[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    out[24..28].copy_from_slice(&u32::from(owned).to_le_bytes());
    out[88..96].copy_from_slice(&provider_len.to_le_bytes());
    out[28..32].copy_from_slice(&u32::try_from(aliases.len()).ok()?.to_le_bytes());
    out[32..48].copy_from_slice(&bounds[0].to_le_bytes());
    out[48..64].copy_from_slice(&bounds[1].to_le_bytes());
    out[64..72].copy_from_slice(&(nonempty.len() as u64).to_le_bytes());
    for (index, (&owner, rows)) in nonempty.into_iter().enumerate() {
        if rows.iter().any(|site| !site.valid()) {
            return None;
        }
        let start = out.len();
        for &row in rows {
            row.encode(&mut out);
        }
        let hash = checksum(&out[start..]);
        let at = HEADER + index * DIRECTORY;
        out[at..at + 4].copy_from_slice(&owner.to_le_bytes());
        out[at + 4..at + 8].copy_from_slice(&(rows.len() as u32).to_le_bytes());
        out[at + 8..at + 16].copy_from_slice(&(start as u64).to_le_bytes());
        out[at + 16..at + 24].copy_from_slice(&((rows.len() * ROW) as u64).to_le_bytes());
        out[at + 24..at + 40].copy_from_slice(&hash);
    }
    let hash = directory_checksum(
        &out,
        payload - providers.len() + providers::View::parse(providers)?.authenticated_len(),
    )?;
    out[72..88].copy_from_slice(&hash);
    Some(out)
}
fn word(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        data.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}
fn number(data: &[u8], at: usize) -> Option<usize> {
    usize::try_from(u64::from_le_bytes(
        data.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
    .ok()
}
fn checksum(bytes: &[u8]) -> [u8; 16] {
    twox_hash::XxHash3_128::oneshot(bytes).to_le_bytes()
}

fn directory_checksum(bytes: &[u8], end: usize) -> Option<[u8; 16]> {
    let mut hash = twox_hash::XxHash3_128::new();
    hash.write(bytes.get(..72)?);
    hash.write(bytes.get(88..HEADER)?);
    hash.write(bytes.get(HEADER..end)?);
    Some(hash.finish_128().to_le_bytes())
}

/// The MinGW v2 wire format, including the mandatory empty twelve-byte table.
/// The caller resolves canonical IAT identities against the current bindings.
pub fn runtime_table(sites: &[Site], mut iat: impl FnMut(u128) -> Option<u32>) -> Option<Vec<u8>> {
    let size = 12usize.checked_add(sites.len().checked_mul(12)?)?;
    let mut out = Vec::new();
    out.try_reserve_exact(size).ok()?;
    out.extend_from_slice(&[0u8; 8]);
    out.extend_from_slice(&1u32.to_le_bytes());
    for &site in sites {
        if !site.valid() {
            return None;
        }
        for word in [iat(site.import)?, site.rva, site.bits] {
            out.extend_from_slice(&word.to_le_bytes());
        }
    }
    Some(out)
}
