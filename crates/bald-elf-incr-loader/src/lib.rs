//! Exact cold ownership of allocated CET scalar loader sites.
#![forbid(unsafe_code)]
use bald_relink_reuse::{Key, Session};
use std::sync::Arc;
const MAGIC: &[u8; 8] = b"BCETLD01";
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Site {
    pub section: u32,
    pub ordinal: u32,
    pub address: u64,
    /// Absolute RELA file offset, or a proved packed RELR site.
    pub row: Option<u64>,
}
fn number(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes.try_into().unwrap())
}
fn key(generation: [u8; 16], path: &str, member: &str) -> [u8; 16] {
    let mut key = Key::default();
    key.bytes(b"elf-cet-loader-source-v1");
    key.bytes(&generation);
    key.bytes(path.as_bytes());
    key.bytes(member.as_bytes());
    key.finish()
}
pub fn record(
    session: &Session,
    generation: [u8; 16],
    path: &str,
    member: &str,
    sites: Vec<Site>,
) -> Option<()> {
    if generation == [0; 16] {
        return None;
    }
    session.record(key(generation, path, member), &encode(sites)?);
    Some(())
}
pub fn load(
    session: &Session,
    generation: [u8; 16],
    path: &str,
    member: &str,
) -> Option<Arc<[u8]>> {
    session.retained(key(generation, path, member))
}
pub fn encode(mut sites: Vec<Site>) -> Option<Vec<u8>> {
    sites.sort_unstable_by_key(|site| (site.section, site.ordinal));
    let mut bytes = Vec::with_capacity(16usize.checked_add(sites.len().checked_mul(24)?)?);
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(&(sites.len() as u64).to_le_bytes());
    for site in sites {
        if site.row == Some(u64::MAX) {
            return None;
        }
        bytes.extend_from_slice(&site.section.to_le_bytes());
        bytes.extend_from_slice(&site.ordinal.to_le_bytes());
        bytes.extend_from_slice(&site.address.to_le_bytes());
        bytes.extend_from_slice(&site.row.unwrap_or(u64::MAX).to_le_bytes());
    }
    View::parse(&bytes)?;
    Some(bytes)
}
#[derive(Clone, Copy)]
pub struct View<'a> {
    bytes: &'a [u8],
}
impl<'a> View<'a> {
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        if bytes.get(..8)? != MAGIC {
            return None;
        }
        let count = usize::try_from(number(bytes.get(8..16)?)).ok()?;
        let rows = bytes.get(16..)?;
        if rows.len() != count.checked_mul(24)? {
            return None;
        }
        let view = Self { bytes: rows };
        let mut previous = None;
        for row in rows.as_chunks::<24>().0 {
            let site = Self::site(row);
            let current = (site.section, site.ordinal);
            if previous.is_some_and(|old| old >= current) {
                return None;
            }
            site.address.checked_add(8)?;
            if let Some(row) = site.row {
                row.checked_add(24)?;
            }
            previous = Some(current);
        }
        Some(view)
    }
    fn site(row: &[u8; 24]) -> Site {
        Site {
            section: u32::from_le_bytes(row[..4].try_into().unwrap()),
            ordinal: u32::from_le_bytes(row[4..8].try_into().unwrap()),
            address: number(&row[8..16]),
            row: (number(&row[16..]) != u64::MAX).then(|| number(&row[16..])),
        }
    }
    pub fn get(&self, section: u32, ordinal: u32) -> Option<Site> {
        let rows = self.bytes.as_chunks::<24>().0;
        let index = rows
            .binary_search_by_key(&(section, ordinal), |row| {
                let site = Self::site(row);
                (site.section, site.ordinal)
            })
            .ok()?;
        Some(Self::site(&rows[index]))
    }
}
/// Check the one exact loader row, including its current selected S+A.
/// Packed RELR owns no independent addend: its image field is repaired by
/// the caller's authenticated last-writer byte mask instead.
pub fn repair(
    site: Site,
    image: &[u8],
    address: u64,
    old: u64,
    new: u64,
) -> Option<Option<(u64, u64)>> {
    if site.address != address {
        return None;
    }
    site.address.checked_add(8)?;
    let Some(offset) = site.row else {
        return Some(None);
    };
    let start = usize::try_from(offset).ok()?;
    let row = image.get(start..start.checked_add(24)?)?;
    if number(&row[..8]) != address
        || number(&row[8..16]) != u64::from(bald_elf_types::R_X86_64_RELATIVE)
        || number(&row[16..]) != old
    {
        return None;
    }
    Some((old != new).then_some((offset.checked_add(16)?, new)))
}
