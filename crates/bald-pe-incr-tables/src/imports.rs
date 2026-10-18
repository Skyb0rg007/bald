//! A new import directory for a patch that adds imports: the image's
//! descriptors, then one per DLL of the added imports with its own lookup
//! table, address table and names.

/// An import a patch adds: the DLL, the name (by ordinal when `None`), and
/// the hint or ordinal.
pub struct Added<'a> {
    pub dll: &'a str,
    pub name: Option<&'a str>,
    pub hint: u16,
}

pub struct Directory {
    pub bytes: Vec<u8>,
    /// The descriptor table's size, for the import data directory.
    pub size: u32,
    /// Each added import's address-table slot, as an RVA.
    pub slots: Vec<u64>,
}

/// The descriptors of an import directory, up to its null terminator.
pub fn descriptors(directory: &[u8]) -> &[u8] {
    let n = directory
        .as_chunks::<20>()
        .0
        .iter()
        .position(|d| d.iter().all(|&b| b == 0))
        .unwrap_or(directory.len() / 20);
    &directory[..n * 20]
}

/// Lay out the directory at `rva`, keeping `existing` descriptors first.
pub fn directory(existing: &[u8], added: &[Added<'_>], rva: u64, pe32: bool) -> Option<Directory> {
    let width = if pe32 { 4 } else { 8 };
    let mut dlls: Vec<&str> = Vec::new();
    for import in added {
        if !dlls.contains(&import.dll) {
            dlls.push(import.dll);
        }
    }
    let size = existing.len() + (dlls.len() + 1) * 20;
    let mut bytes = vec![0; size.next_multiple_of(width)];
    bytes[..existing.len()].copy_from_slice(existing);
    let mut slots = vec![0; added.len()];
    // Lookup and address tables first, pointer-sized entries with a null end.
    let mut tables = Vec::new();
    for dll in &dlls {
        let entries = added.iter().filter(|i| i.dll == *dll).count();
        let lookup = bytes.len();
        bytes.resize(lookup + (entries + 1) * width * 2, 0);
        tables.push((lookup, lookup + (entries + 1) * width));
    }
    // Hint/name entries and DLL names.
    let at = |offset: usize| u32::try_from(rva + offset as u64).ok();
    for (d, dll) in dlls.iter().enumerate() {
        let (lookup, address) = tables[d];
        let mine = added.iter().enumerate().filter(|(_, i)| i.dll == *dll);
        for (entry, (i, import)) in mine.enumerate() {
            let value = match import.name {
                Some(name) => {
                    bytes.resize(bytes.len().next_multiple_of(2), 0);
                    let hint_name = bytes.len();
                    bytes.extend_from_slice(&import.hint.to_le_bytes());
                    bytes.extend_from_slice(name.as_bytes());
                    bytes.push(0);
                    u64::from(at(hint_name)?)
                }
                None => 1 << (width * 8 - 1) | u64::from(import.hint),
            };
            for table in [lookup, address] {
                bytes[table + entry * width..table + entry * width + width]
                    .copy_from_slice(&value.to_le_bytes()[..width]);
            }
            slots[i] = rva + (address + entry * width) as u64;
        }
        let name = bytes.len();
        bytes.extend_from_slice(dll.as_bytes());
        bytes.push(0);
        let descriptor = existing.len() + d * 20;
        bytes[descriptor..descriptor + 4].copy_from_slice(&at(lookup)?.to_le_bytes());
        bytes[descriptor + 12..descriptor + 16].copy_from_slice(&at(name)?.to_le_bytes());
        bytes[descriptor + 16..descriptor + 20].copy_from_slice(&at(address)?.to_le_bytes());
    }
    Some(Directory {
        bytes,
        size: u32::try_from(size).ok()?,
        slots,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn added_imports_follow_the_existing_descriptors() {
        let existing = [7u8; 20];
        let added = [
            Added {
                dll: "a.dll",
                name: Some("F"),
                hint: 5,
            },
            Added {
                dll: "b.dll",
                name: None,
                hint: 9,
            },
            Added {
                dll: "a.dll",
                name: Some("G"),
                hint: 6,
            },
        ];
        let d = directory(&existing, &added, 0x1000, false).unwrap();
        assert_eq!(d.size, 80);
        assert_eq!(&d.bytes[..20], &existing);
        assert!(d.bytes[60..80].iter().all(|&b| b == 0));
        let u32_at = |at: usize| u32::from_le_bytes(d.bytes[at..at + 4].try_into().unwrap());
        let u64_at = |at: usize| u64::from_le_bytes(d.bytes[at..at + 8].try_into().unwrap());
        let off = |rva: u64| (rva - 0x1000) as usize;
        // a.dll: two named entries in both tables, in added order.
        let (lookup, address) = (u32_at(20) as u64, u32_at(36) as u64);
        assert_eq!(d.slots[0], address);
        assert_eq!(d.slots[2], address + 8);
        for (n, (hint, name)) in [(5u16, b"F"), (6, b"G")].into_iter().enumerate() {
            let entry = u64_at(off(lookup) + n * 8);
            assert_eq!(entry, u64_at(off(address) + n * 8));
            let at = off(entry);
            assert_eq!(&d.bytes[at..at + 2], &hint.to_le_bytes());
            assert_eq!(&d.bytes[at + 2..at + 4], &[name[0], 0]);
        }
        assert_eq!(u64_at(off(lookup) + 16), 0);
        assert_eq!(&d.bytes[off(u32_at(32) as u64)..][..6], b"a.dll\0");
        // b.dll: one ordinal.
        assert_eq!(u64_at(off(u32_at(40) as u64)), 1 << 63 | 9);
        assert_eq!(d.slots[1], u32_at(56) as u64);
        assert_eq!(descriptors(&d.bytes[..80]), &d.bytes[..60]);
    }
}
