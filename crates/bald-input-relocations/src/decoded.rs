use std::mem::MaybeUninit;

use anyhow::Result;
use bald_elf_abi::Rela;
use bald_input_storage::LinkStorage;
use bald_reloc_records::{CompactRela, Relocations};

/// Successful compact decode initialized every compact row. A non-fitting row
/// falls back to a COMPLETE original decode, including all trailing validation.
pub(crate) fn retained<'link>(
    storage: &'link LinkStorage,
    bytes: &[u8],
    count: usize,
) -> Result<(Relocations<'link>, u32)> {
    let compact = storage.with_arena(|arena| arena.slice_uninit::<CompactRela>(count));
    if let Some(maximum) = bald_elf_crel::try_decode_compact_into(bytes, compact)? {
        // SAFETY: success initialized all `count` rows in correctly aligned
        // link storage; CompactRela is Copy and has no element destructor.
        let rows =
            unsafe { &*(compact as *mut [MaybeUninit<CompactRela>] as *const [CompactRela]) };
        return Ok((Relocations::Compact(rows), maximum));
    }
    let full = storage.with_arena(|arena| arena.slice_uninit::<Rela>(count));
    let maximum = bald_elf_crel::decode_into(bytes, full)?;
    // SAFETY: complete successful original decoding initialized every row.
    let rows = unsafe { &*(full as *mut [MaybeUninit<Rela>] as *const [Rela]) };
    Ok((Relocations::Full(rows), maximum))
}

/// Profiles use REL symbol pairs even on ELF64 RELA targets. Keep a checked
/// normalized view for partial links; final ordering still reads the wire table.
pub(crate) fn profile<'link>(
    storage: &'link LinkStorage,
    bytes: &[u8],
    symbols: u32,
) -> Result<Relocations<'link>> {
    anyhow::ensure!(bytes.len().is_multiple_of(16), "truncated REL record");
    let records = storage.with_arena(|arena| arena.slice_uninit::<Rela>(bytes.len() / 16));
    for (record, bytes) in records.iter_mut().zip(bytes.as_chunks::<16>().0) {
        let row = profile_row(bytes, symbols)?;
        record.write(row);
    }
    // SAFETY: every row was initialized only after validating its symbol.
    Ok(Relocations::Full(unsafe {
        &*(records as *const [MaybeUninit<Rela>] as *const [Rela])
    }))
}

pub(crate) fn profile_row(bytes: &[u8; 16], symbols: u32) -> Result<Rela> {
    let row = Rela {
        r_offset: u64::from_le_bytes(bytes[..8].try_into().unwrap()),
        r_info: u64::from_le_bytes(bytes[8..].try_into().unwrap()),
        r_addend: 0,
    };
    anyhow::ensure!(
        row.sym() < symbols,
        "REL references symbol {} but table has {symbols}",
        row.sym()
    );
    Ok(row)
}

/// Decode the uncommon ELF64 REL representation without affecting RELA inputs.
pub(crate) fn implicit_x86<'a>(
    storage: &'a LinkStorage,
    data: &[u8],
    table: &bald_elf_abi::Shdr,
    target: &bald_elf_abi::Shdr,
    symbols: u32,
) -> Result<Relocations<'a>> {
    anyhow::ensure!(table.sh_entsize == 16, "invalid REL entry size");
    let bytes = bald_binary_read::slice_u64(data, table.sh_offset, table.sh_size)
        .ok_or_else(|| anyhow::anyhow!("REL table outside file"))?;
    anyhow::ensure!(bytes.len().is_multiple_of(16), "truncated REL record");
    let contents = if target.sh_type == bald_elf_types::SHT_NOBITS {
        &[][..]
    } else {
        bald_binary_read::slice_u64(data, target.sh_offset, target.sh_size)
            .ok_or_else(|| anyhow::anyhow!("REL target outside file"))?
    };
    let mut rows = Vec::with_capacity(bytes.len() / 16);
    for bytes in bytes.as_chunks::<16>().0 {
        let mut row = profile_row(bytes, symbols)?;
        // Width/sign rules follow X86_64::getImplicitAddend; TLSDESC stores
        // its addend in the second word and JUMP_SLOT has none.
        let (width, skip) = match row.rtype() {
            0 | 7 | 35 => (0, 0),
            1 | 6 | 8 | 16 | 17 | 18 | 24 | 25 | 27 | 28 | 29 | 30 | 31 | 33 | 37 | 38 => (8, 0),
            2 | 3 | 4 | 9 | 10 | 11 | 19 | 20 | 21 | 22 | 23 | 26 | 32 | 34 | 41 | 42 | 43 | 44
            | 50 => (4, 0),
            12 | 13 => (2, 0),
            14 | 15 => (1, 0),
            36 => (8, 8),
            other => anyhow::bail!("unsupported x86-64 implicit addend relocation {other}"),
        };
        anyhow::ensure!(
            row.r_offset <= target.sh_size && width + skip <= target.sh_size - row.r_offset,
            "REL field outside target section"
        );
        if width != 0 && target.sh_type != bald_elf_types::SHT_NOBITS {
            let start = usize::try_from(row.r_offset + skip)?;
            let field = contents
                .get(start..start + width as usize)
                .ok_or_else(|| anyhow::anyhow!("REL field outside section"))?;
            let mut value = [0; 8];
            value[..field.len()].copy_from_slice(field);
            let raw = u64::from_le_bytes(value);
            row.r_addend = ((raw << (64 - width * 8)) as i64) >> (64 - width * 8);
        }
        rows.push(row);
    }
    Ok(Relocations::Full(storage.retain(rows).as_slice()))
}

#[cfg(test)]
mod tests {
    use super::retained;
    use crate::lazy::{LazyRelocations, ScratchRelocations};
    use bald_elf_abi::Rela;
    use bald_input_storage::LinkStorage;

    fn leb(bytes: &mut Vec<u8>, mut value: u64, signed: bool) {
        loop {
            let byte = (value & 127) as u8;
            value = if signed {
                ((value as i64) >> 7) as u64
            } else {
                value >> 7
            };
            let done = if signed {
                (value == 0 && byte & 64 == 0) || (value == u64::MAX && byte & 64 != 0)
            } else {
                value == 0
            };
            bytes.push(byte | if done { 0 } else { 128 });
            if done {
                break;
            }
        }
    }

    fn table(row: Rela) -> Vec<u8> {
        let mut bytes = vec![12]; // One record, addends, no offset scale.
        let delta = row.r_offset;
        let first = delta.wrapping_shl(3) | 7;
        if delta < 16 {
            bytes.push(first as u8);
        } else {
            bytes.push(first as u8 | 128);
            leb(&mut bytes, delta >> 4, false);
        }
        leb(&mut bytes, row.sym() as i32 as i64 as u64, true);
        leb(&mut bytes, row.rtype() as i32 as i64 as u64, true);
        leb(&mut bytes, row.r_addend as u64, true);
        bytes
    }

    fn fields(row: Rela) -> (u64, u64, i64) {
        (row.r_offset, row.r_info, row.r_addend)
    }

    #[test]
    fn profile_pairs_validate_records_and_symbol_indices() {
        let storage = LinkStorage::new();
        assert!(super::profile(&storage, &[0; 15], 1).is_err());
        let mut bytes = [0; 16];
        bytes[12] = 1;
        assert!(super::profile(&storage, &bytes, 1).is_err());
        let records = super::profile(&storage, &bytes, 2).unwrap();
        assert_eq!(records.iter().next().unwrap().sym(), 1);
    }

    #[test]
    fn eager_retained_and_scratch_use_exact_compact_or_full_storage() {
        for row in [
            Rela {
                r_offset: (1 << 22) - 1,
                r_info: (u64::from(u32::MAX) << 32) | 1023,
                r_addend: i32::MIN as i64,
            },
            Rela {
                r_offset: 1 << 22,
                r_info: 1,
                r_addend: 0,
            },
            Rela {
                r_offset: u64::MAX,
                r_info: u64::MAX,
                r_addend: i64::MIN,
            },
            Rela {
                r_offset: 0,
                r_info: 1024,
                r_addend: 0,
            },
            Rela {
                r_offset: 0,
                r_info: 0,
                r_addend: i64::MAX,
            },
            Rela {
                r_offset: 0,
                r_info: 0,
                r_addend: i32::MIN as i64 - 1,
            },
        ] {
            let storage = LinkStorage::new();
            let bytes = table(row);
            let expected_compact = bald_reloc_records::CompactRela::encode(row).is_some();
            let (view, maximum) = retained(&storage, &bytes, 1).unwrap();
            assert_eq!(maximum, row.sym());
            assert_eq!(view.is_compact(), expected_compact);
            assert_eq!(view.storage_bytes(), if expected_compact { 16 } else { 24 });
            assert_eq!(fields(view.at(0)), fields(row));
            let lazy = LazyRelocations::new(1, &bytes, 1);
            for _ in 0..2 {
                let scratch = lazy.scratch().unwrap();
                assert_eq!(scratch.view().is_compact(), expected_compact);
                assert_eq!(fields(scratch.view().at(0)), fields(row));
                assert!(matches!(
                    scratch,
                    ScratchRelocations::Compact(_) | ScratchRelocations::Scratch(_)
                ));
            }
            let kept = lazy.decoded(&storage).unwrap();
            assert_eq!(kept.is_compact(), expected_compact);
            assert_eq!(fields(kept.at(0)), fields(row));
            assert!(
                matches!(lazy.scratch().unwrap(), ScratchRelocations::Kept(rows) if std::ptr::eq(rows, kept))
            );
        }
    }

    #[test]
    fn wide_record_does_not_bypass_trailing_or_later_malformed_data() {
        let row = Rela {
            r_offset: 1 << 32,
            r_info: 0,
            r_addend: 0,
        };
        let mut trailing = table(row);
        trailing.push(0);
        let mut later = table(row);
        later[0] = 20; // Two records; the later symbol delta is truncated.
        later.extend_from_slice(&[1, 128]);
        for (bytes, count) in [(&trailing, 1), (&later, 2)] {
            let storage = LinkStorage::new();
            assert!(retained(&storage, bytes, count).is_err());
            let lazy = LazyRelocations::new(1, bytes, count);
            assert!(lazy.scratch().is_err());
            assert!(lazy.decoded(&storage).is_err());
            assert!(lazy.scratch().is_err());
        }
    }

    #[test]
    fn concurrent_first_retained_users_publish_one_stable_arena_view() {
        let storage = LinkStorage::new();
        let bytes = table(Rela {
            r_offset: 123,
            r_info: 42,
            r_addend: -8,
        });
        let lazy = LazyRelocations::new(1, &bytes, 1);
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        let rows = lazy.decoded(&storage).unwrap();
                        assert_eq!(fields(rows.at(0)), (123, 42, -8));
                        std::ptr::from_ref(rows) as usize
                    })
                })
                .collect();
            let addresses: Vec<_> = handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect();
            assert!(addresses.iter().all(|address| *address == addresses[0]));
        });
    }
}

#[cfg(test)]
mod implicit_tests {
    use bald_elf_abi::Shdr;
    use bald_input_storage::LinkStorage;

    #[test]
    fn rel_addends_are_checked_and_sign_extended() {
        let storage = LinkStorage::new();
        let mut bytes = vec![0; 24];
        bytes[8..16].copy_from_slice(&((1u64 << 32) | 2).to_le_bytes());
        bytes[16..20].copy_from_slice(&(-4i32).to_le_bytes());
        let mut table: Shdr = bytemuck::Zeroable::zeroed();
        table.sh_entsize = 16;
        table.sh_size = 16;
        let mut target: Shdr = bytemuck::Zeroable::zeroed();
        target.sh_type = bald_elf_types::SHT_PROGBITS;
        target.sh_offset = 16;
        target.sh_size = 8;
        let rows = super::implicit_x86(&storage, &bytes, &table, &target, 2).unwrap();
        let addend = rows.at(0).r_addend;
        assert_eq!(addend, -4);
        assert!(super::implicit_x86(&storage, &bytes, &table, &target, 1).is_err());
        bytes[..8].copy_from_slice(&6u64.to_le_bytes());
        assert!(super::implicit_x86(&storage, &bytes, &table, &target, 2).is_err());
    }
}
