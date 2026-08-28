//! Synthesis of the PE import table (`.idata`) from the set of imports a link
//! actually references. This mirrors what lld does: rather than merge the
//! `.idata$N` fragments an import library ships, we build the directory,
//! import-lookup / import-address tables, and hint/name table ourselves.

fn align_up(value: u64, alignment: u64) -> Result<u64, String> {
    value
        .checked_add(alignment - 1)
        .map(|value| value & !(alignment - 1))
        .ok_or_else(|| "PE import-table layout overflows u64".to_string())
}

fn add(left: u64, right: u64) -> Result<u64, String> {
    left.checked_add(right)
        .ok_or_else(|| "PE import-table layout overflows u64".to_string())
}

fn bytes_for(count: usize, extra: u64, width: u64) -> Result<u64, String> {
    u64::try_from(count)
        .ok()
        .and_then(|count| count.checked_add(extra))
        .and_then(|count| count.checked_mul(width))
        .ok_or_else(|| "PE import-table layout overflows u64".to_string())
}
use rustc_hash::FxHashMap;

/// One referenced import, grouped under its DLL.
#[derive(Clone)]
pub struct Needed {
    pub dll: String,
    /// Public COFF symbol used to resolve relocations and index the IAT slot.
    pub symbol: String,
    /// Actual DLL export name. Empty when `by_ordinal` is true.
    pub name: String,
    pub hint: u16,
    pub by_ordinal: bool,
}

/// The offset layout of a planned `.idata`, all offsets relative to the
/// section's own base (RVA-independent). Turned into bytes by `write` once the
/// section RVA is known.
pub struct Idata {
    pub size: u64,
    pub dir_off: u64,
    pub dir_size: u64,
    pub iat_off: u64,
    pub iat_size: u64,
    /// Imported symbol name → its IAT slot offset within `.idata`.
    pub slot_off: FxHashMap<String, u64>,
    dlls: Vec<DllPlan>,
}

struct DllPlan {
    name: String,
    ilt_off: u64,
    iat_off: u64,
    name_rva_off: u64, // offset of the DLL-name string
    imports: Vec<ImportPlan>,
}

struct ImportPlan {
    name: String,
    hint: u16,
    by_ordinal: bool,
    hint_name_off: u64,
}

fn group(needed: &[Needed]) -> (Vec<String>, FxHashMap<String, Vec<Needed>>) {
    // Group by DLL, preserving a deterministic (dll, symbol) order.
    let mut order: Vec<String> = Vec::new();
    let mut by_dll: FxHashMap<String, Vec<Needed>> = FxHashMap::default();
    for n in needed {
        by_dll.entry(n.dll.clone()).or_insert_with(|| {
            order.push(n.dll.clone());
            Vec::new()
        });
        by_dll.get_mut(&n.dll).unwrap().push(n.clone());
    }
    order.sort();
    for v in by_dll.values_mut() {
        v.sort_by(|a, b| a.symbol.cmp(&b.symbol));
    }
    (order, by_dll)
}

fn plan_at(
    order: &[String],
    by_dll: &FxHashMap<String, Vec<Needed>>,
    dir_off: u64,
    dir_size: u64,
    ilt_off: u64,
    iat_off: u64,
) -> Result<Idata, String> {
    let mut ilt_cur = ilt_off;
    let mut iat_cur = iat_off;
    let mut slot_off: FxHashMap<String, u64> = FxHashMap::default();
    let mut dlls: Vec<DllPlan> = Vec::new();
    for dll in order {
        let imps = &by_dll[dll];
        let dll_ilt_off = ilt_cur;
        let dll_iat_off = iat_cur;
        ilt_cur = add(ilt_cur, bytes_for(imps.len(), 1, 8)?)?;
        for imp in imps {
            slot_off.insert(imp.symbol.clone(), iat_cur);
            iat_cur = add(iat_cur, 8)?;
        }
        iat_cur = add(iat_cur, 8)?; // null terminator
        dlls.push(DllPlan {
            name: dll.clone(),
            ilt_off: dll_ilt_off,
            iat_off: dll_iat_off,
            name_rva_off: 0,
            imports: imps
                .iter()
                .map(|import| ImportPlan {
                    name: import.name.clone(),
                    hint: import.hint,
                    by_ordinal: import.by_ordinal,
                    hint_name_off: 0,
                })
                .collect(),
        });
    }
    let iat_size = iat_cur - iat_off;

    // In a synthesized-only table the IAT follows the ILTs. In a mixed table
    // it is inserted among the traditional contributions while the ILTs and
    // strings are appended at `ilt_off`.
    let mut cur = ilt_cur.max(iat_cur).max(add(dir_off, dir_size)?);
    for dll in &mut dlls {
        for import in &mut dll.imports {
            if import.by_ordinal {
                continue;
            }
            import.hint_name_off = cur;
            let name_len = u64::try_from(import.name.len())
                .map_err(|_| "PE import name length exceeds u64".to_string())?;
            cur = add(cur, add(name_len, 3)?)?;
            cur = align_up(cur, 2)?;
        }
    }
    for d in &mut dlls {
        d.name_rva_off = cur;
        let name_len = u64::try_from(d.name.len())
            .map_err(|_| "PE DLL name length exceeds u64".to_string())?;
        cur = add(cur, add(name_len, 1)?)?;
        cur = align_up(cur, 2)?;
    }

    Ok(Idata {
        size: cur,
        dir_off,
        dir_size,
        iat_off,
        iat_size,
        slot_off,
        dlls,
    })
}

/// Plan the `.idata` layout: import directory, then per-DLL ILTs, then all
/// IATs contiguously (so the IAT data directory can span them), then the
/// hint/name entries and DLL-name strings.
pub fn plan(needed: &[Needed]) -> Result<Idata, String> {
    // An import-free image has no import table at all. A single zero
    // descriptor is a terminator for a non-empty table, not an empty table in
    // its own right; advertising it also leaves a non-zero IAT RVA with size
    // zero in the optional header.
    if needed.is_empty() {
        return Ok(Idata {
            size: 0,
            dir_off: 0,
            dir_size: 0,
            iat_off: 0,
            iat_size: 0,
            slot_off: FxHashMap::default(),
            dlls: Vec::new(),
        });
    }

    let (order, by_dll) = group(needed);

    let ndll =
        u64::try_from(order.len()).map_err(|_| "PE import DLL count exceeds u64".to_string())?;
    let dir_off = 0u64;
    let dir_size = add(ndll, 1)?
        .checked_mul(20)
        .ok_or_else(|| "PE import-directory size overflows u64".to_string())?;
    let ilt_off = dir_size;
    let ilt_size = order.iter().try_fold(0u64, |size, dll| {
        add(size, bytes_for(by_dll[dll].len(), 1, 8)?)
    })?;
    let iat_off = add(ilt_off, ilt_size)?;
    plan_at(&order, &by_dll, dir_off, dir_size, ilt_off, iat_off)
}

/// Plan short-import records inside an existing traditional `.idata` output
/// section. `dir_off` points at descriptor slots reserved immediately before
/// the common null descriptor, `iat_off` points at slots reserved immediately
/// after the traditional IAT, and `body_off` is append-only space for the ILTs
/// and strings.
pub fn plan_mixed(
    needed: &[Needed],
    dir_off: u64,
    iat_off: u64,
    body_off: u64,
) -> Result<Idata, String> {
    let (order, by_dll) = group(needed);
    let dir_size = bytes_for(order.len(), 1, 20)?;
    plan_at(&order, &by_dll, dir_off, dir_size, body_off, iat_off)
}

/// Serialize the planned `.idata` at image RVA `rva`, storing hints from
/// `needed`. Returns the section bytes.
pub fn write(idata: &Idata, rva: u64) -> Result<Vec<u8>, String> {
    let size = usize::try_from(idata.size)
        .map_err(|_| format!("PE import-table size {:#x} exceeds usize", idata.size))?;
    let mut buf = vec![0u8; size];
    write_into(idata, rva, &mut buf)?;
    Ok(buf)
}

/// Overlay a planned import table onto an existing output section. This is
/// used for a mixed table, where traditional COFF contributions already
/// occupy the surrounding bytes.
pub fn write_into(idata: &Idata, rva: u64, buf: &mut [u8]) -> Result<(), String> {
    let planned_size = usize::try_from(idata.size)
        .map_err(|_| format!("PE import-table size {:#x} exceeds usize", idata.size))?;
    if buf.len() < planned_size {
        return Err(format!(
            "PE import-table buffer is {} bytes, but the plan requires {planned_size}",
            buf.len()
        ));
    }

    let range = |offset: u64, width: usize, field: &str| -> Result<usize, String> {
        let start = usize::try_from(offset)
            .map_err(|_| format!("PE import {field} offset {offset:#x} exceeds usize"))?;
        let end = start
            .checked_add(width)
            .ok_or_else(|| format!("PE import {field} range overflows usize"))?;
        if end > planned_size {
            return Err(format!(
                "PE import {field} range {start:#x}..{end:#x} exceeds the {planned_size:#x}-byte table"
            ));
        }
        Ok(start)
    };
    let encoded_rva = |offset: u64, field: &str| -> Result<u32, String> {
        let value = rva
            .checked_add(offset)
            .ok_or_else(|| format!("PE import {field} RVA overflows u64"))?;
        u32::try_from(value).map_err(|_| format!("PE import {field} RVA {value:#x} exceeds u32"))
    };

    // Validate the complete private plan before changing a mixed `.idata`.
    for (index, dll) in idata.dlls.iter().enumerate() {
        let descriptor = add(
            idata.dir_off,
            u64::try_from(index)
                .ok()
                .and_then(|index| index.checked_mul(20))
                .ok_or_else(|| "PE import descriptor offset overflows u64".to_string())?,
        )?;
        range(descriptor, 20, "descriptor")?;
        encoded_rva(dll.ilt_off, "lookup table")?;
        encoded_rva(dll.name_rva_off, "DLL name")?;
        encoded_rva(dll.iat_off, "address table")?;
        range(dll.name_rva_off, dll.name.len() + 1, "DLL name")?;
        for (import_index, import) in dll.imports.iter().enumerate() {
            let entry_offset = u64::try_from(import_index)
                .ok()
                .and_then(|index| index.checked_mul(8))
                .ok_or_else(|| "PE import entry offset overflows u64".to_string())?;
            range(add(dll.ilt_off, entry_offset)?, 8, "lookup entry")?;
            range(add(dll.iat_off, entry_offset)?, 8, "address entry")?;
            if !import.by_ordinal {
                encoded_rva(import.hint_name_off, "hint/name")?;
                range(
                    import.hint_name_off,
                    import
                        .name
                        .len()
                        .checked_add(3)
                        .ok_or_else(|| "PE import name range overflows usize".to_string())?,
                    "hint/name",
                )?;
            }
        }
    }

    let put32 = |b: &mut [u8], o: usize, v: u32| {
        b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    };
    let put64 = |b: &mut [u8], o: usize, v: u64| {
        b[o..o + 8].copy_from_slice(&v.to_le_bytes());
    };

    // Import directory descriptors.
    for (i, d) in idata.dlls.iter().enumerate() {
        let base =
            usize::try_from(idata.dir_off).expect("descriptor offset was validated") + i * 20;
        put32(
            buf,
            base,
            encoded_rva(d.ilt_off, "lookup table").expect("lookup-table RVA was validated"),
        ); // OriginalFirstThunk
        put32(buf, base + 4, 0); // TimeDateStamp
        put32(buf, base + 8, 0); // ForwarderChain
        put32(
            buf,
            base + 12,
            encoded_rva(d.name_rva_off, "DLL name").expect("DLL-name RVA was validated"),
        ); // Name
        put32(
            buf,
            base + 16,
            encoded_rva(d.iat_off, "address table").expect("address-table RVA was validated"),
        ); // FirstThunk (IAT)
    }
    // (the trailing null descriptor stays zero)

    // ILT + IAT entries (both start as hint/name-entry RVAs; loader rewrites
    // the IAT), and the hint/name entries themselves.
    for d in &idata.dlls {
        for (k, import) in d.imports.iter().enumerate() {
            let entry = if import.by_ordinal {
                (1u64 << 63) | u64::from(import.hint)
            } else {
                u64::from(
                    encoded_rva(import.hint_name_off, "hint/name")
                        .expect("hint/name RVA was validated"),
                )
            };
            let entry_offset = k * 8;
            let ilt = usize::try_from(d.ilt_off).expect("lookup-table offset was validated");
            let iat = usize::try_from(d.iat_off).expect("address-table offset was validated");
            put64(buf, ilt + entry_offset, entry);
            put64(buf, iat + entry_offset, entry);
            if import.by_ordinal {
                continue;
            }
            let offset =
                usize::try_from(import.hint_name_off).expect("hint/name offset was validated");
            buf[offset..offset + 2].copy_from_slice(&import.hint.to_le_bytes());
            let name = offset + 2;
            buf[name..name + import.name.len()].copy_from_slice(import.name.as_bytes());
        }
        // DLL name.
        let no = usize::try_from(d.name_rva_off).expect("DLL-name offset was validated");
        buf[no..no + d.name.len()].copy_from_slice(d.name.as_bytes());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn imports() -> Vec<Needed> {
        vec![
            Needed {
                dll: "kernel32.dll".to_string(),
                symbol: "__imp_ExitProcess".to_string(),
                name: "ExitProcess".to_string(),
                hint: 7,
                by_ordinal: false,
            },
            Needed {
                dll: "kernel32.dll".to_string(),
                symbol: "__imp_ordinal".to_string(),
                name: String::new(),
                hint: 42,
                by_ordinal: true,
            },
        ]
    }

    #[test]
    fn writes_named_and_ordinal_imports() {
        let plan = plan(&imports()).unwrap();
        let bytes = write(&plan, 0x1000).unwrap();
        assert_eq!(bytes.len(), usize::try_from(plan.size).unwrap());

        let get32 =
            |offset: usize| u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
        assert_eq!(
            get32(0),
            0x1000 + u32::try_from(plan.dlls[0].ilt_off).unwrap()
        );
        assert_eq!(
            get32(12),
            0x1000 + u32::try_from(plan.dlls[0].name_rva_off).unwrap()
        );
        assert_eq!(
            get32(16),
            0x1000 + u32::try_from(plan.dlls[0].iat_off).unwrap()
        );

        let entries: Vec<u64> = plan.dlls[0]
            .imports
            .iter()
            .enumerate()
            .map(|(index, _)| {
                let offset = usize::try_from(plan.dlls[0].ilt_off).unwrap() + index * 8;
                u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
            })
            .collect();
        assert!(entries.iter().any(|entry| entry >> 63 == 0));
        assert!(entries.contains(&((1 << 63) | 42)));
    }

    #[test]
    fn rejects_rva_overflow_without_touching_mixed_output() {
        let plan = plan(&imports()).unwrap();
        let mut bytes = vec![0xa5; usize::try_from(plan.size).unwrap()];
        let before = bytes.clone();
        let error = write_into(&plan, u64::from(u32::MAX), &mut bytes).unwrap_err();
        assert!(error.contains("exceeds u32"), "{error}");
        assert_eq!(bytes, before);
    }

    #[test]
    fn rejects_short_buffers_and_overflowing_mixed_plans() {
        let plan = plan(&imports()).unwrap();
        let error = write_into(&plan, 0, &mut []).unwrap_err();
        assert!(error.contains("buffer"), "{error}");

        let error = plan_mixed(&imports(), u64::MAX, 0, 0)
            .err()
            .expect("overflowing mixed plan should fail");
        assert!(error.contains("overflows u64"), "{error}");
    }

    #[test]
    fn empty_import_set_has_no_table() {
        let plan = plan(&[]).unwrap();
        assert_eq!((plan.size, plan.dir_size, plan.iat_size), (0, 0, 0));
        assert!(write(&plan, u64::MAX).unwrap().is_empty());
    }
}
