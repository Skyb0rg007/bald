//! Synthesis of the PE import table (`.idata`) from the set of imports a link
//! actually references. This mirrors what lld does: rather than merge the
//! `.idata$N` fragments an import library ships, we build the directory,
//! import-lookup / import-address tables, and hint/name table ourselves.

fn align_up(v: u64, a: u64) -> u64 {
    (v + a - 1) & !(a - 1)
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
) -> Idata {
    let mut ilt_cur = ilt_off;
    let mut iat_cur = iat_off;
    let mut slot_off: FxHashMap<String, u64> = FxHashMap::default();
    let mut dlls: Vec<DllPlan> = Vec::new();
    for dll in order {
        let imps = &by_dll[dll];
        let dll_ilt_off = ilt_cur;
        let dll_iat_off = iat_cur;
        ilt_cur += (imps.len() as u64 + 1) * 8;
        for imp in imps {
            slot_off.insert(imp.symbol.clone(), iat_cur);
            iat_cur += 8;
        }
        iat_cur += 8; // null terminator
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
    let mut cur = ilt_cur.max(iat_cur).max(dir_off + dir_size);
    for dll in &mut dlls {
        for import in &mut dll.imports {
            if import.by_ordinal {
                continue;
            }
            import.hint_name_off = cur;
            cur += 2 + import.name.len() as u64 + 1;
            cur = align_up(cur, 2);
        }
    }
    for d in &mut dlls {
        d.name_rva_off = cur;
        cur += d.name.len() as u64 + 1;
        cur = align_up(cur, 2);
    }

    Idata {
        size: cur,
        dir_off,
        dir_size,
        iat_off,
        iat_size,
        slot_off,
        dlls,
    }
}

/// Plan the `.idata` layout: import directory, then per-DLL ILTs, then all
/// IATs contiguously (so the IAT data directory can span them), then the
/// hint/name entries and DLL-name strings.
pub fn plan(needed: &[Needed]) -> Idata {
    // An import-free image has no import table at all. A single zero
    // descriptor is a terminator for a non-empty table, not an empty table in
    // its own right; advertising it also leaves a non-zero IAT RVA with size
    // zero in the optional header.
    if needed.is_empty() {
        return Idata {
            size: 0,
            dir_off: 0,
            dir_size: 0,
            iat_off: 0,
            iat_size: 0,
            slot_off: FxHashMap::default(),
            dlls: Vec::new(),
        };
    }

    let (order, by_dll) = group(needed);

    let ndll = order.len() as u64;
    let dir_off = 0u64;
    let dir_size = (ndll + 1) * 20;
    let ilt_off = dir_size;
    let ilt_size: u64 = order
        .iter()
        .map(|dll| (by_dll[dll].len() as u64 + 1) * 8)
        .sum();
    let iat_off = ilt_off + ilt_size;
    plan_at(&order, &by_dll, dir_off, dir_size, ilt_off, iat_off)
}

/// Plan short-import records inside an existing traditional `.idata` output
/// section. `dir_off` points at descriptor slots reserved immediately before
/// the common null descriptor, `iat_off` points at slots reserved immediately
/// after the traditional IAT, and `body_off` is append-only space for the ILTs
/// and strings.
pub fn plan_mixed(needed: &[Needed], dir_off: u64, iat_off: u64, body_off: u64) -> Idata {
    let (order, by_dll) = group(needed);
    let dir_size = (order.len() as u64 + 1) * 20;
    plan_at(&order, &by_dll, dir_off, dir_size, body_off, iat_off)
}

/// Serialize the planned `.idata` at image RVA `rva`, storing hints from
/// `needed`. Returns the section bytes.
pub fn write(idata: &Idata, rva: u64) -> Vec<u8> {
    let mut buf = vec![0u8; idata.size as usize];
    write_into(idata, rva, &mut buf);
    buf
}

/// Overlay a planned import table onto an existing output section. This is
/// used for a mixed table, where traditional COFF contributions already
/// occupy the surrounding bytes.
pub fn write_into(idata: &Idata, rva: u64, buf: &mut [u8]) {
    assert!(buf.len() >= idata.size as usize);
    let put32 = |b: &mut [u8], o: u64, v: u32| {
        b[o as usize..o as usize + 4].copy_from_slice(&v.to_le_bytes());
    };
    let put64 = |b: &mut [u8], o: u64, v: u64| {
        b[o as usize..o as usize + 8].copy_from_slice(&v.to_le_bytes());
    };

    // Import directory descriptors.
    for (i, d) in idata.dlls.iter().enumerate() {
        let base = idata.dir_off + i as u64 * 20;
        put32(buf, base, (rva + d.ilt_off) as u32); // OriginalFirstThunk
        put32(buf, base + 4, 0); // TimeDateStamp
        put32(buf, base + 8, 0); // ForwarderChain
        put32(buf, base + 12, (rva + d.name_rva_off) as u32); // Name
        put32(buf, base + 16, (rva + d.iat_off) as u32); // FirstThunk (IAT)
    }
    // (the trailing null descriptor stays zero)

    // ILT + IAT entries (both start as hint/name-entry RVAs; loader rewrites
    // the IAT), and the hint/name entries themselves.
    for d in &idata.dlls {
        for (k, import) in d.imports.iter().enumerate() {
            let entry = if import.by_ordinal {
                (1u64 << 63) | import.hint as u64
            } else {
                rva + import.hint_name_off
            };
            put64(buf, d.ilt_off + k as u64 * 8, entry);
            put64(buf, d.iat_off + k as u64 * 8, entry);
            if import.by_ordinal {
                continue;
            }
            let offset = import.hint_name_off as usize;
            buf[offset..offset + 2].copy_from_slice(&import.hint.to_le_bytes());
            let name = offset + 2;
            buf[name..name + import.name.len()].copy_from_slice(import.name.as_bytes());
        }
        // DLL name.
        let no = d.name_rva_off as usize;
        buf[no..no + d.name.len()].copy_from_slice(d.name.as_bytes());
    }
}
