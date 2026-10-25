//! PE import table synthesis: directory, ILTs, IATs and hint/name records
//! for referenced imports, rather than merging an import library's `.idata$N`.

use bstr::{BStr, BString, ByteSlice};
pub mod delay;

use bald_error::{Diagnostic, ErrorKind};

type DiagnosticResult<T> = std::result::Result<T, Diagnostic>;

#[cold]
fn malformed(message: impl Into<String>) -> Diagnostic {
    Diagnostic::new(ErrorKind::MalformedInput, message)
}

#[cold]
fn invariant(message: impl Into<String>) -> Diagnostic {
    Diagnostic::new(ErrorKind::InternalInvariant, message)
}

fn align_up(value: u64, alignment: u64) -> DiagnosticResult<u64> {
    bald_arithmetic::checked_align_up_pow2(value, alignment)
        .ok_or_else(|| malformed("PE import-table layout overflows u64"))
}

fn add(left: u64, right: u64) -> DiagnosticResult<u64> {
    left.checked_add(right)
        .ok_or_else(|| malformed("PE import-table layout overflows u64"))
}

fn bytes_for(count: usize, extra: u64, width: u64) -> DiagnosticResult<u64> {
    u64::try_from(count)
        .ok()
        .and_then(|count| count.checked_add(extra))
        .and_then(|count| count.checked_mul(width))
        .ok_or_else(|| malformed("PE import-table layout overflows u64"))
}
use rustc_hash::FxHashMap;

/// One referenced import, grouped under its DLL.
#[derive(Clone)]
pub struct Needed {
    pub dll: BString,
    /// Public COFF symbol used to resolve relocations and index the IAT slot.
    pub symbol: BString,
    /// Actual DLL export name. Empty when `by_ordinal` is true.
    pub name: BString,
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
    pub slot_off: FxHashMap<BString, u64>,
    /// Bytes per lookup and address entry: 8 in a PE32+ image, 4 in PE32.
    pub entry: u64,
    dlls: Vec<DllPlan>,
}

struct DllPlan {
    name: BString,
    ilt_off: u64,
    iat_off: u64,
    name_rva_off: u64, // offset of the DLL-name string
    imports: Vec<ImportPlan>,
}

struct ImportPlan {
    name: BString,
    hint: u16,
    by_ordinal: bool,
    hint_name_off: u64,
}

fn group(needed: &[Needed]) -> Vec<(&BStr, Vec<&Needed>)> {
    // Borrow grouping keys and records; keep deterministic (dll, symbol) order.
    let mut by_dll: FxHashMap<&BStr, Vec<&Needed>> = FxHashMap::default();
    for n in needed {
        by_dll.entry(n.dll.as_bstr()).or_default().push(n);
    }
    let mut groups: Vec<_> = by_dll.into_iter().collect();
    groups.sort_unstable_by(|left, right| left.0.cmp(right.0));
    for (_, imports) in &mut groups {
        imports.sort_by(|a, b| a.symbol.cmp(&b.symbol));
    }
    groups
}

fn plan_at(
    groups: &[(&BStr, Vec<&Needed>)],
    dir_off: u64,
    dir_size: u64,
    ilt_off: u64,
    iat_off: u64,
    entry: u64,
) -> DiagnosticResult<Idata> {
    let mut ilt_cur = ilt_off;
    let mut iat_cur = iat_off;
    let mut slot_off: FxHashMap<BString, u64> = FxHashMap::default();
    let mut dlls: Vec<DllPlan> = Vec::new();
    for (dll, imps) in groups {
        let dll_ilt_off = ilt_cur;
        let dll_iat_off = iat_cur;
        ilt_cur = add(ilt_cur, bytes_for(imps.len(), 1, entry)?)?;
        for imp in imps {
            slot_off.insert(imp.symbol.clone(), iat_cur);
            iat_cur = add(iat_cur, entry)?;
        }
        iat_cur = add(iat_cur, entry)?; // null terminator
        dlls.push(DllPlan {
            name: (*dll).to_owned(),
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
            cur = add(cur, import.name.len() as u64 + 3)?;
            cur = align_up(cur, 2)?;
        }
    }
    for d in &mut dlls {
        d.name_rva_off = cur;
        cur = add(cur, d.name.len() as u64 + 1)?;
        cur = align_up(cur, 2)?;
    }

    Ok(Idata {
        size: cur,
        dir_off,
        dir_size,
        iat_off,
        iat_size,
        slot_off,
        entry,
        dlls,
    })
}

/// Plan the `.idata` layout: import directory, then per-DLL ILTs, then all
/// IATs contiguously (so the IAT data directory can span them), then the
/// hint/name entries and DLL-name strings.
pub fn plan(needed: &[Needed], entry: u64) -> bald_error::Result<Idata> {
    plan_inner(needed, entry)
        .map_err(|diagnostic| bald_error::categorize(ErrorKind::MalformedInput, diagnostic))
}

fn plan_inner(needed: &[Needed], entry: u64) -> DiagnosticResult<Idata> {
    // A zero descriptor terminates a non-empty table. An import-free image
    // has no directory or IAT; do not advertise a non-zero RVA with zero size.
    if needed.is_empty() {
        return Ok(Idata {
            size: 0,
            dir_off: 0,
            dir_size: 0,
            iat_off: 0,
            iat_size: 0,
            slot_off: FxHashMap::default(),
            entry,
            dlls: Vec::new(),
        });
    }
    let groups = group(needed);

    let dir_size = bytes_for(groups.len(), 1, 20)?;
    // Lookup and address entries are naturally aligned, as lld-link lays
    // them out: an ARM64 `ldr x` reaches an IAT slot only at a multiple of
    // eight, and an odd number of 20-byte descriptors ends at four.
    let ilt_off = align_up(dir_size, entry)?;
    let ilt_size = groups.iter().try_fold(0u64, |size, (_, imports)| {
        add(size, bytes_for(imports.len(), 1, entry)?)
    })?;
    let iat_off = add(ilt_off, ilt_size)?;
    plan_at(&groups, 0, dir_size, ilt_off, iat_off, entry)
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
    entry: u64,
) -> bald_error::Result<Idata> {
    plan_mixed_inner(needed, dir_off, iat_off, body_off, entry)
        .map_err(|diagnostic| bald_error::categorize(ErrorKind::MalformedInput, diagnostic))
}

fn plan_mixed_inner(
    needed: &[Needed],
    dir_off: u64,
    iat_off: u64,
    body_off: u64,
    entry: u64,
) -> DiagnosticResult<Idata> {
    let groups = group(needed);
    let dir_size = bytes_for(groups.len(), 1, 20)?;
    plan_at(&groups, dir_off, dir_size, body_off, iat_off, entry)
}

/// Serialize the planned `.idata` at image RVA `rva`.
pub fn write(idata: &Idata, rva: u64) -> bald_error::Result<Vec<u8>> {
    write_inner(idata, rva)
        .map_err(|diagnostic| bald_error::categorize(ErrorKind::InternalInvariant, diagnostic))
}

fn planned_size(idata: &Idata) -> DiagnosticResult<usize> {
    usize::try_from(idata.size).map_err(|_| {
        invariant(format!(
            "PE import-table size {:#x} exceeds usize",
            idata.size
        ))
    })
}

fn write_inner(idata: &Idata, rva: u64) -> DiagnosticResult<Vec<u8>> {
    let size = planned_size(idata)?;
    let mut buf = vec![0u8; size];
    visit_writes::<false>(idata, rva, size, |write| {
        apply_validated_write(&mut buf, write)
    })?;
    Ok(buf)
}

enum ValidatedWrite<'a> {
    Zero(usize, usize),
    U16(usize, u16),
    U32(usize, u32),
    U64(usize, u64),
    Bytes(usize, &'a [u8]),
}

fn checked_range(
    offset: u64,
    width: usize,
    planned_size: usize,
    field: &str,
) -> DiagnosticResult<usize> {
    let start = usize::try_from(offset).map_err(|_| {
        invariant(format!(
            "PE import {field} offset {offset:#x} exceeds usize"
        ))
    })?;
    let range = bald_arithmetic::checked_range(start, width)
        .ok_or_else(|| invariant(format!("PE import {field} range overflows usize")))?;
    if range.end > planned_size {
        return Err(invariant(format!(
            "PE import {field} range {start:#x}..{end:#x} exceeds the {planned_size:#x}-byte table",
            end = range.end,
        )));
    }
    Ok(start)
}

fn encoded_rva(rva: u64, offset: u64, field: &str) -> DiagnosticResult<u32> {
    let value = rva
        .checked_add(offset)
        .ok_or_else(|| invariant(format!("PE import {field} RVA overflows u64")))?;
    u32::try_from(value)
        .map_err(|_| invariant(format!("PE import {field} RVA {value:#x} exceeds u32")))
}

// Fresh tables are zeroed; only overlays need explicit terminator writes.
fn visit_writes<'a, const OVERLAY: bool>(
    idata: &'a Idata,
    rva: u64,
    planned_size: usize,
    mut visit: impl FnMut(ValidatedWrite<'a>),
) -> DiagnosticResult<()> {
    if OVERLAY && !idata.dlls.is_empty() {
        let null = add(idata.dir_off, bytes_for(idata.dlls.len(), 0, 20)?)?;
        visit(ValidatedWrite::Zero(
            checked_range(null, 20, planned_size, "null descriptor")?,
            20,
        ));
    }
    for (index, dll) in idata.dlls.iter().enumerate() {
        let descriptor = add(
            idata.dir_off,
            u64::try_from(index)
                .ok()
                .and_then(|index| index.checked_mul(20))
                .ok_or_else(|| invariant("PE import descriptor offset overflows u64"))?,
        )?;
        let descriptor = checked_range(descriptor, 20, planned_size, "descriptor")?;
        for write in [
            ValidatedWrite::U32(descriptor, encoded_rva(rva, dll.ilt_off, "lookup table")?),
            ValidatedWrite::U32(descriptor + 4, 0),
            ValidatedWrite::U32(descriptor + 8, 0),
            ValidatedWrite::U32(
                descriptor + 12,
                encoded_rva(rva, dll.name_rva_off, "DLL name")?,
            ),
            ValidatedWrite::U32(
                descriptor + 16,
                encoded_rva(rva, dll.iat_off, "address table")?,
            ),
        ] {
            visit(write);
        }

        for (import_index, import) in dll.imports.iter().enumerate() {
            let entry_offset = u64::try_from(import_index)
                .ok()
                .and_then(|index| index.checked_mul(idata.entry))
                .ok_or_else(|| invariant("PE import entry offset overflows u64"))?;
            let ilt = checked_range(
                add(dll.ilt_off, entry_offset)?,
                idata.entry as usize,
                planned_size,
                "lookup entry",
            )?;
            let iat = checked_range(
                add(dll.iat_off, entry_offset)?,
                idata.entry as usize,
                planned_size,
                "address entry",
            )?;
            // The ordinal flag is the entry's top bit, 31 in a PE32 image.
            let ordinal_flag = 1u64 << (idata.entry * 8 - 1);
            let entry = if import.by_ordinal {
                ordinal_flag | u64::from(import.hint)
            } else {
                u64::from(encoded_rva(rva, import.hint_name_off, "hint/name")?)
            };
            if idata.entry == 4 {
                visit(ValidatedWrite::U32(ilt, entry as u32));
                visit(ValidatedWrite::U32(iat, entry as u32));
            } else {
                visit(ValidatedWrite::U64(ilt, entry));
                visit(ValidatedWrite::U64(iat, entry));
            }
            if !import.by_ordinal {
                let width = import
                    .name
                    .len()
                    .checked_add(3)
                    .ok_or_else(|| invariant("PE import name range overflows usize"))?;
                let offset = checked_range(import.hint_name_off, width, planned_size, "hint/name")?;
                visit(ValidatedWrite::U16(offset, import.hint));
                visit(ValidatedWrite::Bytes(offset + 2, import.name.as_bytes()));
                if OVERLAY {
                    visit(ValidatedWrite::Zero(offset + 2 + import.name.len(), 1));
                }
            }
        }
        let name_width = dll
            .name
            .len()
            .checked_add(1)
            .ok_or_else(|| invariant("PE DLL name range overflows usize"))?;
        let name_offset = checked_range(dll.name_rva_off, name_width, planned_size, "DLL name")?;
        visit(ValidatedWrite::Bytes(name_offset, dll.name.as_bytes()));
        if OVERLAY {
            visit(ValidatedWrite::Zero(name_offset + dll.name.len(), 1));
            let end = bytes_for(dll.imports.len(), 0, idata.entry)?;
            for start in [dll.ilt_off, dll.iat_off] {
                let offset = checked_range(
                    add(start, end)?,
                    idata.entry as usize,
                    planned_size,
                    "null thunk",
                )?;
                visit(ValidatedWrite::Zero(offset, idata.entry as usize));
            }
        }
    }
    Ok(())
}

#[inline]
fn apply_validated_write(buf: &mut [u8], write: ValidatedWrite<'_>) {
    match write {
        ValidatedWrite::Zero(offset, length) => buf[offset..offset + length].fill(0),
        ValidatedWrite::U16(offset, value) => {
            buf[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
        }
        ValidatedWrite::U32(offset, value) => {
            buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        ValidatedWrite::U64(offset, value) => {
            buf[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
        ValidatedWrite::Bytes(offset, bytes) => {
            buf[offset..offset + bytes.len()].copy_from_slice(bytes);
        }
    }
}

/// Overlay a planned import table onto an existing output section. This is
/// used for a mixed table, where traditional COFF contributions already
/// occupy the surrounding bytes.
pub fn write_into(idata: &Idata, rva: u64, buf: &mut [u8]) -> bald_error::Result<()> {
    write_into_inner(idata, rva, buf)
        .map_err(|diagnostic| bald_error::categorize(ErrorKind::InternalInvariant, diagnostic))
}

fn write_into_inner(idata: &Idata, rva: u64, buf: &mut [u8]) -> DiagnosticResult<()> {
    let planned_size = planned_size(idata)?;
    if buf.len() < planned_size {
        return Err(invariant(format!(
            "PE import-table buffer is {} bytes, but the plan requires {planned_size}",
            buf.len()
        )));
    }
    // Mixed `.idata` may already contain traditional contributions, so compile
    // every fallible offset/RVA first and mutate only after the whole plan is
    // known to fit.
    let mut writes = Vec::new();
    visit_writes::<true>(idata, rva, planned_size, |write| writes.push(write))?;
    for write in writes {
        apply_validated_write(buf, write);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn imports() -> Vec<Needed> {
        vec![
            Needed {
                dll: "kernel32.dll".to_string().into(),
                symbol: "__imp_ExitProcess".to_string().into(),
                name: "ExitProcess".to_string().into(),
                hint: 7,
                by_ordinal: false,
            },
            Needed {
                dll: "kernel32.dll".to_string().into(),
                symbol: "__imp_ordinal".to_string().into(),
                name: BString::default(),
                hint: 42,
                by_ordinal: true,
            },
        ]
    }

    #[test]
    fn writes_named_and_ordinal_imports() {
        let plan = plan(&imports(), 8).unwrap();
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
    fn tables_after_an_odd_descriptor_count_are_naturally_aligned() {
        let mut needed = imports();
        needed[1] = Needed {
            dll: "user32.dll".to_string().into(),
            symbol: "__imp_MessageBeep".to_string().into(),
            name: "MessageBeep".to_string().into(),
            hint: 0,
            by_ordinal: false,
        };
        let plan = plan(&needed, 8).unwrap();
        assert_eq!(plan.dir_size, 60);
        for dll in &plan.dlls {
            assert_eq!((dll.ilt_off % 8, dll.iat_off % 8), (0, 0));
        }
    }

    #[test]
    fn rejects_rva_overflow_without_touching_mixed_output() {
        let plan = plan(&imports(), 8).unwrap();
        let mut bytes = vec![0xa5; usize::try_from(plan.size).unwrap()];
        let before = bytes.clone();
        let error = write_into(&plan, u64::from(u32::MAX), &mut bytes).unwrap_err();
        assert!(error.to_string().contains("exceeds u32"), "{error}");
        assert_eq!(bytes, before);
    }

    #[test]
    fn rejects_short_buffers_and_overflowing_mixed_plans() {
        let plan = plan(&imports(), 8).unwrap();
        let error = write_into(&plan, 0, &mut []).unwrap_err();
        assert!(error.to_string().contains("buffer"), "{error}");

        let error = plan_mixed(&imports(), u64::MAX, 0, 0, 8)
            .err()
            .expect("overflowing mixed plan should fail");
        assert!(error.to_string().contains("overflows u64"), "{error}");
    }

    #[test]
    fn empty_import_set_has_no_table() {
        let plan = plan(&[], 8).unwrap();
        assert_eq!((plan.size, plan.dir_size, plan.iat_size), (0, 0, 0));
        assert!(write(&plan, u64::MAX).unwrap().is_empty());
    }
}
