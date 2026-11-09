//! PE import table synthesis: directory, ILTs, IATs and hint/name records
//! for referenced imports, rather than merging an import library's `.idata$N`.

use bstr::{BStr, BString, ByteSlice};
pub mod delay;
pub mod order;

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
    left.checked_add(right).ok_or_else(|| malformed("PE import-table layout overflows u64"))
}

fn bytes_for(count: usize, extra: u64, width: u64) -> DiagnosticResult<u64> {
    u64::try_from(count)
        .ok()
        .and_then(|count| count.checked_add(extra))
        .and_then(|count| count.checked_mul(width))
        .ok_or_else(|| malformed("PE import-table layout overflows u64"))
}
use rustc_hash::FxHashMap;

#[derive(Clone)]
pub struct Needed {
    pub dll: BString,
    pub symbol: BString,
    pub name: BString,
    pub hint: u16,
    pub by_ordinal: bool,
}

pub struct Idata {
    pub size: u64,
    pub dir_off: u64,
    pub dir_size: u64,
    pub iat_off: u64,
    pub iat_size: u64,
    pub slot_off: FxHashMap<BString, u64>,
    pub entry: u64,
    dlls: Vec<DllPlan>,
}

impl Idata {
    /// Keep pointer tables naturally aligned when the directory joins a section at a four-byte boundary.
    pub fn align_tables(&mut self, base: u64) {
        let Some(first) = self.dlls.first() else {
            return;
        };
        let old = first.ilt_off;
        let desired = (base + self.dir_off + self.dir_size).next_multiple_of(self.entry) - base;
        if desired == old {
            return;
        }
        let shift = |offset: u64| if desired >= old { offset + (desired - old) } else { offset - (old - desired) };
        self.size = shift(self.size);
        self.iat_off = shift(self.iat_off);
        for offset in self.slot_off.values_mut() {
            *offset = shift(*offset);
        }
        for dll in &mut self.dlls {
            dll.ilt_off = shift(dll.ilt_off);
            dll.iat_off = shift(dll.iat_off);
            dll.name_rva_off = shift(dll.name_rva_off);
            for import in &mut dll.imports {
                if !import.by_ordinal {
                    import.hint_name_off = shift(import.hint_name_off);
                }
            }
        }
    }

    /// GNU SORT(*) may interleave synthesized and traditional descriptors.
    pub fn set_descriptor_offset(&mut self, index: usize, offset: u64) {
        self.dlls[index].descriptor_off = offset;
    }

    /// Descriptor payloads exclude the shared directory's null terminator.
    pub fn descriptor_ranges(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.dlls.iter().map(|dll| (dll.descriptor_off, dll.descriptor_off + 20))
    }
}

struct DllPlan {
    descriptor_off: u64,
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

#[derive(Eq)]
struct DllKey<'a>(&'a BStr);
impl PartialEq for DllKey<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.0.eq_ignore_ascii_case(other.0)
    }
}
impl std::hash::Hash for DllKey<'_> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        for byte in self.0.as_bytes() {
            state.write_u8(byte.to_ascii_lowercase());
        }
    }
}
fn group(needed: &[Needed], gnu: bool) -> Vec<(&BStr, Vec<&Needed>)> {
    let mut indices = FxHashMap::default();
    let mut groups: Vec<(&BStr, Vec<&Needed>)> = Vec::new();
    for n in needed {
        let next = groups.len();
        let index = *indices.entry(DllKey(n.dll.as_bstr())).or_insert(next);
        if index == next {
            groups.push((n.dll.as_bstr(), Vec::new()));
        }
        groups[index].1.push(n);
    }
    for (_, imports) in &mut groups {
        if !gnu {
            imports.sort_by(|a, b| a.symbol.cmp(&b.symbol));
        }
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
            descriptor_off: add(dir_off, bytes_for(dlls.len(), 0, 20)?)?,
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
    // DLL names are byte-aligned StringChunks; hint/name records align to two bytes.
    for d in &mut dlls {
        d.name_rva_off = cur;
        cur = add(cur, d.name.len() as u64 + 1)?;
    }

    Ok(Idata { size: cur, dir_off, dir_size, iat_off, iat_size, slot_off, entry, dlls })
}

/// Plan the `.idata` layout: import directory, then per-DLL ILTs, then all
/// IATs contiguously (so the IAT data directory can span them), then the
/// hint/name entries and DLL-name strings.
pub fn plan(needed: &[Needed], entry: u64) -> bald_error::Result<Idata> {
    plan_inner(needed, entry, false).map_err(|diagnostic| bald_error::categorize(ErrorKind::MalformedInput, diagnostic))
}

pub fn plan_gnu(needed: &[Needed], entry: u64) -> bald_error::Result<Idata> {
    plan_inner(needed, entry, true).map_err(|diagnostic| bald_error::categorize(ErrorKind::MalformedInput, diagnostic))
}

fn plan_inner(needed: &[Needed], entry: u64, gnu: bool) -> DiagnosticResult<Idata> {
    // GNU scripts retain the null descriptor and align its end even without imports.
    // Other personalities elide the empty directory.
    if needed.is_empty() {
        return Ok(Idata {
            size: if gnu { align_up(20, entry)? } else { 0 },
            dir_off: 0,
            dir_size: if gnu { align_up(20, entry)? } else { 0 },
            iat_off: 0,
            iat_size: 0,
            slot_off: FxHashMap::default(),
            entry,
            dlls: Vec::new(),
        });
    }
    let groups = group(needed, gnu);

    let dir_size = bytes_for(groups.len(), 1, 20)?;
    // Lookup and address entries are naturally aligned, as lld-link lays
    // them out: an ARM64 `ldr x` reaches an IAT slot only at a multiple of
    // eight, and an odd number of 20-byte descriptors ends at four.
    let ilt_off = align_up(dir_size, entry)?;
    let ilt_size = groups.iter().try_fold(0u64, |size, (_, imports)| add(size, bytes_for(imports.len(), 1, entry)?))?;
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
    let groups = group(needed, false);
    let dir_size = bytes_for(groups.len(), 1, 20)?;
    plan_at(&groups, dir_off, dir_size, body_off, iat_off, entry)
}

/// Serialize the planned `.idata` at image RVA `rva`.
pub fn write(idata: &Idata, rva: u64) -> bald_error::Result<Vec<u8>> {
    write_inner(idata, rva).map_err(|diagnostic| bald_error::categorize(ErrorKind::InternalInvariant, diagnostic))
}

fn planned_size(idata: &Idata) -> DiagnosticResult<usize> {
    usize::try_from(idata.size).map_err(|_| invariant(format!("PE import-table size {:#x} exceeds usize", idata.size)))
}

fn write_inner(idata: &Idata, rva: u64) -> DiagnosticResult<Vec<u8>> {
    let size = planned_size(idata)?;
    let mut buf = vec![0u8; size];
    visit_writes::<false>(idata, rva, size, |write| apply_validated_write(&mut buf, write))?;
    Ok(buf)
}

enum ValidatedWrite<'a> {
    Zero(usize, usize),
    U16(usize, u16),
    U32(usize, u32),
    U64(usize, u64),
    Bytes(usize, &'a [u8]),
}

fn checked_range(offset: u64, width: usize, planned_size: usize, field: &str) -> DiagnosticResult<usize> {
    let start = usize::try_from(offset)
        .map_err(|_| invariant(format!("PE import {field} offset {offset:#x} exceeds usize")))?;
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
    let value = rva.checked_add(offset).ok_or_else(|| invariant(format!("PE import {field} RVA overflows u64")))?;
    u32::try_from(value).map_err(|_| invariant(format!("PE import {field} RVA {value:#x} exceeds u32")))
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
        visit(ValidatedWrite::Zero(checked_range(null, 20, planned_size, "null descriptor")?, 20));
    }
    for dll in &idata.dlls {
        let descriptor = checked_range(dll.descriptor_off, 20, planned_size, "descriptor")?;
        for write in [
            ValidatedWrite::U32(descriptor, encoded_rva(rva, dll.ilt_off, "lookup table")?),
            ValidatedWrite::U32(descriptor + 4, 0),
            ValidatedWrite::U32(descriptor + 8, 0),
            ValidatedWrite::U32(descriptor + 12, encoded_rva(rva, dll.name_rva_off, "DLL name")?),
            ValidatedWrite::U32(descriptor + 16, encoded_rva(rva, dll.iat_off, "address table")?),
        ] {
            visit(write);
        }

        for (import_index, import) in dll.imports.iter().enumerate() {
            let entry_offset = u64::try_from(import_index)
                .ok()
                .and_then(|index| index.checked_mul(idata.entry))
                .ok_or_else(|| invariant("PE import entry offset overflows u64"))?;
            let ilt =
                checked_range(add(dll.ilt_off, entry_offset)?, idata.entry as usize, planned_size, "lookup entry")?;
            let iat =
                checked_range(add(dll.iat_off, entry_offset)?, idata.entry as usize, planned_size, "address entry")?;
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
        let name_width = dll.name.len().checked_add(1).ok_or_else(|| invariant("PE DLL name range overflows usize"))?;
        let name_offset = checked_range(dll.name_rva_off, name_width, planned_size, "DLL name")?;
        visit(ValidatedWrite::Bytes(name_offset, dll.name.as_bytes()));
        if OVERLAY {
            visit(ValidatedWrite::Zero(name_offset + dll.name.len(), 1));
            let end = bytes_for(dll.imports.len(), 0, idata.entry)?;
            for start in [dll.ilt_off, dll.iat_off] {
                let offset = checked_range(add(start, end)?, idata.entry as usize, planned_size, "null thunk")?;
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

        let get32 = |offset: usize| u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
        assert_eq!(get32(0), 0x1000 + u32::try_from(plan.dlls[0].ilt_off).unwrap());
        assert_eq!(get32(12), 0x1000 + u32::try_from(plan.dlls[0].name_rva_off).unwrap());
        assert_eq!(get32(16), 0x1000 + u32::try_from(plan.dlls[0].iat_off).unwrap());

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
}
