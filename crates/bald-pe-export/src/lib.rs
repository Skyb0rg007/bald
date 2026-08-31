//! Synthesis of the PE export table (`.edata`) for DLL output. Exports come
//! from `/EXPORT:` directives in the objects' `.drectve` sections (what
//! `__declspec(dllexport)` produces).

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

fn add(left: u64, right: u64) -> DiagnosticResult<u64> {
    left.checked_add(right)
        .ok_or_else(|| malformed("PE export-table layout overflows u64"))
}

fn align_up(value: u64, alignment: u64) -> DiagnosticResult<u64> {
    bald_arithmetic::checked_align_up_pow2(value, alignment)
        .ok_or_else(|| malformed("PE export-table layout overflows u64"))
}
use rustc_hash::FxHashMap;

pub struct Entry {
    pub name: String,
    pub ordinal: u16,
    pub noname: bool,
    pub forwarder: Option<String>,
}

struct NamePlan {
    name: String,
    name_off: u64,
    ordinal_index: u16,
}

#[derive(Clone)]
struct FunctionPlan {
    name: String,
    forwarder: Option<String>,
    forwarder_off: u64,
}

/// The offset layout of a planned `.edata`, RVA-independent until `write`.
pub struct Edata {
    pub size: u64,
    pub dir_off: u64,
    eat_off: u64,
    nameptr_off: u64,
    ord_off: u64,
    base_ordinal: u16,
    /// One public name per occupied EAT slot; holes in a sparse explicit
    /// ordinal range remain `None` and serialize as zero RVAs.
    functions: Vec<Option<FunctionPlan>>,
    /// Named exports only, sorted for the loader's binary search. NONAME
    /// exports still occupy `functions` but deliberately do not appear here.
    names: Vec<NamePlan>,
    dllname_off: u64,
    dllname: String,
}

/// Plan `.edata`: a possibly sparse export-address table covering the lowest
/// through highest ordinal, followed by the lexically sorted name tables and
/// their strings.
pub fn plan(exports: &[Entry], dll_name: &str) -> bald_error::Result<Edata> {
    plan_inner(exports, dll_name)
        .map_err(|diagnostic| bald_error::categorize(ErrorKind::MalformedInput, diagnostic))
}

fn plan_inner(exports: &[Entry], dll_name: &str) -> DiagnosticResult<Edata> {
    let base_ordinal = exports.iter().map(|entry| entry.ordinal).min().unwrap_or(1);
    let max_ordinal = exports
        .iter()
        .map(|entry| entry.ordinal)
        .max()
        .unwrap_or(base_ordinal);
    let function_count = usize::from(max_ordinal - base_ordinal) + 1;
    let mut functions = vec![None; function_count];
    for entry in exports {
        let index = usize::from(entry.ordinal - base_ordinal);
        if functions[index].is_some() {
            return Err(malformed(format!(
                "duplicate PE export ordinal {}",
                entry.ordinal
            )));
        }
        functions[index] = Some(FunctionPlan {
            name: entry.name.clone(),
            forwarder: entry.forwarder.clone(),
            forwarder_off: 0,
        });
    }

    let mut named: Vec<&Entry> = exports.iter().filter(|entry| !entry.noname).collect();
    named.sort_by(|a, b| a.name.cmp(&b.name));
    let name_count =
        u64::try_from(named.len()).map_err(|_| malformed("PE named-export count exceeds u64"))?;
    let function_count_u64 =
        u64::try_from(function_count).map_err(|_| malformed("PE export count exceeds u64"))?;

    let dir_off = 0u64;
    let mut cur = 40u64; // IMAGE_EXPORT_DIRECTORY
    let eat_off = cur;
    cur = add(
        cur,
        function_count_u64
            .checked_mul(4)
            .ok_or_else(|| malformed("PE export-address table size overflows u64"))?,
    )?;
    let nameptr_off = cur;
    cur = add(
        cur,
        name_count
            .checked_mul(4)
            .ok_or_else(|| malformed("PE export-name table size overflows u64"))?,
    )?;
    let ord_off = cur;
    cur = add(
        cur,
        name_count
            .checked_mul(2)
            .ok_or_else(|| malformed("PE export-ordinal table size overflows u64"))?,
    )?;
    cur = align_up(cur, 2)?;

    let mut names = Vec::new();
    for entry in named {
        names.push(NamePlan {
            name: entry.name.clone(),
            name_off: cur,
            ordinal_index: entry.ordinal - base_ordinal,
        });
        let name_len = u64::try_from(entry.name.len())
            .map_err(|_| malformed("PE export name length exceeds u64"))?;
        cur = add(cur, add(name_len, 1)?)?;
    }
    // Forwarder RVAs are recognized because they point back inside the export
    // directory's advertised byte range. Keep every destination string in
    // this same synthesized section and remember its section-relative offset.
    for function in functions.iter_mut().flatten() {
        if let Some(forwarder) = &function.forwarder {
            function.forwarder_off = cur;
            let forwarder_len = u64::try_from(forwarder.len())
                .map_err(|_| malformed("PE export forwarder length exceeds u64"))?;
            cur = add(cur, add(forwarder_len, 1)?)?;
        }
    }
    let dllname_off = cur;
    let dll_name_len = u64::try_from(dll_name.len())
        .map_err(|_| malformed("PE export DLL-name length exceeds u64"))?;
    cur = add(cur, add(dll_name_len, 1)?)?;

    Ok(Edata {
        size: cur,
        dir_off,
        eat_off,
        nameptr_off,
        ord_off,
        base_ordinal,
        functions,
        names,
        dllname_off,
        dllname: dll_name.to_string(),
    })
}

/// Serialize `.edata` at image RVA `rva`; `rva_of` gives each export's RVA.
pub fn write(ed: &Edata, rva: u64, rva_of: &FxHashMap<String, u64>) -> bald_error::Result<Vec<u8>> {
    write_inner(ed, rva, rva_of)
        .map_err(|diagnostic| bald_error::categorize(ErrorKind::InternalInvariant, diagnostic))
}

fn write_inner(ed: &Edata, rva: u64, rva_of: &FxHashMap<String, u64>) -> DiagnosticResult<Vec<u8>> {
    let function_count =
        u32::try_from(ed.functions.len()).map_err(|_| invariant("PE export count exceeds u32"))?;
    let name_count = u32::try_from(ed.names.len())
        .map_err(|_| invariant("PE named-export count exceeds u32"))?;
    let size = usize::try_from(ed.size)
        .map_err(|_| invariant(format!("PE export-table size {:#x} exceeds usize", ed.size)))?;

    let range = |offset: u64, width: usize, field: &str| -> DiagnosticResult<usize> {
        let start = usize::try_from(offset).map_err(|_| {
            invariant(format!(
                "PE export {field} offset {offset:#x} exceeds usize"
            ))
        })?;
        let end = start
            .checked_add(width)
            .ok_or_else(|| invariant(format!("PE export {field} range overflows usize")))?;
        if end > size {
            return Err(invariant(format!(
                "PE export {field} range {start:#x}..{end:#x} exceeds the {size:#x}-byte table"
            )));
        }
        Ok(start)
    };
    let encoded_rva = |offset: u64, field: &str| -> DiagnosticResult<u32> {
        let value = rva
            .checked_add(offset)
            .ok_or_else(|| invariant(format!("PE export {field} RVA overflows u64")))?;
        u32::try_from(value)
            .map_err(|_| invariant(format!("PE export {field} RVA {value:#x} exceeds u32")))
    };

    let directory = range(ed.dir_off, 40, "directory")?;
    let dllname_rva = encoded_rva(ed.dllname_off, "DLL name")?;
    let eat_rva = encoded_rva(ed.eat_off, "address table")?;
    let nameptr_rva = encoded_rva(ed.nameptr_off, "name-pointer table")?;
    let ordinal_rva = encoded_rva(ed.ord_off, "ordinal table")?;
    let eat_width = ed
        .functions
        .len()
        .checked_mul(4)
        .ok_or_else(|| invariant("PE export-address table range overflows usize"))?;
    let nameptr_width = ed
        .names
        .len()
        .checked_mul(4)
        .ok_or_else(|| invariant("PE export-name table range overflows usize"))?;
    let ordinal_width = ed
        .names
        .len()
        .checked_mul(2)
        .ok_or_else(|| invariant("PE export-ordinal table range overflows usize"))?;
    let eat = range(ed.eat_off, eat_width, "address table")?;
    let nameptr = range(ed.nameptr_off, nameptr_width, "name-pointer table")?;
    let ordinal = range(ed.ord_off, ordinal_width, "ordinal table")?;

    let mut buf = vec![0u8; size];
    let put16 = |b: &mut [u8], o: usize, v: u16| {
        b[o..o + 2].copy_from_slice(&v.to_le_bytes());
    };
    let put32 = |b: &mut [u8], o: usize, v: u32| {
        b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    };

    // IMAGE_EXPORT_DIRECTORY.
    put32(&mut buf, directory + 12, dllname_rva); // Name
    put32(&mut buf, directory + 16, u32::from(ed.base_ordinal)); // Base ordinal
    put32(&mut buf, directory + 20, function_count); // NumberOfFunctions
    put32(&mut buf, directory + 24, name_count); // NumberOfNames
    put32(&mut buf, directory + 28, eat_rva); // AddressOfFunctions
    put32(&mut buf, directory + 32, nameptr_rva); // AddressOfNames
    put32(&mut buf, directory + 36, ordinal_rva); // AddressOfNameOrdinals

    for (i, function) in ed.functions.iter().enumerate() {
        let sym_rva = match function {
            Some(function) if function.forwarder.is_some() => {
                encoded_rva(function.forwarder_off, "forwarder")?
            }
            Some(function) => u32::try_from(*rva_of.get(&function.name).ok_or_else(|| {
                invariant(format!(
                    "PE export `{}` has no resolved target RVA",
                    function.name
                ))
            })?)
            .map_err(|_| {
                invariant(format!(
                    "PE export `{}` target RVA exceeds u32",
                    function.name
                ))
            })?,
            None => 0,
        };
        put32(&mut buf, eat + i * 4, sym_rva);
    }
    for (i, name) in ed.names.iter().enumerate() {
        put32(
            &mut buf,
            nameptr + i * 4,
            encoded_rva(name.name_off, "name")?,
        );
        put16(&mut buf, ordinal + i * 2, name.ordinal_index);
        let name_width = name
            .name
            .len()
            .checked_add(1)
            .ok_or_else(|| invariant("PE export name range overflows usize"))?;
        let name_offset = range(name.name_off, name_width, "name")?;
        buf[name_offset..name_offset + name.name.len()].copy_from_slice(name.name.as_bytes());
    }
    for function in ed.functions.iter().flatten() {
        if let Some(forwarder) = &function.forwarder {
            let width = forwarder
                .len()
                .checked_add(1)
                .ok_or_else(|| invariant("PE export forwarder range overflows usize"))?;
            let offset = range(function.forwarder_off, width, "forwarder")?;
            buf[offset..offset + forwarder.len()].copy_from_slice(forwarder.as_bytes());
        }
    }
    let dllname_width = ed
        .dllname
        .len()
        .checked_add(1)
        .ok_or_else(|| invariant("PE export DLL-name range overflows usize"))?;
    let dllname = range(ed.dllname_off, dllname_width, "DLL name")?;
    buf[dllname..dllname + ed.dllname.len()].copy_from_slice(ed.dllname.as_bytes());
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries() -> Vec<Entry> {
        vec![
            Entry {
                name: "answer".to_string(),
                ordinal: 2,
                noname: false,
                forwarder: None,
            },
            Entry {
                name: "forwarded".to_string(),
                ordinal: 4,
                noname: false,
                forwarder: Some("other.target".to_string()),
            },
        ]
    }

    #[test]
    fn writes_sparse_local_and_forwarded_exports() {
        let plan = plan(&entries(), "sample.dll").unwrap();
        let mut rvas = FxHashMap::default();
        rvas.insert("answer".to_string(), 0x2000);
        let bytes = write(&plan, 0x3000, &rvas).unwrap();
        let get32 =
            |offset: usize| u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());

        assert_eq!(get32(16), 2, "base ordinal");
        assert_eq!(get32(20), 3, "sparse EAT covers ordinals 2 through 4");
        assert_eq!(get32(24), 2, "both exports are named");
        let eat = usize::try_from(plan.eat_off).unwrap();
        assert_eq!(get32(eat), 0x2000);
        assert_eq!(get32(eat + 4), 0, "ordinal 3 remains a hole");
        assert_eq!(
            get32(eat + 8),
            0x3000 + u32::try_from(plan.functions[2].as_ref().unwrap().forwarder_off).unwrap()
        );
    }

    #[test]
    fn missing_or_oversized_target_rvas_are_errors() {
        let plan = plan(&entries(), "sample.dll").unwrap();
        let error = write(&plan, 0x3000, &FxHashMap::default()).unwrap_err();
        assert!(
            error.to_string().contains("no resolved target RVA"),
            "{error}"
        );

        let mut rvas = FxHashMap::default();
        rvas.insert("answer".to_string(), u64::from(u32::MAX) + 1);
        let error = write(&plan, 0x3000, &rvas).unwrap_err();
        assert!(error.to_string().contains("target RVA"), "{error}");
    }

    #[test]
    fn table_rvas_must_fit_pe_fields() {
        let plan = plan(&entries(), "sample.dll").unwrap();
        let mut rvas = FxHashMap::default();
        rvas.insert("answer".to_string(), 0x2000);
        let error = write(&plan, u64::from(u32::MAX), &rvas).unwrap_err();
        assert!(error.to_string().contains("exceeds u32"), "{error}");
    }

    #[test]
    fn noname_exports_stay_out_of_the_name_tables() {
        let plan = plan(
            &[Entry {
                name: "ordinal_only".to_string(),
                ordinal: 7,
                noname: true,
                forwarder: None,
            }],
            "sample.dll",
        )
        .unwrap();
        let mut rvas = FxHashMap::default();
        rvas.insert("ordinal_only".to_string(), 0x2000);
        let bytes = write(&plan, 0x3000, &rvas).unwrap();
        assert_eq!(u32::from_le_bytes(bytes[24..28].try_into().unwrap()), 0);
    }

    #[test]
    fn duplicate_ordinals_are_rejected_during_planning() {
        let entries = [
            Entry {
                name: "first".to_string(),
                ordinal: 4,
                noname: false,
                forwarder: None,
            },
            Entry {
                name: "second".to_string(),
                ordinal: 4,
                noname: false,
                forwarder: None,
            },
        ];
        let error = plan(&entries, "sample.dll").err().unwrap();
        assert!(
            error.to_string().contains("duplicate PE export ordinal 4"),
            "{error}"
        );
    }
}
