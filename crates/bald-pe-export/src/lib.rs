//! Synthesis of the PE export table (`.edata`) for DLL output. Exports come
//! from `/EXPORT:` directives in the objects' `.drectve` sections (what
//! `__declspec(dllexport)` produces).

use bald_error::{Diagnostic, ErrorKind};
use bstr::{BString, ByteSlice};
use std::sync::Arc;

type DiagnosticResult<T> = std::result::Result<T, Diagnostic>;

#[cold]
fn malformed(message: impl Into<String>) -> Diagnostic {
    Diagnostic::new(ErrorKind::MalformedInput, message)
}

#[cold]
fn invariant(message: impl Into<String>) -> Diagnostic {
    Diagnostic::new(ErrorKind::InternalInvariant, message)
}

/// The offset past a NUL-terminated `text` placed at `offset`.
fn after_string(offset: u64, text: &[u8]) -> DiagnosticResult<u64> {
    offset
        .checked_add(text.len() as u64 + 1)
        .ok_or_else(|| malformed("PE export-table layout overflows u64"))
}
use rustc_hash::FxHashMap;

pub struct Entry {
    /// The name the name table lists.
    pub name: BString,
    /// The key of the export's RVA in `write`'s map, when not `name`
    /// (and the export does not forward).
    pub target: Option<BString>,
    pub ordinal: u16,
    pub noname: bool,
    pub forwarder: Option<BString>,
}

#[derive(Debug)]
struct NamePlan {
    name: Arc<[u8]>,
    name_off: u64,
    ordinal_index: u16,
}

#[derive(Clone, Debug)]
struct FunctionPlan {
    name: Arc<[u8]>,
    /// The key of its RVA, when not `name`.
    target: Option<Box<[u8]>>,
    forwarder: Option<BString>,
    forwarder_off: u64,
}

/// The offset layout of a planned `.edata`, RVA-independent until `write`.
#[derive(Debug)]
pub struct Edata {
    pub size: u64,
    dir_off: u64,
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
    dllname: BString,
}

/// Plan `.edata`: a possibly sparse export-address table covering the lowest
/// through highest ordinal, followed by the lexically sorted name tables and
/// their strings.
pub fn plan(exports: &[Entry], dll_name: impl AsRef<[u8]>) -> bald_error::Result<Edata> {
    plan_with(exports, dll_name, false)
}

/// [`plan`], letting the name table list a name more than once when
/// `duplicate_names`, as GNU ld lists a `.def` file's `name == other`
/// beside an export of `other`.
pub fn plan_with(
    exports: &[Entry],
    dll_name: impl AsRef<[u8]>,
    duplicate_names: bool,
) -> bald_error::Result<Edata> {
    let dll_name = dll_name.as_ref();
    validate_strings(exports, dll_name)
        .and_then(|()| plan_inner(exports, dll_name, duplicate_names))
        .map_err(|diagnostic| bald_error::categorize(ErrorKind::MalformedInput, diagnostic))
}

// Validate borrowed source strings once, before the allocation/copy loops.
#[inline(never)]
fn validate_strings(exports: &[Entry], dll_name: &[u8]) -> DiagnosticResult<()> {
    let invalid = |text: &[u8]| text.is_empty() || text.contains(&0);
    if invalid(dll_name)
        || exports.iter().any(|entry| {
            invalid(&entry.name) || entry.forwarder.as_ref().is_some_and(|s| invalid(s))
        })
    {
        return Err(malformed(
            "PE export-table strings must be nonempty and NUL-free",
        ));
    }
    Ok(())
}

fn plan_inner(
    exports: &[Entry],
    dll_name: &[u8],
    duplicate_names: bool,
) -> DiagnosticResult<Edata> {
    let base_ordinal = exports.iter().map(|entry| entry.ordinal).min().unwrap_or(1);
    let max_ordinal = exports
        .iter()
        .map(|entry| entry.ordinal)
        .max()
        .unwrap_or(base_ordinal);
    let function_count = if exports.is_empty() {
        0
    } else {
        usize::from(max_ordinal - base_ordinal) + 1
    };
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
            name: Arc::from(entry.name.as_slice()),
            target: entry.target.as_ref().map(|s| Box::from(s.as_slice())),
            forwarder: entry.forwarder.clone(),
            forwarder_off: 0,
        });
    }

    let mut named: Vec<&Entry> = exports.iter().filter(|entry| !entry.noname).collect();
    named.sort_by(|a, b| a.name.cmp(&b.name));
    if !duplicate_names && named.windows(2).any(|pair| pair[0].name == pair[1].name) {
        return Err(malformed("duplicate PE export name"));
    }

    // Ordinals are distinct u16s, so neither count exceeds 65536 and the
    // tables cannot overflow. Every table size is even: the strings that
    // follow need no alignment.
    let dir_off = 0u64;
    let eat_off = 40; // after IMAGE_EXPORT_DIRECTORY
    let nameptr_off = eat_off + 4 * function_count as u64;
    let ord_off = nameptr_off + 4 * named.len() as u64;
    let mut cur = ord_off + 2 * named.len() as u64;

    let mut names = Vec::new();
    for entry in named {
        names.push(NamePlan {
            // The address and name tables own the same immutable string.
            name: Arc::clone(
                &functions[usize::from(entry.ordinal - base_ordinal)]
                    .as_ref()
                    .unwrap()
                    .name,
            ),
            name_off: cur,
            ordinal_index: entry.ordinal - base_ordinal,
        });
        cur = after_string(cur, &entry.name)?;
    }
    // Forwarder RVAs are recognized because they point back inside the export
    // directory's advertised byte range. Keep every destination string in
    // this same synthesized section and remember its section-relative offset.
    for function in functions.iter_mut().flatten() {
        if let Some(forwarder) = &function.forwarder {
            function.forwarder_off = cur;
            cur = after_string(cur, forwarder)?;
        }
    }
    let dllname_off = cur;
    cur = after_string(cur, dll_name)?;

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
        dllname: dll_name.into(),
    })
}

/// Serialize `.edata` at image RVA `rva`; `rva_of` gives each export's
/// target's RVA.
pub fn write(
    ed: &Edata,
    rva: u64,
    rva_of: &FxHashMap<BString, u64>,
) -> bald_error::Result<Vec<u8>> {
    write_inner(ed, rva, rva_of)
        .map_err(|diagnostic| bald_error::categorize(ErrorKind::InternalInvariant, diagnostic))
}

fn write_inner(
    ed: &Edata,
    rva: u64,
    rva_of: &FxHashMap<BString, u64>,
) -> DiagnosticResult<Vec<u8>> {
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
    let put_string = |buf: &mut [u8], offset: u64, text: &[u8], field: &str| {
        let width = text
            .len()
            .checked_add(1)
            .ok_or_else(|| invariant(format!("PE export {field} range overflows usize")))?;
        let at = range(offset, width, field)?;
        buf[at..at + text.len()].copy_from_slice(text.as_bytes());
        DiagnosticResult::Ok(())
    };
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
            Some(function) => {
                let key = function.target.as_deref().unwrap_or(&function.name);
                u32::try_from(*rva_of.get(key.as_bstr()).ok_or_else(|| {
                    invariant(format!(
                        "PE export `{}` has no resolved target RVA",
                        function.name.as_bstr()
                    ))
                })?)
                .map_err(|_| {
                    invariant(format!(
                        "PE export `{}` target RVA exceeds u32",
                        function.name.as_bstr()
                    ))
                })?
            }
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
        put_string(&mut buf, name.name_off, &name.name, "name")?;
    }
    for function in ed.functions.iter().flatten() {
        if let Some(forwarder) = &function.forwarder {
            put_string(&mut buf, function.forwarder_off, forwarder, "forwarder")?;
        }
    }
    put_string(&mut buf, ed.dllname_off, &ed.dllname, "DLL name")?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries() -> Vec<Entry> {
        vec![
            Entry {
                name: BString::from("answer"),
                target: None,
                ordinal: 2,
                noname: false,
                forwarder: None,
            },
            Entry {
                name: "forwarded".to_string().into(),
                target: None,
                ordinal: 4,
                noname: false,
                forwarder: Some("other.target".to_string().into()),
            },
        ]
    }

    #[test]
    fn writes_sparse_local_and_forwarded_exports() {
        let plan = plan(&entries(), "sample.dll").unwrap();
        let mut rvas = FxHashMap::default();
        rvas.insert(BString::from("answer"), 0x2000);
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
        rvas.insert(BString::from("answer"), u64::from(u32::MAX) + 1);
        let error = write(&plan, 0x3000, &rvas).unwrap_err();
        assert!(error.to_string().contains("target RVA"), "{error}");
    }

    #[test]
    fn table_rvas_must_fit_pe_fields() {
        let plan = plan(&entries(), "sample.dll").unwrap();
        let mut rvas = FxHashMap::default();
        rvas.insert(BString::from("answer"), 0x2000);
        let error = write(&plan, u64::from(u32::MAX), &rvas).unwrap_err();
        assert!(error.to_string().contains("exceeds u32"), "{error}");
    }

    #[test]
    fn noname_exports_stay_out_of_the_name_tables() {
        let plan = plan(
            &[Entry {
                name: "ordinal_only".to_string().into(),
                target: None,
                ordinal: 7,
                noname: true,
                forwarder: None,
            }],
            "sample.dll",
        )
        .unwrap();
        let mut rvas = FxHashMap::default();
        rvas.insert(BString::from("ordinal_only"), 0x2000);
        let bytes = write(&plan, 0x3000, &rvas).unwrap();
        assert_eq!(u32::from_le_bytes(bytes[24..28].try_into().unwrap()), 0);
    }

    #[test]
    fn duplicate_ordinals_are_rejected_during_planning() {
        let entries = [
            Entry {
                name: "first".to_string().into(),
                target: None,
                ordinal: 4,
                noname: false,
                forwarder: None,
            },
            Entry {
                name: "second".to_string().into(),
                target: None,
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
