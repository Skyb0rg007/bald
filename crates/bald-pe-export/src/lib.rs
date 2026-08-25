//! Synthesis of the PE export table (`.edata`) for DLL output. Exports come
//! from `/EXPORT:` directives in the objects' `.drectve` sections (what
//! `__declspec(dllexport)` produces).

fn align_up(v: u64, a: u64) -> u64 {
    (v + a - 1) & !(a - 1)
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
pub fn plan(exports: &[Entry], dll_name: &str) -> Edata {
    let base_ordinal = exports.iter().map(|entry| entry.ordinal).min().unwrap_or(1);
    let max_ordinal = exports
        .iter()
        .map(|entry| entry.ordinal)
        .max()
        .unwrap_or(base_ordinal);
    let function_count = u64::from(max_ordinal - base_ordinal) + 1;
    let mut functions = vec![None; function_count as usize];
    for entry in exports {
        let index = usize::from(entry.ordinal - base_ordinal);
        debug_assert!(functions[index].is_none());
        functions[index] = Some(FunctionPlan {
            name: entry.name.clone(),
            forwarder: entry.forwarder.clone(),
            forwarder_off: 0,
        });
    }

    let mut named: Vec<&Entry> = exports.iter().filter(|entry| !entry.noname).collect();
    named.sort_by(|a, b| a.name.cmp(&b.name));
    let name_count = named.len() as u64;

    let dir_off = 0u64;
    let mut cur = 40u64; // IMAGE_EXPORT_DIRECTORY
    let eat_off = cur;
    cur += function_count * 4;
    let nameptr_off = cur;
    cur += name_count * 4;
    let ord_off = cur;
    cur += name_count * 2;
    cur = align_up(cur, 2);

    let mut names = Vec::new();
    for entry in named {
        names.push(NamePlan {
            name: entry.name.clone(),
            name_off: cur,
            ordinal_index: entry.ordinal - base_ordinal,
        });
        cur += entry.name.len() as u64 + 1;
    }
    // Forwarder RVAs are recognized because they point back inside the export
    // directory's advertised byte range. Keep every destination string in
    // this same synthesized section and remember its section-relative offset.
    for function in functions.iter_mut().flatten() {
        if let Some(forwarder) = &function.forwarder {
            function.forwarder_off = cur;
            cur += forwarder.len() as u64 + 1;
        }
    }
    let dllname_off = cur;
    cur += dll_name.len() as u64 + 1;

    Edata {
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
    }
}

/// Serialize `.edata` at image RVA `rva`; `rva_of` gives each export's RVA.
pub fn write(ed: &Edata, rva: u64, rva_of: &FxHashMap<String, u64>) -> Vec<u8> {
    let function_count = ed.functions.len() as u32;
    let name_count = ed.names.len() as u32;
    let mut buf = vec![0u8; ed.size as usize];
    let put16 = |b: &mut [u8], o: u64, v: u16| {
        b[o as usize..o as usize + 2].copy_from_slice(&v.to_le_bytes());
    };
    let put32 = |b: &mut [u8], o: u64, v: u32| {
        b[o as usize..o as usize + 4].copy_from_slice(&v.to_le_bytes());
    };

    // IMAGE_EXPORT_DIRECTORY.
    put32(&mut buf, ed.dir_off + 12, (rva + ed.dllname_off) as u32); // Name
    put32(&mut buf, ed.dir_off + 16, u32::from(ed.base_ordinal)); // Base ordinal
    put32(&mut buf, ed.dir_off + 20, function_count); // NumberOfFunctions
    put32(&mut buf, ed.dir_off + 24, name_count); // NumberOfNames
    put32(&mut buf, ed.dir_off + 28, (rva + ed.eat_off) as u32); // AddressOfFunctions
    put32(&mut buf, ed.dir_off + 32, (rva + ed.nameptr_off) as u32); // AddressOfNames
    put32(&mut buf, ed.dir_off + 36, (rva + ed.ord_off) as u32); // AddressOfNameOrdinals

    for (i, function) in ed.functions.iter().enumerate() {
        let sym_rva = match function {
            Some(function) if function.forwarder.is_some() => rva + function.forwarder_off,
            Some(function) => rva_of.get(&function.name).copied().unwrap_or(0),
            None => 0,
        } as u32;
        put32(&mut buf, ed.eat_off + i as u64 * 4, sym_rva);
    }
    for (i, name) in ed.names.iter().enumerate() {
        put32(
            &mut buf,
            ed.nameptr_off + i as u64 * 4,
            (rva + name.name_off) as u32,
        );
        put16(&mut buf, ed.ord_off + i as u64 * 2, name.ordinal_index);
        let no = name.name_off as usize;
        buf[no..no + name.name.len()].copy_from_slice(name.name.as_bytes());
    }
    for function in ed.functions.iter().flatten() {
        if let Some(forwarder) = &function.forwarder {
            let at = function.forwarder_off as usize;
            buf[at..at + forwarder.len()].copy_from_slice(forwarder.as_bytes());
        }
    }
    let no = ed.dllname_off as usize;
    buf[no..no + ed.dllname.len()].copy_from_slice(ed.dllname.as_bytes());
    buf
}
