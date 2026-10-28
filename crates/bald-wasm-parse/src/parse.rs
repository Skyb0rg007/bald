use crate::object::{Chunk, Comdat, Custom, Import, Object, Symbol};
use anyhow::{Context, Result, bail, ensure};
use bald_input_archive::display_name as member;
use bald_wasm_binary::binary::Reader;
pub fn parse<'a>(name: String, bytes: &'a [u8]) -> Result<Object<'a>> {
    parse_checked(name.clone(), bytes, false).with_context(|| member(&name).into_owned())
}
pub fn parse_for_link<'a>(
    opts: &crate::Options,
    name: String,
    bytes: &'a [u8],
) -> Result<Object<'a>> {
    parse_checked(name.clone(), bytes, opts.strip_all || opts.strip_debug)
        .with_context(|| member(&name).into_owned())
}
/// Validate a memory type, returning whether it is 64-bit.
fn memory_limits(s: &mut Reader<'_>, unsupported: &str) -> Result<bool> {
    let flags = s.u32()?;
    ensure!(flags & !13 == 0, "{unsupported}");
    let memory64 = flags & 4 != 0;
    let minimum = s.address(memory64)?;
    let maximum = if flags & 1 != 0 {
        Some(s.address(memory64)?)
    } else {
        None
    };
    let page_bits = if flags & 8 != 0 {
        let bits = s.u32()?;
        ensure!(bits < 32, "invalid input memory page size");
        bits
    } else {
        16
    };
    ensure!(
        maximum.is_none_or(|max| minimum <= max),
        "memory minimum exceeds maximum"
    );
    let address_bits = if memory64 { 64 } else { 32 };
    let max_pages = 1u128 << (address_bits - page_bits);
    ensure!(
        u128::from(minimum) <= max_pages && maximum.is_none_or(|max| u128::from(max) <= max_pages),
        "input memory limits exceed the address width"
    );
    Ok(memory64)
}
// Keep optional export checks out of the main parser's hot loops.
#[inline(never)]
fn validate_exports(exports: &[(String, u32)], function_count: usize) -> Result<()> {
    for (_, index) in exports {
        ensure!(
            (*index as usize) < function_count,
            "invalid exported function index"
        );
    }
    // Most relocatable objects export nothing. Check names only when there
    // can be a collision, leaving that common case allocation-free.
    if exports.len() > 1 {
        let mut names = hashbrown::HashSet::with_capacity(exports.len());
        for (name, _) in exports {
            ensure!(names.insert(name), "duplicate export name {name}");
        }
    }
    Ok(())
}

// Keep the decoder's loops unchanged; validate the borrowed section framing
// and optional exports once the object has been decoded.
fn parse_checked<'a>(name: String, bytes: &'a [u8], strip_debug: bool) -> Result<Object<'a>> {
    let object = parse_inner(name, bytes, strip_debug)?;
    let mut r = Reader::new(&bytes[8..]);
    let mut previous_rank = 0u8;
    const RANK: [u8; 14] = [0, 1, 2, 3, 4, 5, 7, 8, 9, 10, 12, 13, 11, 6];
    while !r.done() {
        let id = r.byte()?;
        r.blob()?;
        if id != 0 {
            let rank = RANK[id as usize];
            ensure!(rank > previous_rank, "section {id} is out of order");
            previous_rank = rank;
        }
    }
    if !object.exports.is_empty() {
        validate_exports(
            &object.exports,
            object.imports.len() + object.functions.len(),
        )?;
    }
    Ok(object)
}

fn parse_inner<'a>(name: String, bytes: &'a [u8], strip_debug: bool) -> Result<Object<'a>> {
    let mut r = Reader::new(bytes);
    ensure!(
        r.take(8)? == b"\0asm\x01\0\0\0",
        "expected a WebAssembly relocatable object"
    );
    let mut table_symbols = 0;
    let mut o = Object {
        name,
        file: bytes,
        ..Default::default()
    };
    let mut sections = Vec::new();
    let mut linking = None;
    let mut data_count = None;
    let mut has_memory = false;
    let mut relocations = Vec::new();
    let mut seen = [false; 14];
    while !r.done() {
        let id = r.byte()?;
        let bytes = r.blob()?;
        sections.push(id);
        let mut s = Reader::new(bytes);
        ensure!((id as usize) < seen.len(), "unsupported section {id}");
        if id != 0 {
            ensure!(!seen[id as usize], "duplicate section {id}");
            seen[id as usize] = true;
        }
        match id {
            0 => {
                let name = s.name()?;
                match name.as_str() {
                    "linking" => {
                        ensure!(linking.is_none(), "duplicate linking metadata");
                        linking = Some(&bytes[s.pos..]);
                    }
                    "target_features" => {
                        for _ in 0..s.u32()? {
                            let prefix = s.byte()?;
                            // Current wasm-ld knows only used (+) and
                            // disallowed (-) features, not LLVM 18's
                            // required (=) prefix.
                            ensure!(
                                matches!(prefix, b'+' | b'-'),
                                "unknown feature policy prefix"
                            );
                            // As in wasm-ld, a feature only marks what the
                            // compiler may use: `+multimemory` objects
                            // (`-mcpu=bleeding-edge`) still have one memory,
                            // and a second one is refused where it is read.
                            let feature = s.name()?;
                            if feature == "memory64" && prefix == b'+' {
                                o.memory64 = true;
                            }
                            o.features.push((prefix, feature));
                        }
                        s.finish()?;
                    }
                    x if x.starts_with("reloc.") => relocations.push(&bytes[s.pos..]),
                    "name" => {
                        while !s.done() {
                            let kind = s.byte()?;
                            let mut sub = Reader::new(s.blob()?);
                            if matches!(kind, 1 | 7 | 9) {
                                let count = sub.u32()? as usize;
                                // Each entry needs an index and a name-length byte.
                                // Bound the reservation by actual input, not its count.
                                o.debug_names
                                    .reserve(count.min((sub.bytes.len() - sub.pos) / 2));
                                for _ in 0..count {
                                    let index = sub.u32()?;
                                    let name = sub.name_ref()?;
                                    ensure!(
                                        o.debug_names.insert((kind, index), name).is_none(),
                                        "duplicate debug name index"
                                    );
                                }
                                sub.finish()?;
                            }
                        }
                    }
                    "producers" => {
                        let mut fields = 0u8;
                        for _ in 0..s.u32()? {
                            let field = s.name_ref()?;
                            let bit = match field {
                                "language" => 1,
                                "processed-by" => 2,
                                "sdk" => 4,
                                _ => bail!(
                                    "producers section field is not named one of language, processed-by, or sdk"
                                ),
                            };
                            ensure!(
                                fields & bit == 0,
                                "producers section contains repeated field"
                            );
                            fields |= bit;
                            let count = s.u32()?;
                            let mut tools = hashbrown::HashSet::new();
                            for _ in 0..count {
                                let tool = s.name_ref()?;
                                ensure!(
                                    count <= 1 || tools.insert(tool),
                                    "producers section contains repeated producer"
                                );
                                o.producers
                                    .push((field.to_owned(), tool.to_owned(), s.name()?));
                            }
                        }
                        s.finish()?;
                    }
                    "dylink" | "dylink.0" => bail!("dynamic linking is not supported"),
                    _ => o.custom.push(Custom {
                        name,
                        section: sections.len() - 1,
                        chunk: Chunk::new(&bytes[s.pos..], 0),
                    }),
                }
            }
            1 => {
                o.type_info.read(bytes)?;
            }
            2 => {
                for _ in 0..s.u32()? {
                    let module = s.name_ref()?;
                    let name = s.name_ref()?;
                    match s.byte()? {
                        0 => {
                            let ty = s.u32()?;
                            o.imports.push(Import { module, name, ty });
                        }
                        1 => {
                            let ty = bald_wasm_types::table_type::TableType::read(&mut s)?;
                            o.tables.push(Import {
                                module,
                                name,
                                ty: u32::from(ty.wide) << 2,
                            });
                            o.table_types.push(ty);
                        }
                        2 => {
                            ensure!(!has_memory, "multiple input memories are unsupported");
                            has_memory = true;
                            o.memory64 = memory_limits(&mut s, "unsupported input memory limits")?;
                        }
                        3 => {
                            let ty = bald_wasm_value_types::read_global(&mut s)?;
                            o.globals.push(Import { module, name, ty });
                        }
                        4 => {
                            ensure!(s.byte()? == 0, "invalid exception tag attribute");
                            let ty = s.u32()?;
                            o.tag_imports.push(Import { module, name, ty });
                        }
                        k => bail!("unsupported import kind {k}"),
                    }
                }
                s.finish()?;
            }
            4 => {
                for _ in 0..s.u32()? {
                    o.table_types
                        .push(bald_wasm_types::table_type::TableType::read(&mut s)?);
                }
                s.finish()?;
            }
            5 => {
                ensure!(!has_memory, "multiple input memories are unsupported");
                has_memory = true;
                ensure!(s.u32()? == 1, "partial objects must have one memory");
                o.memory64 = memory_limits(&mut s, "unsupported partial object memory limits")?;
                s.finish()?;
            }
            3 => {
                let count = s.u32()? as usize;
                o.functions.reserve(count.min(s.bytes.len() - s.pos));
                for _ in 0..count {
                    o.functions.push(s.u32()?);
                }
                s.finish()?;
            }
            13 => {
                for _ in 0..s.u32()? {
                    ensure!(s.byte()? == 0, "invalid exception tag attribute");
                    o.tags.push(s.u32()?);
                    o.discarded_tags.push(false);
                }
                s.finish()?;
            }
            6 => {
                for _ in 0..s.u32()? {
                    let ty = bald_wasm_value_types::read_global(&mut s)?;
                    let start = s.pos;
                    let references = bald_wasm_const_expr::global::read(&mut s)?;
                    o.global_types.push(ty);
                    o.global_refs.push(references);
                    o.defined_globals
                        .push(Chunk::new(&bytes[start..s.pos], start as u32));
                }
                s.finish()?;
            }
            7 => {
                for _ in 0..s.u32()? {
                    let name = s.name()?;
                    ensure!(
                        s.byte()? == 0,
                        "only function exports in objects are supported"
                    );
                    o.exports.push((name, s.u32()?));
                }
                s.finish()?;
            }
            9 => {
                for _ in 0..s.u32()? {
                    let mut element = crate::elements::Element {
                        ty: 0x70,
                        values: vec![],
                    };
                    let flags = s.u32()?;
                    ensure!(flags <= 7, "invalid element segment flags");
                    let active = flags & 1 == 0;
                    let table = if active && flags & 2 != 0 {
                        s.u32()?
                    } else {
                        0
                    };
                    ensure!(
                        !active || (table as usize) < o.table_types.len(),
                        "invalid element table index"
                    );
                    if active {
                        // LLVM uses elements to describe input pointer slots;
                        // output slots are rebuilt from symbolic relocations.
                        match s.byte()? {
                            0x41 => {
                                s.i32()?;
                            }
                            0x42 => {
                                s.i64()?;
                            }
                            _ => bail!("unsupported element offset"),
                        }
                        ensure!(s.byte()? == 0x0b, "invalid element offset");
                    }
                    if flags & 3 != 0 {
                        let ty = if flags & 4 == 0 {
                            u32::from(s.byte()?)
                        } else {
                            bald_wasm_value_types::read_value(&mut s)?
                        };
                        ensure!(
                            if flags & 4 == 0 {
                                ty == 0
                            } else {
                                !matches!(ty, 0x7b..=0x7f)
                            },
                            "invalid element type"
                        );
                        if flags & 4 != 0 {
                            element.ty = ty;
                        }
                    }
                    for _ in 0..s.u32()? {
                        let value = if flags & 4 == 0 {
                            let index = s.u32()?;
                            ensure!(
                                (index as usize) < o.imports.len() + o.functions.len(),
                                "invalid element function index"
                            );
                            // Active and declarative entries describe LLVM
                            // pointer metadata; only passive segments retain
                            // expressions. Validate every index without
                            // allocating expressions that are discarded below.
                            if flags != 1 {
                                continue;
                            }
                            crate::elements::Expression::function(index)
                        } else {
                            let expression = crate::elements::Expression::read(
                                &mut s,
                                flags == 1 || flags == 5,
                            )?;
                            expression.validate_indices(
                                o.type_info.len(),
                                o.imports.len() + o.functions.len(),
                                o.globals.len() + o.defined_globals.len(),
                            )?;
                            expression
                        };
                        element.values.push(value);
                    }
                    o.elements
                        .push((flags == 1 || flags == 5).then_some(element));
                }
                s.finish()?;
            }
            10 => {
                let count = s.u32()? as usize;
                o.code.reserve(count.min(s.bytes.len() - s.pos));
                for _ in 0..count {
                    let size = s.u32()?;
                    let start = s.pos;
                    let bytes = s.take(size as usize)?;
                    o.code.push(Chunk::new(bytes, start as u32));
                }
                s.finish()?;
            }
            12 => {
                data_count = Some(s.u32()?);
                s.finish()?;
            }
            11 => {
                let count = s.u32()? as usize;
                // Even an empty passive segment has a flag and length.
                let capacity = count.min((s.bytes.len() - s.pos) / 2);
                o.data.reserve(capacity);
                o.data_names.reserve(capacity);
                o.data_passive.reserve(capacity);
                o.data_strings.reserve(capacity);
                for _ in 0..count {
                    let flags = s.u32()?;
                    ensure!(flags <= 2, "invalid data segment flags");
                    if flags == 2 {
                        ensure!(s.u32()? == 0, "invalid data memory index");
                    }
                    if flags != 1 {
                        let opcode = s.byte()?;
                        ensure!(
                            opcode == if o.memory64 { 0x42 } else { 0x41 },
                            "unsupported data offset"
                        );
                        if o.memory64 {
                            s.i64()?;
                        } else {
                            s.i32()?;
                        }
                        ensure!(s.byte()? == 0x0b, "invalid data offset");
                    }
                    let size = s.u32()?;
                    let start = s.pos;
                    let bytes = s.take(size as usize)?;
                    o.data_names.push("");
                    o.data_passive.push(flags == 1);
                    o.data_strings.push(false);
                    o.data.push(Chunk::new(bytes, start as u32));
                }
                s.finish()?;
            }
            _ => bail!("unsupported WebAssembly section {id}"),
        }
    }
    ensure!(
        data_count.is_none_or(|n| n as usize == o.data.len()),
        "data count mismatch"
    );
    ensure!(
        o.code.len() == o.functions.len(),
        "function/code count mismatch"
    );
    for &ty in o.functions.iter().chain(o.imports.iter().map(|i| &i.ty)) {
        ensure!(
            (ty as usize) < o.type_info.len(),
            "invalid function type index"
        );
        o.type_info.function(ty)?;
    }
    for ty in o
        .globals
        .iter()
        .map(|g| g.ty)
        .chain(o.global_types.iter().copied())
        .chain(o.table_types.iter().map(|t| t.element))
    {
        bald_wasm_value_types::validate_value(ty, o.type_info.len())?;
    }
    for reference in o.global_refs.iter().flatten().filter(|r| r.kind == 6) {
        ensure!(
            (reference.index as usize) < o.type_info.len(),
            "invalid global initializer type index"
        );
    }
    // Lookup order is irrelevant for names. Retain the ordered map's first
    // invalid-index diagnostic without comparison trees on every insertion.
    if let Some(&(kind, index)) = o
        .debug_names
        .keys()
        .filter(|&&(kind, index)| {
            let count = match kind {
                1 => o.imports.len() + o.functions.len(),
                7 => o.globals.len() + o.defined_globals.len(),
                9 => o.data.len(),
                _ => unreachable!(),
            };
            index as usize >= count
        })
        .min()
    {
        bail!("invalid name index {index} in subsection {kind}");
    }
    o.debug_names.compact();
    let mut s = Reader::new(
        linking.context("missing linking metadata: final modules are not object files")?,
    );
    ensure!(s.u32()? == 2, "unsupported linking metadata version");
    let mut seen = [false; 256];
    while !s.done() {
        let id = s.byte()?;
        ensure!(
            !std::mem::replace(&mut seen[id as usize], true),
            "duplicate linking subsection {id}"
        );
        let mut sub = Reader::new(s.blob()?);
        match id {
            5 => {
                ensure!(
                    sub.u32()? as usize == o.data.len(),
                    "segment metadata count mismatch"
                );
                for (di, d) in o.data.iter_mut().enumerate() {
                    o.data_names[di] = sub.name_ref()?;
                    let alignment = sub.u32()?;
                    ensure!(
                        alignment < if o.memory64 { 64 } else { 32 },
                        "invalid segment alignment"
                    );
                    d.alignment_and_flags = alignment as u8;
                    let flags = sub.u32()?;
                    o.data_strings[di] = flags & 1 != 0;
                    // Like wasm-ld, imply TLS from the segment name: LLVM
                    // 13 objects and LLD partial links omit the flag.
                    let name = o.data_names[di];
                    d.tls =
                        flags & 2 != 0 || name.starts_with(".tdata") || name.starts_with(".tbss");
                    d.retain = flags & 4 != 0;
                }
            }
            6 => {
                for _ in 0..sub.u32()? {
                    o.constructors.push((sub.u32()?, sub.u32()? as usize));
                }
            }
            7 => {
                for _ in 0..sub.u32()? {
                    let name = sub.name_ref()?;
                    ensure!(sub.u32()? == 0, "invalid COMDAT flags");
                    let mut entries = Vec::new();
                    for _ in 0..sub.u32()? {
                        let kind = sub.byte()?;
                        let index = sub.u32()?;
                        ensure!(
                            match kind {
                                0 => (index as usize) < o.data.len(),
                                1 =>
                                    (index as usize) >= o.imports.len()
                                        && (index as usize) < o.imports.len() + o.code.len(),
                                2 =>
                                    (index as usize) >= o.globals.len()
                                        && (index as usize)
                                            < o.globals.len() + o.defined_globals.len(),
                                3 =>
                                    (index as usize) >= o.tag_imports.len()
                                        && (index as usize) < o.tag_imports.len() + o.tags.len(),
                                // A custom section, e.g. a -fdebug-types-section
                                // .debug_info unit.
                                5 => sections.get(index as usize) == Some(&0),
                                _ => false,
                            },
                            "unsupported or invalid COMDAT member kind {kind}"
                        );
                        entries.push((kind, index));
                    }
                    o.comdats.push(Comdat { name, entries });
                }
            }
            8 => {
                let count = sub.u32()? as usize;
                // Every symbol needs at least kind, flags and index/name
                // length. Never reserve from an untrusted count alone.
                o.symbols
                    .reserve(count.min((sub.bytes.len() - sub.pos) / 3));
                for _ in 0..count {
                    let kind = sub.byte()?;
                    let flags = sub.u32()?;
                    ensure!(
                        (flags & 3 != 3 || (kind == 1 && flags & 0x10 == 0))
                            && (flags & 0x200 == 0 || kind == 1),
                        "invalid common/absolute symbol flags"
                    );
                    ensure!(
                        kind != 1 || flags & 0x300 != 0x300,
                        "TLS data symbol cannot be absolute"
                    );
                    let undefined = flags & 0x10 != 0;
                    let mut offset = 0;
                    let mut size = 0;
                    let mut alignment = 0;
                    let (index, name) = match kind {
                        0 | 2 | 4 | 5 => {
                            let index = sub.u32()?;
                            let imports = match kind {
                                0 => &o.imports,
                                2 => &o.globals,
                                4 => &o.tag_imports,
                                _ => {
                                    table_symbols += 1;
                                    &o.tables
                                }
                            };
                            if undefined {
                                ensure!(
                                    (index as usize) < imports.len(),
                                    "invalid imported symbol index"
                                );
                            } else {
                                ensure!(
                                    (index as usize) >= imports.len()
                                        && (index as usize)
                                            < imports.len()
                                                + match kind {
                                                    0 => o.functions.len(),
                                                    2 => o.defined_globals.len(),
                                                    4 => o.tags.len(),
                                                    _ => o.table_types.len() - o.tables.len(),
                                                },
                                    "invalid defined symbol index"
                                );
                            }
                            if undefined
                                && (flags & 0x40 != 0 || imports[index as usize].module != "env")
                            {
                                o.import_constraints.push(o.symbols.len());
                            }
                            let name = if !undefined || flags & 0x40 != 0 {
                                sub.name_ref()?
                            } else {
                                imports[index as usize].name
                            };
                            (index, name)
                        }
                        1 => {
                            let name = sub.name_ref()?;
                            let common = flags & 3 == 3;
                            let absolute = flags & 0x200 != 0;
                            let index = if undefined || common { 0 } else { sub.u32()? };
                            if !undefined {
                                if !common {
                                    offset = sub.address(o.memory64)?;
                                }
                                size = sub.address(o.memory64)?;
                                if common {
                                    alignment = u32::from(sub.byte()?);
                                    ensure!(
                                        alignment < if o.memory64 { 64 } else { 32 },
                                        "invalid common alignment"
                                    );
                                } else if !absolute {
                                    let d = o
                                        .data
                                        .get(index as usize)
                                        .context("invalid data symbol segment")?;
                                    // Like LLVM's reader, bound only the offset:
                                    // assembly may give a symbol a larger size.
                                    ensure!(
                                        offset <= d.bytes.len() as u64,
                                        "data symbol out of bounds"
                                    );
                                }
                            }
                            (index, name)
                        }
                        3 => {
                            let index = sub.u32()?;
                            ensure!((index as usize) < sections.len(), "invalid section symbol");
                            (index, "")
                        }
                        _ => bail!("unsupported symbol kind {kind}"),
                    };
                    ensure!(!(undefined && flags & 3 == 2), "undefined local symbol");
                    o.symbols.push(Symbol {
                        kind,
                        flags,
                        index,
                        offset,
                        size,
                        alignment,
                        name,
                    });
                }
            }
            _ => continue,
        }
        sub.finish()?;
    }
    ensure!(
        table_symbols == o.table_types.len() || (table_symbols == 0 && o.table_types.len() <= 1),
        "expected one symbol table entry for each of the {} table(s) present, but got {} symbol(s) instead",
        o.table_types.len(),
        table_symbols
    );
    if table_symbols == 0 {
        for import in &o.tables {
            ensure!(
                import.name == bald_wasm_types::table_type::INDIRECT,
                "table import {} is missing a symbol table entry.",
                import.name
            );
        }
    }
    for &ty in o.tags.iter().chain(o.tag_imports.iter().map(|i| &i.ty)) {
        ensure!(
            (ty as usize) < o.type_info.len(),
            "invalid exception tag type index"
        );
        ensure!(
            o.type_info.function(ty)?.results().is_empty(),
            "exception tag type has results"
        );
    }
    crate::input_relocs::parse_relocations(&mut o, &sections, relocations, strip_debug)?;
    for &(_, sym) in &o.constructors {
        ensure!(
            o.symbols.get(sym).is_some_and(|s| s.kind == 0),
            "invalid constructor symbol"
        );
    }
    // LLVM uses passive segments for addressable data in relocatable PIC
    // objects too. Keep those on the ordinary memory-layout path, while
    // literal runtime segments do not require GC feature declarations.
    let modern = o.modern_types();
    let mut addressable = vec![false; o.data.len()];
    for s in &o.symbols {
        if s.kind == 1 && !s.undefined() && !s.absolute() && !s.common() {
            addressable[s.index as usize] = true;
        }
    }
    o.runtime_data_segments = o
        .data_passive
        .iter()
        .enumerate()
        .map(|(di, &passive)| passive && (modern || !addressable[di]))
        .collect();
    if modern
        || o.code_ref_funcs
        || o.runtime_data_segments.contains(&true)
        || o.elements.iter().any(Option::is_some)
    {
        let mut element_symbols = hashbrown::HashMap::new();
        for (si, s) in o
            .symbols
            .iter()
            .enumerate()
            .filter(|(_, s)| matches!(s.kind, 0 | 2))
        {
            element_symbols
                .entry((s.kind, s.index))
                .or_insert(si as u32);
        }
        for element in o.elements.iter_mut().flatten() {
            bald_wasm_value_types::validate_value(element.ty, o.type_info.len())?;
            for value in &mut element.values {
                value.bind(&element_symbols, o.type_info.len())?;
            }
        }
        crate::code_relocs::check_code_relocations(&mut o)?;
        // Ordinary LLVM element sections can also be pointer metadata,
        // regardless of their encoding. Runtime instructions disambiguate
        // those from application-owned passive element segments.
        o.runtime_element_segments =
            modern || o.code_element_refs.iter().any(|refs| !refs.is_empty());
        ensure!(
            data_count.is_some() || o.code_data_refs.iter().all(Vec::is_empty),
            "runtime data instructions require a data count section"
        );
        for (di, data) in o
            .data
            .iter()
            .enumerate()
            .filter(|(di, _)| o.runtime_data(*di))
        {
            ensure!(
                data.relocs.is_empty()
                    && !data.tls
                    && !o.data_strings[di]
                    && !o.symbols.iter().any(|s| s.kind == 1
                        && !s.undefined()
                        && !s.absolute()
                        && !s.common()
                        && s.index as usize == di)
                    && !o
                        .comdats
                        .iter()
                        .any(|g| g.entries.contains(&(0, di as u32))),
                "runtime passive data must be literal, non-TLS, non-COMDAT segments without address symbols"
            );
        }
    }
    Ok(o)
}
