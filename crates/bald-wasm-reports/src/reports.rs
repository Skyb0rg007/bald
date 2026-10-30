//! Link reports use the same selected inputs and live chunks as code generation.
use crate::{Options, object::Object};
use anyhow::Result;
use bald_input_archive::display_name as member;

pub fn parse<'a>(opts: &Options, name: String, bytes: &'a [u8]) -> Result<Object<'a>> {
    let object = crate::parse::parse_for_link(opts, name, bytes)?;
    parsed(opts, &object);
    Ok(object)
}

pub fn parsed(opts: &Options, object: &Object<'_>) {
    if opts.trace_symbols.is_empty() {
        if opts.trace
            && !object.name.starts_with("<linker-")
            && !object.name.starts_with("<LTO object ")
        {
            opts.trace_line(member(&object.name).into_owned());
        }
        return;
    }
    if object.name.starts_with("<linker-") {
        return;
    }
    // wasm-ld traces the bitcode that went into an LTO object, not the
    // object itself.
    if opts.trace && !object.name.starts_with("<LTO object ") {
        opts.trace_line(member(&object.name).into_owned());
    }
    if object.symbols.is_empty() {
        return;
    }
    // Sparse tables can make finding their sole entry expensive.
    if opts.trace_symbols.len() == 1 && opts.trace_symbols.capacity() <= 7 {
        parsed_single(opts, object, opts.trace_symbols.iter().next().unwrap());
        return;
    }
    for symbol in &object.symbols {
        if !symbol.local() && opts.trace_symbols.contains(symbol.name) {
            opts.trace_line(format!(
                "{}: {} {}",
                member(&object.name),
                if symbol.undefined() {
                    "reference to"
                } else {
                    "definition of"
                },
                symbol.name
            ));
        }
    }
}

// Keep the singleton's comparison loop separate from the general hash lookup.
#[inline(never)]
fn parsed_single(opts: &Options, object: &Object<'_>, name: &str) {
    for symbol in &object.symbols {
        if !symbol.local() && name == symbol.name {
            opts.trace_line(format!(
                "{}: {} {}",
                member(&object.name),
                if symbol.undefined() {
                    "reference to"
                } else {
                    "definition of"
                },
                symbol.name
            ));
        }
    }
}

pub fn extracted(opts: &Options, rows: &[(String, String, String)]) -> Result<()> {
    if let Some(path) = &opts.why_extract {
        let mut text = String::from("reference\textracted\tsymbol\n");
        for (reference, extracted, symbol) in rows {
            let sources =
                [reference, extracted].map(|source| bald_input_archive::display_name_parts(source));
            let size = sources
                .iter()
                .map(|(prefix, suffix)| prefix.len() + suffix.len() + 1)
                .sum::<usize>()
                + symbol.len()
                + 1;
            text.reserve(size);
            for (prefix, suffix) in sources {
                text.push_str(prefix);
                text.push_str(suffix);
                text.push('\t');
            }
            text.push_str(symbol);
            text.push('\n');
        }
        write_report(path, &text)?;
    }
    Ok(())
}

/// The inputs that refer to each name, for --why-extract's first column:
/// each object's symbols are read once, as it joins the link, instead of
/// every input's for each extracted member. Objects only join at the end
/// while members are extracted; wasm-ld's order is applied after the last.
/// Bitcode files take part too, each placed before the object that followed
/// it on the command line, or after the objects that joined before it.
#[derive(Default)]
pub struct Referrers<'a> {
    scanned: usize,
    objects: std::collections::HashMap<&'a str, Vec<usize>>,
    bitcode_scanned: usize,
    bitcode: std::collections::HashMap<String, Vec<(usize, String)>>,
}

/// A bitcode file's name and its symbols with libLTO's flags.
pub type Bitcode<'b, 'a> = (&'b str, &'b [(std::borrow::Cow<'a, [u8]>, u32)]);

impl<'a> Referrers<'a> {
    /// The first active input with a strong undefined reference to `symbol`, or
    /// else the option that asked for it, named as wasm-ld names it.
    pub fn first(
        &mut self,
        objects: &[Object<'a>],
        active: &[bool],
        bitcode: &[Bitcode<'_, '_>],
        bitcode_positions: &[(usize, usize)],
        opts: &Options,
        symbol: &str,
    ) -> String {
        for (index, object) in objects.iter().enumerate().skip(self.scanned) {
            // A weak reference never extracts a member.
            for s in object.symbols.iter().filter(|s| s.undefined() && !s.weak()) {
                let referrers = self.objects.entry(s.name).or_default();
                if referrers.last() != Some(&index) {
                    referrers.push(index);
                }
            }
        }
        // Unreached bitcode members go back to their archives; files that
        // join later are scanned from where the inputs now end.
        self.bitcode_scanned = self.bitcode_scanned.min(bitcode.len());
        for (index, &(file, symbols)) in bitcode.iter().enumerate().skip(self.bitcode_scanned) {
            let position = bitcode_positions.get(index).map_or(objects.len(), |p| p.0);
            // libLTO's (strong) undefined definitions.
            for (name, _) in symbols.iter().filter(|(_, f)| f & 0x700 == 0x400) {
                let name = String::from_utf8_lossy(name).into_owned();
                self.bitcode
                    .entry(name)
                    .or_default()
                    .push((position, file.to_owned()));
            }
        }
        self.scanned = objects.len();
        self.bitcode_scanned = bitcode.len();
        let native = (self.objects.get(symbol).into_iter().flatten())
            .find(|&&index| active[index])
            .map(|&index| (2 * index + 1, objects[index].name.as_str()));
        let file = (self.bitcode.get(symbol).into_iter().flatten())
            .find(|(_, file)| bitcode.iter().any(|&(name, _)| name == file))
            .map(|(position, file)| (2 * position, file.as_str()));
        match native.into_iter().chain(file).min() {
            Some((_, name)) => name.to_owned(),
            // wasm-ld handles -u first, then --export and --export-if-defined,
            // then the entry.
            None if opts.undefined.iter().any(|name| name == symbol) => "<internal>".into(),
            None if (opts.exports.iter())
                .chain(&opts.export_if_defined)
                .any(|name| name == symbol) =>
            {
                "--export".into()
            }
            None if opts.entry.as_deref() == Some(symbol) => "--entry".into(),
            None => "<internal>".into(),
        }
    }
}

/// Like wasm-ld, a report written to `-` goes to standard output.
fn write_report(path: &std::path::Path, text: &str) -> Result<()> {
    if path.as_os_str() == "-" {
        use std::io::Write;
        std::io::stdout()
            .lock()
            .write_all(&bald_input_file_name::restore(text.as_bytes()))?;
    } else {
        std::fs::write(path, bald_input_file_name::restore(text.as_bytes()))?;
    }
    Ok(())
}

pub fn garbage_collection(
    opts: &Options,
    objects: &[Object],
    active: &[bool],
    code: &crate::reachable::Reachable,
    data: &crate::reachable::Reachable,
    globals: &std::collections::BTreeSet<(usize, usize)>,
    tags: &std::collections::BTreeSet<(usize, usize)>,
) {
    if !opts.print_gc || !opts.gc {
        return;
    }
    for (oi, o) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
        let mut functions =
            crate::gc_names::Names::<0>::new(&o.symbols, o.imports.len(), o.code.len());
        for ci in 0..o.code.len() {
            if !code.contains(&(oi, ci)) {
                let name = functions.get(ci);
                bald_wasm_options::trace::print_line(&format!(
                    "removing unused section {}:({name})",
                    member(&o.name)
                ));
            }
        }
        drop(functions);
        for (di, name) in o.data_names.iter().enumerate() {
            if !data.contains(&(oi, di)) {
                bald_wasm_options::trace::print_line(&format!(
                    "removing unused section {}:({name})",
                    member(&o.name)
                ));
            }
        }
        let mut global_names =
            crate::gc_names::Names::<2>::new(&o.symbols, o.globals.len(), o.defined_globals.len());
        for gi in (0..o.defined_globals.len()).filter(|gi| !globals.contains(&(oi, *gi))) {
            let name = global_names.get(gi);
            bald_wasm_options::trace::print_line(&format!(
                "removing unused section {}:({name})",
                member(&o.name)
            ));
        }
        drop(global_names);
        let mut tag_names =
            crate::gc_names::Names::<4>::new(&o.symbols, o.tag_imports.len(), o.tags.len());
        for ti in (0..o.tags.len()).filter(|ti| !tags.contains(&(oi, *ti))) {
            let name = tag_names.get(ti);
            bald_wasm_options::trace::print_line(&format!(
                "removing unused section {}:({name})",
                member(&o.name)
            ));
        }
    }
}

/// After the input sections, wasm-ld lists the functions and globals it
/// synthesized for a final link and then collected, as `<internal>:(name)`:
/// `__wasm_call_ctors`, shared memory's `__wasm_init_tls`, the stub that
/// stands in for each weak undefined function without PIC, then the non-PIC
/// `__stack_pointer`, and shared memory's TLS globals or, without it, the
/// `__tls_base` an input refers to. `collected_tls` names the shared-memory
/// ones, in that order.
pub fn synthetic_garbage_collection<'a>(
    opts: &Options,
    objects: &[Object<'a>],
    active: &[bool],
    call_ctors: bool,
    stubbed: &std::collections::HashSet<&str>,
    provided: impl Fn(&str) -> bool,
    collected_tls: &[&'a str],
) {
    if !opts.print_gc || !opts.gc || opts.relocatable {
        return;
    }
    let undefined = || {
        (objects.iter().zip(active))
            .filter(|(_, active)| **active)
            .flat_map(|(o, _)| &o.symbols)
            .filter(|s| s.undefined() && !s.local())
    };
    let mut collected = Vec::new();
    if !call_ctors {
        collected.push("__wasm_call_ctors");
    }
    let (tls_function, tls_globals) = collected_tls.split_at(usize::from(
        collected_tls.first() == Some(&"__wasm_init_tls"),
    ));
    collected.extend(tls_function);
    if !opts.pic() {
        // As in wasm-ld, a strong reference anywhere makes the symbol
        // strong, and it then has no weak stub to collect.
        let strong: std::collections::HashSet<&str> =
            undefined().filter(|s| !s.weak()).map(|s| s.name).collect();
        let weak = undefined().filter(|s| {
            s.kind == 0 && s.weak() && !stubbed.contains(s.name) && !strong.contains(s.name)
        });
        for s in weak {
            if !provided(s.name) && !collected.contains(&s.name) {
                collected.push(s.name);
            }
        }
        if !provided(opts.stack_pointer_name()) {
            collected.push(opts.stack_pointer_name());
        }
    }
    collected.extend(tls_globals);
    if !opts.multithreaded()
        && !provided("__tls_base")
        && undefined().any(|s| s.kind == 2 && s.name == "__tls_base")
    {
        collected.push("__tls_base");
    }
    for name in collected {
        println!("removing unused section <internal>:({name})");
    }
}

pub enum Location {
    Function(u32),
    Data {
        segment: Option<u32>,
        offset: u64,
        address: u64,
    },
    Index(u64),
}
pub struct MapSymbol {
    pub location: Location,
    pub tls_offset: Option<u64>,
    pub size: u64,
    pub name: String,
    pub source: String,
    pub input: String,
    pub input_size: u64,
    pub input_offset: u64,
    pub output: String,
}
impl MapSymbol {
    pub fn internal(name: String, location: Location) -> Self {
        Self {
            location,
            tls_offset: None,
            input: name.clone(),
            name,
            source: "<internal>".into(),
            size: 0,
            input_size: 0,
            input_offset: 0,
            output: String::new(),
        }
    }

    /// The row for symbol `si` of `object`. A data symbol lists its input
    /// segment and the output segment `data_output` names.
    pub fn new<'o>(
        object: &Object<'_>,
        si: usize,
        location: Location,
        data_output: impl FnOnce() -> &'o str,
    ) -> Self {
        let s = &object.symbols[si];
        let data = s.kind == 1;
        let segment = s.index as usize;
        Self {
            location,
            tls_offset: None,
            size: s.size,
            name: s.name.to_owned(),
            source: object.name.clone(),
            input: if data {
                object.data_names.get(segment).copied().unwrap_or(s.name)
            } else {
                s.name
            }
            .to_owned(),
            input_size: if data {
                object
                    .data
                    .get(segment)
                    .map_or(s.size, |d| d.bytes.len() as u64)
            } else {
                s.size
            },
            input_offset: if data { s.offset } else { 0 },
            output: if data {
                data_output().to_owned()
            } else {
                String::new()
            },
        }
    }
}
pub fn map(
    opts: &Options,
    bytes: &[u8],
    imported_functions: u32,
    symbols: Vec<MapSymbol>,
) -> Result<()> {
    use bald_wasm_binary::binary::Reader;
    use std::fmt::Write;
    if !opts.print_map && opts.map.is_none() {
        return Ok(());
    }
    let mut text = String::from("    Addr      Off     Size Out     In      Symbol\n");
    // Most functions have just one name. Link aliases through one shared
    // buffer instead of allocating a separate vector for every function.
    let mut by_function = std::collections::HashMap::<u32, usize>::new();
    let mut function_rows = Vec::new();
    for row in symbols.iter().rev() {
        if let Location::Function(index) = row.location {
            let next = by_function.insert(index, function_rows.len());
            function_rows.push((row, next.unwrap_or(usize::MAX)));
        }
    }
    let mut reader = Reader::new(bytes);
    reader.take(8)?;
    while !reader.done() {
        let start = reader.pos;
        let id = reader.byte()?;
        let payload = reader.blob()?;
        let base = reader.pos - payload.len();
        let mut body = Reader::new(payload);
        let label = match id {
            0 => format!("CUSTOM({})", body.name()?),
            1 => "TYPE".into(),
            2 => "IMPORT".into(),
            3 => "FUNCTION".into(),
            4 => "TABLE".into(),
            5 => "MEMORY".into(),
            6 => "GLOBAL".into(),
            7 => "EXPORT".into(),
            8 => "START".into(),
            9 => "ELEM".into(),
            10 => "CODE".into(),
            11 => "DATA".into(),
            12 => "DATACOUNT".into(),
            13 => "TAG".into(),
            _ => format!("SECTION{id}"),
        };
        writeln!(
            text,
            "       - {start:8x} {:8x} {label}",
            reader.pos - start
        )?;
        if id == 10 {
            for index in 0..body.u32()? {
                let at = body.pos;
                body.blob()?;
                let offset = (base + at) as u64;
                let size = (body.pos - at) as u64;
                if let Some(&head) = by_function.get(&(imported_functions + index)) {
                    let first = function_rows[head].0;
                    writeln!(
                        text,
                        "       - {offset:8x} {size:8x}         {}:({})",
                        member(&first.source),
                        first.input
                    )?;
                    let mut at = head;
                    while let Some(&(row, next)) = function_rows.get(at) {
                        if row.source == "<internal>" {
                            at = next;
                            continue;
                        }
                        writeln!(
                            text,
                            "       - {offset:8x} {size:8x}                 {}",
                            crate::metadata::display_name(&row.name, opts.demangle)
                        )?;
                        at = next;
                    }
                }
            }
        } else if id == 11 {
            let mut offsets = Vec::new();
            for _ in 0..body.u32()? {
                let data = body.data_segment()?;
                offsets.push((base + body.pos - data.len()) as u64);
            }
            let mut groups =
                std::collections::BTreeMap::<(Option<u32>, &str), Vec<&MapSymbol>>::new();
            for row in &symbols {
                if let Location::Data { segment, .. } = row.location {
                    groups.entry((segment, &row.output)).or_default().push(row);
                }
            }
            let mut groups: Vec<_> = groups.into_iter().collect();
            groups.sort_by_key(|(_, rows)| {
                rows.iter()
                    .filter_map(|s| match s.location {
                        Location::Data { address, .. } => {
                            Some(address.saturating_sub(s.input_offset))
                        }
                        Location::Function(_) | Location::Index(_) => None,
                    })
                    .min()
                    .unwrap_or(0)
            });
            for ((segment, name), rows) in groups {
                let address = |s: &MapSymbol| match s.location {
                    Location::Data { address, .. } => address,
                    Location::Function(_) | Location::Index(_) => 0,
                };
                let offset = |s: &MapSymbol| match s.location {
                    Location::Data {
                        segment: Some(i),
                        offset,
                        ..
                    } => offsets.get(i as usize).copied().unwrap_or(0) + offset,
                    Location::Function(_) | Location::Data { .. } | Location::Index(_) => 0,
                };
                let begin = rows
                    .iter()
                    .map(|s| address(s).saturating_sub(s.input_offset))
                    .min()
                    .unwrap_or(0);
                let end = rows
                    .iter()
                    .map(|s| address(s).saturating_sub(s.input_offset) + s.input_size)
                    .max()
                    .unwrap_or(begin);
                let file = segment
                    .and_then(|i| offsets.get(i as usize))
                    .copied()
                    .unwrap_or(0);
                writeln!(text, "{begin:8x} {file:8x} {:8x} {name}", end - begin)?;
                let mut inputs = std::collections::BTreeMap::new();
                for row in rows {
                    inputs
                        .entry((
                            address(row).saturating_sub(row.input_offset),
                            &row.source,
                            &row.input,
                        ))
                        .or_insert_with(Vec::new)
                        .push(row);
                }
                for ((address, source, input), rows) in inputs {
                    let first = rows[0];
                    let file = offset(first).saturating_sub(first.input_offset);
                    writeln!(
                        text,
                        "{address:8x} {file:8x} {:8x}         {}:({input})",
                        first.input_size,
                        member(source)
                    )?;
                    for row in rows {
                        let Location::Data { address, .. } = row.location else {
                            unreachable!()
                        };
                        let address = row.tls_offset.unwrap_or(address);
                        let file = offset(row);
                        writeln!(
                            text,
                            "{address:8x} {file:8x} {:8x}                 {}",
                            row.size,
                            crate::metadata::display_name(&row.name, opts.demangle)
                        )?;
                    }
                }
            }
        } else if id == 6 {
            let mut globals = std::collections::BTreeMap::new();
            for row in &symbols {
                if let Location::Index(index) = row.location {
                    globals.entry(index).or_insert(row);
                }
            }
            for (index, row) in globals {
                writeln!(
                    text,
                    "{index:8x} {:8x} {:8x}         {}",
                    0,
                    0,
                    crate::metadata::display_name(&row.name, opts.demangle)
                )?;
            }
        }
    }
    if opts.print_map {
        use std::io::Write;
        std::io::stdout()
            .lock()
            .write_all(&bald_input_file_name::restore(text.as_bytes()))?;
    }
    if let Some(path) = &opts.map {
        write_report(path, &text)?;
    }
    Ok(())
}

/// Report the selected members in the same order as the symbol replay.
pub fn archives(
    opts: &Options,
    order: &[(usize, Option<usize>)],
    lazy: &[bald_wasm_archive::archive::Lazy<'_>],
    objects: &[Object<'_>],
    bitcode: &[Bitcode<'_, '_>],
    rows: &mut [(usize, (String, String, String))],
) {
    let ranks: std::collections::HashMap<_, _> = order
        .iter()
        .enumerate()
        .filter_map(|(rank, &(member, symbol))| symbol.map(|_| (member, rank)))
        .collect();
    if opts.why_extract.is_none() {
        rows.sort_by_key(|(member, _)| ranks.get(member).copied().unwrap_or(usize::MAX));
    }
    if !opts.trace && opts.trace_symbols.is_empty()
        || opts
            .input_trace
            .as_ref()
            .is_some_and(|trace| trace.replayed())
    {
        return;
    }
    let native: std::collections::HashMap<_, _> =
        objects.iter().map(|o| (o.name.as_str(), o)).collect();
    let ir: std::collections::HashMap<_, _> = bitcode.iter().copied().collect();
    for &(index, symbol) in order {
        if symbol.is_none() {
            self::lazy(opts, &lazy[index]);
            continue;
        }
        let name = lazy[index].name;
        if let Some(object) = native.get(name) {
            parsed(opts, object);
        } else if let Some(symbols) = ir.get(name) {
            if opts.trace {
                opts.trace_line(member(name).into_owned());
            }
            for (symbol, flags) in *symbols {
                let symbol = String::from_utf8_lossy(symbol);
                if opts.trace_symbols.contains(symbol.as_ref()) {
                    let kind = if matches!(flags & 0x700, 0x400 | 0x500) {
                        "reference to"
                    } else {
                        "definition of"
                    };
                    opts.trace_line(format!("{}: {kind} {symbol}", member(name)));
                }
            }
        }
    }
    if let Some(trace) = &opts.input_trace {
        trace.flush();
    }
}

pub fn lazy(opts: &Options, input: &bald_wasm_archive::archive::Lazy<'_>) {
    if opts.trace_symbols.is_empty() {
        return;
    }
    for name in input
        .definitions()
        .filter(|name| opts.trace_symbols.contains(*name))
    {
        opts.trace_line(format!("{}: lazy definition of {name}", member(input.name)));
    }
}

/// Until replay succeeds, keep successful parses visible if a later one fails.
pub fn record(
    opts: &Options,
    events: &mut Vec<(usize, Option<usize>)>,
    member: usize,
    symbol: Option<usize>,
) {
    if opts.trace || !opts.trace_symbols.is_empty() {
        events.push((member, symbol));
    }
}
