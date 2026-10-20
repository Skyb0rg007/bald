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
    if object.name.starts_with("<linker-") {
        return;
    }
    // wasm-ld traces the bitcode that went into an LTO object, not the
    // object itself.
    if opts.trace && !object.name.starts_with("<LTO object ") {
        println!("{}", member(&object.name));
    }
    for symbol in &object.symbols {
        if !symbol.local() && opts.trace_symbols.contains(symbol.name) {
            println!(
                "{}: {} {}",
                member(&object.name),
                if symbol.undefined() {
                    "reference to"
                } else {
                    "definition of"
                },
                symbol.name
            );
        }
    }
}

pub fn extracted(opts: &Options, rows: &[(String, String, String)]) -> Result<()> {
    if let Some(path) = &opts.why_extract {
        let mut text = String::from("reference\textracted\tsymbol\n");
        for (reference, extracted, symbol) in rows {
            let (reference, extracted) = (member(reference), member(extracted));
            text.push_str(&format!("{reference}\t{extracted}\t{symbol}\n"));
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
        std::io::stdout().lock().write_all(text.as_bytes())?;
    } else {
        std::fs::write(path, text)?;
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
    // Like wasm-ld, name a global or tag by the symbol that defines it.
    fn defined<'a>(o: &Object<'a>, kind: u8, index: usize) -> &'a str {
        o.symbols
            .iter()
            .find(|s| s.kind == kind && !s.undefined() && s.index as usize == index)
            .map_or("<anonymous>", |s| s.name)
    }
    for (oi, o) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
        for ci in 0..o.code.len() {
            if !code.contains(&(oi, ci)) {
                let name = o
                    .symbols
                    .iter()
                    .find(|s| s.kind == 0 && s.index as usize == o.imports.len() + ci)
                    .map_or("<anonymous>", |s| s.name);
                println!("removing unused section {}:({name})", member(&o.name));
            }
        }
        for (di, name) in o.data_names.iter().enumerate() {
            if !data.contains(&(oi, di)) {
                println!("removing unused section {}:({name})", member(&o.name));
            }
        }
        for gi in (0..o.defined_globals.len()).filter(|gi| !globals.contains(&(oi, *gi))) {
            let name = defined(o, 2, o.globals.len() + gi);
            println!("removing unused section {}:({name})", member(&o.name));
        }
        for ti in (0..o.tags.len()).filter(|ti| !tags.contains(&(oi, *ti))) {
            let name = defined(o, 4, o.tag_imports.len() + ti);
            println!("removing unused section {}:({name})", member(&o.name));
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
    pub size: u64,
    pub name: String,
    pub source: String,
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
    let mut reader = Reader::new(bytes);
    reader.take(8)?;
    let mut functions = Vec::new();
    let mut segments = Vec::new();
    while !reader.done() {
        let start = reader.pos;
        let id = reader.byte()?;
        let payload = reader.blob()?;
        let base = reader.pos - payload.len();
        let mut body = Reader::new(payload);
        let label = match id {
            0 => body.name()?,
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
            "{:8x} {start:8x} {:8x} {label}",
            0,
            reader.pos - start
        )?;
        if id == 10 {
            for _ in 0..body.u32()? {
                let code = body.blob()?;
                functions.push(((base + body.pos - code.len()) as u64, code.len() as u64));
            }
        } else if id == 11 {
            for _ in 0..body.u32()? {
                let data = body.data_segment()?;
                segments.push((base + body.pos - data.len()) as u64);
            }
        }
    }
    for symbol in symbols {
        let (address, offset, size) = match symbol.location {
            Location::Function(index) => {
                let range = index
                    .checked_sub(imported_functions)
                    .and_then(|i| functions.get(i as usize))
                    .copied();
                (0, range.map_or(0, |r| r.0), range.map_or(0, |r| r.1))
            }
            Location::Data {
                segment,
                offset,
                address,
            } => (
                address,
                segment.map_or(0, |i| segments[i as usize] + offset),
                symbol.size,
            ),
            Location::Index(index) => (index, 0, symbol.size),
        };
        writeln!(
            text,
            "{address:8x} {offset:8x} {size:8x}         {}:({})",
            member(&symbol.source),
            crate::metadata::display_name(&symbol.name, opts.demangle)
        )?;
    }
    if opts.print_map {
        print!("{text}");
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
    rows.sort_by_key(|(member, _)| ranks.get(member).copied().unwrap_or(usize::MAX));
    if !opts.trace && opts.trace_symbols.is_empty() {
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
                println!("{}", member(name));
            }
            for (symbol, flags) in *symbols {
                let symbol = String::from_utf8_lossy(symbol);
                if opts.trace_symbols.contains(symbol.as_ref()) {
                    let kind = if matches!(flags & 0x700, 0x400 | 0x500) {
                        "reference to"
                    } else {
                        "definition of"
                    };
                    println!("{}: {kind} {symbol}", member(name));
                }
            }
        }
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
        println!("{}: lazy definition of {name}", member(input.name));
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
