//! Render successful input traces in the resolver's symbol-processing order.
use crate::reports::Bitcode;
use bald_input_archive::display_name as member;
use bald_wasm_archive::archive::Lazy;
use bald_wasm_load_order::load_order::Trace;
use bald_wasm_object::object::Object;
use bald_wasm_options::Options;

pub fn replay(
    opts: &Options,
    events: &[Trace],
    objects: &[Object<'_>],
    bitcode: &[Bitcode<'_, '_>],
    lazy: &[Lazy<'_>],
) {
    let Some(trace) = &opts.input_trace else {
        return;
    };
    let mut lines = Vec::new();
    let mut defined = std::collections::HashSet::new();
    let mut offered = std::collections::HashSet::new();
    let mut extracted = std::collections::HashSet::new();
    let mut cursors = vec![0; objects.len() + bitcode.len()];
    let file_name = |file: usize| match file.checked_sub(objects.len()) {
        Some(file) => bitcode[file].0,
        None => objects[file].name.as_str(),
    };
    for event in events {
        let (file, end) = match *event {
            Trace::File(file) => {
                let name = file_name(file);
                extracted.insert(name);
                if opts.trace && !name.starts_with("<LTO object ") && !name.starts_with("<linker-")
                {
                    lines.push(member(name).into_owned());
                }
                continue;
            }
            Trace::Lazy(index) => {
                let name = lazy[index].name;
                if extracted.contains(name) || !offered.insert(name) {
                    continue;
                }
                for name in lazy[index]
                    .definitions()
                    .filter(|name| opts.trace_symbols.contains(*name) && !defined.contains(*name))
                {
                    lines.push(format!(
                        "{}: lazy definition of {name}",
                        member(lazy[index].name)
                    ));
                }
                continue;
            }
            Trace::Symbols(file, end) => (file, end),
            Trace::End(file) => (file, usize::MAX),
        };
        let name = file_name(file);
        if name.starts_with("<linker-") || opts.trace_symbols.is_empty() {
            continue;
        }
        let cursor = &mut cursors[file];
        if let Some(file) = file.checked_sub(objects.len()) {
            let symbols = bitcode[file].1;
            let end = end.min(symbols.len());
            for (symbol, flags) in &symbols[*cursor..end] {
                let symbol = String::from_utf8_lossy(symbol);
                if opts.trace_symbols.contains(symbol.as_ref()) {
                    let kind = if matches!(flags & 0x700, 0x400 | 0x500) {
                        "reference to"
                    } else {
                        defined.insert(symbol.to_string());
                        "definition of"
                    };
                    lines.push(format!("{}: {kind} {symbol}", member(name)));
                }
            }
            *cursor = end;
        } else {
            let symbols = &objects[file].symbols;
            let end = end.min(symbols.len());
            for symbol in &symbols[*cursor..end] {
                if !symbol.local() && opts.trace_symbols.contains(symbol.name) {
                    let kind = if symbol.undefined() {
                        "reference to"
                    } else {
                        defined.insert(symbol.name.to_owned());
                        "definition of"
                    };
                    lines.push(format!("{}: {kind} {}", member(name), symbol.name));
                }
            }
            *cursor = end;
        }
    }
    trace.replace(lines);
    trace.flush();
}
