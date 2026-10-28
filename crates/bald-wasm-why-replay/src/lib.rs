//! Attribute and order extraction reports from the completed symbol replay.
use bald_wasm_archive::archive::Lazy;
use bald_wasm_load_order::load_order::Trace;
use bald_wasm_object::object::Object;
use bald_wasm_options::Options;
use std::collections::{HashMap, HashSet};

pub type Row = (usize, (String, String, String));
pub type Bitcode<'a, 'b> = (&'a str, &'a [(std::borrow::Cow<'b, [u8]>, u32)]);
pub struct Input<'a, 'b> {
    pub opts: &'a Options,
    pub events: &'a [Trace],
    pub selected: &'a [(usize, Option<usize>)],
    pub symbol: &'a dyn Fn(usize) -> &'a str,
    pub objects: &'a [Object<'b>],
    pub bitcode: &'a [Bitcode<'a, 'b>],
    pub lazy: &'a [Lazy<'b>],
    pub members: &'a [Option<usize>],
    pub bitcode_members: &'a [Option<usize>],
}

pub fn rewrite(input: Input<'_, '_>, rows: &mut Vec<Row>) {
    if input.opts.why_extract.is_none() {
        return;
    }
    let file_name = |file: usize| match file.checked_sub(input.objects.len()) {
        Some(file) => input.bitcode[file].0,
        None => input.objects[file].name.as_str(),
    };
    let selected: HashMap<_, _> = input
        .selected
        .iter()
        .filter_map(|&(member, symbol)| symbol.map(|id| (member, (input.symbol)(id))))
        .collect();
    let by_file: HashMap<_, _> = input
        .members
        .iter()
        .enumerate()
        .filter_map(|(member, &file)| file.map(|file| (file, member)))
        .chain(
            input
                .bitcode_members
                .iter()
                .enumerate()
                .filter_map(|(member, &file)| {
                    file.map(|file| (input.objects.len() + file, member))
                }),
        )
        .collect();
    let mut cursors = vec![0; input.objects.len() + input.bitcode.len()];
    let mut referrers = HashMap::<String, String>::new();
    let mut pending = HashMap::new();
    let mut rewritten = Vec::new();
    let mut seen = HashSet::new();
    for event in input.events {
        let (file, end) = match *event {
            Trace::File(file) => {
                if let Some(&member) = by_file.get(&file)
                    && let Some(&symbol) = selected.get(&member)
                {
                    let reference = referrers.get(symbol).cloned().unwrap_or_else(|| {
                        if !input.opts.undefined.iter().any(|name| name == symbol)
                            && input
                                .opts
                                .exports
                                .iter()
                                .chain(&input.opts.export_if_defined)
                                .any(|name| name == symbol)
                        {
                            "--export"
                        } else if input.opts.entry.as_deref() == Some(symbol) {
                            "--entry"
                        } else {
                            "<internal>"
                        }
                        .into()
                    });
                    pending.insert(
                        file,
                        (
                            member,
                            (
                                reference,
                                input.lazy[member].name.to_owned(),
                                symbol.to_owned(),
                            ),
                        ),
                    );
                }
                continue;
            }
            Trace::End(file) => {
                if let Some(row) = pending.remove(&file) {
                    seen.insert(row.0);
                    rewritten.push(row);
                }
                (file, usize::MAX)
            }
            Trace::Symbols(file, end) => (file, end),
            Trace::Lazy(_) => continue,
        };
        let cursor = &mut cursors[file];
        let source = file_name(file);
        if let Some(file) = file.checked_sub(input.objects.len()) {
            let symbols = input.bitcode[file].1;
            let end = end.min(symbols.len());
            for (name, flags) in &symbols[*cursor..end] {
                if flags & 0x700 == 0x400 {
                    referrers
                        .entry(String::from_utf8_lossy(name).into_owned())
                        .or_insert_with(|| source.to_owned());
                }
            }
            *cursor = end;
        } else {
            let symbols = &input.objects[file].symbols;
            let end = end.min(symbols.len());
            for symbol in &symbols[*cursor..end] {
                if symbol.undefined() && !symbol.weak() && !symbol.local() {
                    referrers
                        .entry(symbol.name.to_owned())
                        .or_insert_with(|| source.to_owned());
                }
            }
            *cursor = end;
        }
    }
    rewritten.extend(rows.drain(..).filter(|(member, _)| !seen.contains(member)));
    *rows = rewritten;
}
