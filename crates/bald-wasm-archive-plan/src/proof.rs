//! Native closure facts without reading or parsing code/data payloads. Selected
//! members are still fully parsed from current bytes before accepting a record.
use bald_relink_reuse::Key;
use bald_wasm_binary::binary::Reader;

pub fn native(bytes: &[u8]) -> Option<[u8; 16]> {
    build(bytes, None, None)
}
pub fn object(object: &bald_wasm_object::object::Object<'_>) -> Option<[u8; 16]> {
    let mut calls = Vec::new();
    object.relocation_symbols(0, |index| calls.push(index as usize));
    build(
        object.file,
        Some(calls),
        Some(
            !object.data.is_empty() || object.symbols.iter().any(|s| s.kind == 1 && !s.undefined()),
        ),
    )
}
fn build(bytes: &[u8], prepared: Option<Vec<usize>>, geometry: Option<bool>) -> Option<[u8; 16]> {
    let mut key = Key::with_capacity(512);
    key.bytes(b"wasm-native-extraction-v4");
    let decode = prepared.is_none();
    let mut calls = prepared.unwrap_or_default();
    let mut targets = Vec::new();
    let mut lists = Vec::new();
    // Bound every frame without reparsing code bodies or validating UTF-8 names.
    // Selected objects are fully parsed from current bytes before acceptance;
    // raw name bytes give the same proof as their already-validated strings.
    let mut framing = Reader::new(bytes);
    if framing.take(8).ok()? != b"\0asm\x01\0\0\0" {
        return None;
    }
    while !framing.done() {
        let id = framing.byte().ok()?;
        let data = framing.blob().ok()?;
        let custom = if id == 0 {
            let mut reader = Reader::new(data);
            let name = reader.blob().ok()?;
            Some((name, &data[reader.pos..]))
        } else {
            None
        };
        key.word(u64::from(id));
        if decode {
            targets.push(
                matches!(id, 6 | 10 | 11)
                    || custom.is_some_and(|(name, _)| {
                        !matches!(
                            name,
                            b"linking"
                                | b"name"
                                | b"producers"
                                | b"target_features"
                                | b"dylink"
                                | b"dylink.0"
                        ) && !name.starts_with(b"reloc.")
                    }),
            );
        }
        if matches!(id, 10 | 11) {
            // Counts prove mask dimensions; selection does not consume bodies.
            key.optional(Some(u64::from(Reader::new(data).u32().ok()?)));
        } else if let Some((name, payload)) = custom
            && name.starts_with(b"reloc.")
        {
            // Only FUNCTION_INDEX_LEB presence feeds signature/variant choice.
            // Physical relocation offsets and unrelated addends do not select
            // archive members. Decode their framing without retaining them.
            if !decode {
                continue;
            }
            lists.push(payload);
        } else if let Some((name, payload)) = custom {
            key.compact_bytes(name);
            if name == b"linking" {
                // Symbols, COMDATs and constructors select members. Debug,
                // producer/feature and ordinary custom payloads do not; the
                // current selected object still parses/emits those payloads.
                crate::linking::append(&mut key, payload, geometry)?;
            }
        } else {
            // Types, imports, globals, elements, exports and chunk dimensions.
            key.bytes(data);
        }
    }
    for bytes in lists {
        let mut reader = Reader::new(bytes);
        let target = reader.u32().ok()? as usize;
        if !targets.get(target).copied().unwrap_or(false) {
            continue;
        }
        for _ in 0..reader.u32().ok()? {
            let kind = reader.byte().ok()?;
            if kind > 27 {
                return None;
            }
            reader.u32().ok()?;
            let index = reader.u32().ok()?;
            if kind == 0 {
                calls.push(index as usize);
            }
            if matches!(kind, 3..=5 | 8 | 9 | 11 | 21 | 23) {
                reader.i32().ok()?;
            } else if matches!(kind, 14..=17 | 22 | 25 | 27) {
                reader.i64().ok()?;
            }
        }
        reader.finish().ok()?;
    }
    calls.sort_unstable();
    calls.dedup();
    key.word(calls.len() as u64);
    for index in calls {
        key.word(index as u64);
    }
    Some(key.finish())
}
