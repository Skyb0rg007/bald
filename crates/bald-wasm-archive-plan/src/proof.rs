//! Native closure facts without reading or parsing code/data payloads. Selected
//! members are still fully parsed from current bytes before accepting a record.
use bald_relink_reuse::Key;
use bald_wasm_binary::binary::Reader;
use bald_wasm_sections::Sections;

pub fn native(bytes: &[u8]) -> Option<[u8; 16]> {
    build(bytes, None)
}
pub fn object(object: &bald_wasm_object::object::Object<'_>) -> Option<[u8; 16]> {
    let mut calls = Vec::new();
    object.relocation_symbols(0, |index| calls.push(index as usize));
    build(object.file, Some(calls))
}
fn build(bytes: &[u8], prepared: Option<Vec<usize>>) -> Option<[u8; 16]> {
    let mut key = Key::with_capacity(512);
    key.bytes(b"wasm-native-extraction-v3");
    let decode = prepared.is_none();
    let mut calls = prepared.unwrap_or_default();
    let mut targets = Vec::new();
    let mut lists = Vec::new();
    for section in Sections::new(bytes).ok()? {
        let section = section.ok()?;
        key.word(u64::from(section.id));
        if decode {
            targets.push(
                matches!(section.id, 6 | 10 | 11)
                    || section.custom.is_some_and(|c| {
                        !matches!(
                            c.name,
                            "linking"
                                | "name"
                                | "producers"
                                | "target_features"
                                | "dylink"
                                | "dylink.0"
                        ) && !c.name.starts_with("reloc.")
                    }),
            );
        }
        if matches!(section.id, 10 | 11) {
            // Counts prove mask dimensions; selection does not consume bodies.
            key.optional(section.count.map(u64::from));
        } else if let Some(custom) = section.custom
            && custom.name.starts_with("reloc.")
        {
            // Only FUNCTION_INDEX_LEB presence feeds signature/variant choice.
            // Physical relocation offsets and unrelated addends do not select
            // archive members. Decode their framing without retaining them.
            if !decode {
                continue;
            }
            lists.push(custom.data);
        } else if let Some(custom) = section.custom {
            key.compact_bytes(custom.name.as_bytes());
            if custom.name == "linking" {
                // Symbols, COMDATs and constructors select members. Debug,
                // producer/feature and ordinary custom payloads do not; the
                // current selected object still parses/emits those payloads.
                key.bytes(custom.data);
            }
        } else {
            // Types, imports, globals, elements, exports and chunk dimensions.
            key.bytes(section.data);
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
