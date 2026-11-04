//! Bounded external ELF metadata makes legacy inline-function paths reachable.
use bald_ctf_types::{ReadContext, Symbol, SymbolKind};

use crate::native_ctf::exercise_with_context;

const NAMES: [&[u8]; 16] = [
    b"object0",
    b"object1",
    b"object2",
    b"object3",
    b"object4",
    b"object5",
    b"object6",
    b"object7",
    b"function0",
    b"function1",
    b"function2",
    b"function3",
    b"function4",
    b"function5",
    b"function6",
    b"function7",
];
const STRINGS: &[u8] = b"\0int\0object0\0function0\0parent\0label\0member\0";

pub fn context<'a>(symbols: &'a [Symbol<'a>]) -> ReadContext<'a> {
    ReadContext { strings: Some(STRINGS), symbols, dynamic_strings: Some(STRINGS), dynamic_symbols: symbols }
}

pub fn symbols() -> [Symbol<'static>; 16] {
    std::array::from_fn(|index| Symbol {
        name: NAMES[index],
        kind: if index < 8 { SymbolKind::Object } else { SymbolKind::Function },
        defined: true,
        value: index as u64 + 1,
    })
}

/// Legacy fixtures can require separate ELF symbol/string tables. The byte
/// target keeps those immutable and small while mutating all dictionary bytes.
pub fn exercise(data: &[u8]) -> usize {
    let symbols = symbols();
    exercise_with_context(data, context(&symbols))
}
