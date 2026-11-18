//! How a re-placing patch compares a changed object's copies of a name
//! with the definitions the image already has.
#![forbid(clippy::pub_use)]

use bald_elf_replace_elf::{Elf, Symbol, span};
use bald_elf_replace_object::Object;
use rustc_hash::FxHashSet;

/// The global names and COMDAT signatures the objects have.
pub fn names_of<'a: 'o, 'o>(objects: impl Iterator<Item = &'o Object<'a>>) -> FxHashSet<&'a [u8]> {
    let mut names = FxHashSet::default();
    for object in objects {
        for (i, symbol) in object.symbols.iter().enumerate() {
            if symbol.binding() != bald_elf_types::STB_LOCAL {
                names.insert(object.symbol_name(i));
            }
        }
        names.extend(object.groups.iter().map(|group| group.signature));
    }
    names
}

/// Whether `symbol`, defined in `section` of `object`, is a copy of the
/// image's `other` that input order cannot tell apart, as rustc gives each
/// codegen unit: the same nonempty bytes, with no relocations, at an
/// address this copy's section alignment allows.
pub fn identical(object: &Object<'_>, section: usize, symbol: &Symbol, other: &Symbol, output: &Elf<'_>) -> bool {
    let mine = object.elf.bytes(section).and_then(|bytes| span(bytes, symbol.value, symbol.size));
    let theirs = output.offset_of(other.value).and_then(|at| span(output.data, at, other.size));
    let align = object.elf.sections.get(section).map_or(1, |section| section.align.max(1));
    symbol.size != 0
        && symbol.size == other.size
        && other.value.wrapping_sub(symbol.value).is_multiple_of(align)
        && mine.is_some()
        && mine == theirs
        && object.relocations_of(section).is_empty()
}
