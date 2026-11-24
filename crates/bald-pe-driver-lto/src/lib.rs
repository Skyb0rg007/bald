use anyhow::{Context, Result};
use bald_coff as coff;
use bald_input_load::{InputContext, mmap_input};
use std::sync::Arc;

pub type ParsedCoff<'a> = Arc<coff::CoffObject<'a>>;
pub mod lto;
mod optional;
pub mod roots;

/// The bitcode in a fat LTO object's `.llvm.lto` section, as LLVM's
/// IRObjectFile::findBitcodeInMemBuffer finds it.
pub fn fat_lto_bitcode(data: &[u8]) -> Option<&[u8]> {
    if !coff::is_coff(data) {
        return None;
    }
    let object = coff::CoffObject::parse(String::new(), data).ok()?;
    (object.sections.iter().enumerate())
        .find(|&(index, _)| object.section_name_at(index) == b".llvm.lto")
        .map(|(_, section)| object.section_data(section))
        .filter(|bitcode| bald_llvm_lto::is_bitcode(bitcode))
}

/// A GCC `-flto` object without `-ffat-lto-objects`: GIMPLE in `.gnu.lto_*`
/// sections, no code, and GCC's `__gnu_lto_slim` marker (`___gnu_lto_slim`
/// on i386, which prefixes C names with `_`). Only objects with such
/// sections have their symbols searched.
/// The first input, in order, that [`is_gcc_lto_slim`]; every object is
/// checked in parallel, as each extraction round rescans them all.
pub fn first_gcc_lto_slim<'a, T: std::ops::Deref<Target = coff::CoffObject<'a>> + Sync>(objects: &[T]) -> Option<&T> {
    use rayon::iter::{IntoParallelRefIterator as _, ParallelIterator as _};
    objects.par_iter().find_first(|object| is_gcc_lto_slim(object))
}

pub fn is_gcc_lto_slim(object: &coff::CoffObject<'_>) -> bool {
    (0..object.sections.len()).any(|index| object.section_name_at(index).starts_with(b".gnu.lto_"))
        && object.symbols.iter().any(|symbol| {
            let name = object.symbol_name(symbol);
            name == b"__gnu_lto_slim" || name == b"___gnu_lto_slim"
        })
}
