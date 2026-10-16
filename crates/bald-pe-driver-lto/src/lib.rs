use anyhow::{Context, Result};
use bald_coff as coff;
use bald_input_load::{InputContext, mmap_input};
use std::sync::Arc;

pub type ParsedCoff<'a> = Arc<coff::CoffObject<'a>>;
pub mod comdat;
pub mod emit;
pub mod lto;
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
