//! LLVMgold's LLD section policy, confined to linker metadata in codegen views.
mod common;
mod reader;
use anyhow::Result;
use bald_llvm_irsymtab::{bitstream, sections};
use reader::Reader;
use rustc_hash::FxHashSet;

use bald_lto_control::Control;
pub struct Policy {
    plugin: String,
    reader: Option<Reader>,
    roots: FxHashSet<Vec<u8>>,
    owned: Vec<std::sync::Arc<[u8]>>,
    pub needed: bool,
}
impl Policy {
    pub fn from_options(plugin: &str, options: &[String], _final_link: bool) -> Option<Box<Self>> {
        options.iter().any(|s| Control::is(s, &[bald_lto_control::ControlKind::SectionPolicy])).then(|| {
            Box::new(Self {
                plugin: plugin.to_owned(),
                reader: None,
                roots: (options.iter())
                    .filter_map(|s| match Control::parse(s) {
                        Some(Control::UsedSection(section)) => Some(section.as_bytes().to_vec()),
                        _ => None,
                    })
                    .collect(),
                owned: Vec::new(),
                needed: false,
            })
        })
    }
    pub fn set_roots(&mut self, roots: &[String]) {
        self.roots = roots.iter().map(|s| s.as_bytes().to_vec()).collect();
    }
    pub fn prepare<'a>(&'a mut self, data: &'a [u8]) -> Result<&'a [u8]> {
        if !bitcode(data) {
            return Ok(data);
        }
        let tables = bitstream::extract(data)?;
        self.needed |= match sections::has_c_identifier(tables.symbols, tables.strings)? {
            Some(found) => found,
            None => bitstream::has_c_identifier_section(data)?,
        };
        Ok(data)
    }
    pub fn codegen<'a>(&'a mut self, data: &'a [u8]) -> Result<&'a [u8]> {
        if !self.needed || !bitcode(data) {
            return Ok(data);
        }
        let original = bitstream::extract(data)?;
        match sections::has_c_identifier(original.symbols, original.strings)? {
            Some(false) => return Ok(data),
            Some(true)
                if !sections::has_unreferenced(original.symbols, original.strings, |section| {
                    self.roots.contains(section)
                })? =>
            {
                return Ok(data);
            }
            None if !bitstream::has_c_identifier_section(data)? => return Ok(data),
            _ => {}
        }
        if self.reader.is_none() {
            self.reader = Some(Reader::open(&self.plugin)?);
        }
        let (symbols, strings) = self.reader.as_ref().unwrap().tables(data)?;
        let patched = if symbols == original.symbols && strings == original.strings {
            sections::mask_unreferenced(data, |section| self.roots.contains(section))?
        } else {
            sections::mask_owned(bitstream::with_symbol_tables(data, &symbols, &strings)?, |section| {
                self.roots.contains(section)
            })?
        };
        let Some(patched) = patched else { return Ok(data) };
        self.owned.push(patched.into());
        Ok(self.owned.last().unwrap())
    }
}
fn bitcode(data: &[u8]) -> bool {
    data.starts_with(b"BC\xc0\xde") || data.starts_with(&[0xde, 0xc0, 0x17, 0x0b])
}
