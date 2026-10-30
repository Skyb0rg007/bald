//! Validated, borrowed decoding shared by all helper callers.
use crate::{
    CS_PROFILE_GENERATE, DISCARDED_COMDATS, EMIT_ASM, EMIT_LLVM, FORCE_MULTIPLE, MAGIC, NATIVE,
    PRESERVE_RELOCATION_MODEL, SAVE_MACHO_OBJECTS, STRING_COUNT,
};
use anyhow::{Context, Result, ensure};
use std::collections::BTreeMap;

pub enum Symbols<'a> {
    Ordered(&'a [u8]),
    Named(BTreeMap<&'a [u8], u8>),
}
pub struct DecodedModule<'a> {
    pub identifier: &'a [u8],
    pub symbols: Symbols<'a>,
}
pub struct Request<'a> {
    pub discarded_comdats: Vec<(usize, Vec<u8>)>,
    pub settings: [u32; 5],
    pub strings: [&'a [u8]; STRING_COUNT],
    /// Skipped inputs, native definitions, visible names, interposable names.
    pub lists: [Vec<&'a [u8]>; 4],
    pub modules: Vec<DecodedModule<'a>>,
}
struct Cursor<'a>(&'a [u8]);
impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        ensure!(n <= self.0.len(), "truncated LTO request bytes");
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
    fn count(&mut self, minimum: usize) -> Result<usize> {
        let n = self.u32()? as usize;
        ensure!(n <= self.0.len() / minimum, "truncated LTO request bytes");
        Ok(n)
    }
}
pub fn decode(bytes: &[u8]) -> Result<Request<'_>> {
    let mut r = Cursor(bytes);
    ensure!(
        r.take(8)
            .context("unsupported LTO worker binary protocol")?
            == MAGIC,
        "unsupported LTO worker binary protocol"
    );
    let mut settings = [0; 5];
    for value in &mut settings {
        *value = r.u32()?;
    }
    ensure!(
        settings[0]
            & !(510
                | EMIT_LLVM
                | EMIT_ASM
                | FORCE_MULTIPLE
                | DISCARDED_COMDATS
                | SAVE_MACHO_OBJECTS
                | CS_PROFILE_GENERATE
                | PRESERVE_RELOCATION_MODEL
                | crate::LINKER_REDEFINED)
            == 0
            && settings[1] <= 3
            && settings[2] <= 3
            && settings[4] != 0,
        "invalid LTO request settings"
    );
    let mut strings = [&[][..]; STRING_COUNT];
    for value in &mut strings {
        *value = r.bytes()?;
    }
    let mut lists = std::array::from_fn(|_| Vec::new());
    for list in &mut lists {
        for _ in 0..r.count(4)? {
            list.push(r.bytes()?);
        }
    }
    ensure!(
        settings[0] & NATIVE != 0 || lists[1].is_empty(),
        "unexpected native resolutions"
    );
    let mut modules = Vec::new();
    for _ in 0..r.count(9)? {
        let identifier = r.bytes()?;
        let symbols = match r.byte()? {
            1 => {
                let bits = r.bytes()?;
                ensure!(bits.iter().all(|&b| b <= 31), "invalid LTO resolution bits");
                Symbols::Ordered(bits)
            }
            0 => {
                let mut names = BTreeMap::new();
                for _ in 0..r.count(5)? {
                    let name = r.bytes()?;
                    let bits = r.byte()?;
                    ensure!(bits <= 31, "invalid LTO resolution bits");
                    ensure!(
                        names.insert(name, bits).is_none(),
                        "duplicate LTO resolution name"
                    );
                }
                Symbols::Named(names)
            }
            _ => anyhow::bail!("invalid LTO resolution encoding"),
        };
        modules.push(DecodedModule {
            identifier,
            symbols,
        });
    }
    let mut discarded_comdats = Vec::new();
    let discarded_count = if settings[0] & DISCARDED_COMDATS == 0 {
        0
    } else {
        r.count(8)?
    };
    for _ in 0..discarded_count {
        let module = r.u32()? as usize;
        ensure!(module < modules.len(), "invalid discarded COMDAT module");
        discarded_comdats.push((module, r.bytes()?.to_vec()));
    }
    ensure!(r.0.is_empty(), "trailing LTO request bytes");
    Ok(Request {
        discarded_comdats,
        settings,
        strings,
        lists,
        modules,
    })
}

impl Request<'_> {
    /// Apply distributed ThinLTO output mapping before crossing the LLVM boundary.
    pub fn skipped_paths(&self) -> Vec<Vec<u8>> {
        let [old, replacement, _, suffix]: [&[u8]; 4] = self.strings[4..8].try_into().unwrap();
        self.lists[0]
            .iter()
            .map(|&name| {
                let mut path = name.to_vec();
                if !old.is_empty() && path.starts_with(old) {
                    path = [replacement, &path[old.len()..]].concat();
                }
                if !suffix.is_empty() {
                    let split = suffix
                        .iter()
                        .position(|&b| b == b';')
                        .unwrap_or(suffix.len());
                    let from = &suffix[..split];
                    let to = suffix.get(split + 1..).unwrap_or_default();
                    if path.ends_with(from) {
                        path = [&path[..path.len() - from.len()], to].concat();
                    }
                }
                path
            })
            .collect()
    }
}
