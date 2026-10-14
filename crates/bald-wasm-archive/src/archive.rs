//! Read only linking symbols until archive reachability selects a member.
use anyhow::{Context, Result, bail, ensure};
use bald_input_archive::display_name as member;
use bald_wasm_binary::binary::Reader;
pub mod pending;
use bald_wasm_sections::Sections;

pub struct Lazy<'a> {
    pub name: &'a str,
    pub bytes: &'a [u8],
    pub definitions: Vec<&'a str>,
    pub bitcode_metadata: Option<bald_llvm_wasm_metadata::wasm_metadata::Metadata<'a>>,
}
impl<'a> Lazy<'a> {
    pub fn bitcode(
        name: &'a str,
        bytes: &'a [u8],
        metadata: bald_llvm_wasm_metadata::wasm_metadata::Metadata<'a>,
    ) -> Result<Self> {
        for (name, flags) in &metadata.symbols {
            if !matches!(flags & 0x700, 0x400 | 0x500) {
                std::str::from_utf8(name)?;
            }
        }
        Ok(Self {
            name,
            bytes,
            definitions: Vec::new(),
            bitcode_metadata: Some(metadata),
        })
    }
    pub fn definitions(&self) -> impl Iterator<Item = &str> {
        self.definitions.iter().copied().chain(
            self.bitcode_metadata
                .iter()
                .flat_map(|m| &m.symbols)
                .filter(|(_, flags)| !matches!(flags & 0x700, 0x400 | 0x500))
                .map(|(name, _)| std::str::from_utf8(name).expect("validated bitcode definition")),
        )
    }

    pub fn new(name: &'a str, bytes: &'a [u8]) -> Result<Self> {
        let mut definitions = Vec::new();
        let mut found = false;
        for payload in Sections::new(bytes).with_context(|| member(name).into_owned())? {
            if let Some(s) = payload.with_context(|| member(name).into_owned())?.custom {
                if s.name != "linking" {
                    continue;
                }
                found = true;
                let mut reader = Reader::new(s.data);
                ensure!(reader.u32()? == 2, "unsupported linking metadata version");
                while !reader.done() {
                    let id = reader.byte()?;
                    let mut sub = Reader::new(reader.blob()?);
                    if id != 8 {
                        continue;
                    }
                    for _ in 0..sub.u32()? {
                        let kind = sub.byte()?;
                        let flags = sub.u32()?;
                        let undefined = flags & 0x10 != 0;
                        let name = match kind {
                            0 | 2 | 4 | 5 => {
                                sub.u32()?;
                                if !undefined || flags & 0x40 != 0 {
                                    Some(sub.name_ref()?)
                                } else {
                                    None
                                }
                            }
                            1 => {
                                let name = sub.name_ref()?;
                                if !undefined {
                                    if flags & 3 != 3 {
                                        sub.u32()?;
                                        sub.u64()?;
                                    }
                                    sub.u64()?;
                                    if flags & 3 == 3 {
                                        sub.byte()?;
                                    }
                                }
                                Some(name)
                            }
                            3 => {
                                sub.u32()?;
                                None
                            }
                            _ => bail!("unsupported archive symbol kind {kind}"),
                        };
                        if !undefined && flags & 3 != 2 && kind != 3 {
                            definitions.push(name.context("defined archive symbol without name")?);
                        }
                    }
                    sub.finish()?;
                }
            }
        }
        ensure!(
            found,
            "{}: archive member lacks linking metadata",
            member(name)
        );
        Ok(Self {
            name,
            bytes,
            definitions,
            bitcode_metadata: None,
        })
    }
}
