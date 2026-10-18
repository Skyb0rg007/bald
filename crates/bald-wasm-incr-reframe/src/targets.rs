//! Read only the retained symbol/body coordinates needed by offset repairs.
use anyhow::{Context as _, Result, bail, ensure};
use bald_wasm_binary::binary::Reader;

pub fn functions(image: &[u8], memory64: bool) -> Result<Vec<Option<u64>>> {
    let mut input = Reader::new(image);
    input.take(8)?;
    let mut imports = 0u32;
    let mut wide = memory64;
    let mut bodies = Vec::new();
    let mut linking = None;
    while !input.done() {
        let kind = input.byte()?;
        let bytes = input.blob()?;
        let base = input.pos - bytes.len();
        let mut r = Reader::new(bytes);
        match kind {
            0 => {
                if r.name_ref()? == "linking" {
                    linking = Some(&bytes[r.pos..]);
                }
            }
            2 => {
                for _ in 0..r.u32()? {
                    r.name_ref()?;
                    r.name_ref()?;
                    match r.byte()? {
                        0 => {
                            r.u32()?;
                            imports += 1;
                        }
                        1 => {
                            bald_wasm_types::table_type::TableType::read(&mut r)?;
                        }
                        2 => {
                            let flags = r.u32()?;
                            wide = flags & 4 != 0;
                            r.address(wide)?;
                            if flags & 1 != 0 {
                                r.address(wide)?;
                            }
                        }
                        3 => {
                            bald_wasm_value_types::read_global(&mut r)?;
                        }
                        4 => {
                            r.byte()?;
                            r.u32()?;
                        }
                        k => bail!("unsupported retained import kind {k}"),
                    }
                }
                r.finish()?;
            }
            5 => {
                if r.u32()? != 0 {
                    wide = r.u32()? & 4 != 0;
                }
            }
            10 => {
                for _ in 0..r.u32()? {
                    let size = r.u32()?;
                    bodies.push((base + r.pos) as u64);
                    r.take(size as usize)?;
                }
                r.finish()?;
            }
            _ => {}
        }
    }
    let mut linking = Reader::new(linking.context("missing retained linking metadata")?);
    ensure!(linking.u32()? == 2, "unsupported retained linking version");
    let mut functions = None;
    while !linking.done() {
        let kind = linking.byte()?;
        let mut r = Reader::new(linking.blob()?);
        if kind != 8 {
            continue;
        }
        ensure!(functions.is_none(), "duplicate retained symbol table");
        let mut result = Vec::new();
        for _ in 0..r.u32()? {
            let kind = r.byte()?;
            let flags = r.u32()?;
            let undefined = flags & 0x10 != 0;
            let function = match kind {
                0 | 2 | 4 | 5 => {
                    let index = r.u32()?;
                    if !undefined || flags & 0x40 != 0 {
                        r.name_ref()?;
                    }
                    if kind == 0 && !undefined {
                        Some(
                            *bodies
                                .get(
                                    index
                                        .checked_sub(imports)
                                        .context("defined retained function is imported")?
                                        as usize,
                                )
                                .context("invalid retained function index")?,
                        )
                    } else {
                        None
                    }
                }
                1 => {
                    r.name_ref()?;
                    if !undefined {
                        let common = flags & 3 == 3;
                        if !common {
                            r.u32()?;
                            r.address(wide)?;
                        }
                        r.address(wide)?;
                        if common {
                            r.byte()?;
                        }
                    }
                    None
                }
                3 => {
                    r.u32()?;
                    None
                }
                k => bail!("unsupported retained symbol kind {k}"),
            };
            result.push(function);
        }
        r.finish()?;
        functions = Some(result);
    }
    functions.context("missing retained symbol table")
}
