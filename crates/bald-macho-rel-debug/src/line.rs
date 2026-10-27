//! DWARF 5 line-table directory/file formats can reference shared strings.
use crate::{initial_length, patch};
use anyhow::{Context, Result, ensure};
use gimli::{EndianSlice, LittleEndian, Reader};

pub(super) fn rebase(
    source: &[u8],
    bytes: &mut [u8],
    strings: u64,
    line_strings: u64,
) -> Result<()> {
    let mut start = 0;
    while start < source.len() {
        let (length, width, prefix) = initial_length(source, start)?;
        let end = start
            .checked_add(prefix + length)
            .context("DWARF line size overflow")?;
        ensure!(end <= source.len(), "truncated DWARF line table");
        let mut reader = EndianSlice::new(&source[start + prefix..end], LittleEndian);
        let version = reader.read_u16()?;
        if version == 5 {
            reader.read_u8()?; // address size
            reader.read_u8()?; // segment selector size
            reader.read_uint(width)?; // header length
            reader.skip(5)?; // min instruction, max operations, statement flag, line base/range
            let opcode_base = reader.read_u8()?;
            ensure!(opcode_base > 0, "invalid DWARF line opcode base");
            reader.skip(usize::from(opcode_base - 1))?;
            for _ in 0..2 {
                // directories, then files
                let format_count = reader.read_u8()?;
                let mut forms = Vec::with_capacity(usize::from(format_count));
                for _ in 0..format_count {
                    reader.read_uleb128()?; // content type
                    forms.push(reader.read_uleb128()?);
                }
                let count = reader.read_uleb128()?;
                for _ in 0..count {
                    for &form in &forms {
                        let at = end - reader.len();
                        match form {
                            0x08 => {
                                reader.read_null_terminated_slice()?;
                            }
                            0x0b => reader.skip(1)?,
                            0x05 => reader.skip(2)?,
                            0x06 => reader.skip(4)?,
                            0x07 => reader.skip(8)?,
                            0x1e => reader.skip(16)?,
                            0x0f => {
                                reader.read_uleb128()?;
                            }
                            0x0d => {
                                reader.read_sleb128()?;
                            }
                            0x19 => {}
                            0x0e | 0x1f => {
                                reader.skip(width)?;
                                patch(
                                    bytes,
                                    at,
                                    width,
                                    if form == 0x0e { strings } else { line_strings },
                                )?;
                            }
                            _ => anyhow::bail!("unsupported DWARF line header form {form:#x}"),
                        }
                    }
                }
            }
        }
        start = end;
    }
    Ok(())
}
