//! Pointer coordinates in the standard and GNU/MIPS call-frame instructions.
use anyhow::Result;
fn leb(bytes: &[u8], at: &mut usize) -> Result<usize> {
    let mut result = 0usize;
    for shift in (0..usize::BITS).step_by(7) {
        let byte = *bytes
            .get(*at)
            .ok_or_else(|| bald_error::implementation::missing("eh_frame: truncated CFI LEB"))?;
        *at += 1;
        result |= usize::from(byte & 127)
            .checked_shl(shift)
            .ok_or_else(|| bald_error::implementation::missing("eh_frame: CFI LEB overflow"))?;
        if byte & 128 == 0 {
            return Ok(result);
        }
    }
    Err(bald_error::implementation::literal(
        "eh_frame: CFI LEB overflow",
    ))
}
pub fn locations(bytes: &[u8], mut at: usize, width: usize) -> Result<Vec<usize>> {
    let mut fields = Vec::new();
    while let Some(&op) = bytes.get(at) {
        at += 1;
        match if op & 0xc0 != 0 { op & 0xc0 } else { op } {
            0 | 0x40 | 0xc0 | 0x0a | 0x0b | 0x2c | 0x2d => {}
            1 => {
                fields.push(at);
                at += width;
            }
            2 => at += 1,
            3 => at += 2,
            4 => at += 4,
            0x1d => at += 8,
            0x80 | 6 | 7 | 8 | 0x0d | 0x0e | 0x13 | 0x2e => {
                leb(bytes, &mut at)?;
            }
            5 | 9 | 0x0c | 0x11 | 0x12 | 0x14 | 0x15 | 0x2f => {
                leb(bytes, &mut at)?;
                leb(bytes, &mut at)?;
            }
            0x17 | 0x18 => {
                leb(bytes, &mut at)?;
                leb(bytes, &mut at)?;
                leb(bytes, &mut at)?;
            }
            0x0f => {
                let size = leb(bytes, &mut at)?;
                at = at.checked_add(size).ok_or_else(|| {
                    bald_error::implementation::missing("eh_frame: CFI expression offset overflow")
                })?;
            }
            0x10 | 0x16 => {
                leb(bytes, &mut at)?;
                let size = leb(bytes, &mut at)?;
                at = at.checked_add(size).ok_or_else(|| {
                    bald_error::implementation::missing("eh_frame: CFI expression offset overflow")
                })?;
            }
            _ => {
                return Err(bald_error::implementation::message(format!(
                    "eh_frame: unknown CFI instruction {op:#x} in absolute conversion"
                )));
            }
        }
        if at > bytes.len() {
            return Err(bald_error::implementation::literal(
                "eh_frame: truncated CFI instruction",
            ));
        }
    }
    Ok(fields)
}
