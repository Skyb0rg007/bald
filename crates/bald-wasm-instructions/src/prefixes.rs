use super::{Kind, Operand, Result, Scan, bail, ensure};
impl<F: FnMut(Operand) -> Result<()>, const INTERFACE: bool, const TABLES: bool>
    Scan<'_, F, INTERFACE, TABLES>
{
    pub(super) fn gc(&mut self) -> Result<()> {
        match self.reader.u32()? {
            0 | 1 | 6 | 7 | 11..=14 | 16 => self.index(Kind::Type)?,
            2..=5 | 8 => {
                self.index(Kind::Type)?;
                self.reader.u32()?;
            }
            9 | 18 => {
                self.index(Kind::Type)?;
                self.index(Kind::Data)?;
            }
            10 | 19 => {
                self.index(Kind::Type)?;
                self.index(Kind::Element)?;
            }
            17 => {
                self.index(Kind::Type)?;
                self.index(Kind::Type)?;
            }
            20..=23 => self.heap(false, false)?,
            op @ (24 | 25 | 37 | 38) => {
                ensure!(self.reader.byte()? <= 3, "invalid cast flags");
                self.reader.u32()?;
                if op >= 37 && !INTERFACE {
                    self.heap(false, true)?;
                    self.heap(false, true)?;
                } else {
                    self.cast_heaps()?;
                }
            }
            32..=34 if INTERFACE => {
                self.reader.u32()?;
            }
            15 | 26..=30 => {}
            35..=36 => self.heap(false, true)?,
            _ => bail!("unsupported type-bearing or malformed GC instruction"),
        }
        Ok(())
    }
    pub(super) fn bulk(&mut self) -> Result<()> {
        match self.reader.u32()? {
            0..=7 | 19..=22 => {}
            8 => {
                self.index(Kind::Data)?;
                self.reader.u32()?;
            }
            9 => self.index(Kind::Data)?,
            0x30 | 0x31 => self.memarg()?,
            10 => self.skip_indices(2)?,
            14 => {
                self.table_use()?;
                self.table_use()?;
            }
            15..=17 => self.table_use()?,
            11 | 18 => {
                self.reader.u32()?;
            }
            12 => {
                self.index(Kind::Element)?;
                self.index(Kind::Table)?;
            }
            13 => self.index(Kind::Element)?,
            _ => bail!("unknown bulk-memory opcode"),
        }
        Ok(())
    }
    pub(super) fn atomic(&mut self) -> Result<()> {
        match self.reader.u32()? {
            0..=2 | 0x10..=0x4e => self.memarg()?,
            3 => ensure!(self.reader.byte()? == 0, "nonzero atomic fence byte"),
            0x4f..=0x5b => {
                ensure!(self.reader.u32()? <= 1, "invalid atomic ordering");
                self.reader.u32()?;
            }
            op @ 0x5c..=0x71 if INTERFACE => {
                ensure!(self.reader.u32()? <= 1, "invalid atomic ordering");
                self.skip_indices(if op <= 0x66 { 2 } else { 1 })?;
            }
            0x72 => {}
            _ => bail!("unsupported type-bearing or malformed atomic instruction"),
        }
        Ok(())
    }
    pub(super) fn simd(&mut self) -> Result<()> {
        match self.reader.u32()? {
            0..=11 | 0x5c | 0x5d => self.memarg()?,
            12 | 13 => {
                self.reader.take(16)?;
            }
            0x15..=0x22 | 0x121 | 0x122 => {
                self.reader.byte()?;
            }
            0x54..=0x5b => {
                self.memarg()?;
                self.reader.byte()?;
            }
            0xe..=0x14
            | 0x23..=0x53
            | 0x5e..=0x99
            | 0x9b..=0xa1
            | 0xa3..=0xa4
            | 0xa7..=0xae
            | 0xb1
            | 0xb5..=0xba
            | 0xbc..=0xc1
            | 0xc3..=0xc4
            | 0xc7..=0xce
            | 0xd1
            | 0xd5..=0xe1
            | 0xe3..=0xed
            | 0xef..=0x113
            | 0x120
            | 0x130..=0x14f => {}
            _ => bail!("unknown SIMD opcode"),
        }
        Ok(())
    }
}
