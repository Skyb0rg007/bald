use super::{Kind, Operand, Reader, Result, Scan, bail, ensure};

fn abstract_heap(reader: &mut Reader<'_>) -> Result<()> {
    ensure!(
        matches!(reader.byte()?, 0x68..=0x75),
        "invalid abstract heap type"
    );
    Ok(())
}
// Return the concrete index and whether it used the exact-reference prefix.
fn read_heap(reader: &mut Reader<'_>) -> Result<Option<(u32, bool)>> {
    let first = *reader
        .bytes
        .get(reader.pos)
        .ok_or_else(|| anyhow::anyhow!("missing heap type"))?;
    match first {
        0x68..=0x75 => {
            reader.pos += 1;
            Ok(None)
        }
        0x65 => {
            reader.pos += 1;
            abstract_heap(reader)?;
            Ok(None)
        }
        0x62 => {
            reader.pos += 1;
            Ok(Some((reader.u32()?, true)))
        }
        _ => {
            let value = reader.i33()?;
            ensure!((0..1 << 20).contains(&value), "invalid heap type index");
            Ok(Some((value as u32, false)))
        }
    }
}
impl<F: FnMut(Operand) -> Result<()>, const INTERFACE: bool, const TABLES: bool>
    Scan<'_, F, INTERFACE, TABLES>
{
    // Locals accept a broader grammar than Bald's packed object types; that
    // codec still handles scalars and ordinary abbreviations.
    pub(super) fn value(&mut self, local: bool) -> Result<()> {
        let first = *self
            .reader
            .bytes
            .get(self.reader.pos)
            .ok_or_else(|| anyhow::anyhow!("missing value type"))?;
        match first {
            0x7b..=0x7f | 0x69..=0x74 => {
                bald_wasm_value_types::read_value(&mut self.reader)?;
            }
            0x68 | 0x75 => {
                self.reader.pos += 1;
            }
            0x65 => {
                self.reader.pos += 1;
                abstract_heap(&mut self.reader)?;
            }
            0x63 | 0x64 => {
                self.reader.pos += 1;
                if INTERFACE {
                    if let Some((index, _)) = read_heap(&mut self.reader)? {
                        ensure!(index < 1 << 20, "reference type index too large");
                    }
                } else {
                    self.heap(local, false)?;
                }
            }
            _ => bail!("invalid value type"),
        }
        Ok(())
    }
    pub(super) fn heap(&mut self, local: bool, unhandled: bool) -> Result<()> {
        let start = self.reader.pos;
        if let Some((index, exact)) = read_heap(&mut self.reader)? {
            if exact {
                ensure!(
                    INTERFACE || (local && index < 1 << 20),
                    "unsupported type-bearing instruction in GC object"
                );
            } else {
                ensure!(
                    INTERFACE || !unhandled,
                    "unsupported type-bearing instruction in GC object"
                );
                (self.emit)(Operand {
                    kind: Kind::Type,
                    start,
                    end: self.reader.pos,
                    index,
                })?;
            }
        }
        Ok(())
    }
    pub(super) fn cast_heaps(&mut self) -> Result<()> {
        let start = self.reader.pos;
        let mut expected = 0;
        for _ in 0..2 {
            if let Some((index, _)) = read_heap(&mut self.reader)? {
                ensure!(index < 1 << 20, "cast type index too large");
                expected += 1;
            }
        }
        if INTERFACE {
            return Ok(());
        }
        // Report operands as two raw s33 fields even for shared/exact heap
        // prefixes, whose grammar spans more bytes than a single signed LEB.
        let mut raw = Reader {
            bytes: self.reader.bytes,
            pos: start,
        };
        let mut operands = [None, None];
        for slot in &mut operands {
            let start = raw.pos;
            let index = raw.i33()?;
            if index >= 0 {
                *slot = Some(Operand {
                    kind: Kind::Type,
                    start,
                    end: raw.pos,
                    index: index as u32,
                });
            }
        }
        ensure!(
            operands.iter().flatten().count() == expected,
            "unsupported type-bearing instruction in GC object"
        );
        for operand in operands.into_iter().flatten() {
            (self.emit)(operand)?;
        }
        Ok(())
    }
}
