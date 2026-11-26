//! The image's exception-table records, read for a COMDAT a patch keeps.
use bald_pe_incr_image::image::Image;
use bald_pe_incr_place::place::Unwind;
use bald_pe_incr_state::state::State;

pub struct Records<'i, 'a> {
    image: &'i Image<'a>,
    arm64: bool,
    /// The table's file offset and length in bytes.
    table: Option<(usize, usize)>,
    /// Each output's (RVA, file offset, initialized bytes).
    outputs: Vec<(u64, u64, u64)>,
}

impl<'i, 'a> Records<'i, 'a> {
    pub fn new(state: &State, image: &'i Image<'a>) -> Self {
        Records {
            image,
            arm64: state.arm64(),
            table: state.pdata.map(|(out, used)| (state.outputs[out as usize].file_off as usize, used as usize)),
            outputs: state.outputs.iter().map(|o| (o.rva, o.file_off, o.raw)).collect(),
        }
    }

    fn word(&self, rva: u64) -> Option<u32> {
        let &(base, file, _) = self.outputs.iter().find(|&&(base, _, raw)| (base..base + raw).contains(&rva))?;
        self.image.read_u32(usize::try_from(file + (rva - base)).ok()?)
    }

    /// The records of functions starting in `start..end`.
    pub fn within(&self, start: u64, end: u64) -> Option<Vec<Unwind>> {
        let Some((at, used)) = self.table else { return Some(Vec::new()) };
        let size = if self.arm64 { 8 } else { 12 };
        let count = used / size;
        let begin = |i: usize| self.image.read_u32(at + i * size).map(u64::from);
        let (mut low, mut high) = (0, count);
        while low < high {
            let mid = (low + high) / 2;
            if begin(mid)? < start { low = mid + 1 } else { high = mid }
        }
        let mut records = Vec::new();
        for i in low..count {
            let first = begin(i)?;
            if first >= end {
                break;
            }
            let last = self.image.read_u32(at + i * size + size - 4)?;
            records.push(if self.arm64 {
                // Packed unwind data has no record of its own; full data's
                // X bit marks exception data after it.
                let packed = last & 3 != 0;
                let alone = packed || self.word(u64::from(last))? & (1 << 20) == 0;
                Unwind { begin: first, data: (!packed).then_some(u64::from(last)), alone }
            } else {
                // UNWIND_INFO's flags: handlers and chained info.
                let alone = self.word(u64::from(last))? & 0xf8 == 0;
                Unwind { begin: first, data: Some(u64::from(last)), alone }
            });
        }
        Some(records)
    }
}
