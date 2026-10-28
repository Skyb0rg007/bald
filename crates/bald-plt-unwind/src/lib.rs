//! Cold GNU x86 PLT exception-frame plans, matching the code actually emitted.
use anyhow::Result;
use bald_layout_merge_types::{OutputSection, OutputSectionId};

#[derive(Clone, Copy)]
pub enum Kind {
    Classic,
    Ibt64,
    Ibt32,
    Flat,
}

#[derive(Clone, Copy)]
pub struct Code {
    pub section: OutputSectionId,
    pub offset: u64,
    pub size: u64,
    pub kind: Kind,
}

#[derive(Clone)]
struct Region {
    code: Code,
    fde: u64,
    length: usize,
    program: Vec<u8>,
}

#[derive(Clone)]
pub struct Plan {
    cie: [u8; 24],
    cie_offset: u64,
    own_cie: bool,
    pub start: u64,
    pub size: u64,
    x64: bool,
    regions: Vec<Region>,
}

pub fn cie(x64: bool) -> [u8; 24] {
    let (data, ra, sp, word) = if x64 {
        (0x78, 16, 7, 8)
    } else {
        (0x7c, 8, 4, 4)
    };
    [
        20,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        1,
        b'z',
        b'R',
        0,
        1,
        data,
        ra,
        1,
        0x1b,
        0x0c,
        sp,
        word,
        0x80 + ra,
        1,
        0,
        0,
    ]
}

fn program(x64: bool, kind: Kind) -> Vec<u8> {
    if matches!(kind, Kind::Flat) {
        return Vec::new();
    }
    if matches!(kind, Kind::Ibt64) {
        // endbr64; push r11 (ends at6); push GOT[1] (ends at12).
        // All regular entries after32 only jump, without touching the stack.
        return vec![0x46, 0x0e, 16, 0x46, 0x0e, 24, 0x54, 0x0e, 8];
    }
    let (sp, ip, word, shift) = if x64 { (7, 16, 8, 3) } else { (4, 8, 4, 2) };
    let (mask, threshold) = if matches!(kind, Kind::Ibt32) {
        (31, 19)
    } else {
        (15, 11)
    };
    vec![
        0x0e,
        2 * word,
        0x46,
        0x0e,
        3 * word,
        0x4a,
        0x0f,
        11,
        0x70 + sp,
        word,
        0x70 + ip,
        0,
        0x30 + mask,
        0x1a,
        0x30 + threshold,
        0x2a,
        0x30 + shift,
        0x24,
        0x22,
    ]
}

impl Plan {
    /// Reuse only a byte-identical, relocation-free CIE. Its output offset is
    /// relative to the rebuilt EH block, just like the appended FDE offsets.
    pub fn new(x64: bool, start: u64, reusable_cie: Option<u64>, code: &[Code]) -> Result<Self> {
        if code.len() > 3 {
            return Err(bald_error::implementation::literal(
                "too many PLT unwind regions",
            ));
        }
        let cie_offset = reusable_cie.unwrap_or(start);
        if cie_offset > start {
            return Err(bald_error::implementation::literal(
                "reused PLT CIE follows its FDE",
            ));
        }
        let mut cursor = start
            .checked_add(if reusable_cie.is_none() { 24 } else { 0 })
            .ok_or_else(|| bald_error::implementation::missing("PLT CIE size overflows"))?;
        let mut regions = Vec::new();
        for &code in code.iter().filter(|code| code.size != 0) {
            let program = program(x64, code.kind);
            let length = (17 + program.len() + 3) & !3;
            regions.push(Region {
                code,
                fde: cursor,
                length,
                program,
            });
            cursor = cursor
                .checked_add(length as u64)
                .ok_or_else(|| bald_error::implementation::missing("PLT unwind size overflows"))?;
        }
        Ok(Self {
            cie: cie(x64),
            cie_offset,
            own_cie: reusable_cie.is_none(),
            start,
            size: cursor - start,
            x64,
            regions,
        })
    }

    pub fn count(&self) -> usize {
        self.regions.len()
    }

    /// The header planner and writer share exactly these final ranges.
    pub fn ranges<'a>(
        &'a self,
        eh: u64,
        outsecs: &'a [OutputSection],
    ) -> impl Iterator<Item = (u64, u64, u64)> + 'a {
        self.regions.iter().map(move |region| {
            (
                outsecs[region.code.section].addr + region.code.offset,
                eh + region.fde,
                region.code.size,
            )
        })
    }

    pub fn write(&self, output: &mut [u8], eh: u64, outsecs: &[OutputSection]) -> Result<()> {
        if self.own_cie {
            let at = usize::try_from(self.cie_offset).map_err(|error| {
                bald_error::implementation::integer_context(error, "PLT CIE offset exceeds usize")
            })?;
            output
                .get_mut(at..at + 24)
                .ok_or_else(|| bald_error::implementation::missing("PLT CIE exceeds EH output"))?
                .copy_from_slice(&self.cie);
        }
        for region in &self.regions {
            let at = usize::try_from(region.fde).map_err(|error| {
                bald_error::implementation::integer_context(error, "PLT FDE offset exceeds usize")
            })?;
            let bytes = output
                .get_mut(at..at + region.length)
                .ok_or_else(|| bald_error::implementation::missing("PLT FDE exceeds EH output"))?;
            bytes.fill(0);
            bytes[..4].copy_from_slice(
                &u32::try_from(region.length - 4)
                    .map_err(bald_error::implementation::integer)?
                    .to_le_bytes(),
            );
            bytes[4..8].copy_from_slice(
                &u32::try_from(region.fde + 4 - self.cie_offset)
                    .map_err(bald_error::implementation::integer)?
                    .to_le_bytes(),
            );
            let pc = outsecs[region.code.section].addr + region.code.offset;
            let displacement = pc.wrapping_sub(eh + region.fde + 8);
            if self.x64 {
                i32::try_from(displacement as i64).map_err(|error| {
                    bald_error::implementation::integer_context(
                        error,
                        "PLT is outside .eh_frame signed32 reach",
                    )
                })?;
            }
            bytes[8..12].copy_from_slice(&(displacement as u32).to_le_bytes());
            bytes[12..16].copy_from_slice(
                &u32::try_from(region.code.size)
                    .map_err(|error| {
                        bald_error::implementation::integer_context(
                            error,
                            "PLT unwind range exceeds32bits",
                        )
                    })?
                    .to_le_bytes(),
            );
            bytes[17..17 + region.program.len()].copy_from_slice(&region.program);
            if matches!(region.code.kind, Kind::Ibt32 | Kind::Classic) {
                // Entries are32bytes but the PLT need only be16-aligned.
                // ASLR preserves the page-aligned load bias; subtract the
                // actual entry base's low bits before masking the IP.
                let low = (pc + 16)
                    & if matches!(region.code.kind, Kind::Ibt32) {
                        31
                    } else {
                        15
                    };
                bytes[17 + 11] = (-(low as i8) as u8) & 0x7f;
            }
        }
        let end = usize::try_from(self.start + self.size).map_err(|error| {
            bald_error::implementation::integer_context(error, "PLT unwind end exceeds usize")
        })?;
        output
            .get_mut(end..end + 4)
            .ok_or_else(|| {
                bald_error::implementation::missing("PLT unwind terminator exceeds EH output")
            })?
            .fill(0);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Code, Kind, Plan, cie, program};
    use bald_layout_merge_types::OutputSectionId;
    #[test]
    fn classic_records_reuse_the_standard_cie_and_keep_one_fde_for_all_entries() {
        for x64 in [false, true] {
            let code = [Code {
                section: OutputSectionId::from_u32(0),
                offset: 0,
                size: 0x1000,
                kind: Kind::Classic,
            }];
            let reused = Plan::new(x64, 48, Some(0), &code).unwrap();
            assert_eq!(reused.count(), 1);
            assert_eq!(reused.size, 36);
            assert_eq!(Plan::new(x64, 48, None, &code).unwrap().size, 60);
            assert_eq!(cie(x64)[16], 0x1b);
            assert_eq!(program(x64, Kind::Classic).len(), 19);
        }
    }
    #[test]
    fn ibt_programs_follow_the_two_backends_push_boundaries() {
        assert_eq!(
            program(true, Kind::Ibt64),
            [0x46, 0x0e, 16, 0x46, 0x0e, 24, 0x54, 0x0e, 8]
        );
        let interleaved = program(false, Kind::Ibt32);
        assert_eq!(interleaved[12], 0x4f); // Entry-relative mask31.
        assert_eq!(interleaved[14], 0x43); // push ends at entry offset19.
        assert!(program(true, Kind::Flat).is_empty());
    }
}
