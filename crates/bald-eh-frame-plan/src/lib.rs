//! Header sizing and conservative, per-output-section PC coordinates.
use anyhow::Result;
use bald_args_diagnostics::Diagnostics;
use bald_eh_frame_policy::Policy;
use bald_elf_arm::R_ARM_REL32;
use bald_elf_types::{
    EM_386, EM_AARCH64, EM_ARM, EM_X86_64, R_386_32, R_386_PC32, R_386_PLT32, R_AARCH64_ABS64, R_AARCH64_PREL32,
    R_AARCH64_PREL64, R_ARM_ABS32, R_X86_64_64, R_X86_64_PC32, R_X86_64_PC64, R_X86_64_PLT32, STT_GNU_IFUNC,
};
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_placement::Placement;
use bald_layout_script_types::EhFrames;
use bald_reloc_records::Relocations;
use bald_resolve_types::Resolution;

fn direct(machine: u16, relocation: u32, encoding: u8, converted: bool) -> usize {
    match (machine, relocation, encoding) {
        (EM_X86_64, R_X86_64_PC32 | R_X86_64_PLT32, 0x1b) | (EM_AARCH64, R_AARCH64_PREL32, 0x1b) => 4,
        (EM_X86_64, R_X86_64_PC64, 0x1c) | (EM_AARCH64, R_AARCH64_PREL64, 0x1c) => 8,
        (EM_386, R_386_PC32 | R_386_PLT32, 0x10 | 0x13 | 0x18 | 0x1b)
        | (EM_ARM, R_ARM_REL32, 0x10 | 0x13 | 0x18 | 0x1b) => 4,
        (EM_X86_64, R_X86_64_64, 0) | (EM_AARCH64, R_AARCH64_ABS64, 0) => 8,
        (EM_386, R_386_32, 0) | (EM_ARM, R_ARM_ABS32, 0) => 4,
        (EM_X86_64, R_X86_64_64, 0x1c) | (EM_AARCH64, R_AARCH64_ABS64, 0x1c) if converted => 8,
        (EM_386, R_386_32, 0x1b) | (EM_ARM, R_ARM_ABS32, 0x1b) if converted => 4,
        _ => 0,
    }
}
#[derive(Clone, Copy)]
struct Coordinate {
    output: usize,
    value: u64,
    base: u64,
    size: u64,
    width: usize,
    exact: bool,
}
#[derive(Clone, Copy)]
enum Target {
    Omit,
    Unknown,
    Known(Coordinate),
}

/// Shared inputs for the existing record parser's header observations.
pub struct Context<'a, 'link> {
    files: &'a [FileRef<'link>],
    resolution: &'a Resolution<'link>,
    placements: &'a [&'link mut [Placement]],
    section: InputSectionId,
    data: &'link [u8],
    policy: Policy,
    unsorted: bool,
    big_endian: bool,
}
impl<'a, 'link> Context<'a, 'link> {
    pub fn new(
        files: &'a [FileRef<'link>],
        resolution: &'a Resolution<'link>,
        placements: &'a [&'link mut [Placement]],
        section: InputSectionId,
        data: &'link [u8],
        policy: Policy,
        unsorted: bool,
    ) -> Self {
        let big_endian = files[section.file().index()].big_endian;
        Self { files, resolution, placements, section, data, policy, unsorted, big_endian }
    }
}

fn classify(context: &Context<'_, '_>, relocation: bald_elf_abi::Rela, pc_enc: u8, converted: bool) -> Target {
    let Context { files, resolution, placements, section: input_section, policy, .. } = context;
    let object = files[input_section.file().index()];
    let symbol = relocation.sym() as usize;
    let input = &object.symbols[symbol];
    if !policy.lld
        && (input.is_undef()
            || symbol >= object.first_global
                && object.sym_real_section(symbol).is_some_and(|own| {
                    placements[input_section.file().index()][own.index()].out_sec == bald_layout_placement::DROPPED
                }))
    {
        return Target::Omit;
    }
    let target = if symbol < object.first_global {
        object
            .sym_real_section(symbol)
            .map(|section| (InputSectionId::new(input_section.file(), section), input.st_value))
    } else {
        bald_eh_frame_policy::section_target(files, resolution, input_section.file(), relocation.sym())
    };
    let Some((section, value)) = target else {
        return if policy.lld { Target::Unknown } else { Target::Omit };
    };
    let placement = placements[section.file().index()][section.section().index()];
    let Some(output) = placement.out_sec.output_section() else {
        return Target::Unknown;
    };
    let source = &files[section.file().index()].sections[section.section().index()];
    let width = direct(object.e_machine, relocation.rtype(), pc_enc, converted);
    Target::Known(Coordinate {
        output: output.index(),
        value,
        base: placement.offset,
        size: source.sh_size,
        width,
        exact: symbol >= object.first_global
            || input.sym_type() == STT_GNU_IFUNC
            || width == 0
            || source.sh_flags & (bald_elf_types::SHF_TLS | bald_elf_types::SHF_LINK_ORDER) != 0,
    })
}

/// Per-input proof state: no metadata is retained for individual FDEs.
#[derive(Default)]
pub struct Tracker {
    key: Option<(u64, u8, bool)>,
    builder: bald_eh_frame_policy::HeaderPlanBuilder,
    /// The FDEs being counted against one known target. A run ends when the
    /// key changes, when an FDE has no relocation, or as soon as it proves
    /// uncertain, since nothing more is counted after that.
    run: Option<Run>,
    omitted: bool,
    uncertain: bool,
}
/// Consecutive FDEs whose `pc_begin` names the same known target.
struct Run {
    coordinate: Coordinate,
    first: i64,
    last: i64,
    end: i64,
    ranges: bool,
    count: usize,
    unordered: bool,
    exact: bool,
}
impl Tracker {
    #[inline]
    #[expect(clippy::too_many_arguments)]
    pub fn observe(
        &mut self,
        context: &Context<'_, '_>,
        at: u64,
        pc_enc: u8,
        converted: bool,
        relocation: Option<bald_elf_abi::Rela>,
        relas: Relocations<'_>,
        extent: Option<u64>,
    ) {
        if self.omitted || (self.uncertain && context.policy.lld) {
            return;
        }
        let Some(relocation) = relocation else {
            self.flush();
            if context.policy.lld {
                self.uncertain = true;
                self.builder.push_unknown();
            } else {
                self.omitted = true;
                self.builder.push_omit();
            }
            return;
        };
        let key = (relocation.r_info, pc_enc, converted);
        if self.key != Some(key) {
            self.flush();
            self.key = Some(key);
            match classify(context, relocation, pc_enc, converted) {
                Target::Omit => {
                    self.omitted = true;
                    self.builder.push_omit();
                    return;
                }
                Target::Unknown => {
                    self.uncertain = true;
                    self.builder.push_unknown();
                    return;
                }
                Target::Known(coordinate) => {
                    if coordinate.exact || context.unsorted {
                        self.uncertain = true;
                        self.builder.push_unknown();
                        return;
                    }
                    if !self.uncertain {
                        let addend = relocation.r_addend;
                        self.run = Some(Run {
                            coordinate,
                            first: addend,
                            last: addend,
                            end: addend,
                            ranges: !context.policy.lld,
                            count: 0,
                            unordered: false,
                            exact: false,
                        });
                    }
                }
            }
        }
        let Some(run) = &mut self.run else {
            return;
        };
        if run.count != 0 {
            run.unordered |= relocation.r_addend <= run.last;
        }
        run.last = relocation.r_addend;
        run.count += 1;
        if run.unordered {
            run.exact = true;
            self.flush();
            return;
        }
        let width = run.coordinate.width;
        let range = at + width as u64;
        let extent = if context.policy.lld {
            match width {
                4 => bald_binary_read::read_u32_le(context.data, range as usize)
                    .map(|v| u64::from(if context.big_endian { v.swap_bytes() } else { v })),
                8 => bald_binary_read::read_u64_le(context.data, range as usize)
                    .map(|v| if context.big_endian { v.swap_bytes() } else { v }),
                _ => None,
            }
        } else {
            extent
        };
        if run.ranges {
            run.exact |= run.count > 1 && relocation.r_addend < run.end;
            match extent.and_then(|size| relocation.r_addend.checked_add_unsigned(size)) {
                Some(end) => run.end = end,
                None => run.exact = true,
            }
        }
        run.exact |= (relas.len() > 1
            && (relas.iter().any(|row| {
                row.r_offset >= at && row.r_offset < range + width as u64 && row.r_offset != relocation.r_offset
            }) || relas.iter().filter(|row| row.r_offset == at).take(2).count() > 1))
            || extent.is_none_or(|v| v == 0);
        if run.exact {
            self.flush();
        }
    }

    /// End the current run, if any, recording its span.
    fn flush(&mut self) {
        let Some(run) = self.run.take() else {
            return;
        };
        let coordinate = run.coordinate;
        // With a constant symbol/placement, signed-monotonic addends remain
        // inside the same disjoint input byte interval if both endpoints do.
        // Any reversal or endpoint, overflow, or end label uses writer replay.
        let outside = |addend| {
            coordinate
                .value
                .checked_add_signed(addend)
                .is_none_or(|offset| offset >= coordinate.size || coordinate.base.checked_add(offset).is_none())
        };
        // Nonzero ranges in a proven monotonic run include the last start:
        // first <= last < end. The two outer endpoints prove the whole run.
        let high = if run.ranges { run.end.wrapping_sub(1) } else { run.last };
        let exact = run.exact || run.unordered || outside(run.first) || outside(high);
        self.uncertain |= exact;
        self.builder.push_span(
            run.count,
            bald_eh_frame_policy::Span {
                section: coordinate.output,
                low: coordinate.base.wrapping_add(coordinate.value).wrapping_add_signed(run.first),
                high: coordinate.base.wrapping_add(coordinate.value).wrapping_add_signed(high),
            },
            exact,
            run.unordered,
        );
    }
    pub fn finish(mut self) -> bald_eh_frame_policy::HeaderPlanBuilder {
        self.flush();
        self.builder
    }
}

/// Finalize conservative facts. Ambiguous rows are counted by the actual
/// writer during layout settlement; the collector already has the raw count.
pub fn plan(
    diagnostics: &Diagnostics,
    eh: &mut EhFrames,
    builder: bald_eh_frame_policy::HeaderPlanBuilder,
) -> Result<()> {
    let plan = builder.finish();
    eh.table = plan.table;
    if plan.table == bald_eh_frame_policy::Table::Omit {
        eh.fde_count = 0;
    }
    eh.header_proof =
        Some(Box::new(bald_eh_frame_policy::HeaderProof { rewrites: None, spans: plan.spans, exact: plan.exact }));
    if eh.table == bald_eh_frame_policy::Table::Omit {
        diagnostics.warn(format_args!("error in .eh_frame; no .eh_frame_hdr table will be created"));
    }
    Ok(())
}
