//! lld's RELRO run for a script layout: the PT_GNU_RELRO spans the RELRO
//! sections and nothing more — without `DATA_SEGMENT_RELRO_END` lld pads no
//! page there, so the loader, rounding the end down, never protects a page
//! that holds other data; with it, its `.relro_padding` (a RELRO section)
//! carries the region to the page `.` was moved to — and the first section
//! past them starts a LOAD (lld's `relroEnd` in `createPhdrs`).

use bald_elf_types::{SHF_EXECINSTR, SHF_TLS, SHF_WRITE, SHT_FINI_ARRAY, SHT_INIT_ARRAY, SHT_PREINIT_ARRAY};
use bald_layout_builtin_segments::in_relro_for;
use bald_layout_merge_types::OutputSection;
use bald_layout_script_state::RelroBounds;

/// lld's `isRelroSection` for an output section of the image.
pub fn lld_relro(o: &OutputSection, now: bool, got: bool) -> bool {
    o.flags & SHF_WRITE != 0
        && (got
            || in_relro_for(o, now, true)
            || matches!(o.sh_type, SHT_INIT_ARRAY | SHT_FINI_ARRAY | SHT_PREINIT_ARRAY)
            || matches!(o.name.as_ref(), b".ctors" | b".dtors" | b".jcr" | b".eh_frame"))
}

/// The RELRO sections seen so far, in the order the segments take them.
#[derive(Default)]
pub struct Run(State, Option<(u64, u64)>);

#[derive(Default)]
enum State {
    /// No RELRO section yet.
    #[default]
    Before,
    /// RELRO sections so far, the last one the last section seen.
    Open(RelroBounds),
    /// Read-only data can safely share protection with the next RELRO run.
    ReadOnlyGap(RelroBounds),
    /// A section past the run has been seen: the run is final.
    Ended(RelroBounds),
}

impl Run {
    /// Note the next allocated section; true when it is the first past the
    /// RELRO sections. Skip `.tbss`, which has no LOAD. Coalesce runs across
    /// read-only data so the loader protects both sides with one header.
    pub fn step(&mut self, o: &OutputSection, now: bool, got: bool, page: Option<u64>) -> bool {
        if o.flags & SHF_TLS != 0 && o.is_nobits() {
            return false;
        }
        let relro = lld_relro(o, now, got);
        let read_only = o.flags & (SHF_WRITE | SHF_EXECINSTR) == 0;
        let end = o.addr.saturating_add(o.size);
        let delta = o.lma.get().wrapping_sub(o.addr);
        // Joining runs must not protect a differently mapped image range or
        // cross an unmapped page. Header estimation has no final addresses.
        let connected = page.is_none()
            || self.1.is_none_or(|(last, previous_delta)| {
                last <= o.addr
                    && previous_delta == delta
                    && page.is_none_or(|page| last.checked_next_multiple_of(page).is_some_and(|end| o.addr <= end))
            });
        self.1 = Some((end, delta));
        match &mut self.0 {
            State::Ended(_) => false,
            State::Before if !relro => false,
            State::Open(span) if !relro => {
                self.0 = if read_only && connected { State::ReadOnlyGap(*span) } else { State::Ended(*span) };
                true
            }
            State::ReadOnlyGap(span) if !relro => {
                if !read_only || !connected {
                    self.0 = State::Ended(*span);
                }
                false
            }
            State::ReadOnlyGap(span) if !connected => {
                self.0 = State::Ended(*span);
                false
            }
            State::Before => {
                self.0 = State::Open(RelroBounds {
                    data_start: o.addr,
                    start: o.addr,
                    content_end: end,
                    prefix_end: end,
                    region_end: end,
                    align: o.align.max(1),
                });
                false
            }
            State::Open(span) | State::ReadOnlyGap(span) => {
                (span.content_end, span.prefix_end, span.region_end) = (end, end, end);
                span.align = span.align.max(o.align);
                self.0 = State::Open(*span);
                false
            }
        }
    }

    /// lld's `.relro_padding` from `from` to the page end `to`, placed after
    /// the RELRO sections: it carries a run in progress to the page.
    pub fn pad(&mut self, from: u64, to: u64) {
        if let State::Open(span) = &mut self.0
            && span.content_end <= from
        {
            // Keep the real content end so final placement can find its
            // containing LOAD and extend that LOAD over the padding.
            span.region_end = to;
        }
    }

    /// The PT_GNU_RELRO region: from the first RELRO section to the end of
    /// the last.
    pub fn bounds(self) -> Option<RelroBounds> {
        match self.0 {
            State::Before => None,
            State::Open(span) | State::ReadOnlyGap(span) | State::Ended(span) => Some(span),
        }
    }
}

/// The GOT retains its producer identity when a script renames its host.
pub fn got_host(outputs: &[OutputSection], script: &bald_script_sections::Sections) -> Option<usize> {
    outputs
        .iter()
        .enumerate()
        .find(|(_, o)| o.name.as_ref() == b".got" && o.backend_metadata.produced() && o.size != 0)
        .map(|(index, o)| {
            o.combined_host()
                .map(|id| id.index())
                .or_else(|| {
                    let bald_script_sections::Place::Into { name, .. } = script.claim_linker_made(b".got")? else {
                        return None;
                    };
                    outputs.iter().position(|host| host.name.as_ref() == name && host.script_index().is_some())
                })
                .unwrap_or(index)
        })
}

#[cfg(test)]
mod tests {
    use super::Run;
    use bald_address_domains::{FileOffset, Lma};
    use bald_elf_types::{SHF_ALLOC, SHF_WRITE, SHT_INIT_ARRAY, SHT_PROGBITS};
    use bald_layout_merge_types::OutputSection;

    fn output(sh_type: u32, addr: u64, flags: u64) -> OutputSection {
        OutputSection {
            mbind_node: 0,
            name: b".x".to_vec().into_boxed_slice(),
            flags,
            sh_type,
            script_command: None,
            align: 8,
            size: 0x10,
            entsize: 0,
            addr,
            lma: Lma::new(addr),
            offset: FileOffset::new(0),
            rank: 0,
            inputs: bald_output_section_bits::HostedInputs::ORDINARY,
            script_name_primary: true,
            backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
            script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
        }
    }

    #[test]
    fn the_first_run_alone_is_protected_and_padded() {
        let rw = SHF_ALLOC | SHF_WRITE;
        let relro = |addr| output(SHT_INIT_ARRAY, addr, rw);
        let data = |addr| output(SHT_PROGBITS, addr, rw);
        let mut run = Run::default();
        assert!(!run.step(&data(0x100), false, false, Some(0x1000)));
        assert!(!run.step(&relro(0x200), false, false, Some(0x1000)));
        assert!(!run.step(&relro(0x210), false, false, Some(0x1000)));
        run.pad(0x220, 0x1000);
        assert!(run.step(&data(0x1000), false, false, Some(0x1000)));
        // Past the run nothing changes it: a later RELRO section, padding.
        assert!(!run.step(&relro(0x2000), false, false, Some(0x1000)));
        assert!(!run.step(&data(0x2010), false, false, Some(0x1000)));
        run.pad(0x2020, 0x3000);
        let bounds = run.bounds().unwrap();
        assert_eq!((bounds.start, bounds.content_end, bounds.prefix_end), (0x200, 0x220, 0x220));
        assert_eq!((bounds.region_end, bounds.align), (0x1000, 8));
        assert!(Run::default().bounds().is_none());
    }

    #[test]
    fn only_monotonic_page_connected_read_only_gaps_join_runs() {
        let rw = SHF_ALLOC | SHF_WRITE;
        for (address, lma, merged) in
            [(0x1020, 0x1020, true), (0x800, 0x800, false), (0x3020, 0x3020, false), (0x1020, 0x2020, false)]
        {
            let mut run = Run::default();
            run.step(&output(SHT_INIT_ARRAY, 0x1000, rw), false, false, Some(0x1000));
            let mut gap = output(SHT_PROGBITS, address, SHF_ALLOC);
            gap.lma = Lma::new(lma);
            assert!(run.step(&gap, false, false, Some(0x1000)));
            let mut next = output(SHT_INIT_ARRAY, address + 0x10, rw);
            next.lma = Lma::new(lma + 0x10);
            run.step(&next, false, false, Some(0x1000));
            assert_eq!(run.bounds().unwrap().content_end, if merged { address + 0x20 } else { 0x1010 });
        }
    }
}
