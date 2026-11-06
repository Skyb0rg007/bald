//! lld's RELRO run for a script layout: the PT_GNU_RELRO spans the RELRO
//! sections and nothing more — without `DATA_SEGMENT_RELRO_END` lld pads no
//! page there, so the loader, rounding the end down, never protects a page
//! that holds other data; with it, its `.relro_padding` (a RELRO section)
//! carries the region to the page `.` was moved to — and the first section
//! past them starts a LOAD (lld's `relroEnd` in `createPhdrs`).

use bald_elf_types::{SHF_TLS, SHF_WRITE, SHT_FINI_ARRAY, SHT_INIT_ARRAY, SHT_PREINIT_ARRAY};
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
pub struct Run(State);

#[derive(Default)]
enum State {
    /// No RELRO section yet.
    #[default]
    Before,
    /// RELRO sections so far, the last one the last section seen.
    Open(RelroBounds),
    /// A section past the run has been seen: the run is final.
    Ended(RelroBounds),
}

impl Run {
    /// Note the next allocated section; true when it is the first past the
    /// RELRO sections. lld skips `.tbss` (no LOAD holds it). RELRO sections
    /// after that get a PT_GNU_RELRO each from lld 23, of which the loader
    /// honours one; bald protects the first run alone.
    pub fn step(&mut self, o: &OutputSection, now: bool, got: bool) -> bool {
        if o.flags & SHF_TLS != 0 && o.is_nobits() {
            return false;
        }
        let relro = lld_relro(o, now, got);
        let end = o.addr.saturating_add(o.size);
        match &mut self.0 {
            State::Ended(_) => false,
            State::Before if !relro => false,
            State::Open(span) if !relro => {
                self.0 = State::Ended(*span);
                true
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
            State::Open(span) => {
                (span.content_end, span.prefix_end, span.region_end) = (end, end, end);
                span.align = span.align.max(o.align);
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
            State::Open(span) | State::Ended(span) => Some(span),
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
        assert!(!run.step(&data(0x100), false, false));
        assert!(!run.step(&relro(0x200), false, false));
        assert!(!run.step(&relro(0x210), false, false));
        run.pad(0x220, 0x1000);
        assert!(run.step(&data(0x1000), false, false));
        // Past the run nothing changes it: a later RELRO section, padding.
        assert!(!run.step(&relro(0x2000), false, false));
        assert!(!run.step(&data(0x2010), false, false));
        run.pad(0x2020, 0x3000);
        let bounds = run.bounds().unwrap();
        assert_eq!((bounds.start, bounds.content_end, bounds.prefix_end), (0x200, 0x220, 0x220));
        assert_eq!((bounds.region_end, bounds.align), (0x1000, 8));
        assert!(Run::default().bounds().is_none());
    }
}
