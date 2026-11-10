//! Removed output descriptions and their queryable geometry.
#![forbid(unsafe_code)]
use rustc_hash::FxHashMap;
#[derive(Default)]
pub struct EmptySections {
    pub next_section: Option<usize>,
    pub memory_cursor: Option<u64>,
    pub made: &'static [(&'static [u8], u64)],
    pub listed: FxHashMap<Vec<u8>, (u64, u64)>,
    pub load_addresses: FxHashMap<Vec<u8>, u64>,
    pub alignments: FxHashMap<Vec<u8>, u64>,
}
impl EmptySections {
    /// Record the evaluated address and frontend-specific ALIGNOF value.
    pub fn remember(&mut self, name: &[u8], (address, alignment): (u64, u64), query_alignment: bool) {
        self.alignments.insert(name.to_vec(), if query_alignment { alignment } else { 0 });
        self.listed.insert(name.to_vec(), (address, alignment));
    }

    pub fn new(made: &'static [(&'static [u8], u64)]) -> Self {
        Self { made, ..Self::default() }
    }
    pub fn made(arch: bald_elf_types::Arch) -> &'static [(&'static [u8], u64)] {
        bald_script_symbol_types::snapshots::made_sections(arch)
    }
    pub fn made_align(&self, name: &[u8]) -> Option<u64> {
        let made = self.made.iter().find(|(made, _)| *made == name);
        made.map(|&(_, align)| align)
    }
}

/// Removed GNU descriptions without an address never change the live counter.
pub fn absent_dot(
    lld: bool,
    assignments: bool,
    addressed: bool,
    before: u64,
    body: u64,
    ignored: Option<u64>,
) -> (u64, Option<u64>) {
    let dot = if (lld && !assignments) || (!lld && !addressed) { before } else { body };
    // Named assignments instantiate the new body's counter. A removed body
    // containing only selectors or empty dot markers keeps the prior live dot.
    let ignored = if assignments {
        None
    } else if lld || addressed {
        ignored.or(Some(before))
    } else {
        ignored
    };
    (dot, ignored)
}

/// Whether the output section after a removed empty one starts where the
/// removed one began. A following assignment sees the moved dot, but GNU
/// starts the next section at the old one after an address, or after an
/// `ALIGN` it applied for the removed section's assignments.
pub fn resumes_next(lld: bool, assignments: bool, output: &bald_script_sections::OutputSection) -> bool {
    output.addr.is_some() || !lld && assignments && output.align.is_some()
}
