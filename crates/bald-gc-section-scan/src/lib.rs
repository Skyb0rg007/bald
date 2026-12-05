//! One input section's garbage-collection findings: its edges, pins,
//! referenced globals and unwind streams, written to a [`Sink`].

use anyhow::Result;
use bald_binary_read::endian::Endian;
use bald_elf_abi::Sym;
use bald_elf_types::STT_SECTION;
use bald_gc_edges::{GcEdge, MergeOffset};
use bald_input_types::{ObjectFile, SymbolId};
use bald_reloc_records::Relocations;
use bald_section_class::is_pinned;
/// Per-section direct-mapped edge deduplicator. Each valid slot proves
/// that its `MaybeUninit` key was written in this filter's section.
struct EdgeFilter {
    keys: [std::mem::MaybeUninit<GcEdge>; 32],
    valid: [bool; 32],
}

impl EdgeFilter {
    #[inline]
    fn new() -> Self {
        Self { keys: [std::mem::MaybeUninit::uninit(); 32], valid: [false; 32] }
    }

    #[inline]
    fn insert(&mut self, edge: GcEdge) -> bool {
        let slot = (u64::from(edge.word()).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 59) as usize;
        if self.valid[slot] {
            // SAFETY: validity is set only after this key is initialized.
            if unsafe { *self.keys[slot].assume_init_ref() } == edge {
                return false;
            }
        }
        self.keys[slot].write(edge);
        self.valid[slot] = true;
        true
    }
}

/// The offset a relocation against a local symbol names in its SHF_MERGE
/// section, or `None` when S+A is not even an unsigned input offset.
#[inline]
fn merge_offset(sym: &Sym, addend: i64) -> Option<MergeOffset> {
    let off = if sym.sym_type() == STT_SECTION { sym.st_value as i128 + addend as i128 } else { sym.st_value as i128 };
    MergeOffset::from_relocation(off)
}

/// Where `scan_section` records one file's findings.
pub trait Sink {
    fn edge(&mut self, edge: GcEdge);
    fn referenced(&mut self, symbol: usize);
    fn collectable(&mut self, section: usize);
    fn pin(&mut self, section: u32);
    fn fde(&mut self, word: u32);
    fn fdes(&mut self, words: &[u32]);
    fn personality(&mut self, symbol: u32);
}
/// A parallel chunk's findings, replayed in order into the file's tables.
#[derive(Default)]
pub struct Chunk {
    pub starts: Vec<u32>,
    pub edges: Vec<GcEdge>,
    pub referenced: Vec<u32>,
    pub collectable: Vec<u32>,
    pub pinned: Vec<u32>,
    pub fdes: Vec<u32>,
    pub personalities: Vec<u32>,
}
impl Sink for Chunk {
    fn edge(&mut self, edge: GcEdge) {
        self.edges.push(edge);
    }
    fn referenced(&mut self, symbol: usize) {
        self.referenced.push(symbol as u32);
    }
    fn collectable(&mut self, section: usize) {
        self.collectable.push(section as u32);
    }
    fn pin(&mut self, section: u32) {
        self.pinned.push(section);
    }
    fn fde(&mut self, word: u32) {
        self.fdes.push(word);
    }
    fn fdes(&mut self, words: &[u32]) {
        self.fdes.extend_from_slice(words);
    }
    fn personality(&mut self, symbol: u32) {
        self.personalities.push(symbol);
    }
}
/// One section's edges, pins, referenced globals and unwind streams, in
/// section order, into `sink`.
#[inline(always)]
/// Scan one section's GC facts into `sink`. With the parse's allocated
/// relocation checks deferred to here, prove this section's table too.
pub fn scan_section<S: Sink>(obj: &ObjectFile<'_>, si: usize, sink: &mut S) -> Result<()> {
    let walked = scan_section_walk(obj, si, sink)?;
    let header = &obj.sections[si];
    if obj.relas.deferred_checks() && header.sh_flags & bald_elf_types::SHF_ALLOC != 0 {
        let table = *obj.relas_for(si)?;
        if !table.is_empty() {
            bald_input_relocations::check_deferred(obj.name, obj.symbols.len(), table, header.sh_size, walked)?;
        }
    }
    Ok(())
}

/// The section's scan proper: the largest symbol index and offset among
/// its relocations when it walked all of them.
fn scan_section_walk<S: Sink>(obj: &ObjectFile<'_>, si: usize, sink: &mut S) -> Result<Option<(u32, u64)>> {
    // Compact flags skip unneeded metadata before decoding names.
    if !obj.sec_class[si].gc_source()
        && !(obj.may_have_link_order && obj.sections[si].sh_flags & bald_elf_types::SHF_LINK_ORDER != 0)
    {
        return Ok(None);
    }
    // The parse records these name facts for GC links, so
    // most sections' headers and names stay unread here.
    let class = obj.sec_class[si];
    let (pinned_name, is_eh_frame, is_sframe) = class.gc_name().unwrap_or_else(|| {
        let shdr = &obj.sections[si];
        let name = obj.section_name(shdr);
        let eh = name == b".eh_frame" || name.starts_with(b".eh_frame.");
        (is_pinned(name, shdr), eh, name == b".sframe")
    });
    if pinned_name || obj.name_flags.binary_root() && class.alloc() {
        sink.pin(si as u32);
    }
    // Like `.eh_frame`, `.sframe` describes functions without
    // keeping them: never swept, and no edges. The merged
    // table (`bald-sframe`) drops the dead functions' FDEs.
    if is_sframe {
        return Ok(None);
    }
    // Merge sections are swept whole, like any section; a
    // live one keeps all its strings (no fragment GC).
    if class.alloc() && !is_eh_frame {
        sink.collectable(si);
    }
    if is_eh_frame {
        // FDE structure: no ordinary reachability edges (the
        // fixpoint applies FDE edges conditionally), just the
        // parsed skeleton. Local merge-root records below share
        // this edge slice only so the persistent cache retains
        // them; their container mark is harmless because merge
        // sections are never swept as whole sections.
        let data = obj.section_bytes(si)?;
        let relas = obj.relas_for(si)?;
        let (mut max_symbol, mut max_offset) = (0u32, 0u64);
        // Fragment GC's roots from unwind relocations, taken
        // while the stream is hot. Deliberately conservative
        // over every input FDE; dead-FDE filtering happens
        // independently in the unwind rebuilder.
        for rela in relas {
            max_symbol = max_symbol.max(rela.sym());
            max_offset = max_offset.max(rela.r_offset);
            let sym_idx = SymbolId::from_u32(rela.sym()).index();
            if sym_idx >= obj.first_global {
                continue;
            }
            let Some(sym) = obj.symbols.get(sym_idx) else {
                continue;
            };
            let Some(target_section) = obj.sym_real_section(sym_idx) else {
                continue;
            };
            if !obj.sec_class[target_section.index()].merge() {
                continue;
            }
            if merge_offset(sym, rela.r_addend).is_none() {
                continue;
            }
            sink.edge(GcEdge::local(target_section));
        }
        // A tool may reorder relocations. Sort that rare
        // stream once: partitioning an unsorted view can
        // attach another FDE's edges and retain dead code.
        let mut reordered;
        let relas = if relas.is_sorted_by_key(|r| r.r_offset) {
            *relas
        } else {
            reordered = relas.to_vec();
            reordered.sort_by_key(|r| r.r_offset);
            Relocations::Full(&reordered)
        };
        let mut cursor = 0usize;
        let mut cie_personalities: std::collections::BTreeMap<usize, Vec<u32>> = Default::default();
        for entry in bald_eh_frame_read::records(data, if obj.big_endian { Endian::Big } else { Endian::Little }) {
            let Ok(bald_eh_frame_read::Entry::Record(record)) = entry else {
                break;
            };
            if record.format() != bald_eh_frame_read::Format::Dwarf32 {
                break;
            }
            let below = |cursor: &mut usize, bound: usize| {
                while *cursor < relas.len() && (relas.at(*cursor).r_offset as usize) < bound {
                    *cursor += 1;
                }
                *cursor
            };
            let (lo, hi) = (below(&mut cursor, record.offset()), below(&mut cursor, record.end()));
            if record.is_cie() {
                // GNU follows personalities only from live FDEs;
                // LLD additionally roots direct CIE references.
                for r in &relas.slice(lo..hi) {
                    let sym = r.sym() as usize;
                    if sym >= obj.symbols.len() {
                        continue;
                    }
                    if sym >= obj.first_global {
                        sink.referenced(sym);
                    }
                    cie_personalities.entry(record.offset()).or_default().push(r.sym());
                    sink.personality(r.sym());
                }
            }
            if record.is_fde() {
                let frelas = &relas.slice(lo..hi);
                if let Some(first) = frelas.first() {
                    let personality = if cie_personalities.is_empty() {
                        &[][..]
                    } else {
                        record
                            .id_offset()
                            .checked_sub(record.id() as usize)
                            .and_then(|cie| cie_personalities.get(&cie))
                            .map_or(&[][..], Vec::as_slice)
                    };
                    sink.fde(first.sym());
                    sink.fde((frelas.len() - 1 + personality.len()) as u32);
                    for r in &frelas.slice(1..) {
                        sink.fde(r.sym());
                    }
                    sink.fdes(personality);
                    for r in frelas {
                        let si = r.sym() as usize;
                        if si < obj.symbols.len() && si >= obj.first_global {
                            sink.referenced(si);
                        }
                    }
                }
            }
        }
        return Ok(Some((max_symbol, max_offset)));
    }
    // Debug relocations never fire as roots; ungrouped notes
    // are the intentional non-allocated exception above.
    let relas = obj.relas_for(si)?;
    if relas.is_empty() {
        return Ok(None);
    }
    // Reset only the validity bytes, leaving keys uninitialized.
    // Exact comparisons retain colliding edges. Each section
    // needs its own edges, whichever section eventually lives.
    let mut filter = EdgeFilter::new();
    let (mut max_symbol, mut max_offset) = (0u32, 0u64);
    macro_rules! scan_relas {
        ($note:literal) => {
            for rela in relas {
                max_symbol = max_symbol.max(rela.sym());
                max_offset = max_offset.max(rela.r_offset);
                if $note && rela.rtype() == 0 {
                    continue;
                }
                let sym_idx = SymbolId::from_u32(rela.sym()).index();
                if obj.symbols.get(sym_idx).is_none() {
                    continue;
                }
                let global = sym_idx >= obj.first_global;
                let edge = if global {
                    GcEdge::global_symbol(SymbolId::from_usize_unchecked(sym_idx))
                } else if let Some(x) = obj.sym_real_section(sym_idx) {
                    // Local section IDs preserve file-order-independent cache edges.
                    // A merge section is kept or dropped whole: a
                    // reference into one is an ordinary section edge.
                    GcEdge::local(x)
                } else {
                    continue;
                };
                if !filter.insert(edge) {
                    continue;
                }
                if global {
                    sink.referenced(sym_idx);
                }
                sink.edge(edge);
            }
        };
    }
    if class.alloc() {
        scan_relas!(false);
    } else {
        scan_relas!(true);
    }
    Ok(Some((max_symbol, max_offset)))
}
