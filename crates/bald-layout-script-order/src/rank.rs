use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR, SHF_TLS, SHF_WRITE, SHT_NOBITS};
use bald_layout_merge_types::OutputSection;

/// A section's place without a script: its rank, then ties broken to keep
/// ABI groups together; ordinary orphans retain input order.
pub fn builtin_order_key(s: &OutputSection, lld: bool) -> (u32, bool, u8) {
    // NOBITS RELRO tails follow file-backed tables so they cannot split LOADs.
    let nobits = s.sh_type == SHT_NOBITS;
    (s.rank, nobits, abi_tie_rank(&s.name, s.flags, lld))
}

fn abi_tie_rank(name: &[u8], flags: u64, lld: bool) -> u8 {
    if flags & SHF_TLS != 0 {
        // Initialized TLS follows rank-29 .eh_frame and precedes .tbss.
        return 4;
    }
    match name {
        // Keep the TOC directly after the GOT, within reach of GOT+0x8000.
        b".got" => 1,
        b".got2" => 2,
        b".toc" => 3,
        // lld makes its build ID, memtag, package and property notes after
        // every input section, in that order: the property note last, so a
        // glibc program's ABI tag and build ID share one PT_NOTE.
        b".note.package" if lld => 1,
        b".note.gnu.property" if lld => 2,
        _ => 0,
    }
}

/// Ordering rank. Grouped by segment permission (R < RX < RW), NOBITS last.
/// Non-alloc sections (debug info) sort after everything loadable — the
/// segment builder and address assigner rely on their being a strict suffix.
pub fn section_rank(name: &[u8], flags: u64, sh_type: u32) -> u32 {
    if flags & SHF_ALLOC == 0 {
        return 100;
    }
    let w = flags & SHF_WRITE != 0;
    let x = flags & SHF_EXECINSTR != 0;
    match (w, x) {
        (false, false) => match name {
            // Loader metadata: read early by the dynamic loader, kept in the
            // first R segment alongside the ELF and program headers, before
            // .text (ranks 3–14).
            b".interp" => 3,
            n if n.starts_with(b".note") => 4,
            b".hash" | b".gnu.hash" => 5,
            b".dynsym" => 6,
            b".dynstr" => 7,
            n if n.starts_with(b".gnu.version") => 8,
            // REL targets (i386, 32-bit ARM, MIPS) name theirs `.rel.*`.
            b".rela.dyn" | b".rela.plt" | b".relr.dyn" | b".rel.dyn" | b".rel.plt" => 13,
            // `-z rodynamic`: after the rest of the loader's tables, where
            // mold puts it.
            b".dynamic" | b".got" => 14,
            // x86-64 medium/large-model read-only data: ahead of the text,
            // away from the small-model window the code, .rodata, .data and
            // .bss share, as lld places it (just before its .rodata, which
            // leads the text there).
            b".lrodata" => 15,
            // Read-only *program* data: placed in its own R segment AFTER
            // .text (ranks 27–29, between .fini=26 and the writable data), which
            // is the conventional linker layout. Merging .rodata into the
            // leading metadata run (before .text) is legal but confuses debug
            // tooling — valgrind reports "Can't make sense of .rodata section
            // mapping" because it can't match .rodata to a post-text R segment.
            b".eh_frame_hdr" | b".eh_frame" => 29,
            n if n == b".rodata" || n.starts_with(b".rodata.") => 27,
            n if n.starts_with(b".gcc_except_table") => 28,
            // Any other read-only alloc section is program data, not loader
            // metadata: place it in the post-text R segment too (matching GNU
            // ld's orphan placement) rather than before .text.
            _ => 27,
        },
        (false, true) => match name {
            b".init" => 20,
            // ppc64's PLT code is `.glink`.
            b".plt" | b".glink" => 21,
            b".text" => 22,
            b".fini" => 26,
            _ => 24,
        },
        (true, _) => {
            // TLS sections must be contiguous (they form the PT_TLS template
            // image): .tdata directly followed by .tbss. The template is
            // read-only once loaded, so it leads the RELRO run, as in ld
            // and lld.
            if flags & SHF_TLS != 0 {
                if sh_type == SHT_NOBITS { 30 } else { 29 }
            } else if sh_type == SHT_NOBITS {
                // Large-model zero data goes after all small data, as in
                // GNU ld and lld.
                match name {
                    // Keep the zero-filled RELRO tail ahead of writable data.
                    b".data.rel.ro" | b".bss.rel.ro" => 34,
                    b".lbss" => 42,
                    _ => 40,
                }
            } else {
                match name {
                    // The RELRO sections must stay contiguous and lead the
                    // writable segment: the RELRO region spans from the first
                    // to the last of them, so a stray one after .got.plt/.data
                    // (e.g. .preinit_array landing in the default bucket) would
                    // drag .got.plt into RELRO and, under lazy binding, make the
                    // loader's first PLT write fault on a now-read-only page.
                    b".preinit_array" => 31,
                    b".init_array" => 32,
                    b".fini_array" => 33,
                    b".dynamic" => 34,
                    b".data.rel.ro" | b".bss.rel.ro" => 34,
                    b".got" => 34, // writable in dynamic executables
                    // ppc64's TOC data, reached from r2 = .got + 0x8000 with a
                    // 16-bit displacement: it must follow .got (the name
                    // sorts right after it within the rank).
                    b".toc" => 34,
                    // ppc32 `-fPIC` code's address tables: filled by the
                    // loader, then read-only, as in GNU ld's RELRO.
                    b".got2" => 34,
                    // ppc64's `.plt` is its `.got.plt` (SPARC's, code too,
                    // is not).
                    b".got.plt" => 35,
                    b".plt" if !x => 35,
                    b".data" => 36,
                    // Large-model data: after .bss, outside the small-model
                    // window, as lld places it (in a LOAD of its own, since
                    // it follows NOBITS).
                    b".ldata" => 41,
                    _ => 37,
                }
            }
        }
    }
}
