//! Read a big-endian ELFCLASS64 file by byte-swapping its tables.
//!
//! The layout does not change — only the byte order of the records bald's
//! parser casts into shapes: the headers, symbol and relocation tables,
//! `.dynamic`, the version and hash tables, group and extended-index word
//! arrays, and the compression header of a compressed section (which is
//! always decompressed on input). Everything else is section content and
//! stays in the target's byte order: it is copied into the output, where the
//! target's relocation code and loader read it big-endian. The few readers
//! that look inside content (`.eh_frame`, `.note.gnu.property`) are told the
//! target's order instead.
//!
//! Since the layout is unchanged, an object whose bytes the link already
//! owns (read into the arena rather than mapped) is swapped where it lies
//! (`transcode_in_place`). Otherwise the image is built straight in the link
//! arena, one copy of the file: a staging `Vec` would double the copy and
//! hand the pages back with an `munmap` per input, which every other
//! worker's page faults queue behind. A shared library is linked against,
//! not copied from, and an archive member is scanned for its symbols before
//! (and mostly instead of) being parsed, so those get a partial image of
//! just the tables their reader looks at (`partial`, `keeps`).

use bald_binary_read::endian::{Be, ByteOrder};
use bald_error::implementation::integer_context as int_context;
use std::ops::Range;

use anyhow::{Context, Result, bail};
use rustc_hash::FxHashMap;

use bald_elf_abi::Shdr;
use bald_elf_byteorder::{ELF64, record_size, swap_gnu_hash, swap_records, swap_verdef, swap_verneed, swap_words};
use bald_elf_types::{
    EI_DATA, EI_TRANSCODED_MSB, ELF_MAGIC, ELFCLASS64, ELFDATA2LSB, ELFDATA2MSB, EM_AARCH64, EM_PPC64, EM_RISCV,
    EM_S390, EM_SPARCV9, ET_DYN, ET_REL, SHF_COMPRESSED, SHN_UNDEF, SHN_XINDEX, SHT_DYNAMIC, SHT_DYNSYM, SHT_GNU_HASH,
    SHT_GNU_VERDEF, SHT_GNU_VERNEED, SHT_GNU_VERSYM, SHT_GROUP, SHT_HASH, SHT_LLVM_CALL_GRAPH_PROFILE, SHT_NOBITS,
    SHT_PROGBITS, SHT_REL, SHT_RELA, SHT_RELR, SHT_STRTAB, SHT_SYMTAB, SHT_SYMTAB_SHNDX,
};
use bald_input_storage::LinkStorage;

const EHDR: usize = 64;
const SHDR: usize = 64;
const PHDR: usize = 56;

/// What transcoding a file touches, found and bounds-checked before any
/// byte of the image is written.
struct Plan {
    machine: u16,
    e_type: u16,
    shstrndx: usize,
    /// The program header table, when there is a usable one.
    phdrs: Option<Range<usize>>,
    shdrs: Range<usize>,
    /// The section header table, already little-endian.
    table: Vec<u8>,
    headers: Vec<Shdr>,
    /// Each section's bytes in the file; `None` when it has none.
    contents: Vec<Option<Range<usize>>>,
}

fn plan(name: &str, data: &[u8]) -> Result<Plan> {
    if data.len() < EHDR {
        bail!("{name}: file too small to be a 64-bit ELF file");
    }
    if data[..4] != ELF_MAGIC || data[4] != ELFCLASS64 || data[5] != ELFDATA2MSB {
        bail!("{name}: expected a big-endian ELF64 file");
    }
    if data[6] != 1 || u32::from_be_bytes(data[20..24].try_into().unwrap()) != 1 {
        bail!("{name}: invalid ELF version");
    }
    if Be::get_at::<u16>(data, 52) as usize != EHDR {
        bail!("{name}: unexpected ELF64 header size");
    }
    let machine = Be::get_at::<u16>(data, 18);
    // Only machines bald links in this byte order (big-endian ppc64 is its
    // own target, ELFv1).
    if !matches!(machine, EM_S390 | EM_SPARCV9 | EM_PPC64 | EM_AARCH64 | EM_RISCV | 0) {
        return Err(bald_error::unsupported(format!(
            "{name}: unsupported big-endian machine {machine} \
             (only s390x, sparc64, ppc64, aarch64_be and riscv64 big-endian)"
        )));
    }
    let phoff = Be::get_at::<u64>(data, 32) as usize;
    let shoff = Be::get_at::<u64>(data, 40) as usize;
    let phentsize = Be::get_at::<u16>(data, 54) as usize;
    let phnum = Be::get_at::<u16>(data, 56) as usize;
    let shentsize = Be::get_at::<u16>(data, 58) as usize;
    let mut shnum = Be::get_at::<u16>(data, 60) as usize;
    let mut shstrndx = Be::get_at::<u16>(data, 62) as usize;
    if shoff < EHDR {
        bail!("{name}: section header table is missing or overlaps the ELF header");
    }
    if shentsize != SHDR {
        bail!("{name}: unexpected section header size {shentsize}");
    }
    // Section zero first: it carries the counts e_shnum and e_shstrndx
    // cannot.
    let first = bald_binary_read::range_end(data, shoff, SHDR)
        .with_context(|| format!("{name}: section header table is outside the file"))?;
    if shnum == SHN_UNDEF as usize {
        shnum = Be::get_at::<u64>(data, shoff + 32) as usize;
    }
    if shstrndx == SHN_XINDEX as usize {
        shstrndx = u32::from_be_bytes(data[first - 24..first - 20].try_into().unwrap()) as usize;
    }
    let end = bald_binary_read::array_end(data, shoff, shnum, SHDR)
        .with_context(|| format!("{name}: section header table is outside the file"))?;
    let mut table = data[shoff..end].to_vec();
    swap_records(&mut table, ELF64.shdr);
    let headers: Vec<Shdr> = table.as_chunks::<SHDR>().0.iter().map(|c| bytemuck::pod_read_unaligned(c)).collect();
    let contents = headers
        .iter()
        .enumerate()
        .map(|(i, h)| {
            if i == 0 || h.sh_type == SHT_NOBITS || h.sh_size == 0 {
                return Ok(None);
            }
            usize::try_from(h.sh_offset)
                .ok()
                .zip(usize::try_from(h.sh_size).ok())
                .and_then(|(offset, size)| Some(offset..bald_binary_read::range_end(data, offset, size)?))
                .map(Some)
                .with_context(|| format!("{name}: section {i} content is outside the file"))
        })
        .collect::<Result<_>>()?;
    let phdrs = (phoff != 0 && phentsize == PHDR)
        .then(|| Some(phoff..bald_binary_read::array_end(data, phoff, phnum, PHDR)?))
        .flatten();
    Ok(Plan {
        machine,
        e_type: Be::get_at::<u16>(data, 16),
        shstrndx,
        phdrs,
        shdrs: shoff..end,
        table,
        headers,
        contents,
    })
}

/// Turn one section's table little-endian; content is left alone.
fn swap_section(bytes: &mut [u8], h: &Shdr) {
    match h.sh_type {
        SHT_SYMTAB | SHT_DYNSYM => swap_records(bytes, ELF64.sym),
        SHT_RELA => swap_records(bytes, ELF64.rela),
        SHT_REL => swap_records(bytes, ELF64.rel),
        SHT_DYNAMIC => swap_records(bytes, ELF64.dyn_),
        SHT_GROUP | SHT_SYMTAB_SHNDX => swap_words(bytes, 4),
        SHT_GNU_VERSYM => swap_words(bytes, 2),
        SHT_GNU_VERDEF => swap_verdef(bytes, true),
        SHT_GNU_VERNEED => swap_verneed(bytes, true),
        SHT_GNU_HASH => swap_gnu_hash(bytes, &ELF64, true),
        // s390x's SysV hash words are eight bytes, as its sh_entsize says;
        // every other target's are four.
        SHT_HASH => swap_words(bytes, if h.sh_entsize == 8 { 8 } else { 4 }),
        SHT_RELR | SHT_LLVM_CALL_GRAPH_PROFILE => swap_words(bytes, 8),
        _ if h.sh_flags & SHF_COMPRESSED != 0 => {
            let chdr = record_size(ELF64.chdr).min(bytes.len());
            swap_records(&mut bytes[..chdr], ELF64.chdr);
        }
        _ => {}
    }
}

/// Whether [`swap_section`] changes a section of this header's kind: only
/// those need tracking against a second, aliased swap.
fn swaps(h: &Shdr) -> bool {
    matches!(
        h.sh_type,
        SHT_SYMTAB
            | SHT_DYNSYM
            | SHT_RELA
            | SHT_REL
            | SHT_DYNAMIC
            | SHT_GROUP
            | SHT_SYMTAB_SHNDX
            | SHT_GNU_VERSYM
            | SHT_GNU_VERDEF
            | SHT_GNU_VERNEED
            | SHT_GNU_HASH
            | SHT_HASH
            | SHT_RELR
            | SHT_LLVM_CALL_GRAPH_PROFILE
    ) || h.sh_flags & SHF_COMPRESSED != 0
}

/// Turn the whole file in `out`, in its own order, little-endian.
fn swap_image(out: &mut [u8], plan: &Plan) {
    swap_records(&mut out[..EHDR], ELF64.ehdr);
    if let Some(phdrs) = plan.phdrs.clone() {
        swap_records(&mut out[phdrs], ELF64.phdr);
    }
    out[plan.shdrs.clone()].copy_from_slice(&plan.table);
    // Headers naming the same bytes the same way share one in-place swap: a
    // second would turn them back to big-endian.
    let mut swapped = rustc_hash::FxHashSet::default();
    for (h, range) in plan.headers.iter().zip(&plan.contents) {
        if let Some(range) = range.clone()
            && !range.is_empty()
            && swaps(h)
            && swapped.insert((range.start, range.end, h.sh_type, h.sh_flags & SHF_COMPRESSED, h.sh_entsize))
        {
            swap_section(&mut out[range], h);
        }
    }
    out[EI_DATA] = ELFDATA2LSB;
    out[EI_TRANSCODED_MSB] = ELFDATA2MSB;
}

/// A little-endian image of only the sections `keep` names, laid out one
/// after another: the header, their contents and the section header table.
/// Every other section keeps its header but no bytes (offset and size
/// zero). RELRO ranges and loader property notes keep their program headers.
fn partial<'link, const DEDUP: bool>(
    storage: &'link LinkStorage,
    plan: &Plan,
    data: &[u8],
    keep: &[bool],
) -> Result<&'link [u8]> {
    let mut headers = plan.headers.clone();
    let program: Vec<_> = plan
        .phdrs
        .as_ref()
        .into_iter()
        .flat_map(|range| data[range.clone()].as_chunks::<PHDR>().0)
        .filter(|p| {
            matches!(
                u32::from_be_bytes(p[..4].try_into().unwrap()),
                bald_elf_types::PT_GNU_RELRO | bald_elf_types::PT_GNU_PROPERTY
            )
        })
        .collect();
    let mut len = EHDR + program.len() * PHDR;
    let mut properties = Vec::new();
    // Ordinary inputs use the original layout without alias bookkeeping.
    // Only excessive image growth triggers one deduplicating retry.
    let mut copies = FxHashMap::default();
    let alias_key =
        |range: &Range<usize>, h: &Shdr| (range.start, range.end, h.sh_type, h.sh_flags & SHF_COMPRESSED, h.sh_entsize);
    let limit = data.len().saturating_mul(3).saturating_add(headers.len().saturating_mul(72)).saturating_add(len);
    for (index, header) in program.iter().enumerate() {
        if u32::from_be_bytes(header[..4].try_into().unwrap()) != bald_elf_types::PT_GNU_PROPERTY {
            continue;
        }
        let start = usize::try_from(Be::get_at::<u64>(*header, 8))
            .map_err(|e| int_context(e, "GNU property offset exceeds usize"))?;
        let size = usize::try_from(Be::get_at::<u64>(*header, 32))
            .map_err(|e| int_context(e, "GNU property size exceeds usize"))?;
        let end = start.checked_add(size).context("GNU property range overflows")?;
        let bytes = data.get(start..end).context("GNU property segment outside DSO")?;
        len = len.next_multiple_of(8);
        properties.push((index, len, bytes));
        len = len
            .checked_add(size)
            .filter(|&len| len <= limit)
            .context("overlapping GNU properties amplify the image")?;
    }
    for i in 0..headers.len() {
        let range = &plan.contents[i];
        let Some(range) = range else {
            continue;
        };
        if keep[i] {
            let h = &mut headers[i];
            len = len.next_multiple_of(8);
            h.sh_offset = len as u64;
            // Share a converted range only when its conversion is identical.
            // Reusing a swapped table also avoids swapping aliased bytes twice.
            if DEDUP {
                let key = alias_key(range, h);
                if let Some(&offset) = copies.get(&key) {
                    h.sh_offset = offset;
                    continue;
                }
                copies.insert(key, h.sh_offset);
            }
            let Some(next) = len.checked_add(range.len()) else {
                if DEDUP {
                    bail!("overlapping sections amplify the big-endian image");
                }
                return partial::<true>(storage, plan, data, keep);
            };
            len = next;
        } else {
            headers[i].sh_offset = 0;
            headers[i].sh_size = 0;
        }
    }
    // Check the complete plan before allocating any section contents.
    if len > limit {
        if DEDUP {
            bail!("overlapping sections amplify the big-endian image");
        }
        return partial::<true>(storage, plan, data, keep);
    }
    let shoff = len.next_multiple_of(8);
    let out = storage.with_arena(|arena| arena.alloc(shoff + headers.len() * SHDR));
    out[..EHDR].copy_from_slice(&data[..EHDR]);
    swap_records(&mut out[..EHDR], ELF64.ehdr);
    out[32..40].copy_from_slice(&(if program.is_empty() { 0u64 } else { EHDR as u64 }).to_le_bytes());
    for (i, header) in program.iter().enumerate() {
        let bytes = &mut out[EHDR + i * PHDR..EHDR + (i + 1) * PHDR];
        bytes.copy_from_slice(*header);
        swap_records(bytes, ELF64.phdr);
    }
    for (index, offset, bytes) in properties {
        out[offset..offset + bytes.len()].copy_from_slice(bytes);
        let at = EHDR + index * PHDR;
        out[at + 8..at + 16].copy_from_slice(&(offset as u64).to_le_bytes());
    }
    out[40..48].copy_from_slice(&(shoff as u64).to_le_bytes()); // e_shoff
    out[56..58].copy_from_slice(&(program.len() as u16).to_le_bytes());
    // Every fresh copy follows the previous one; aliases point backward.
    let mut copied_end = 0;
    for (i, h) in headers.iter().enumerate() {
        if let Some(range) = plan.contents[i].clone()
            && keep[i]
        {
            let at = h.sh_offset as usize;
            if DEDUP && at < copied_end {
                continue;
            }
            copied_end = at + range.len();
            let bytes = &mut out[at..copied_end];
            bytes.copy_from_slice(&data[range]);
            swap_section(bytes, h);
        }
    }
    out[shoff..].copy_from_slice(bytemuck::cast_slice(&headers));
    out[EI_DATA] = ELFDATA2LSB;
    out[EI_TRANSCODED_MSB] = ELFDATA2MSB;
    Ok(out)
}

/// The `(sh_type, sh_link, named .gnu.lto_*)` of each section `partial`
/// chooses from.
fn sections(plan: &Plan, data: &[u8]) -> Vec<Section> {
    let names = plan.contents.get(plan.shstrndx).cloned().flatten().map_or(&[][..], |range| &data[range]);
    plan.headers
        .iter()
        .map(|h| Section {
            sh_type: h.sh_type,
            sh_link: h.sh_link,
            lto: names.get(h.sh_name as usize..).is_some_and(|name| name.starts_with(b".gnu.lto_")),
        })
        .collect()
}

/// Transcode a big-endian 64-bit object or shared library.
pub fn transcode<'link>(storage: &'link LinkStorage, name: &str, data: &[u8]) -> Result<&'link [u8]> {
    let plan = plan(name, data)?;
    if plan.e_type == ET_DYN {
        let keep = keeps(&sections(&plan, data), plan.shstrndx, Partial::Library);
        return partial::<false>(storage, &plan, data, &keep);
    }
    let ppc64_object = plan.machine == EM_PPC64 && plan.e_type == ET_REL;
    let grow = if ppc64_object { bald_input_ppc64_opd::growth_bound(&plan.headers, plan.shstrndx, data) } else { 0 };
    let out = storage.with_arena(|arena| arena.alloc(data.len() + grow));
    out[..data.len()].copy_from_slice(data);
    swap_image(out, &plan);
    if !ppc64_object {
        return Ok(&out[..data.len()]);
    }
    let len = bald_input_ppc64_opd::prepare_for(
        out,
        data.len(),
        name,
        !storage.relocatable_output(),
        storage.lld_input_validation(),
    )?;
    // Swapping large tables yields to Rayon: another input may allocate
    // from this thread's arena before we resume. Reclaim only if this is
    // still its latest allocation, checked without yielding again.
    Ok(storage.with_arena(|arena| {
        let capacity = out.len();
        // SAFETY: out is the whole allocation, with no outstanding borrows.
        match unsafe { arena.grow_last(out, capacity) } {
            // SAFETY: the successful same-size probe establishes latest;
            // prepare wrote only the returned len-byte prefix.
            Ok(out) => unsafe { &*arena.shrink_last(out, len, len) },
            Err(out) => &out[..len],
        }
    }))
}

/// The image an archive member's symbol summary is read from: its symbol
/// table, strings and any LTO symbol table, nothing more. Every member of
/// an archive is scanned, and only the ones the link extracts are parsed
/// (and transcoded in full) afterwards.
pub fn summary<'link>(storage: &'link LinkStorage, name: &str, data: &[u8]) -> Result<&'link [u8]> {
    let plan = plan(name, data)?;
    // A ppc64 object's full transcoding adds a symbol (`.TOC.`), and the
    // summary's rows must match the table the parser sees.
    if plan.e_type != ET_REL || plan.machine == EM_PPC64 {
        return transcode(storage, name, data);
    }
    let keep = keeps(&sections(&plan, data), plan.shstrndx, Partial::Summary);
    partial::<false>(storage, &plan, data, &keep)
}

/// A big-endian 64-bit relocatable object that can be transcoded where it
/// lies, in a buffer the link owns: its layout does not change, so nothing
/// needs copying. A ppc64 object's `.opd` rewrite grows it by up to `room`
/// bytes, which the buffer must have past the file.
pub struct InPlace {
    plan: Plan,
    room: usize,
}

impl InPlace {
    /// The object in `buf`, if it is one; anything else — another kind of
    /// file, or a malformed one — is for `transcode` to handle or diagnose.
    pub fn new(buf: &[u8]) -> Option<InPlace> {
        if buf.len() < EHDR
            || buf[..4] != ELF_MAGIC
            || buf[4] != ELFCLASS64
            || buf[EI_DATA] != ELFDATA2MSB
            || Be::get_at::<u16>(buf, 16) != ET_REL
        {
            return None;
        }
        let plan = plan("", buf).ok()?;
        let room = if plan.machine == EM_PPC64 {
            bald_input_ppc64_opd::growth_bound(&plan.headers, plan.shstrndx, buf)
        } else {
            0
        };
        Some(InPlace { plan, room })
    }

    pub fn room(&self) -> usize {
        self.room
    }

    #[cfg(test)]
    /// Transcode the file in `buf[..len]`, with `room` bytes of zeroes after
    /// it; returns the image's length.
    fn apply(self, buf: &mut [u8], len: usize) -> usize {
        self.apply_for(buf, len, true, false)
    }
    pub fn apply_for(self, buf: &mut [u8], len: usize, code_aliases: bool, lld: bool) -> usize {
        swap_image(&mut buf[..len], &self.plan);
        if self.plan.machine != EM_PPC64 {
            return len;
        }
        bald_input_ppc64_opd::prepare_for(buf, len, "", code_aliases, lld).unwrap_or_else(|_| {
            // Unreachable for a file `plan` accepted: every table the
            // rewrite reads was bounds-checked, and `room` is its bound.
            // Were it reached, the half-rewritten image must not be read as
            // an object.
            buf[..4].fill(0);
            len
        })
    }
}

/// Transcode a big-endian 64-bit relocatable object where it lies (see
/// `InPlace`), when it keeps its size. Returns whether it did; when not,
/// the bytes are untouched.
#[cfg(test)]
fn transcode_in_place(buf: &mut [u8]) -> bool {
    match InPlace::new(buf) {
        Some(job) if job.room() == 0 => {
            let len = buf.len();
            job.apply(buf, len);
            true
        }
        _ => false,
    }
}

/// What a partial image is for.
#[derive(Clone, Copy, PartialEq)]
pub enum Partial {
    /// A shared library to link against: `bald_dynamic` reads its dynamic
    /// symbol table and strings, `.dynamic`, version tables and security notes;
    /// other sections — code, data, debug info, relocations, hash tables and
    /// the static symbol table are the library's own business at run time,
    /// and copying (and converting) them was most of the cost of linking
    /// against a large big-endian or 32-bit library.
    Library,
    /// An archive member's summary (`summary`).
    Summary,
}

/// A section as `keeps` sees it; `lto` is whether it is named `.gnu.lto_*`.
pub struct Section {
    pub sh_type: u32,
    pub sh_link: u32,
    pub lto: bool,
}

/// Which sections a partial image carries: those its use reads, the string
/// tables they name and the section names. A library's image also keeps
/// anything small and unknown.
pub fn keeps(sections: &[Section], shstrndx: usize, partial: Partial) -> Vec<bool> {
    let mut keep: Vec<bool> = sections
        .iter()
        .map(|s| match partial {
            Partial::Library => !matches!(
                s.sh_type,
                SHT_NOBITS
                    | SHT_PROGBITS
                    | SHT_STRTAB
                    | SHT_SYMTAB
                    | SHT_SYMTAB_SHNDX
                    | SHT_REL
                    | SHT_RELA
                    | SHT_RELR
                    | SHT_HASH
                    | SHT_GNU_HASH
            ),
            Partial::Summary => matches!(s.sh_type, SHT_SYMTAB | SHT_SYMTAB_SHNDX | 0x6fff_fff9) || s.lto,
        })
        .collect();
    for (i, s) in sections.iter().enumerate() {
        let link = s.sh_link as usize;
        if keep[i] && sections.get(link).is_some_and(|l| l.sh_type == SHT_STRTAB) {
            keep[link] = true;
        }
    }
    if let Some(names) = keep.get_mut(shstrndx) {
        *names = true;
    }
    keep
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_elf_abi::{Ehdr, Sym};

    /// A big-endian s390x object: `.text`, `.rela.text`, `.symtab`,
    /// `.strtab` and `.shstrtab`, each field written in its own order.
    fn object(e_type: u16) -> Vec<u8> {
        let put = |d: &mut Vec<u8>, at: usize, width: usize, v: u64| {
            d[at..at + width].copy_from_slice(&v.to_be_bytes()[8 - width..]);
        };
        let mut d = vec![0u8; EHDR];
        d[..6].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 2]);
        d[6] = 1;
        put(&mut d, 20, 4, 1);
        put(&mut d, 52, 2, EHDR as u64);
        put(&mut d, 16, 2, u64::from(e_type));
        put(&mut d, 18, 2, u64::from(EM_S390));
        let text = d.len();
        d.extend_from_slice(&[0xa7, 0xf4, 0, 0, 0x07, 0x07, 0x07, 0x07]);
        let rela = d.len();
        d.resize(rela + 24, 0);
        put(&mut d, rela, 8, 2);
        put(&mut d, rela + 8, 8, (1 << 32) | 20);
        put(&mut d, rela + 16, 8, u64::MAX - 1);
        let symtab = d.len();
        d.resize(symtab + 48, 0);
        put(&mut d, symtab + 24, 4, 1);
        d[symtab + 28] = 0x12;
        put(&mut d, symtab + 30, 2, 1);
        put(&mut d, symtab + 32, 8, 0x1234);
        let strtab = d.len();
        d.extend_from_slice(b"\0f\0");
        let names = d.len();
        d.extend_from_slice(b"\0.text\0.rela.text\0.symtab\0.strtab\0.shstrtab\0");
        let shoff = d.len().next_multiple_of(8);
        d.resize(shoff + 6 * SHDR, 0);
        let sections = [
            (1, SHT_PROGBITS, text, 8, 0, 0, 0),
            (7, SHT_RELA, rela, 24, 3, 1, 24),
            (18, SHT_SYMTAB, symtab, 48, 4, 1, 24),
            (26, SHT_STRTAB, strtab, 3, 0, 0, 0),
            (34, SHT_STRTAB, names, 44, 0, 0, 0),
        ];
        for (i, (name, ty, off, size, link, info, entsize)) in sections.into_iter().enumerate() {
            let h = shoff + (i + 1) * SHDR;
            put(&mut d, h, 4, name);
            put(&mut d, h + 4, 4, u64::from(ty));
            put(&mut d, h + 24, 8, off as u64);
            put(&mut d, h + 32, 8, size);
            put(&mut d, h + 40, 4, link);
            put(&mut d, h + 44, 4, info);
            put(&mut d, h + 56, 8, entsize);
        }
        put(&mut d, 40, 8, shoff as u64);
        put(&mut d, 58, 2, SHDR as u64);
        put(&mut d, 60, 2, 6);
        put(&mut d, 62, 2, 5);
        d
    }

    #[test]
    fn library_retains_loader_property_bytes_outside_any_section() {
        let mut data = object(ET_DYN);
        let offset = data.len();
        data.extend_from_slice(b"loader note");
        let phoff = data.len().next_multiple_of(8);
        data.resize(phoff + PHDR, 0);
        data[32..40].copy_from_slice(&(phoff as u64).to_be_bytes());
        data[54..56].copy_from_slice(&(PHDR as u16).to_be_bytes());
        data[56..58].copy_from_slice(&1u16.to_be_bytes());
        data[phoff..phoff + 4].copy_from_slice(&bald_elf_types::PT_GNU_PROPERTY.to_be_bytes());
        data[phoff + 8..phoff + 16].copy_from_slice(&(offset as u64).to_be_bytes());
        data[phoff + 32..phoff + 40].copy_from_slice(&11u64.to_be_bytes());
        data[phoff + 48..phoff + 56].copy_from_slice(&8u64.to_be_bytes());
        let storage = LinkStorage::new();
        let image = transcode(&storage, "library.so", &data).unwrap();
        let header: Ehdr = bytemuck::pod_read_unaligned(&image[..EHDR]);
        assert!(header.e_phnum == 1);
        let at = header.e_phoff as usize;
        let program: bald_elf_abi::Phdr = bytemuck::pod_read_unaligned(&image[at..at + PHDR]);
        assert!(program.p_type == bald_elf_types::PT_GNU_PROPERTY);
        let start = program.p_offset as usize;
        assert_eq!(&image[start..start + program.p_filesz as usize], b"loader note");
        data[phoff + 32..phoff + 40].copy_from_slice(&u64::MAX.to_be_bytes());
        assert!(transcode(&storage, "bad-library.so", &data).is_err());
    }

    fn section(image: &[u8], i: usize) -> Shdr {
        let ehdr: Ehdr = bytemuck::pod_read_unaligned(&image[..EHDR]);
        let at = ehdr.e_shoff as usize + i * SHDR;
        bytemuck::pod_read_unaligned(&image[at..at + SHDR])
    }

    fn bytes(image: &[u8], i: usize) -> &[u8] {
        let h = section(image, i);
        &image[h.sh_offset as usize..(h.sh_offset + h.sh_size) as usize]
    }

    #[test]
    fn in_place_matches_the_copy_and_leaves_what_it_declines() {
        let storage = LinkStorage::new();
        let data = object(ET_REL);
        let copied = transcode(&storage, "t.o", &data).unwrap();
        let mut buf = data.clone();
        assert!(transcode_in_place(&mut buf));
        assert_eq!(buf, copied);
        let sym: Sym = bytemuck::pod_read_unaligned(&bytes(&buf, 3)[24..48]);
        assert_eq!(({ sym.st_name }, { sym.st_value }), (1, 0x1234));
        // A library, or a file whose tables run past its end, stays as is.
        let mut library = object(ET_DYN);
        assert!(!transcode_in_place(&mut library));
        assert_eq!(library, object(ET_DYN));
        let mut cut = data[..data.len() - SHDR].to_vec();
        assert!(!transcode_in_place(&mut cut));
        assert_eq!(cut, data[..data.len() - SHDR]);
    }

    /// Two headers naming the same relocation bytes: both read them once
    /// converted, not swapped back by a second pass.
    #[test]
    fn aliased_tables_are_converted_once() {
        let mut data = object(ET_REL);
        let shoff = u64::from_be_bytes(data[40..48].try_into().unwrap()) as usize;
        let (rela, alias) = (shoff + 2 * SHDR, shoff + 4 * SHDR);
        let name = data[alias..alias + 4].to_vec();
        data.copy_within(rela..rela + SHDR, alias);
        data[alias..alias + 4].copy_from_slice(&name);
        let storage = LinkStorage::new();
        let copied = transcode(&storage, "t.o", &data).unwrap();
        let mut in_place = data.clone();
        assert!(transcode_in_place(&mut in_place));
        for image in [copied, &in_place[..]] {
            for i in [2, 4] {
                let rela: bald_elf_abi::Rela = bytemuck::pod_read_unaligned(bytes(image, i));
                assert_eq!(({ rela.r_offset }, { rela.r_info }), (2, (1 << 32) | 20), "section {i}");
            }
        }
    }

    #[test]
    fn partial_images_carry_only_their_readers_tables() {
        let storage = LinkStorage::new();
        let data = object(ET_REL);
        let full = transcode(&storage, "t.o", &data).unwrap();
        let summary = summary(&storage, "t.o", &data).unwrap();
        assert!(summary.len() < full.len());
        // The symbol table and its strings are exactly the full image's.
        for i in [3, 4, 5] {
            assert_eq!(bytes(summary, i), bytes(full, i), "section {i}");
        }
        // Code and relocations keep their headers but no bytes.
        for i in [1, 2] {
            let h = section(summary, i);
            assert_eq!(({ h.sh_offset }, { h.sh_size }), (0, 0));
            assert_eq!({ h.sh_type }, { section(full, i).sh_type });
        }
    }
}
