use anyhow::{Context, Result};
use bald_macho::{
    ARM64_RELOC_AUTHENTICATED_POINTER, ARM64_RELOC_UNSIGNED, LC_UUID, S_THREAD_LOCAL_VARIABLES,
};
use bald_macho_core::{OutSec, Placement, SegOut};
use bald_macho_dyld::{Bind, Rebase};
use bald_macho_input::MachoObject;
use bald_macho_names::{NameId, ObjectNames};
use bald_macho_reloc::{import_ord, reloc_is_import};
use rustc_hash::{FxHashMap, FxHashSet};
use std::path::Path;

pub fn image_digest(data: &[u8]) -> [u8; 32] {
    use rayon::prelude::*;
    // Big enough that the per-task overhead disappears, small enough that a
    // handful of megabytes still spreads over every core.
    const CHUNK: usize = 1 << 16;
    if data.len() <= CHUNK {
        return bald_sha256::sha256(data);
    }
    let parts: Vec<[u8; 32]> = data.par_chunks(CHUNK).map(bald_sha256::sha256).collect();
    let mut flat = Vec::with_capacity(parts.len() * 32);
    for p in &parts {
        flat.extend_from_slice(p);
    }
    bald_sha256::sha256(&flat)
}

/// Byte offset of the 16-byte payload of the LC_UUID load command.
///
/// Walks the commands rather than trusting a computed position: the command
/// set varies with output kind, chained-vs-classic fixups and dylib count, and
/// a stale offset here would silently stamp the UUID over something else.
pub fn find_uuid_field(out: &[u8]) -> Option<usize> {
    let ncmds = u32::from_le_bytes(out.get(16..20)?.try_into().ok()?) as usize;
    let mut off = 32usize;
    for _ in 0..ncmds {
        let cmd = u32::from_le_bytes(out.get(off..off + 4)?.try_into().ok()?);
        let size = u32::from_le_bytes(out.get(off + 4..off + 8)?.try_into().ok()?) as usize;
        if size < 8 {
            return None;
        }
        if cmd == LC_UUID && off + 24 <= out.len() {
            return Some(off + 8);
        }
        off += size;
    }
    None
}

/// Write the finished image and make it runnable.
///
/// `fs::write` leaves the default 0644, so the link "succeeds" and the
/// binary it produced cannot be executed — `permission denied`. ld64 and
/// ld64.lld both emit 0755. The mode is also set explicitly after the write
/// because `OpenOptions::mode` applies only when the file is *created*, and
/// relinking over a previous output would otherwise keep its old mode.
///
/// It is a single serial `write_all` ON PURPOSE. Three alternatives were
/// built and measured on a 60 MB output (round 159), and all three lost:
///
///   * assembling into a MAPPING of the output, as the ELF writer does,
///     produces a byte-correct and `codesign`-valid file that the kernel then
///     refuses to exec (SIGKILL) — macOS will not validate a signature on a
///     vnode written through a writable mapping, though a copy of the same
///     bytes runs. That rules the approach out regardless of speed;
///   * parallel `pwrite` into disjoint ranges keeps the file exec-able but
///     costs +12.9%;
///   * parallelising the section copy that fills the buffer costs +8.9%,
///     because first-touch faults serialise in the kernel.
///
/// The write path is at its floor on this machine. Re-measure before
/// assuming otherwise.
pub fn write_executable(output: &Path, out: &[u8]) -> Result<()> {
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    options.mode(0o755);
    let mut f = options
        // Named, because the bare io::Error is not actionable: a link whose
        // output directory does not exist reported only "No such file or
        // directory (os error 2)", which reads like a missing INPUT.
        .open(output)
        .with_context(|| format!("cannot create output file {}", output.display()))?;
    f.write_all(out)
        .with_context(|| format!("cannot write {}", output.display()))?;
    #[cfg(unix)]
    f.set_permissions(std::fs::Permissions::from_mode(0o755))
        .with_context(|| format!("cannot set permissions on {}", output.display()))?;
    Ok(())
}

/// Inputs used to find in-image pointers that dyld must slide.
pub struct RebaseInputs<'a> {
    pub out_sections: &'a [OutSec],
    pub placements: &'a [Vec<Option<Placement>>],
    pub objects: &'a [MachoObject<'a>],
    pub object_names: &'a ObjectNames,
    pub imports: &'a FxHashMap<NameId, i64>,
    pub text_segment_index: u8,
    pub data_segments: &'a [SegOut],
    pub image_base: u64,
    pub text_vmsize: u64,
}

pub fn collect_rebases(input: &RebaseInputs<'_>) -> Result<Vec<Rebase>> {
    let &RebaseInputs {
        out_sections,
        placements,
        objects,
        object_names,
        imports,
        text_segment_index,
        data_segments,
        image_base,
        text_vmsize,
    } = input;
    let data_vmaddr = image_base + text_vmsize;
    let mut rebases = Vec::new();
    for (oi, obj) in objects.iter().enumerate() {
        for (si, sec) in obj.sections.iter().enumerate() {
            let Some(pl) = placements[oi][si] else {
                continue;
            };
            if out_sections[pl.out_sec].zerofill {
                continue;
            }
            // A thread-local descriptor holds { thunk, key, offset }: the thunk
            // is BOUND (to __tlv_bootstrap) and the offset is rewritten to a
            // region-relative value after relocation — neither is a pointer
            // dyld should slide, so nothing in this section is rebased.
            if sec.sect_type() == S_THREAD_LOCAL_VARIABLES {
                continue;
            }
            // Debug data is not slid at runtime. A debugger reads these
            // sections from the file and applies the slide itself, which is
            // why ld64 emits no fixups for them at all.
            //
            // Rebasing them is not merely wasteful, it corrupts the image.
            // Chained fixups thread every site on a page onto one chain whose
            // `next` counts 4-byte strides, and DWARF puts its address fields
            // at whatever offset the encoding lands on. An unrepresentable
            // step truncates, the chain leaves the page, and dyld then reads
            // arbitrary DWARF bytes as fixup entries: "fixup chain entry
            // off end of page" and "out of range bind ordinal 398853 (max
            // 191)". Every broken chain in a bald-linked proc-macro dylib was
            // in __debug_info, __debug_line or an __apple_* accelerator table;
            // the real data sections were intact.
            if matches!(
                out_sections[pl.out_sec].segname.as_str(),
                "__DWARF" | "__LLVM"
            ) {
                continue;
            }
            let out_addr = out_sections[pl.out_sec].addr + pl.offset;
            for r in &sec.relocs {
                // An authenticated pointer is an 8-byte data pointer too;
                // what differs is that dyld signs it.
                let authed = r.r_type() == ARM64_RELOC_AUTHENTICATED_POINTER;
                if (r.r_type() != ARM64_RELOC_UNSIGNED && !authed) || r.field_width() != 8 {
                    continue;
                }
                // Lifted from the INPUT's field: relocation has already
                // replaced the output slot with the resolved address.
                let auth = authed.then(|| {
                    let b = obj.section_bytes(sec);
                    let at = r.r_address as usize;
                    let f = b
                        .get(at..at + 8)
                        .map(|x| u64::from_le_bytes(x.try_into().unwrap()))
                        .unwrap_or(0);
                    bald_macho_chained::decode_auth(f).0
                });
                let name = object_names.get(oi, r.symbolnum() as usize);
                if reloc_is_import(obj, *r, name, imports) {
                    continue; // bound, not rebased
                }
                let field_addr = out_addr + r.r_address as u64;
                // __TEXT is mapped read-only, so dyld cannot slide anything
                // there and a rebase naming it is meaningless. The consumers
                // here assume __DATA regardless of the segment recorded, so
                // such an entry read a slot at data_fileoff + a __TEXT offset
                // and then registered a fixup at that bogus __DATA address.
                if field_addr < data_vmaddr {
                    continue;
                }
                // Which data segment holds it. With __DATA_CONST split out
                // there is more than one, and naming the first for everything
                // put every __DATA fixup at an offset into __DATA_CONST.
                let Some((k, sg)) = data_segments
                    .iter()
                    .enumerate()
                    .find(|(_, sg)| field_addr >= sg.vmaddr && field_addr < sg.vmaddr + sg.vmsize)
                else {
                    continue;
                };
                let (seg, seg_base) = (text_segment_index + 1 + k as u8, sg.vmaddr);
                rebases.push(Rebase {
                    seg,
                    seg_off: field_addr - seg_base,
                    auth,
                });
            }
        }
    }
    Ok(rebases)
}

/// Collect direct 64-bit pointer imports (a UNSIGNED reloc to a dylib symbol):
/// dyld binds the pointer in place. Returns one Bind per such location.
pub struct DirectBindInputs<'a> {
    pub out_sections: &'a [OutSec],
    pub placements: &'a [Vec<Option<Placement>>],
    pub objects: &'a [MachoObject<'a>],
    pub object_names: &'a ObjectNames,
    pub imports: &'a FxHashMap<NameId, i64>,
    pub text_segment_index: u8,
    pub data_segments: &'a [SegOut],
    pub weak_imports: &'a FxHashSet<NameId>,
}

pub fn collect_direct_binds(input: &DirectBindInputs<'_>) -> Result<Vec<Bind>> {
    let &DirectBindInputs {
        out_sections: out_secs,
        placements,
        objects,
        object_names,
        imports,
        text_segment_index: text_seg_idx,
        data_segments: data_segs,
        weak_imports: weak,
    } = input;
    let mut binds = Vec::new();
    for (oi, obj) in objects.iter().enumerate() {
        for (si, sec) in obj.sections.iter().enumerate() {
            let Some(pl) = placements[oi][si] else {
                continue;
            };
            if out_secs[pl.out_sec].zerofill {
                continue;
            }
            // Debug data is never fixed up at load time — same reason as in
            // collect_rebases, and the accelerator tables reach undefined
            // symbols, so they generate BINDS rather than rebases. Both kinds
            // land on the same badly-aligned chains.
            if matches!(out_secs[pl.out_sec].segname.as_str(), "__DWARF" | "__LLVM") {
                continue;
            }
            let out_addr = out_secs[pl.out_sec].addr + pl.offset;
            for r in &sec.relocs {
                // An authenticated pointer is an 8-byte data pointer too;
                // what differs is that dyld signs it.
                let authed = r.r_type() == ARM64_RELOC_AUTHENTICATED_POINTER;
                if (r.r_type() != ARM64_RELOC_UNSIGNED && !authed) || r.field_width() != 8 {
                    continue;
                }
                // Lifted from the INPUT's field: relocation has already
                // replaced the output slot with the resolved address.
                let auth_and_addend = authed.then(|| {
                    let b = obj.section_bytes(sec);
                    let at = r.r_address as usize;
                    let f = b
                        .get(at..at + 8)
                        .map(|x| u64::from_le_bytes(x.try_into().unwrap()))
                        .unwrap_or(0);
                    bald_macho_chained::decode_auth(f)
                });
                let name = object_names.get(oi, r.symbolnum() as usize);
                let Some(ord) = import_ord(obj, *r, name, imports) else {
                    continue;
                };
                // Mach-O UNSIGNED relocations carry their addend IMPLICITLY, in
                // the field itself — there is no explicit addend in the
                // relocation record. Hardcoding 0 here silently dropped it, and
                // dyld overwrites the field wholesale, so the addend was simply
                // lost.
                //
                // C++ makes this fatal rather than cosmetic: a typeinfo's first
                // word is `__ZTVN10__cxxabiv117__class_type_infoE + 16` (the
                // vtable, past its two header words). Bound with addend 0 it
                // pointed at the vtable's start, so virtual dispatch during the
                // personality routine's type match ran two slots early and
                // segfaulted — every C++ program that threw a class type
                // crashed, while the unwind tables themselves were correct.
                let addend = match auth_and_addend {
                    Some((_, addend)) => addend,
                    None => {
                        let bytes = obj.section_bytes(sec);
                        let off = r.r_address as usize;
                        bytes
                            .get(off..off + 8)
                            .map(|b| i64::from_le_bytes(b.try_into().unwrap()))
                            .unwrap_or(0)
                    }
                };
                let field_addr = out_addr + r.r_address as u64;
                // Same as for rebases: find the segment that actually holds
                // the slot rather than assuming there is only one.
                let Some((k, sg)) = data_segs
                    .iter()
                    .enumerate()
                    .find(|(_, sg)| field_addr >= sg.vmaddr && field_addr < sg.vmaddr + sg.vmsize)
                else {
                    continue;
                };
                let bind_seg = (text_seg_idx + 1 + k as u8, sg.vmaddr);
                binds.push(Bind {
                    seg: bind_seg.0,
                    seg_off: field_addr - bind_seg.1,
                    dylib_ordinal: ord,
                    name: obj.sym_name(&obj.symbols[r.symbolnum() as usize]).to_vec(),
                    addend,
                    weak: weak.contains(&name),
                    auth: auth_and_addend.map(|(auth, _)| auth),
                });
            }
        }
    }
    Ok(binds)
}
