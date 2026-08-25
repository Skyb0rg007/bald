//! Mach-O output emission: __unwind_info conversion, the output
//! symbol table, and the header/load-command writer.

use anyhow::Result;
use rustc_hash::{FxHashMap, FxHasher};
use std::hash::Hasher;

use bald_macho::*;
use bald_macho_core::*;
use bald_macho_input::MachoObject;
use bald_macho_reloc::*;

struct CuResolver<'a> {
    out_secs: &'a [OutSec],
    placements: &'a [Vec<Option<Placement>>],
    objects: &'a [MachoObject],
    object_index: usize,
    bytes: &'a [u8],
    relocations: &'a FxHashMap<i64, RelocationInfo>,
    base: u64,
}

impl CuResolver<'_> {
    fn resolve(&self, field_off: usize) -> Option<u64> {
        let obj = &self.objects[self.object_index];
        let r = *self.relocations.get(&(field_off as i64))?;
        let addr = if r.is_extern() {
            let sym = &obj.symbols[r.symbolnum() as usize];
            if sym.is_defined_sect() {
                let def = Def::Section {
                    obj: self.object_index,
                    sect: obj.sym_sect[r.symbolnum() as usize] as usize,
                    value: sym.n_value,
                };
                final_addr(self.out_secs, self.placements, self.objects, def)
            } else {
                // Extern to an import (e.g. a personality) — handled via the GOT,
                // not here.
                return None;
            }
        } else {
            // Non-extern: the field holds the in-object address; rebase it into the
            // referenced section's output location.
            let field_val = u64::from_le_bytes(
                self.bytes[field_off..field_off + 8].try_into().ok()?,
            );
            let sect = (r.symbolnum() as usize).saturating_sub(1);
            let in_sec = obj.sections.get(sect)?;
            let out = section_out_addr(
                self.out_secs,
                self.placements,
                self.object_index,
                sect,
            )?;
            out + (field_val.wrapping_sub(in_sec.addr))
        };
        Some(addr - self.base)
    }
}

/// Inputs needed to synthesize the final `__unwind_info` section.
pub struct UnwindInfoInputs<'a> {
    pub unwind_sec: usize,
    pub out_secs: &'a [OutSec],
    pub placements: &'a [Vec<Option<Placement>>],
    pub objects: &'a [MachoObject],
    pub imports: &'a Imports,
    pub personality_indices: &'a FxHashMap<Vec<u8>, usize>,
    pub fde_offsets: &'a FxHashMap<u64, u32>,
    pub base: u64,
}

/// Build and write the `__unwind_info` section from every object's
/// `__compact_unwind` records.
pub fn write_unwind_info(out: &mut [u8], inputs: &UnwindInfoInputs<'_>) -> Result<()> {
    let &UnwindInfoInputs {
        unwind_sec,
        out_secs,
        placements,
        objects,
        imports,
        personality_indices: pers_idx,
        fde_offsets: fde_at,
        base,
    } = inputs;
    use bald_macho_unwind::{UnwindEntry, encode};
    // Personalities array: GOT-slot image offset per discovered personality,
    // ordered by their assigned index.
    // A personality is reached through a pointer slot either way: the import
    // GOT when it comes from a dylib, the local GOT when it is defined here.
    let mut personalities = vec![0u32; pers_idx.len()];
    for (name, &i) in pers_idx {
        if let Some(&slot) = imports
            .got
            .get(name)
            .or_else(|| imports.local_got.get(name))
        {
            personalities[i] = (slot - base) as u32;
        }
    }

    let mut entries: Vec<UnwindEntry> = Vec::new();
    let mut end_off = 0u32;
    for (oi, obj) in objects.iter().enumerate() {
        for sec in &obj.sections {
            if sec.sectname != "__compact_unwind" {
                continue;
            }
            let cu = obj.section_bytes(sec);
            let reloc_at: FxHashMap<i64, RelocationInfo> = sec
                .relocs
                .iter()
                .map(|r| (r.r_address as i64, *r))
                .collect();
            let resolver = CuResolver {
                out_secs,
                placements,
                objects,
                object_index: oi,
                bytes: cu,
                relocations: &reloc_at,
                base,
            };
            let n = (sec.size / 32) as usize;
            for e in 0..n {
                let bebase = e * 32;
                let Some(func_off) = resolver.resolve(bebase) else {
                    continue;
                };
                let length = u32::from_le_bytes(cu[bebase + 8..bebase + 12].try_into().unwrap());
                let mut encoding =
                    u32::from_le_bytes(cu[bebase + 12..bebase + 16].try_into().unwrap());
                // Clear any linker-owned bits the compiler left; we set them.
                encoding &=
                    !(UNWIND_IS_NOT_FUNCTION_START | UNWIND_HAS_LSDA | UNWIND_PERSONALITY_MASK);
                // Personality (field +16): set the 1-based index in the encoding.
                if let Some(r) = reloc_at
                    .get(&((bebase + 16) as i64))
                    .filter(|r| r.is_extern())
                {
                    let name = obj.sym_name(&obj.symbols[r.symbolnum() as usize]);
                    if let Some(&pi) = pers_idx.get(name) {
                        encoding |= ((pi as u32) + 1) << UNWIND_PERSONALITY_SHIFT;
                    }
                }
                // LSDA (field +24): image offset of the exception table.
                let lsda_off = resolver.resolve(bebase + 24).map(|v| v as u32);
                if lsda_off.is_some() {
                    encoding |= UNWIND_HAS_LSDA;
                }
                // A DWARF-mode entry defers to an FDE, and its low 24 bits hold
                // that FDE's offset in __eh_frame. The compiler writes zero
                // there — it cannot know the output layout — so the field is
                // the linker's to fill. Left at zero it points at the start of
                // the section, which is a CIE, and the unwinder gives up before
                // it can ask any personality about a handler.
                if encoding & UNWIND_MODE_MASK == UNWIND_MODE_DWARF {
                    let Some(&o) = fde_at.get(&(func_off + base)) else {
                        anyhow::bail!(
                            "no __eh_frame FDE for DWARF compact-unwind function at {:#x}",
                            func_off + base
                        );
                    };
                    if o & !UNWIND_DWARF_OFFSET_MASK != 0 {
                        anyhow::bail!("__eh_frame FDE offset {o:#x} does not fit compact unwind");
                    }
                    encoding = (encoding & !UNWIND_DWARF_OFFSET_MASK) | o;
                }
                end_off = end_off.max(func_off as u32 + length);
                entries.push(UnwindEntry {
                    func_off: func_off as u32,
                    encoding,
                    lsda_off,
                });
            }
        }
    }
    entries.sort_by_key(|e| e.func_off);
    // Folding gives several functions one address, and each kept its own
    // __compact_unwind record — so the same func_off can arrive more than
    // once. The format is a table searched by address; duplicate keys make
    // the second entry unreachable at best, and the encoder's second-level
    // pages assume strictly increasing offsets. Equivalent code has
    // equivalent unwind, so keeping the first is not a choice between two
    // answers.
    entries.dedup_by_key(|e| e.func_off);
    let blob = encode(&entries, &personalities, end_off);
    let off = out_secs[unwind_sec].offset as usize;
    out[off..off + blob.len()].copy_from_slice(&blob);
    Ok(())
}

/// One offset per distinct name in the string table.
///
/// The empty name is index 0, which the table already starts with.
#[derive(Default)]
struct InternedNames {
    primary: FxHashMap<u64, u64>,
    collisions: Vec<(u64, u32, u32)>,
}

fn intern(strtab: &mut Vec<u8>, names: &mut InternedNames, name: &[u8]) -> u32 {
    if name.is_empty() {
        return 0;
    }
    let mut hasher = FxHasher::default();
    hasher.write(name);
    intern_hashed(strtab, names, name, hasher.finish())
}

fn intern_hashed(strtab: &mut Vec<u8>, names: &mut InternedNames, name: &[u8], hash: u64) -> u32 {
    if let Some(&packed) = names.primary.get(&hash) {
        let offset = packed as u32;
        let len = (packed >> 32) as u32;
        if strtab[offset as usize..offset as usize + len as usize] == *name {
            return offset;
        }
        for &(collision_hash, offset, len) in &names.collisions {
            if collision_hash == hash
                && strtab[offset as usize..offset as usize + len as usize] == *name
            {
                return offset;
            }
        }
    }
    let offset = strtab.len() as u32;
    strtab.extend_from_slice(name);
    strtab.push(0);
    let packed = ((name.len() as u64) << 32) | offset as u64;
    match names.primary.entry(hash) {
        std::collections::hash_map::Entry::Vacant(slot) => {
            slot.insert(packed);
        }
        std::collections::hash_map::Entry::Occupied(_) => {
            names.collisions.push((hash, offset, name.len() as u32));
        }
    }
    offset
}

pub struct SymtabInputs<'a, 'names> {
    pub out_secs: &'a [OutSec],
    pub sec_order: &'a [usize],
    pub placements: &'a [Vec<Option<Placement>>],
    pub objects: &'a [MachoObject],
    pub common_syms: &'a [(Vec<u8>, u64, u8)],
    pub import_syms: &'a [Vec<u8>],
    pub import_ordinal: &'a FxHashMap<Vec<u8>, i64>,
    pub globals: &'a FxHashMap<&'names [u8], Def>,
    pub dylib: bool,
    pub base: u64,
    pub discard_locals: bool,
    // Emit a debug map (N_SO/N_OSO/N_FUN stabs) for objects carrying DWARF.
    pub debug_map: bool,
    // -exported_symbols_list: the only names that stay EXTERNAL. Anything
    // else defined here becomes a local symbol.
    pub exported: Option<&'a [String]>,
    // -unexported_symbols_list: names forced local whatever `exported` says.
    pub unexported: Option<&'a [String]>,
    // -alias: (existing symbol, new name). Each becomes a second external
    // entry at the same address, so both names resolve to one definition.
    pub aliases: &'a [(String, String)],
}

pub struct BuiltSymtab {
    pub nlists: Vec<Nlist64>,
    pub strtab: Vec<u8>,
    pub import_index: FxHashMap<Vec<u8>, u32>,
    pub nlocal: u32,
    pub ndef: u32,
}

pub fn build_symtab(input: &SymtabInputs<'_, '_>) -> BuiltSymtab {
    let &SymtabInputs {
        out_secs,
        sec_order,
        placements,
        objects,
        common_syms,
        import_syms,
        import_ordinal,
        globals,
        dylib,
        base,
        discard_locals,
        debug_map,
        exported,
        unexported,
        aliases,
    } = input;
    let mut nlists = Vec::new();
    let mut strtab = vec![0u8]; // index 0 is the empty string
    // One copy of each name. The debug map names every function a second
    // time (as N_FUN) and the empty string many times over, so without this
    // a Rust link carried 181 KB of strings where ld64 needed 93 KB — with
    // FEWER symbols. Several nlist entries sharing one offset is ordinary.
    let mut interned = InternedNames::default();
    // Where each defined external landed, for -alias to point at.
    let mut defined_at: FxHashMap<&[u8], (u8, u64)> = FxHashMap::default();
    // Restricting the EXPORT TRIE was not enough: the trie is what dyld binds
    // against, but `nm -g`, `dlsym` on a flat-namespace image, and anything
    // reading the symbol table still saw every global. On one link that left
    // bald showing 4 external symbols where ld64 showed 2. ld64 demotes the
    // unlisted ones to local, which is what the two loops below do.
    // A trailing `*` is a prefix wildcard, as ld64 reads it.
    let matches = |list: &[String], name: &str| -> bool {
        list.iter().any(|pat| match pat.strip_suffix('*') {
            Some(prefix) => name.starts_with(prefix),
            None => name == pat,
        })
    };
    let is_exported = |name: &[u8]| -> bool {
        let name = std::str::from_utf8(name).unwrap_or_default();
        // A name on the unexported list is local no matter what else says.
        if unexported.is_some_and(|l| matches(l, name)) {
            return false;
        }
        exported.is_none_or(|l| matches(l, name))
    };
    let n_sect_of = |out_sec: usize| -> u8 { out_sec_number(sec_order, out_sec) as u8 };
    let push = |nlists: &mut Vec<Nlist64>,
                    strtab: &mut Vec<u8>,
                    interned: &mut InternedNames,
                    name: &[u8],
                    n_type: u8,
                    n_sect: u8,
                    n_value: u64| {
        let strx = intern(strtab, interned, name);
        nlists.push(Nlist64 {
            n_strx: strx,
            n_type,
            n_sect,
            n_desc: 0,
            n_value,
        });
    };

    let text_n_sect = out_secs
        .iter()
        .position(|s| s.segname == "__TEXT" && s.sectname == "__text")
        .map(&n_sect_of)
        .unwrap_or(1);
    let hdr_name: &[u8] = if dylib {
        b"__mh_dylib_header"
    } else {
        b"__mh_execute_header"
    };
    let hdr_is_local = !is_exported(hdr_name);

    // THE DEBUG MAP comes first of all, because LC_DYSYMTAB describes the
    // table as locals-then-externals with a fixed boundary and stabs count as
    // locals.
    //
    // ld64 does not copy DWARF into the linked image. It emits stabs naming
    // each object file (N_OSO) and the source it came from (N_SO), with one
    // N_FUN pair per function giving the address it ended up at, and the
    // debugger reads the DWARF out of the objects on demand. That is what
    // `dsymutil` consumes to build a .dSYM.
    //
    // bald copied the DWARF sections into the output instead. Debugging
    // worked, but the image was nearly twice the size it should be (33 KB
    // against ld64's 17 KB for a two-line program), the sections landed in
    // __DATA while still naming __DWARF, and dsymutil had nothing to read.
    if debug_map && !discard_locals {
        let oso_cwd = std::env::current_dir().ok();
        // Where an address in an input object's own space ends up here.
        let translate = |oi: usize, value: u64| -> Option<(u8, u64)> {
            let obj: &MachoObject = &objects[oi];
            for (si, sec) in obj.sections.iter().enumerate() {
                let end = sec.addr + sec.size;
                if value < sec.addr || (value >= end && sec.size != 0) {
                    continue;
                }
                let pl = placements[oi].get(si).copied().flatten()?;
                return Some((
                    n_sect_of(pl.out_sec),
                    out_secs[pl.out_sec].addr + pl.offset + (value - sec.addr),
                ));
            }
            None
        };
        for (oi, obj) in objects.iter().enumerate() {
            // An input that ALREADY carries a debug map is a partial link's
            // output. It has no __DWARF of its own — the map names the
            // original objects, which still hold it — so the stabs are
            // forwarded with their addresses translated rather than
            // regenerated. Regenerating would name this object, and reading
            // DWARF out of it would find none.
            //
            // Without this, `bald -r` followed by a bald final link produced a
            // program with zero entries under `dsymutil -dump-debug-map`,
            // where the same object linked by ld64 gave two.
            if obj.symbols.iter().any(|s| s.is_stab()) {
                for sym in obj.symbols.iter().filter(|s| s.is_stab()) {
                    let name = obj.sym_name(sym);
                    let mut n = *sym;
                    n.n_strx = intern(&mut strtab, &mut interned, name);
                    match sym.n_type {
                        // Names and the N_FUN size entry carry no address.
                        N_SO | N_OSO => {}
                        N_FUN if name.is_empty() => {}
                        _ => match translate(oi, sym.n_value) {
                            Some((sect, addr)) => {
                                n.n_sect = sect;
                                n.n_value = addr;
                            }
                            // Describes something this link did not keep.
                            None => continue,
                        },
                    }
                    nlists.push(n);
                }
                continue;
            }
            let has_dwarf = obj.sections.iter().any(|s| s.segname == "__DWARF");
            if !has_dwarf {
                continue;
            }
            // Where the compile unit says it came from; the object's own path
            // is a serviceable stand-in when the DWARF cannot be read.
            let src = bald_macho_input::dwarf_source_path(obj).unwrap_or_else(|| obj.name.clone());
            push(
                &mut nlists,
                &mut strtab,
                &mut interned,
                src.as_bytes(),
                N_SO,
                0,
                0,
            );
            // N_OSO names the object to read DWARF from. Its value is a
            // timestamp ld64 uses to detect a stale object; 0 disables that
            // check, which is what keeps the output reproducible.
            let oso = oso_cwd.as_deref().map_or_else(
                || bald_macho_input::oso_path(&obj.name),
                |cwd| bald_macho_input::oso_path_from_cwd(&obj.name, cwd),
            );
            let strx = intern(&mut strtab, &mut interned, oso.as_bytes());
            nlists.push(Nlist64 {
                n_strx: strx,
                n_type: N_OSO,
                n_sect: 0,
                n_desc: 1,
                n_value: 0,
            });

            // One entry per defined symbol, mapping it to where it landed.
            // A function needs its SIZE too, which is the second N_FUN with
            // an empty name — taken from the gap to the next symbol in the
            // same input section, since that is what the atom occupies.
            let mut by_sect: FxHashMap<usize, Vec<(u64, usize)>> = FxHashMap::default();
            for (syi, sym) in obj.symbols.iter().enumerate() {
                if sym.is_stab() || !sym.is_defined_sect() {
                    continue;
                }
                let name = obj.sym_name(sym);
                if name.is_empty() || name.starts_with(b"L") || name.starts_with(b"l") {
                    continue;
                }
                by_sect
                    .entry(obj.sym_sect[syi] as usize)
                    .or_default()
                    .push((sym.n_value, syi));
            }
            let mut sects: Vec<usize> = by_sect.keys().copied().collect();
            sects.sort_unstable();
            for si in sects {
                let Some(in_sec) = obj.sections.get(si) else {
                    continue;
                };
                let Some(pl) = placements[oi].get(si).copied().flatten() else {
                    continue;
                };
                let mut syms = by_sect.remove(&si).unwrap_or_default();
                syms.sort_unstable();
                let is_code = in_sec.flags & S_ATTR_PURE_INSTRUCTIONS != 0;
                for (k, &(value, syi)) in syms.iter().enumerate() {
                    let sym = &obj.symbols[syi];
                    let name = obj.sym_name(sym);
                    let addr = out_secs[pl.out_sec].addr + pl.offset + (value - in_sec.addr);
                    let n_sect = n_sect_of(pl.out_sec);
                    if is_code {
                        let end = syms
                            .get(k + 1)
                            .map(|&(v, _)| v)
                            .unwrap_or(in_sec.addr + in_sec.size);
                        push(
                            &mut nlists,
                            &mut strtab,
                            &mut interned,
                            name,
                            N_FUN,
                            n_sect,
                            addr,
                        );
                        push(
                            &mut nlists,
                            &mut strtab,
                            &mut interned,
                            b"",
                            N_FUN,
                            0,
                            end.saturating_sub(value),
                        );
                    } else if sym.is_ext() {
                        push(
                            &mut nlists,
                            &mut strtab,
                            &mut interned,
                            name,
                            N_GSYM,
                            n_sect,
                            addr,
                        );
                    }
                }
            }
            // Closes the compile unit.
            push(&mut nlists, &mut strtab, &mut interned, b"", N_SO, 1, 0);
        }
    }

    // LOCAL symbols next — the order LC_DYSYMTAB describes, and the reason
    // this block cannot simply be appended.
    //
    // bald used to emit only defined EXTERNALS, so a static function was
    // absent from the output entirely: `nm` showed nothing at its address and
    // a backtrace through it symbolicated to whatever global happened to
    // precede it. ld64 keeps them (they are what `t` and `s` mean in nm
    // output) unless -x asks otherwise.
    //
    // `L`- and `l`-prefixed names are assembler temporaries, not program
    // symbols: jump-table labels, literal pools, and the `ltmp0`/`ltmp1`
    // section-start markers clang's integrated assembler leaves in every
    // object. Both prefixes are the Mach-O convention for a temporary label
    // and ld64 drops both — a real symbol from C, C++ or Swift arrives here
    // with a leading underscore.
    for (oi, obj) in objects.iter().enumerate() {
        if discard_locals {
            break;
        }
        for (syi, sym) in obj.symbols.iter().enumerate() {
            if sym.is_stab() || !sym.is_defined_sect() {
                continue;
            }
            let name = obj.sym_name(sym);
            // An external belongs here only if the export list demoted it.
            if sym.is_ext() && is_exported(name) {
                continue;
            }
            if name.is_empty() || name.starts_with(b"L") || name.starts_with(b"l") {
                continue;
            }
            let sect = obj.sym_sect[syi] as usize;
            let Some(pl) = placements[oi].get(sect).copied().flatten() else {
                continue;
            };
            let in_sec = &objects[oi].sections[sect];
            let addr = out_secs[pl.out_sec].addr + pl.offset + (sym.n_value - in_sec.addr);
            push(
                &mut nlists,
                &mut strtab,
                &mut interned,
                name,
                N_SECT,
                n_sect_of(pl.out_sec),
                addr,
            );
        }
    }
    // The mach header symbol is synthesized rather than read from an input, so
    // the demotion above cannot reach it: with an export list that does not
    // name it, ld64 emits it as a LOCAL and bald was leaving it external. It
    // has to be pushed here, in the locals region, because LC_DYSYMTAB
    // describes the table as locals-then-externals and `nlocal` is fixed on
    // the next line.
    if hdr_is_local {
        let hdr_strx = intern(&mut strtab, &mut interned, hdr_name);
        nlists.push(Nlist64 {
            n_strx: hdr_strx,
            n_type: N_SECT,
            n_sect: text_n_sect,
            n_desc: REFERENCED_DYNAMICALLY,
            n_value: base,
        });
    }
    let nlocal = nlists.len() as u32;
    for (oi, obj) in objects.iter().enumerate() {
        for (syi, sym) in obj.symbols.iter().enumerate() {
            if sym.is_stab() || !sym.is_ext() || !sym.is_defined_sect() {
                continue;
            }
            let sect = obj.sym_sect[syi] as usize;
            // A weak (vague-linkage) definition that lost coalescing must not
            // appear: every TU needing the entity emitted a copy, references
            // all resolve to the winner, and emitting the losers too gives the
            // symbol table several entries for one name at different
            // addresses. ld64 emits exactly one. (The losers' BYTES are still
            // laid out — dropping those needs subsection-level dead stripping,
            // which is a separate matter.)
            if sym.is_weak_def() {
                let won = matches!(
                    globals.get(obj.sym_name(sym)),
                    Some(&Def::Section { obj: o, sect: s, value: v })
                        if o == oi && s == sect && v == sym.n_value
                );
                if !won {
                    continue;
                }
            }
            let Some(pl) = placements[oi].get(sect).copied().flatten() else {
                continue;
            };
            let in_sec = &objects[oi].sections[sect];
            let addr = out_secs[pl.out_sec].addr + pl.offset + (sym.n_value - in_sec.addr);
            let name = obj.sym_name(sym);
            defined_at.insert(name, (n_sect_of(pl.out_sec), addr));
            if !is_exported(name) {
                continue; // demoted to a local above
            }
            let strx = intern(&mut strtab, &mut interned, name);
            nlists.push(Nlist64 {
                n_strx: strx,
                n_type: N_SECT | N_EXT,
                n_sect: n_sect_of(pl.out_sec),
                n_desc: 0,
                n_value: addr,
            });
        }
    }
    // Common (tentative) symbols, defined at their __common address.
    for (name, addr, nsect) in common_syms {
        defined_at.insert(name, (*nsect, *addr));
        let strx = intern(&mut strtab, &mut interned, name);
        nlists.push(Nlist64 {
            n_strx: strx,
            n_type: N_SECT | N_EXT,
            n_sect: *nsect,
            n_desc: 0,
            n_value: *addr,
        });
    }
    // The image header symbol ld64 always synthesises. dladdr(), the
    // _dyld_* image APIs and every crash-report symbolicator expect a name at
    // the mach_header, and its absence is why bald's images reported one
    // fewer symbol than ld64's on an otherwise identical link.
    //
    // Section 1 by construction: it is the first section emitted, which is
    // the first of __TEXT, and the header sits at the image base below it.
    // n_sect names __TEXT,__text explicitly rather than "section 1": the
    // synthetic sections (__stubs, __got) are emitted FIRST within __TEXT, so
    // section 1 is usually __stubs and the header symbol would be filed under
    // it. ld64 reports "(__TEXT,__text)".
    if !hdr_is_local {
        let hdr_strx = intern(&mut strtab, &mut interned, hdr_name);
        nlists.push(Nlist64 {
            n_strx: hdr_strx,
            n_type: N_SECT | N_EXT,
            n_sect: text_n_sect,
            // Looked up by name at runtime (dladdr, the _dyld_* image APIs),
            // which is what tells `strip` to keep it.
            n_desc: REFERENCED_DYNAMICALLY,
            n_value: base,
        });
    }
    // -alias entries, which must land in the DEFINED EXTERNAL region: they
    // are ordinary external definitions, just sharing an address with one
    // already emitted. Resolve them to a fixpoint because chains can be
    // written in either command-line order.
    let mut pending: Vec<(&str, &str)> = aliases
        .iter()
        .map(|(real, as_name)| (real.as_str(), as_name.as_str()))
        .collect();
    while !pending.is_empty() {
        let mut next = Vec::new();
        let mut progressed = false;
        for (real, as_name) in pending {
            if let Some(&(n_sect, addr)) = defined_at.get(real.as_bytes()) {
                push(
                    &mut nlists,
                    &mut strtab,
                    &mut interned,
                    as_name.as_bytes(),
                    N_SECT | N_EXT,
                    n_sect,
                    addr,
                );
                defined_at.insert(as_name.as_bytes(), (n_sect, addr));
                progressed = true;
            } else {
                next.push((real, as_name));
            }
        }
        if !progressed {
            break;
        }
        pending = next;
    }
    let ndef = nlists.len() as u32 - nlocal;

    // Undefined imports: N_UNDF | N_EXT, two-level namespace ordinal in the
    // high byte of n_desc so dyld knows which dylib to bind from.
    let mut import_index = FxHashMap::default();
    for name in import_syms {
        let strx = strtab.len() as u32;
        strtab.extend_from_slice(name);
        strtab.push(0);
        // Two-level library ordinal in n_desc's high byte; flat/undefined
        // imports use DYNAMIC_LOOKUP (0xfe) so dyld searches all images.
        let ord = match import_ordinal.get(name).copied().unwrap_or(0) {
            o if o >= 1 => o as u16,
            _ => 0xfe, // DYNAMIC_LOOKUP_ORDINAL
        };
        import_index.insert(name.clone(), nlists.len() as u32);
        nlists.push(Nlist64 {
            n_strx: strx,
            n_type: N_UNDF | N_EXT,
            n_sect: 0,
            n_desc: ord << 8, // SET_LIBRARY_ORDINAL
            n_value: 0,
        });
    }
    BuiltSymtab {
        nlists,
        strtab,
        import_index,
        nlocal,
        ndef,
    }
}

/// 1-based output section number, given the section indices in the order the
/// segments emit them (`text_out` then `data_out`).
///
/// This has to be driven by the emission order rather than recomputed from
/// `out_secs`, because the two differ: the synthetic sections (__stubs, __got,
/// __thread_ptrs) are appended to `out_secs` after the input-derived ones but
/// emitted first within their segment. Deriving the number from `out_secs`
/// order gave every symbol `n_sect = 1` — nominally __TEXT,__stubs — so `nm`
/// typed them `S` instead of `T` and lldb could not resolve a single name.
pub fn out_sec_number(order: &[usize], target: usize) -> usize {
    order.iter().position(|&i| i == target).map_or(0, |p| p + 1)
}

// --- Field read/write helpers ----------------------------------------------

/// Emit one LC_LOAD_DYLIB with the dependency's install name.
pub struct CommandInputs<'a> {
    pub dylib: bool,
    pub dynamic_exe: bool,
    pub install_name: &'a str,
    pub bundle: bool,
    /// `-flat_namespace`: clears MH_TWOLEVEL in the header flags.
    pub flat_namespace: bool,
    /// LC_ID_DYLIB versions; `None` keeps ld64's 1.0.0 default.
    pub compatibility_version: Option<u32>,
    pub current_version: Option<u32>,
    /// LC_BUILD_VERSION: (platform id, minimum OS, SDK version).
    pub platform_version: (u32, u32, u32),
    /// Parallel to `dylib_names`: emit LC_LOAD_WEAK_DYLIB instead.
    pub weak_dylibs: Vec<bool>,
    pub dylib_names: Vec<String>,
    /// Parallel to `dylib_names`: each dependency's (compatibility, current)
    /// version, taken from its own LC_ID_DYLIB or text stub.
    pub dylib_versions: Vec<(u32, u32)>,
    /// `-rpath` entries, emitted as LC_RPATH.
    pub rpaths: Vec<String>,
    pub sizeofcmds: u32,
    pub text_vmsize: u64,
    pub text_filesize: u64,
    /// The data segments, in address order: __DATA_CONST then __DATA today,
    /// but the writer only loops over whatever it is given.
    pub data_segs: Vec<SegOut>,
    pub linkedit_fileoff: u64,
    pub linkedit_vmaddr: u64,
    pub linkedit_vmsize: u64,
    pub linkedit_size: u64,
    pub rebase_off: u32,
    pub rebase_size: u32,
    pub bind_off: u32,
    pub bind_size: u32,
    pub export_off: u32,
    pub export_size: u32,
    /// Emit LC_DYLD_CHAINED_FIXUPS + LC_DYLD_EXPORTS_TRIE instead of
    /// LC_DYLD_INFO_ONLY.
    pub chained: bool,
    pub chained_off: u32,
    pub chained_size: u32,
    pub func_starts_off: u32,
    pub func_starts_size: u32,
    pub symoff: u32,
    pub nsyms: u32,
    /// Locals come first in the symbol table; LC_DYSYMTAB's ranges
    /// describe that split and dyld relies on it.
    pub nlocal: u32,
    pub ndef: u32,
    pub nundef: u32,
    pub indirect_off: u32,
    pub nindirect: u32,
    pub stroff: u32,
    pub strsize: u32,
    pub code_sig_off: u32,
    pub code_sig_size: u32,
    pub entry_addr: u64,
    pub base: u64,
    pub page: u64,
    pub cputype: i32,
    pub cpusubtype: i32,
    pub arch: Arch,
}

pub fn write_header_and_commands(
    out: &mut [u8],
    c: &CommandInputs,
    out_secs: &[OutSec],
    text_out: &[usize],
    _data_out: &[usize],
) {
    // dyld installs the real thread-local accessor only for images that
    // ADVERTISE descriptors. Emitting a correct __thread_vars section is not
    // enough: without this flag dyld never walks it, every descriptor keeps
    // the __tlv_bootstrap placeholder, and the first access aborts in
    // _tlv_bootstrap_error. ld64 sets it whenever such a section exists.
    let has_tlv = out_secs
        .iter()
        .any(|s| s.flags & SECTION_TYPE == S_THREAD_LOCAL_VARIABLES);
    let tlv_flag = if has_tlv { MH_HAS_TLV_DESCRIPTORS } else { 0 };

    // The counts below assume ONE data segment, which was true when __DATA
    // was the only one. The adjustment is SIGNED: splitting out __DATA_CONST
    // adds a command, and an image with no data at all — which happens, and
    // which several tests link — now emits none where the count still
    // expected one.
    //
    // Getting this wrong does not truncate the file; the later commands are
    // still written. It makes everything after them invisible, including
    // LC_CODE_SIGNATURE, and arm64 kills an unsigned image with no
    // diagnostic. Counting one too MANY is just as bad in the other
    // direction: dyld reads whatever follows as a load command.
    let seg_delta = c.data_segs.len() as i64 - 1;
    let adjust = |n: u32| -> u32 { (n as i64 + seg_delta).max(0) as u32 };

    // Every command set also ends with LC_CODE_SIGNATURE (+1).
    // -flat_namespace: dyld resolves by name across every loaded image, which
    // is precisely what MH_TWOLEVEL says the image does NOT do.
    let two_level = if c.flat_namespace { 0 } else { MH_TWOLEVEL };
    let (filetype, flags, ncmds) = if c.dylib {
        // TEXT, DATA, LINKEDIT, DYLD_INFO, SYMTAB, DYSYMTAB, ID_DYLIB, BUILD,
        // CODE_SIGNATURE, and one LC_LOAD_DYLIB per dependency. A dylib with
        // no undefined symbols keeps MH_NOUNDEFS; imports clear it.
        let flags = if c.nundef == 0 {
            MH_NOUNDEFS | MH_DYLDLINK | two_level
        } else {
            MH_DYLDLINK | two_level
        } | tlv_flag;
        // +1 when chained: LC_DYLD_INFO_ONLY is one command, the chained
        // scheme is two (fixups + exports trie). Getting this wrong does not
        // truncate the file — the later commands are still written — it makes
        // everything after them INVISIBLE, including LC_CODE_SIGNATURE, and
        // arm64 kills an unsigned image with no diagnostic.
        (
            if c.bundle { MH_BUNDLE } else { MH_DYLIB },
            flags,
            // A bundle omits LC_ID_DYLIB.
            adjust(
                11 - c.bundle as u32
                    + c.chained as u32
                    + c.dylib_names.len() as u32
                    + c.rpaths.len() as u32,
            ),
        )
    } else if c.dynamic_exe {
        // PAGEZERO, TEXT, DATA, LINKEDIT, DYLD_INFO, SYMTAB, DYSYMTAB, BUILD,
        // LOAD_DYLINKER, MAIN, LOAD_DYLIB×n.
        (
            MH_EXECUTE,
            MH_DYLDLINK | two_level | MH_PIE | tlv_flag,
            adjust(12 + c.chained as u32 + c.dylib_names.len() as u32 + c.rpaths.len() as u32 + 1),
        )
    } else {
        // PAGEZERO, TEXT, DATA, LINKEDIT, SYMTAB, DYSYMTAB, BUILD, UNIXTHREAD.
        (MH_EXECUTE, MH_NOUNDEFS | tlv_flag, adjust(10u32 + 1))
    };
    let hdr = MachHeader64 {
        magic: MH_MAGIC_64,
        cputype: c.cputype,
        cpusubtype: c.cpusubtype,
        filetype,
        ncmds,
        sizeofcmds: c.sizeofcmds,
        flags,
        reserved: 0,
    };
    out[..32].copy_from_slice(bytemuck::bytes_of(&hdr));

    let mut off = 32usize;

    // __PAGEZERO (executables only).
    if !c.dylib {
        let pz = SegmentCommand64 {
            cmd: LC_SEGMENT_64,
            cmdsize: 72,
            segname: to_name16("__PAGEZERO"),
            vmaddr: 0,
            vmsize: PAGEZERO_SIZE,
            fileoff: 0,
            filesize: 0,
            maxprot: 0,
            initprot: 0,
            nsects: 0,
            flags: 0,
        };
        put(out, &mut off, bytemuck::bytes_of(&pz));
    }

    // __TEXT (with sections).
    write_segment_with_sects(
        out,
        &mut off,
        out_secs,
        &SegmentInputs {
            name: "__TEXT",
            vmaddr: c.base,
            vmsize: c.text_vmsize,
            fileoff: 0,
            filesize: c.text_filesize,
            maxprot: VM_PROT_READ | VM_PROT_EXECUTE,
            initprot: VM_PROT_READ | VM_PROT_EXECUTE,
            flags: 0,
            members: text_out,
        },
    );

    // The data segments, each with its own sections and protections.
    for seg in &c.data_segs {
        write_segment_with_sects(
            out,
            &mut off,
            out_secs,
            &SegmentInputs {
                name: &seg.name,
                vmaddr: seg.vmaddr,
                vmsize: seg.vmsize,
                fileoff: seg.fileoff,
                filesize: seg.filesize,
                maxprot: seg.maxprot,
                initprot: seg.initprot,
                flags: seg.flags,
                members: &seg.members,
            },
        );
    }

    // __LINKEDIT.
    let le = SegmentCommand64 {
        cmd: LC_SEGMENT_64,
        cmdsize: 72,
        segname: to_name16("__LINKEDIT"),
        vmaddr: c.linkedit_vmaddr,
        vmsize: c.linkedit_vmsize.max(c.page),
        fileoff: c.linkedit_fileoff,
        filesize: c.linkedit_size,
        maxprot: VM_PROT_READ,
        initprot: VM_PROT_READ,
        nsects: 0,
        flags: 0,
    };
    put(out, &mut off, bytemuck::bytes_of(&le));

    // dyld metadata: either the classic opcode streams in one LC_DYLD_INFO_ONLY,
    // or the two linkedit_data_commands the chained scheme uses. Both commands
    // are emitted in the chained case even when the exports trie is empty, so
    // the command count matches what sizeofcmds reserved.
    if (c.dylib || c.dynamic_exe) && c.chained {
        for (cmd, dataoff, size) in [
            (LC_DYLD_CHAINED_FIXUPS, c.chained_off, c.chained_size),
            (LC_DYLD_EXPORTS_TRIE, c.export_off, c.export_size),
        ] {
            let ld = LinkeditDataCommand {
                cmd,
                cmdsize: LINKEDIT_DATA_CMD_SIZE,
                dataoff: if size > 0 { dataoff } else { 0 },
                datasize: size,
            };
            put(out, &mut off, bytemuck::bytes_of(&ld));
        }
    }
    if (c.dylib || c.dynamic_exe) && !c.chained {
        let di = DyldInfoCommand {
            cmd: LC_DYLD_INFO_ONLY,
            cmdsize: DYLD_INFO_CMD_SIZE,
            rebase_off: if c.rebase_size > 0 { c.rebase_off } else { 0 },
            rebase_size: c.rebase_size,
            bind_off: if c.bind_size > 0 { c.bind_off } else { 0 },
            bind_size: c.bind_size,
            weak_bind_off: 0,
            weak_bind_size: 0,
            lazy_bind_off: 0,
            lazy_bind_size: 0,
            export_off: if c.export_size > 0 { c.export_off } else { 0 },
            export_size: c.export_size,
        };
        put(out, &mut off, bytemuck::bytes_of(&di));
    }

    // LC_SYMTAB.
    let st = SymtabCommand {
        cmd: LC_SYMTAB,
        cmdsize: SYMTAB_CMD_SIZE,
        symoff: c.symoff,
        nsyms: c.nsyms,
        stroff: c.stroff,
        strsize: c.strsize,
    };
    put(out, &mut off, bytemuck::bytes_of(&st));

    // LC_DYSYMTAB: defined externals then undefined imports; the indirect
    // symbol table backs __stubs/__got.
    let dst = DysymtabCommand {
        cmd: LC_DYSYMTAB,
        cmdsize: DYSYMTAB_CMD_SIZE,
        ilocalsym: 0,
        nlocalsym: c.nlocal,
        iextdefsym: c.nlocal,
        nextdefsym: c.ndef,
        iundefsym: c.nlocal + c.ndef,
        nundefsym: c.nundef,
        tocoff: 0,
        ntoc: 0,
        modtaboff: 0,
        nmodtab: 0,
        extrefsymoff: 0,
        nextrefsyms: 0,
        indirectsymoff: if c.nindirect > 0 { c.indirect_off } else { 0 },
        nindirectsyms: c.nindirect,
        extreloff: 0,
        nextrel: 0,
        locreloff: 0,
        nlocrel: 0,
    };
    put(out, &mut off, bytemuck::bytes_of(&dst));

    // LC_ID_DYLIB (dylibs): the install name other images record as NEEDED.
    // A bundle has none — nothing links against it, it is dlopen'd by path.
    if c.dylib && !c.bundle {
        let name = c.install_name.as_bytes();
        let cmdsize = align_u32(24 + name.len() as u32 + 1, 8);
        let idc = DylibCommand {
            cmd: LC_ID_DYLIB,
            cmdsize,
            name_off: 24,
            timestamp: 1,
            current_version: c.current_version.unwrap_or(0x1_0000),
            compatibility_version: c.compatibility_version.unwrap_or(0x1_0000),
        };
        put(out, &mut off, bytemuck::bytes_of(&idc));
        put(out, &mut off, name);
        // Pad the name to cmdsize with NULs.
        let pad = cmdsize as usize - 24 - name.len();
        for _ in 0..pad {
            out[off] = 0;
            off += 1;
        }
    }

    // LC_LOAD_DYLIB per dependency (dylibs; dynamic executables emit theirs
    // alongside the dyld/main commands below).
    if c.dylib {
        for (i, dep) in c.dylib_names.iter().enumerate() {
            put_load_dylib_kind(
                out,
                &mut off,
                dep,
                c.weak_dylibs.get(i).copied().unwrap_or(false),
                c.dylib_versions
                    .get(i)
                    .copied()
                    .unwrap_or((0x1_0000, 0x1_0000)),
            );
        }
        for rp in &c.rpaths {
            put_rpath(out, &mut off, rp);
        }
    }

    // LC_FUNCTION_STARTS: emitted always, as ld64 does, so a stripped image
    // can still be symbolicated. Empty is legal and means "no functions".
    {
        let fs = LinkeditDataCommand {
            cmd: LC_FUNCTION_STARTS,
            cmdsize: LINKEDIT_DATA_CMD_SIZE,
            dataoff: if c.func_starts_size > 0 {
                c.func_starts_off
            } else {
                0
            },
            datasize: c.func_starts_size,
        };
        put(out, &mut off, bytemuck::bytes_of(&fs));
    }

    // LC_UUID, written as zeros here and filled in once the image is complete
    // — the UUID is a digest OF the image, so it cannot be known yet. dyld
    // identifies images by it, and without one a crash report says
    // "<no uuid>" and cannot symbolicate.
    put(out, &mut off, &LC_UUID.to_le_bytes());
    put(out, &mut off, &UUID_CMD_SIZE.to_le_bytes());
    put(out, &mut off, &[0u8; 16]);

    // LC_BUILD_VERSION, supplied by the compiler driver's -platform_version.
    let (platform, minos, sdk) = c.platform_version;
    let bv = BuildVersionCommand {
        cmd: LC_BUILD_VERSION,
        cmdsize: BUILD_VERSION_CMD_SIZE,
        platform,
        minos,
        sdk,
        ntools: 0,
    };
    put(out, &mut off, bytemuck::bytes_of(&bv));

    // Dynamic executable: dyld path, load dylibs, and the LC_MAIN entry.
    if c.dynamic_exe {
        // LC_LOAD_DYLINKER: /usr/lib/dyld.
        const DYLD_PATH: &str = "/usr/lib/dyld";
        let name = DYLD_PATH.as_bytes();
        let cmdsize = align_u32(12 + name.len() as u32 + 1, 8);
        let dl = DylinkerCommand {
            cmd: LC_LOAD_DYLINKER,
            cmdsize,
            name_off: 12,
        };
        put(out, &mut off, bytemuck::bytes_of(&dl));
        put(out, &mut off, name);
        for _ in 0..(cmdsize as usize - 12 - name.len()) {
            out[off] = 0;
            off += 1;
        }

        // LC_MAIN: entry as a file offset from the __TEXT segment start.
        let main = EntryPointCommand {
            cmd: LC_MAIN,
            cmdsize: MAIN_CMD_SIZE,
            entryoff: c.entry_addr - c.base,
            stacksize: 0,
        };
        put(out, &mut off, bytemuck::bytes_of(&main));

        // LC_LOAD_DYLIB per dependency (ordinal = position in this list).
        for (i, dep) in c.dylib_names.iter().enumerate() {
            put_load_dylib_kind(
                out,
                &mut off,
                dep,
                c.weak_dylibs.get(i).copied().unwrap_or(false),
                c.dylib_versions
                    .get(i)
                    .copied()
                    .unwrap_or((0x1_0000, 0x1_0000)),
            );
        }
        // LC_RPATH after them: dyld reads the whole list regardless of order,
        // and keeping the dylibs contiguous keeps their ordinals obvious.
        for rp in &c.rpaths {
            put_rpath(out, &mut off, rp);
        }
    }

    // LC_UNIXTHREAD (static executables only): initial register state, pc.
    if !c.dylib && !c.dynamic_exe {
        let mut thread = Vec::new();
        thread.extend_from_slice(&LC_UNIXTHREAD.to_le_bytes());
        match c.arch {
            Arch::Arm64 => {
                let ts_size = 8 + 8 + ARM_THREAD_STATE64_COUNT * 4;
                thread.extend_from_slice(&ts_size.to_le_bytes());
                thread.extend_from_slice(&ARM_THREAD_STATE64.to_le_bytes());
                thread.extend_from_slice(&ARM_THREAD_STATE64_COUNT.to_le_bytes());
                // 34 u64: x0..x28, fp, lr, sp, pc, cpsr(+pad); pc is #32.
                let mut regs = [0u64; 33];
                regs[32] = c.entry_addr;
                for r in regs {
                    thread.extend_from_slice(&r.to_le_bytes());
                }
                thread.extend_from_slice(&0u32.to_le_bytes()); // cpsr
                thread.extend_from_slice(&0u32.to_le_bytes()); // pad
            }
            Arch::X86_64 => {
                let ts_size = 8 + 8 + X86_THREAD_STATE64_COUNT * 4;
                thread.extend_from_slice(&ts_size.to_le_bytes());
                thread.extend_from_slice(&X86_THREAD_STATE64.to_le_bytes());
                thread.extend_from_slice(&X86_THREAD_STATE64_COUNT.to_le_bytes());
                // 21 u64: rax..r15 (16), rip(16), rflags, cs, fs, gs; rip is #16.
                let mut regs = [0u64; 21];
                regs[16] = c.entry_addr;
                for r in regs {
                    thread.extend_from_slice(&r.to_le_bytes());
                }
            }
        }
        put(out, &mut off, &thread);
    }

    // LC_CODE_SIGNATURE (last): points at the ad-hoc signature in __LINKEDIT.
    let cs = LinkeditDataCommand {
        cmd: LC_CODE_SIGNATURE,
        cmdsize: LINKEDIT_DATA_CMD_SIZE,
        dataoff: c.code_sig_off,
        datasize: c.code_sig_size,
    };
    put(out, &mut off, bytemuck::bytes_of(&cs));
}

/// Values and member sections for one `LC_SEGMENT_64` command.
pub struct SegmentInputs<'a> {
    pub name: &'a str,
    pub vmaddr: u64,
    pub vmsize: u64,
    pub fileoff: u64,
    pub filesize: u64,
    pub maxprot: i32,
    pub initprot: i32,
    pub flags: u32,
    pub members: &'a [usize],
}

/// Write one segment command followed by its section records.
pub fn write_segment_with_sects(
    out: &mut [u8],
    off: &mut usize,
    out_secs: &[OutSec],
    segment: &SegmentInputs<'_>,
) {
    let &SegmentInputs {
        name,
        vmaddr,
        vmsize,
        fileoff,
        filesize,
        maxprot,
        initprot,
        flags,
        members,
    } = segment;
    let nsects = members.len() as u32;
    let seg = SegmentCommand64 {
        cmd: LC_SEGMENT_64,
        cmdsize: 72 + 80 * nsects,
        segname: to_name16(name),
        vmaddr,
        vmsize,
        fileoff,
        filesize,
        maxprot,
        initprot,
        nsects,
        flags,
    };
    out[*off..*off + 72].copy_from_slice(bytemuck::bytes_of(&seg));
    *off += 72;
    for &i in members {
        let os = &out_secs[i];
        let sc = Section64 {
            sectname: to_name16(&os.sectname),
            segname: to_name16(&os.segname),
            addr: os.addr,
            size: os.size,
            offset: if os.zerofill { 0 } else { os.offset },
            align: os.align_pow2,
            reloff: 0,
            nreloc: 0,
            flags: os.flags,
            reserved1: os.reserved1, // indirect-symtab start for stubs/GOT
            reserved2: os.reserved2, // stub entry size
            reserved3: 0,
        };
        out[*off..*off + 80].copy_from_slice(bytemuck::bytes_of(&sc));
        *off += 80;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symbol_name_interning_handles_hash_collisions() {
        let mut strtab = vec![0];
        let mut names = InternedNames::default();

        assert_eq!(intern_hashed(&mut strtab, &mut names, b"first", 7), 1);
        assert_eq!(intern_hashed(&mut strtab, &mut names, b"second", 7), 7);
        assert_eq!(intern_hashed(&mut strtab, &mut names, b"first", 7), 1);
        assert_eq!(intern_hashed(&mut strtab, &mut names, b"second", 7), 7);
        assert_eq!(strtab, b"\0first\0second\0");
    }
}
