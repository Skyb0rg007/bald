//! Mach-O output emission: __unwind_info conversion, the output
//! symbol table, and the header/load-command writer.

pub use bald_macho_commands::*;
pub use bald_macho_unwind_write::*;
use rustc_hash::{FxHashMap, FxHasher};
use std::hash::Hasher;

use bald_macho::*;
use bald_macho_core::*;
use bald_macho_input::MachoObject;

/// One offset per distinct name in the string table.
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
