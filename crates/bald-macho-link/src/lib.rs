//! The Mach-O link driver: lays out segments/sections, gathers
//! imports, rebases, and bind records, and writes executables and
//! dylibs.

//! `__unwind_info` table. Dylibs may themselves import from other dylibs
//! (two-level or flat load-time lookup). Thread-local variables are supported
//! via a `__thread_ptrs` table and `__tlv_bootstrap` binds. Still to come:
//! dyld chained fixups.

use anyhow::{Context, Result, bail};
use rustc_hash::{FxHashMap, FxHashSet};
use std::path::Path;

use bald_macho::*;
use bald_macho_dyld as macho_dyld;
use bald_macho_dyld::{Bind, Export, Rebase};
use bald_macho_input::{MachoDylib, MachoObject};

/// Target architecture of the link (all inputs must agree).
pub use bald_macho_core::*;
use bald_macho_reloc::*;
use bald_macho_write::*;

/// Inputs needed to render the final ld64-style link map.
struct MapInputs<'a> {
    output: &'a Path,
    arch: Arch,
    objects: &'a [MachoObject],
    dylibs: &'a [MachoDylib],
    out_secs: &'a [OutSec],
    sec_order: &'a [usize],
    placements: &'a [Vec<Option<Placement>>],
    common_syms: &'a [(Vec<u8>, u64, u8)],
}

/// Render a link map in ld64's format: which inputs took part, where each
/// output section landed, and the address and size of every symbol.
///
/// Sizes come from the gap to the next symbol in the same output section,
/// which is what an atom occupies — there is no size field in a Mach-O symbol
/// table to read one from.
fn render_map(inputs: MapInputs<'_>) -> String {
    let MapInputs {
        output,
        arch,
        objects,
        dylibs,
        out_secs,
        sec_order,
        placements,
        common_syms,
    } = inputs;
    use std::fmt::Write;
    let mut m = String::new();
    let _ = writeln!(m, "# Path: {}", output.display());
    let _ = writeln!(
        m,
        "# Arch: {}",
        match arch {
            Arch::Arm64 => "arm64",
            Arch::X86_64 => "x86_64",
        }
    );
    // File 0 is everything the linker made up: stubs, the GOT, unwind tables.
    let _ = writeln!(m, "# Object files:");
    let _ = writeln!(m, "[  0] linker synthesized");
    for (i, o) in objects.iter().enumerate() {
        let _ = writeln!(m, "[{:3}] {}", i + 1, o.name);
    }
    for (i, d) in dylibs.iter().enumerate() {
        let _ = writeln!(m, "[{:3}] {}", objects.len() + i + 1, d.install_name);
    }

    let _ = writeln!(m, "# Sections:");
    let _ = writeln!(m, "# Address\tSize    \tSegment\tSection");
    for &si in sec_order {
        let s = &out_secs[si];
        if s.size == 0 {
            continue;
        }
        let _ = writeln!(
            m,
            "{:#011x}\t{:#010x}\t{}\t{}",
            s.addr, s.size, s.segname, s.sectname
        );
    }

    // (address, output section, file index, name)
    let mut syms: Vec<(u64, usize, usize, &[u8])> = Vec::new();
    for (oi, obj) in objects.iter().enumerate() {
        for (syi, sym) in obj.symbols.iter().enumerate() {
            if sym.is_stab() || !sym.is_defined_sect() {
                continue;
            }
            let name = obj.sym_name(sym);
            // Assembler temporaries (`ltmp0`, `L_.str`) are not places anyone
            // reads a map to find, and because they sit at the same address
            // as the real symbol they would take its SIZE — leaving every
            // function in the map reading 0. ld64 leaves them out too.
            if name.is_empty() || name.starts_with(b"l") || name.starts_with(b"L") {
                continue;
            }
            let isect = obj.sym_sect[syi] as usize;
            let (Some(sec), Some(Some(pl))) =
                (obj.sections.get(isect), placements[oi].get(isect).copied())
            else {
                continue;
            };
            let addr = out_secs[pl.out_sec].addr + pl.offset + sym.n_value.wrapping_sub(sec.addr);
            syms.push((addr, pl.out_sec, oi + 1, name));
        }
    }
    for (name, addr, _) in common_syms {
        if let Some(si) = out_secs.iter().position(|s| s.sectname == "__common") {
            syms.push((*addr, si, 0, name));
        }
    }
    syms.sort_unstable();
    let _ = writeln!(m, "# Symbols:");
    let _ = writeln!(m, "# Address\tSize    \tFile  Name");
    for k in 0..syms.len() {
        let (addr, osec, file, name) = syms[k];
        // The next symbol IN THE SAME output section bounds this one; the
        // section's end bounds the last of them.
        let end = syms
            .get(k + 1)
            .filter(|n| n.1 == osec)
            .map(|n| n.0)
            .unwrap_or(out_secs[osec].addr + out_secs[osec].size);
        let _ = writeln!(
            m,
            "{addr:#011x}\t{:#010x}\t[{file:3}] {}",
            end.saturating_sub(addr),
            String::from_utf8_lossy(name)
        );
    }
    m
}

/// Link Mach-O inputs into `output`.
///
/// `phase` is called as each internal stage completes, so `--stats` can report
/// the backend's breakdown. It exists because this path had no instrumentation
/// at all: the `--stats` flag was accepted and silently did nothing here, since
/// the ELF timer is constructed after the Mach-O dispatch has already returned
/// — and this is the backend whose serial stretches most need naming.
pub fn link(
    output: &Path,
    opts: &MachoOpts,
    mut objects: Vec<MachoObject>,
    mut dylibs: Vec<MachoDylib>,
    weak_dylibs: &[bool],
    phase: &mut dyn FnMut(&str),
) -> Result<()> {
    let arch = objects
        .first()
        .and_then(|o| Arch::from_cputype(o.cputype))
        .ok_or_else(|| anyhow::anyhow!("no inputs, or unsupported Mach-O architecture"))?;
    for o in &objects {
        if Arch::from_cputype(o.cputype) != Some(arch) {
            bail!(
                "{}: mixed or unsupported architecture (cputype {:#x})",
                o.name,
                o.cputype
            );
        }
    }
    let page = arch.page();
    let stub_size = arch.stub_size();
    // A bundle shares the dylib layout in every respect that matters here —
    // base 0, exports, rebases, no LC_MAIN — and differs only in filetype and
    // in carrying no LC_ID_DYLIB, since nothing links against it by name.
    let bundle = opts.kind == OutputKind::Bundle;
    let dylib = opts.kind == OutputKind::Dylib || bundle;
    // An executable is "dynamic" (has a dyld dependency, LC_MAIN, binds) when
    // it links against shared libraries; otherwise it's a static UNIXTHREAD
    // image. A dylib always carries dyld metadata.
    let dynamic_exe = !dylib && !dylibs.is_empty();
    // PIE base 0 for a dylib; dynamic executables are PIE too (dyld slides
    // them); a static executable loads at its fixed base.
    let base = if dylib { 0 } else { TEXT_BASE };

    // A dylib or a dynamic executable carries dyld metadata (imports, binds).
    let has_dyld = dylib || dynamic_exe;

    // One LC_LOAD_DYLIB per LIBRARY, not per file that named it.
    //
    // Two different files can carry the same install name — an explicit
    // `-lSystem` resolving to the SDK's stub and an autolink request from an
    // object resolving to another copy, say. Emitting both gave the image two
    // LC_LOAD_DYLIBs for `/usr/lib/libSystem.B.dylib` and burned an ordinal on
    // the duplicate. The install name is the library's identity to dyld, so
    // that is what deduplicates; the first occurrence keeps its position,
    // because ordinals are positions and every bind already refers to them.
    let mut weak_dylib: Vec<bool> = Vec::with_capacity(dylibs.len());
    {
        let mut seen: FxHashSet<String> = FxHashSet::default();
        let mut i = 0usize;
        dylibs.retain(|d| {
            let keep = seen.insert(d.install_name.clone());
            if keep {
                weak_dylib.push(weak_dylibs.get(i).copied().unwrap_or(false));
            }
            i += 1;
            keep
        });
    }

    // Import map: exported symbol name -> 1-based dylib ordinal (its position
    // in the LC_LOAD_DYLIB list). First dylib to export a name wins.
    let mut import_ordinal: FxHashMap<Vec<u8>, i64> = FxHashMap::default();
    // MOVE the export names into the map rather than cloning each one: a
    // single libSystem.tbd carries ~10k symbols, and nothing reads
    // `exports` again (only install_name is used below).
    for (di, dl) in dylibs.iter_mut().enumerate() {
        for name in std::mem::take(&mut dl.exports) {
            import_ordinal.entry(name).or_insert((di + 1) as i64);
        }
    }
    // The dylib ordinal to bind an undefined external against: the dylib that
    // exports it, or a flat load-time lookup for anything left over.
    //
    // Flat lookup is available ONLY when asked for. In a two-level namespace —
    // what bald emits by default — every import records the dylib it came
    // from, so a name no dylib exports cannot be bound and the link must fail.
    // Handing dylibs flat lookup unconditionally, which is what this used to
    // do, meant no dylib or bundle ever reported an undefined symbol: a
    // missing library or a misspelled name linked cleanly and failed at
    // dlopen instead, where ld64 fails at build time.
    //
    // `-undefined dynamic_lookup` is how a caller opts in, and a Python C
    // extension is the reason it exists: it calls into the interpreter that
    // will dlopen it, so its symbols cannot resolve at link time.
    let flat_ok = opts.undefined_dynamic;
    let import_ord_of = |name: &[u8]| -> Option<i64> {
        import_ordinal.get(name).copied().or(if flat_ok {
            Some(BIND_SPECIAL_DYLIB_FLAT_LOOKUP as i64)
        } else {
            None
        })
    };

    // --- Merge input sections into output sections. -------------------------
    // --- Identical code folding. --------------------------------------------
    // Both steps run only under --icf. Splitting changes how sections are
    // laid out (every atom aligns and places on its own), so an ordinary link
    // stays byte-for-byte what it was.
    // Gated on `All`, not merely on "some --icf": splitting is how folding is
    // implemented, not something worth doing on its own, and `Safe` folds
    // nothing on Mach-O (no address-significance table to prove it by). A
    // mode that cannot fold must therefore leave the layout alone.
    // Both --icf and -dead_strip work on ATOMS, so either one triggers the
    // split; doing it once serves both.
    let want_atoms = opts.icf == bald_macho_icf::IcfMode::All || opts.dead_strip;
    if want_atoms {
        bald_macho_icf::split_atoms(&mut objects);
    }
    let mut folds = if opts.icf == bald_macho_icf::IcfMode::All {
        bald_macho_icf::compute(&objects, opts.icf)
    } else {
        bald_macho_icf::Folds::default()
    };
    // String literals merge whatever else was asked for: sharing them is what
    // the section type means. Only meaningful once the sections have been cut
    // into per-string atoms, which is the same condition as everything else
    // here.
    if want_atoms {
        for (k, v) in bald_macho_icf::fold_literals(&objects) {
            folds.entry(k).or_insert(v);
        }
    }
    let folds = folds;
    // A dylib must keep every exported definition: its whole purpose is to be
    // called by name from outside, and nothing in this image refers to those.
    let live = opts.dead_strip.then(|| {
        let mut cands: Vec<Vec<u8>> = [
            format!("_{}", opts.entry),
            "_main".to_string(),
            opts.entry.to_string(),
            "main".to_string(),
        ]
        .iter()
        .map(|s| s.as_bytes().to_vec())
        .collect();
        if let Some(init) = opts.init {
            cands.push(init.as_bytes().to_vec());
        }
        cands.extend(
            opts.aliases
                .iter()
                .map(|(real, _)| real.as_bytes().to_vec()),
        );
        bald_macho_icf::compute_live(&objects, &cands, dylib)
    });
    // With liveness known, the unwind tables can drop the entries describing
    // functions that did not survive. This has to happen before sections are
    // merged, since it changes their sizes.
    if let Some(live) = &live {
        bald_macho_icf::prune_eh_frame(&mut objects, live);
    }
    let objects = objects;
    phase("macho-icf");

    let mut out_secs: Vec<OutSec> = Vec::new();
    let mut sec_index: FxHashMap<(String, String), usize> = FxHashMap::default();
    // -order_file: which atoms are laid out first.
    //
    // Merging follows this order, so an atom named early lands early within
    // whichever output section it belongs to. Everything else keeps input
    // order behind it, which is what makes the no-order-file path produce
    // byte-identical output to before.
    //
    // The point is startup: naming the functions a launch actually runs puts
    // them on the same few pages instead of scattered across the image.
    let visit: Vec<(usize, usize)> = {
        let default = || -> Vec<(usize, usize)> {
            objects
                .iter()
                .enumerate()
                .flat_map(|(oi, o)| (0..o.sections.len()).map(move |si| (oi, si)))
                .collect()
        };
        match opts.order_file {
            None => default(),
            Some(list) => {
                let rank: FxHashMap<&[u8], usize> = list
                    .iter()
                    .enumerate()
                    .map(|(i, n)| (n.as_bytes(), i))
                    .collect();
                // An atom's rank is the best rank of any symbol it defines:
                // one atom can carry several names, and the earliest listed
                // is the one the caller meant to place.
                let mut ranked: Vec<(usize, usize, usize)> = Vec::new();
                let mut rest: Vec<(usize, usize)> = Vec::new();
                for (oi, obj) in objects.iter().enumerate() {
                    let mut best: FxHashMap<usize, usize> = FxHashMap::default();
                    for (syi, sym) in obj.symbols.iter().enumerate() {
                        if sym.is_stab() || !sym.is_defined_sect() {
                            continue;
                        }
                        if let Some(&r) = rank.get(obj.sym_name(sym)) {
                            let si = obj.sym_sect[syi] as usize;
                            let e = best.entry(si).or_insert(r);
                            *e = (*e).min(r);
                        }
                    }
                    for si in 0..obj.sections.len() {
                        match best.get(&si) {
                            Some(&r) => ranked.push((r, oi, si)),
                            None => rest.push((oi, si)),
                        }
                    }
                }
                ranked.sort_unstable();
                ranked
                    .into_iter()
                    .map(|(_, oi, si)| (oi, si))
                    .chain(rest)
                    .collect()
            }
        }
    };

    let mut placements: Vec<Vec<Option<Placement>>> = objects
        .iter()
        .map(|o| vec![None; o.sections.len()])
        .collect();
    {
        for &(oi, si) in &visit {
            let obj = &objects[oi];
            let sec = &obj.sections[si];
            // Skip the Mach-O unwind bookkeeping sections for v1.
            if sec.segname == "__LD" || sec.sectname == "__compact_unwind" {
                continue;
            }
            // `__LLVM,__bitcode` and friends are an INPUT to the toolchain,
            // not part of the linked image: nothing at runtime reads them and
            // ld64 does not copy them through. bald was, at 23 KB on a Rust
            // link, and they landed in __DATA while still naming __LLVM —
            // which otool reports as "does not match segment".
            // DWARF is not copied either, for the same reason: the debug map
            // in the symbol table points at the objects it lives in, which is
            // what ld64 emits and what dsymutil reads.
            if sec.segname == "__LLVM" || sec.segname == "__DWARF" {
                continue;
            }
            // A folded atom contributes no bytes and no size. It gets its
            // representative's placement in a second pass below, once every
            // representative has one — which is what makes every symbol in it
            // and every reference to it resolve into the copy that was kept.
            if folds.contains_key(&(oi, si)) {
                continue;
            }
            // -dead_strip: an atom nothing reaches contributes no bytes and no
            // address. Every reference to it is gone by construction, so it
            // simply never gets a placement — which is also what keeps its
            // symbols out of the output table and its unwind entry out of
            // __unwind_info.
            if live.as_ref().is_some_and(|l| !l[oi][si]) {
                continue;
            }
            let key = (sec.segname.clone(), sec.sectname.clone());
            let idx = *sec_index.entry(key).or_insert_with(|| {
                out_secs.push(OutSec {
                    segname: sec.segname.clone(),
                    sectname: sec.sectname.clone(),
                    flags: sec.flags,
                    align_pow2: sec.align_pow2,
                    size: 0,
                    addr: 0,
                    offset: 0,
                    zerofill: sec.is_zerofill(),
                    reserved1: 0,
                    reserved2: 0,
                    parts: Vec::new(),
                });
                out_secs.len() - 1
            });
            let os = &mut out_secs[idx];
            os.align_pow2 = os.align_pow2.max(sec.align_pow2);
            os.flags |= sec.flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS);
            let align = 1u64 << sec.align_pow2;
            os.size = align_up(os.size, align);
            let off = os.size;
            os.parts.push((oi, si, off));
            os.size += sec.size;
            placements[oi][si] = Some(Placement {
                out_sec: idx,
                offset: off,
            });
        }
    }
    // Second pass: point each folded atom at the copy that survived.
    for (&(oi, si), &(ro, rs)) in &folds {
        placements[oi][si] = placements[ro][rs];
    }
    phase("macho-merge");
    // --- Resolve symbols. ---------------------------------------------------
    // Global defined symbols (N_SECT | N_EXT) keyed by name; commons collected
    // separately and placed into __DATA,__common as zerofill.
    let mut globals: FxHashMap<&[u8], Def> = FxHashMap::default();
    // Which of those definitions is currently WEAK. Resolution depends on the
    // weakness of the STORED definition as well as the incoming one, and
    // tracking only the incoming one made "weak first, strong second" report a
    // spurious duplicate — the order clang emits when a weak definition sits
    // in an earlier translation unit than the strong one.
    let mut weak_defs: FxHashSet<&[u8]> = FxHashSet::default();
    for (oi, obj) in objects.iter().enumerate() {
        for (syi, sym) in obj.symbols.iter().enumerate() {
            if sym.is_stab() || !sym.is_ext() || !sym.is_defined_sect() {
                continue;
            }
            let name = obj.sym_name(sym);
            let def = Def::Section {
                obj: oi,
                sect: obj.sym_sect[syi] as usize,
                value: sym.n_value,
            };
            // A strong definition beats a weak one whichever order they arrive
            // in; two strong definitions are a duplicate; a weak one never
            // displaces anything.
            match globals.get(&name) {
                Some(_) if sym.is_weak_def() => {}
                Some(_) if weak_defs.remove(&name) => {
                    globals.insert(name, def);
                }
                Some(_) => {
                    bail!("duplicate symbol: {}", String::from_utf8_lossy(name));
                }
                None => {
                    if sym.is_weak_def() {
                        weak_defs.insert(name);
                    }
                    globals.insert(name, def);
                }
            }
        }
    }

    // `___dso_handle`: the linker defines it, at the mach header.
    //
    // It identifies the image to `__cxa_atexit`, so clang emits a reference
    // from any translation unit with a static destructor — which is most C++
    // of any size. No object defines it, and until now nothing here did
    // either, so a real C++ link failed with "undefined symbol ___dso_handle"
    // (the LLVM static libraries reference it from 49 objects).
    //
    // Inserted only if nothing defined it, so a program providing its own
    // still wins. Not a common symbol: it allocates nothing, it names the
    // header address. ld64 and ld64.lld both resolve it and emit no symbol
    // table entry for it, which is what falling out of `globals` gives us.
    globals
        .entry(b"___dso_handle")
        .or_insert(Def::Common { addr: base });
    // The mach-header symbol has to be RESOLVABLE too, not merely present in
    // the output symbol table. It was written straight into the symbol table
    // and never entered here, so an object referring to it — which is how a
    // program finds its own header — failed to link with "undefined symbol
    // __mh_execute_header" even though the finished image contained one.
    globals
        .entry(if dylib {
            b"__mh_dylib_header".as_slice()
        } else {
            b"__mh_execute_header".as_slice()
        })
        .or_insert(Def::Common { addr: base });

    // Common (tentative) symbols: allocate one slot per name in __common,
    // largest size and alignment across objects win.
    let mut commons: FxHashMap<&[u8], (u64, u32)> = FxHashMap::default();
    for obj in &objects {
        for sym in &obj.symbols {
            if !sym.is_common() {
                continue;
            }
            let name = obj.sym_name(sym);
            // A real definition overrides a tentative one.
            if globals.contains_key(&name) {
                continue;
            }
            let e = commons.entry(name).or_insert((0, 0));
            e.0 = e.0.max(sym.n_value);
            e.1 = e.1.max(sym.comm_align());
        }
    }

    // `-alias real alternate` defines `alternate` for this link too: an
    // input relocation may name it, and aliases may chain in either command
    // line order. A common does not have its final address yet, so give its
    // aliases a placeholder and update them once __common is laid out.
    let mut alias_common_targets: FxHashMap<&[u8], &[u8]> = FxHashMap::default();
    let mut alias_names: FxHashSet<&[u8]> = FxHashSet::default();
    for (_, as_name) in opts.aliases {
        if !alias_names.insert(as_name.as_bytes())
            || globals.contains_key(as_name.as_bytes())
            || commons.contains_key(as_name.as_bytes())
        {
            bail!("duplicate symbol: {as_name}");
        }
    }
    let mut pending: Vec<(&str, &str)> = opts
        .aliases
        .iter()
        .map(|(real, as_name)| (real.as_str(), as_name.as_str()))
        .collect();
    while !pending.is_empty() {
        let mut next = Vec::new();
        let mut progressed = false;
        for (real, as_name) in pending {
            let common_target = alias_common_targets
                .get(real.as_bytes())
                .copied()
                .or_else(|| {
                    commons
                        .contains_key(real.as_bytes())
                        .then_some(real.as_bytes())
                });
            if let Some(target) = common_target {
                globals.insert(as_name.as_bytes(), Def::Common { addr: 0 });
                alias_common_targets.insert(as_name.as_bytes(), target);
                progressed = true;
            } else if let Some(&def) = globals.get(real.as_bytes()) {
                globals.insert(as_name.as_bytes(), def);
                progressed = true;
            } else {
                next.push((real, as_name));
            }
        }
        if !progressed {
            let (real, as_name) = next[0];
            bail!("-alias {real} {as_name}: no definition of {real} in this link");
        }
        pending = next;
    }

    // WEAK IMPORTS. A symbol declared `__attribute__((weak_import))` may be
    // absent at runtime: dyld binds it to zero and the program tests the
    // address before using it. Without the marking dyld treats the symbol as
    // required and REFUSES TO LOAD the image at all — measured as a process
    // that aborts where it should have returned normally.
    //
    // ld64's rule, followed here: the import is weak only if EVERY reference
    // to it is weak. One strong reference makes the symbol required, because
    // that caller will dereference it unconditionally.
    // Every symbol taken from a `-weak_framework` / `-weak_library` is a weak
    // import, whatever the referencing object said: the whole library may be
    // absent, so none of its symbols can be required.
    let weak_ordinals: FxHashSet<i64> = weak_dylib
        .iter()
        .enumerate()
        .filter(|(_, w)| **w)
        .map(|(i, _)| (i + 1) as i64)
        .collect();
    let weak_imports: FxHashSet<Vec<u8>> = {
        let mut strong: FxHashSet<&[u8]> = FxHashSet::default();
        let mut weak: FxHashSet<Vec<u8>> = FxHashSet::default();
        for obj in &objects {
            for sym in &obj.symbols {
                if sym.is_stab() || !sym.is_ext() || !sym.is_undef() {
                    continue;
                }
                let name = obj.sym_name(sym);
                if sym.n_desc & N_WEAK_REF != 0 {
                    weak.insert(name.to_vec());
                } else {
                    strong.insert(name);
                }
            }
        }
        weak.retain(|n| !strong.contains(n.as_slice()));
        // ...plus everything a weak library provides.
        if !weak_ordinals.is_empty() {
            for (name, ord) in &import_ordinal {
                if weak_ordinals.contains(ord) {
                    weak.insert(name.clone());
                }
            }
        }
        weak
    };

    phase("macho-resolve");
    // --- Discover imports and synthesize __stubs / __got. -------------------
    // For a dynamic executable, an undefined external that a dylib exports is
    // an import. How it is referenced decides its machinery: a call needs a
    // stub (which indirects through a GOT slot), a GOT_LOAD needs a GOT slot,
    // and a bare 64-bit pointer is bound in place. Each stub target also gets
    // a GOT slot (that is what the stub loads).
    let mut stub_names: Vec<Vec<u8>> = Vec::new();
    let mut stub_idx: FxHashMap<Vec<u8>, usize> = FxHashMap::default();
    let mut objc_stub_names: Vec<Vec<u8>> = Vec::new();
    let mut objc_stub_idx: FxHashMap<Vec<u8>, usize> = FxHashMap::default();
    let mut got_names: Vec<Vec<u8>> = Vec::new();
    let mut got_idx: FxHashMap<Vec<u8>, usize> = FxHashMap::default();
    // Every referenced import (any ref kind), for the apply pass to recognize.
    let mut import_all: rustc_hash::FxHashSet<Vec<u8>> = rustc_hash::FxHashSet::default();
    let add_got =
        |name: &[u8], got_names: &mut Vec<Vec<u8>>, got_idx: &mut FxHashMap<Vec<u8>, usize>| {
            if !got_idx.contains_key(name) {
                got_idx.insert(name.to_vec(), got_names.len());
                got_names.push(name.to_vec());
            }
        };
    if has_dyld {
        for obj in &objects {
            for sec in &obj.sections {
                for r in &sec.relocs {
                    if !r.is_extern() {
                        continue;
                    }
                    let sym = &obj.symbols[r.symbolnum() as usize];
                    if sym.is_defined_sect() {
                        continue;
                    }
                    let name = obj.sym_name(sym);
                    if commons.contains_key(name) {
                        continue; // a common is defined in __common, not imported
                    }
                    // Undefined HERE is not undefined in the link: another
                    // object — usually an archive member pulled in for exactly
                    // this reference — may define it. That check is implicit
                    // for an executable, where a name no dylib exports gets no
                    // ordinal and is dropped below. A dylib has no such filter:
                    // `import_ord_of` hands out flat lookup for any name at
                    // all, so every cross-object reference became an import
                    // ALONGSIDE its own definition. The symbol was emitted
                    // twice, N_SECT and N_UNDF, and dyld was asked to bind a
                    // name the image itself defines — which is why rustc could
                    // not load a bald-linked proc-macro dylib.
                    if globals.contains_key(name) {
                        continue;
                    }
                    if arch == Arch::Arm64
                        && r.r_type() == ARM64_RELOC_BRANCH26
                        && name.starts_with(b"_objc_msgSend$")
                        && import_ord_of(b"_objc_msgSend").is_some()
                    {
                        if !objc_stub_idx.contains_key(name) {
                            objc_stub_idx.insert(name.to_vec(), objc_stub_names.len());
                            objc_stub_names.push(name.to_vec());
                        }
                        import_all.insert(b"_objc_msgSend".to_vec());
                        add_got(b"_objc_msgSend", &mut got_names, &mut got_idx);
                        continue;
                    }
                    if import_ord_of(name).is_none() {
                        continue;
                    }
                    import_all.insert(name.to_vec());
                    match import_ref_kind(arch, r.r_type()) {
                        Some(ImportRef::Call) => {
                            if !stub_idx.contains_key(name) {
                                stub_idx.insert(name.to_vec(), stub_names.len());
                                stub_names.push(name.to_vec());
                            }
                            add_got(name, &mut got_names, &mut got_idx);
                        }
                        Some(ImportRef::Got) => {
                            add_got(name, &mut got_names, &mut got_idx);
                        }
                        None => {} // UNSIGNED etc: bound directly in place
                    }
                }
            }
        }
    }
    // A GOT slot can also be wanted for a symbol DEFINED in this image.
    //
    // `ARM64_RELOC_POINTER_TO_GOT` says "store the (pc-relative) address of
    // the GOT slot for this symbol", and nothing about it requires the symbol
    // to be imported. C++ exception handling relies on that: the LSDA type
    // table uses the DWARF `indirect|pcrel|sdata4` encoding, so its entries
    // must point at a slot *holding* the typeinfo's address — and the typeinfo
    // of a locally-defined class is itself local.
    //
    // Resolving such a relocation straight to the symbol (which is what
    // happened before this existed) makes the personality routine dereference
    // the typeinfo and use its vtable pointer AS the typeinfo, then call a
    // virtual function on it. `throw 7` was fine; `throw SomeClass{}`
    // segfaulted.
    //
    // These slots hold an in-image address, so they are rebased, not bound,
    // and they carry INDIRECT_SYMBOL_LOCAL in the indirect symbol table.
    let mut local_got_names: Vec<Vec<u8>> = Vec::new();
    // The defining object for a slot whose symbol is not global — the same
    // problem the TLVP table has, and the same remedy. An "external"
    // relocation only means r_symbolnum indexes the symbol table; the symbol
    // it names can still be local, and a local never reaches `globals`. The
    // fill below resolved slots through `globals` alone and silently left
    // those at zero, which is a null pointer in a table whose whole purpose
    // is to be dereferenced.
    let mut local_got_def: Vec<Option<Def>> = Vec::new();
    let mut local_got_idx: FxHashMap<Vec<u8>, usize> = FxHashMap::default();
    for (oi, obj) in objects.iter().enumerate() {
        for sec in &obj.sections {
            for r in &sec.relocs {
                // Every GOT-KIND relocation, and only those. Both spellings
                // need a slot against a local definition:
                //
                //   POINTER_TO_GOT / RELOC_GOT  — store the slot's address.
                //     A C++ LSDA type table indirects through it.
                //   GOT_LOAD_*                  — load FROM the slot.
                //     C++ reaches vtables this way so they stay interposable;
                //     `big.o` below does it for __ZTV7Derived and the
                //     destructor, both defined in that same object.
                //
                // Resolving either straight to the symbol is wrong in the same
                // way: the consumer indirects through what it is handed, so it
                // reads the symbol's first word instead of its address.
                //
                // NOT ImportRef::Call: a BRANCH26 to a local definition is an
                // ordinary direct call wanting no slot at all, and giving it
                // one changed the output of every link that needs none.
                if !r.is_extern()
                    || !matches!(import_ref_kind(arch, r.r_type()), Some(ImportRef::Got))
                {
                    continue;
                }
                let sym = &obj.symbols[r.symbolnum() as usize];
                let name = obj.sym_name(sym);
                // Anything that is (or will be) an import keeps the import GOT.
                if import_all.contains(name) {
                    continue;
                }
                // Defined here — in one of this object's sections, resolved to
                // another object's definition, or a COMMON that this link will
                // allocate in __common.
                //
                // A common belongs on this side of the line. It used to be
                // skipped here alongside the imports, but it is not an import:
                // bald allocates it itself, in __common, in this image. With no
                // local GOT slot made for it, a GOT_LOAD relocation against it
                // resolved to the variable's own address, so the program did
                // `ldr x8, [the variable]` — loading the (zero) CONTENTS of an
                // uninitialised global and using it as a pointer. openssl's
                // `_global_engine_lock` is exactly that, and it stored through
                // the null on the first call.
                //
                // `def` stays None for a common because its address is not
                // assigned yet; the slot is filled later from `globals`, which
                // has the allocated address by then.
                if !sym.is_defined_sect()
                    && !commons.contains_key(name)
                    && !globals.contains_key(name)
                {
                    continue;
                }
                let def = sym.is_defined_sect().then(|| Def::Section {
                    obj: oi,
                    sect: obj.sym_sect[r.symbolnum() as usize] as usize,
                    value: sym.n_value,
                });
                match local_got_idx.get(name) {
                    // Seen only as undefined so far; take the definition.
                    Some(&n) if local_got_def[n].is_none() => local_got_def[n] = def,
                    Some(_) => {}
                    None => {
                        local_got_idx.insert(name.to_vec(), local_got_names.len());
                        local_got_names.push(name.to_vec());
                        local_got_def.push(def);
                    }
                }
            }
        }
    }

    // Compact-unwind personalities (e.g. ___gxx_personality_v0) are referenced
    // through the GOT; discover them and assign a 1-based index. LSDAs are
    // local sections, resolved later.
    let mut pers_names: Vec<Vec<u8>> = Vec::new();
    let mut pers_idx: FxHashMap<Vec<u8>, usize> = FxHashMap::default();
    let mut cu_entry_count = 0usize;
    let mut cu_lsda_count = 0usize;
    for (oi, obj) in objects.iter().enumerate() {
        for sec in &obj.sections {
            if sec.sectname != "__compact_unwind" {
                continue;
            }
            // Only the records whose FUNCTION survives. The section is sized
            // from this count before layout and filled afterwards, and
            // `write_unwind_info` already drops an entry whose function has
            // no placement — so counting every record reserved space for
            // functions that were dead-stripped and left it as padding.
            // On a Rust link that was 18 KB reserved against ld64's 6 KB,
            // most of the difference being nothing at all.
            //
            // A record's function is the relocation at offset 0 of its
            // 32-byte entry. Anything that cannot be resolved counts as live:
            // the reservation must never be short.
            let record_live = |at: u64| -> bool {
                let Some(r) = sec.relocs.iter().find(|r| r.r_address as u64 == at) else {
                    return true;
                };
                let ts = if r.is_extern() {
                    let Some(sym) = obj.symbols.get(r.symbolnum() as usize) else {
                        return true;
                    };
                    if !sym.is_defined_sect() {
                        return true;
                    }
                    obj.sym_sect
                        .get(r.symbolnum() as usize)
                        .copied()
                        .unwrap_or(0) as usize
                } else {
                    match (r.symbolnum() as usize).checked_sub(1) {
                        Some(v) => v,
                        None => return true,
                    }
                };
                live.as_ref()
                    .is_none_or(|l| l[oi].get(ts).copied().unwrap_or(true))
            };
            let mut live_records: rustc_hash::FxHashSet<u64> = rustc_hash::FxHashSet::default();
            for k in 0..(sec.size / 32) {
                if record_live(k * 32) {
                    live_records.insert(k * 32);
                    cu_entry_count += 1;
                }
            }
            for r in &sec.relocs {
                let within = (r.r_address as u64) % 32;
                let record = (r.r_address as u64) - within;
                if !live_records.contains(&record) {
                    continue;
                }
                if within == 24 {
                    cu_lsda_count += 1; // lsda field
                } else if within == 16 && r.is_extern() {
                    // personality field: a personality function referenced
                    // through the GOT (imported, or flat for a dylib).
                    let sym = &obj.symbols[r.symbolnum() as usize];
                    let name = obj.sym_name(sym);
                    if !has_dyld || pers_idx.contains_key(name) {
                        continue;
                    }
                    if import_ord_of(name).is_some() {
                        pers_idx.insert(name.to_vec(), pers_names.len());
                        pers_names.push(name.to_vec());
                        add_got(name, &mut got_names, &mut got_idx);
                    } else if sym.is_defined_sect() || globals.contains_key(name) {
                        // Defined in this image rather than imported, which is
                        // where every Rust link lands: _rust_eh_personality
                        // comes out of libstd, not a dylib. Requiring an import
                        // ordinal here left the personality array empty, and an
                        // __unwind_info with no personalities gives the unwinder
                        // nothing to ask about a handler — catch_unwind then
                        // fails phase 1 outright ("failed to initiate panic,
                        // error 3"). The array holds image offsets of pointer
                        // slots, so a local definition still needs one.
                        pers_idx.insert(name.to_vec(), pers_names.len());
                        pers_names.push(name.to_vec());
                        if !local_got_idx.contains_key(name) {
                            local_got_idx.insert(name.to_vec(), local_got_names.len());
                            local_got_names.push(name.to_vec());
                            local_got_def.push(sym.is_defined_sect().then(|| Def::Section {
                                obj: oi,
                                sect: obj.sym_sect[r.symbolnum() as usize] as usize,
                                value: sym.n_value,
                            }));
                        }
                    }
                }
            }
        }
    }
    // Thread-local variable references (TLVP): each unique TLV descriptor a
    // TLVP_LOAD reloc points at gets a slot in __DATA,__thread_ptrs holding
    // the descriptor's address. dyld reads the slot, calls the descriptor's
    // thunk, and returns the variable's per-thread address.
    //
    // A descriptor's symbol need not be global. An "external" relocation on
    // Mach-O only means r_symbolnum indexes the symbol table, not that the
    // symbol is exported, and a translation unit's own thread-locals are
    // referenced this way while staying local — every thread-local in Rust's
    // std is. Those never reach `globals`, so remember the defining object
    // alongside the name: here is the last point at which a local symbol's
    // identity is unambiguous. A local is only ever referenced from the object
    // that defines it, so the referencing object is the defining one.
    let mut tlvp_names: Vec<Vec<u8>> = Vec::new();
    let mut tlvp_local: Vec<Option<Def>> = Vec::new();
    let mut tlvp_idx: FxHashMap<Vec<u8>, usize> = FxHashMap::default();
    if has_dyld {
        for (oi, obj) in objects.iter().enumerate() {
            for sec in &obj.sections {
                for r in &sec.relocs {
                    if r.is_extern() && is_tlvp_reloc(arch, r.r_type()) {
                        let sym = &obj.symbols[r.symbolnum() as usize];
                        let name = obj.sym_name(sym);
                        let def = sym.is_defined_sect().then(|| Def::Section {
                            obj: oi,
                            sect: obj.sym_sect[r.symbolnum() as usize] as usize,
                            value: sym.n_value,
                        });
                        match tlvp_idx.get(name) {
                            // Seen only as undefined so far; take the definition.
                            Some(&n) if tlvp_local[n].is_none() => tlvp_local[n] = def,
                            Some(_) => {}
                            None => {
                                tlvp_idx.insert(name.to_vec(), tlvp_names.len());
                                tlvp_names.push(name.to_vec());
                                tlvp_local.push(def);
                            }
                        }
                    }
                }
            }
        }
    }
    let tlvp_sec = (!tlvp_names.is_empty()).then(|| {
        out_secs.push(OutSec {
            segname: "__DATA".into(),
            sectname: "__thread_ptrs".into(),
            flags: S_THREAD_LOCAL_VARIABLE_POINTERS,
            align_pow2: 3,
            size: (tlvp_names.len() * 8) as u64,
            addr: 0,
            offset: 0,
            zerofill: false,
            reserved1: 0,
            reserved2: 0,
            parts: Vec::new(),
        });
        out_secs.len() - 1
    });

    // -sectcreate sections: contents come from a file rather than from any
    // input object, so they carry no relocations and no symbols. They are
    // ordinary output sections in every other respect.
    let sectcreate_secs: Vec<(usize, &[u8])> = opts
        .sectcreate
        .iter()
        .map(|(seg, sect, data)| {
            out_secs.push(OutSec {
                segname: seg.clone(),
                sectname: sect.clone(),
                flags: S_REGULAR,
                align_pow2: 0,
                size: data.len() as u64,
                addr: 0,
                offset: 0,
                zerofill: false,
                reserved1: 0,
                reserved2: 0,
                parts: Vec::new(),
            });
            (out_secs.len() - 1, data.as_slice())
        })
        .collect();

    // -init: run this symbol when the image loads. ld64 records it in
    // `__TEXT,__init_offsets` — 32-bit offsets from the mach header rather
    // than pointers, so the entry needs no rebase and the section can be
    // read-only. dyld runs these exactly as it runs the ones a compiler emits
    // for __attribute__((constructor)), which is how this was checked: the
    // named function has to actually run, not merely be recorded.
    //
    // Laid out here as an ordinary output section; its four bytes are filled
    // in below, once the symbol's address is known.
    let init_sec = opts.init.map(|_| {
        out_secs.push(OutSec {
            segname: "__TEXT".into(),
            sectname: "__init_offsets".into(),
            flags: S_INIT_FUNC_OFFSETS,
            align_pow2: 2,
            size: 4,
            addr: 0,
            offset: 0,
            zerofill: false,
            reserved1: 0,
            reserved2: 0,
            parts: Vec::new(),
        });
        out_secs.len() - 1
    });

    let unwind_size =
        bald_macho_unwind::section_size(cu_entry_count, cu_lsda_count, pers_names.len());
    let unwind_sec = (unwind_size > 0).then(|| {
        out_secs.push(OutSec {
            segname: "__TEXT".into(),
            sectname: "__unwind_info".into(),
            flags: S_REGULAR,
            align_pow2: 2,
            size: unwind_size as u64,
            addr: 0,
            offset: 0,
            zerofill: false,
            reserved1: 0,
            reserved2: 0,
            parts: Vec::new(),
        });
        out_secs.len() - 1
    });

    const OBJC_STUB_SIZE: usize = 32;
    let objc_methname_size: usize = objc_stub_names
        .iter()
        .map(|name| name.len() - b"_objc_msgSend$".len() + 1)
        .sum();
    let mut append_synthetic =
        |segname: &str, sectname: &str, flags: u32, align_pow2: u32, size: u64| {
            if objc_stub_names.is_empty() {
                return (None, 0u64);
            }
            if let Some(index) = out_secs
                .iter()
                .position(|sec| sec.segname == segname && sec.sectname == sectname)
            {
                let base = out_secs[index].size;
                out_secs[index].size += size;
                out_secs[index].flags |= flags;
                out_secs[index].align_pow2 = out_secs[index].align_pow2.max(align_pow2);
                return (Some(index), base);
            }
            out_secs.push(OutSec {
                segname: segname.into(),
                sectname: sectname.into(),
                flags,
                align_pow2,
                size,
                addr: 0,
                offset: 0,
                zerofill: false,
                reserved1: 0,
                reserved2: 0,
                parts: Vec::new(),
            });
            (Some(out_secs.len() - 1), 0)
        };
    let (objc_methname_sec, objc_methname_base) = append_synthetic(
        "__TEXT",
        "__objc_methname",
        S_CSTRING_LITERALS,
        0,
        objc_methname_size as u64,
    );
    let (objc_stubs_sec, objc_stubs_base) = append_synthetic(
        "__TEXT",
        "__objc_stubs",
        S_REGULAR | S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS,
        5,
        (objc_stub_names.len() * OBJC_STUB_SIZE) as u64,
    );
    let (objc_selrefs_sec, objc_selrefs_base) = append_synthetic(
        "__DATA",
        "__objc_selrefs",
        S_LITERAL_POINTERS | S_ATTR_NO_DEAD_STRIP,
        3,
        (objc_stub_names.len() * 8) as u64,
    );

    let stubs_sec = (!stub_names.is_empty()).then(|| {
        out_secs.push(OutSec {
            segname: "__TEXT".into(),
            sectname: "__stubs".into(),
            flags: S_SYMBOL_STUBS | S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS,
            align_pow2: 2,
            size: (stub_names.len() * stub_size) as u64,
            addr: 0,
            offset: 0,
            zerofill: false,
            reserved1: 0,
            reserved2: stub_size as u32,
            parts: Vec::new(),
        });
        out_secs.len() - 1
    });
    // Import slots first, then the local ones, so the indirect symbol table
    // (which is a flat parallel array over the section's slots) stays in step.
    let got_slots = got_names.len() + local_got_names.len();
    let got_sec = (got_slots != 0).then(|| {
        out_secs.push(OutSec {
            segname: "__DATA".into(),
            sectname: "__got".into(),
            flags: S_NON_LAZY_SYMBOL_POINTERS,
            align_pow2: 3,
            size: (got_slots * 8) as u64,
            addr: 0,
            offset: 0,
            zerofill: false,
            reserved1: 0,
            reserved2: 0,
            parts: Vec::new(),
        });
        out_secs.len() - 1
    });

    // __DATA,__common (zerofill) for the tentative definitions. Assign each an
    // aligned offset; addresses are resolved once the section has one.
    let mut common_layout: Vec<(&[u8], u64)> = Vec::new(); // (name, offset)
    let common_sec = (!commons.is_empty()).then(|| {
        let mut names: Vec<&[u8]> = commons.keys().copied().collect();
        names.sort();
        let mut size = 0u64;
        let mut max_align = 3u32;
        for name in names {
            let (sz, al) = commons[name];
            let align = 1u64 << al;
            max_align = max_align.max(al);
            size = align_up(size, align);
            common_layout.push((name, size));
            size += sz;
        }
        out_secs.push(OutSec {
            segname: "__DATA".into(),
            sectname: "__common".into(),
            flags: S_ZEROFILL,
            align_pow2: max_align,
            size,
            addr: 0,
            offset: 0,
            zerofill: true,
            reserved1: 0,
            reserved2: 0,
            parts: Vec::new(),
        });
        out_secs.len() - 1
    });

    // -sectalign raises a section's alignment. It is applied after every
    // section exists (including the synthetic ones) and before addresses are
    // assigned, which is the only window where it can still take effect.
    for (seg, sect, align) in opts.sectalign {
        for os in out_secs.iter_mut() {
            if &os.segname == seg && &os.sectname == sect {
                os.align_pow2 = os.align_pow2.max(*align);
            }
        }
    }

    // Order output sections: by segment, then code/data/zerofill within.
    //
    // The thread-local DATA sections are kept adjacent, initialised part
    // first. dyld does not build a thread's TLS block by concatenating those
    // sections — it takes the single span from the first to the last of them
    // and copies that, so anything laid out in between becomes part of the
    // block and every variable after the gap sits at the wrong offset. Here
    // __thread_ptrs and __thread_vars are ordinary data and would otherwise
    // sort in between (they are neighbours by name), which put 0xe0 of
    // padding plus two unrelated sections inside the region. ld64 emits
    // __thread_vars, then __thread_data, then __thread_bss for this reason.
    //
    // Grouping keeps the invariant the file-size computation relies on: every
    // zerofill section still follows every non-zerofill one, because the only
    // zerofill section in the thread-local group is its last member.
    let mut order: Vec<usize> = (0..out_secs.len()).collect();
    order.sort_by_key(|&i| {
        let s = &out_secs[i];
        let is_code = s.flags & S_ATTR_PURE_INSTRUCTIONS != 0;
        let ty = s.flags & SECTION_TYPE;
        let tls_data = matches!(ty, S_THREAD_LOCAL_REGULAR | S_THREAD_LOCAL_ZEROFILL);
        let group = if is_code {
            0u32 // code first within __TEXT
        } else if tls_data {
            2 // the thread-local region, kept whole
        } else if s.zerofill {
            3 // zerofill last within a segment
        } else {
            1
        };
        (
            seg_rank(&s.segname),
            group,
            u32::from(ty == S_THREAD_LOCAL_ZEROFILL), // initialised before zerofill
            s.sectname.clone(),
        )
    });

    // --- Assign addresses. --------------------------------------------------
    // __TEXT begins at the image base and holds the header + load commands at
    // its front; sections follow. We size the load commands first (their sizes
    // do not depend on addresses), so we know how far into __TEXT code starts.
    let text_out: Vec<usize> = order
        .iter()
        .copied()
        .filter(|&i| out_secs[i].segname == "__TEXT")
        .collect();
    // Everything that is not __TEXT, grouped into the segments it will be
    // emitted as, in address order. Today that is __DATA_CONST then __DATA;
    // the layout below works for any number of them.
    // __DATA_CONST holds what only DYLD writes: the fixups it applies at load
    // time and nothing after. dyld then makes the segment read-only (the
    // SG_READ_ONLY flag below), so a bug or an attacker cannot rewrite a GOT
    // entry or an initialiser pointer once the image is running. Everything
    // bald emitted went in one writable __DATA, which is strictly weaker than
    // what ld64 produces and than what the same objects get from any other
    // linker.
    //
    // Membership is by what the RUNTIME does with a section, which is a
    // property of its name — the compiler already assigns these names for
    // exactly this purpose, and modern clang emits `__DATA_CONST,__const`
    // itself.
    let const_data = |sec: &OutSec| -> bool {
        sec.segname == "__DATA_CONST" || matches!(sec.sectname.as_str(), "__got" | "__auth_got")
    };
    for sec in &mut out_secs {
        if sec.segname != "__TEXT" && const_data(sec) {
            sec.segname = "__DATA_CONST".to_string();
        }
    }

    let data_seg_names: Vec<String> = {
        let mut names: Vec<String> = Vec::new();
        for &i in &order {
            let n = &out_secs[i].segname;
            if n != "__TEXT" && !names.iter().any(|x| x == n) {
                names.push(n.clone());
            }
        }
        names.sort_by_key(|n| seg_rank(n));
        names
    };
    let data_groups: Vec<Vec<usize>> = data_seg_names
        .iter()
        .map(|n| {
            order
                .iter()
                .copied()
                .filter(|&i| &out_secs[i].segname == n)
                .collect()
        })
        .collect();
    let data_out: Vec<usize> = data_groups.iter().flatten().copied().collect();

    // Load-command sizing. The set is fixed per output kind (their sizes do
    // not depend on addresses), so we can size them before laying out.
    let n_text_sects = text_out.len() as u32;
    let sizeof_seg = |nsects: u32| 72 + 80 * nsects;
    let install_name = opts
        .install_name
        .map(|s| s.to_string())
        .unwrap_or_else(|| output.display().to_string());
    let id_dylib_size = align_u32(24 + install_name.len() as u32 + 1, 8);
    let unixthread_size = 8
        + 8
        + match arch {
            Arch::Arm64 => ARM_THREAD_STATE64_COUNT,
            Arch::X86_64 => X86_THREAD_STATE64_COUNT,
        } * 4; // cmd + state header + registers
    const DYLD_PATH: &str = "/usr/lib/dyld";
    let dylinker_size = align_u32(12 + DYLD_PATH.len() as u32 + 1, 8);
    let load_dylibs_size: u32 = dylibs
        .iter()
        .map(|d| align_u32(24 + d.install_name.len() as u32 + 1, 8))
        .sum();
    let data_cmds_size: u32 = data_groups.iter().map(|g| sizeof_seg(g.len() as u32)).sum();
    let mut sizeofcmds: u32 = sizeof_seg(n_text_sects)  // __TEXT
        + data_cmds_size                                // __DATA_CONST, __DATA
        + sizeof_seg(0)                                 // __LINKEDIT
        + SYMTAB_CMD_SIZE
        + DYSYMTAB_CMD_SIZE
        + BUILD_VERSION_CMD_SIZE
        + UUID_CMD_SIZE
        + LINKEDIT_DATA_CMD_SIZE // LC_FUNCTION_STARTS
        + LINKEDIT_DATA_CMD_SIZE; // LC_CODE_SIGNATURE (arm64 is always signed)
    // Chained fixups replace one 48-byte LC_DYLD_INFO_ONLY with TWO 16-byte
    // linkedit_data_commands (fixups + exports trie), so both the size and the
    // command COUNT change. This has to be settled before section layout,
    // which is why it is an option rather than something inferred later.
    // arm64e is a distinct cpusubtype of arm64, and its images must use the
    // authenticated chained-pointer format. Taken from the inputs, which is
    // where every other target property comes from.
    // The capability bits in the high byte carry the pointer-auth ABI
    // version, so the subtype has to be masked before comparing. Any object
    // settles it: a link mixing arm64 and arm64e is already rejected.
    let arm64e = matches!(arch, Arch::Arm64)
        && objects
            .iter()
            .any(|o| o.cpusubtype & 0x00FF_FFFF == CPU_SUBTYPE_ARM64E);
    let chained = has_dyld && opts.chained_fixups;
    let dyld_meta_size = if chained {
        2 * LINKEDIT_DATA_CMD_SIZE
    } else {
        DYLD_INFO_CMD_SIZE
    };
    let rpaths_sz = rpaths_size(opts.rpaths);
    if dylib {
        sizeofcmds +=
            dyld_meta_size + load_dylibs_size + rpaths_sz + if bundle { 0 } else { id_dylib_size };
    } else if dynamic_exe {
        // __PAGEZERO, dyld metadata, LC_LOAD_DYLINKER, LC_MAIN, LC_LOAD_DYLIB×n.
        sizeofcmds += sizeof_seg(0)
            + dyld_meta_size
            + dylinker_size
            + MAIN_CMD_SIZE
            + load_dylibs_size
            + rpaths_sz;
    } else {
        sizeofcmds += sizeof_seg(0) /* __PAGEZERO */ + unixthread_size;
    }
    // Room between the load commands and the first section. install_name_tool
    // rewrites an install name IN PLACE, so making one longer needs slack that
    // was reserved at link time; without it the rewrite fails outright, and
    // that rewrite is what Homebrew's relocation step and most macOS
    // packaging depend on.
    //
    // `-headerpad_max_install_names` asks for enough that EVERY name in the
    // image could become a maximum-length path: MAXPATHLEN per install-name
    // load command, which is one per dependent dylib plus the image's own
    // LC_ID_DYLIB. Measured against ld64.lld, which reserves 1024 for an
    // executable with one dylib, 3072 with three, and 2048 for a dylib with
    // one dependency.
    const MAXPATHLEN: u64 = 1024;
    let headerpad = {
        // ld64 reserves 32 bytes even when nothing asks for it, which is
        // enough for a modest install-name change. Reserving none meant
        // install_name_tool failed on any binary not built with an explicit
        // -headerpad, where ld64 leaves a little room.
        const DEFAULT_HEADERPAD: u64 = 32;
        let explicit = opts.headerpad.unwrap_or(DEFAULT_HEADERPAD);
        let max = if opts.headerpad_max {
            let names = dylibs.len() as u64 + u64::from(dylib && !bundle);
            names * MAXPATHLEN
        } else {
            0
        };
        explicit.max(max)
    };
    let header_and_cmds = 32 + sizeofcmds as u64 + headerpad;

    // __TEXT layout: sections begin after the header+commands.
    let mut addr = base + header_and_cmds;
    for &i in &text_out {
        let align = 1u64 << out_secs[i].align_pow2;
        addr = align_up(addr, align);
        out_secs[i].addr = addr;
        addr += out_secs[i].size;
    }
    let text_vmsize = align_up(addr - base, page);
    let text_filesize = text_vmsize; // header+cmds+code all file-backed

    // The data segments follow __TEXT, each starting on a page.
    let data_vmaddr = base + text_vmsize;
    let mut seg_spans: Vec<(u64, u64, u64)> = Vec::new(); // (vmaddr, vmsize, filesz)
    addr = data_vmaddr;
    for g in &data_groups {
        let seg_start = align_up(addr, page);
        addr = seg_start;
        let mut filesz = 0u64;
        for &i in g {
            let align = 1u64 << out_secs[i].align_pow2;
            addr = align_up(addr, align);
            out_secs[i].addr = addr;
            if !out_secs[i].zerofill {
                filesz = addr - seg_start + out_secs[i].size;
            }
            addr += out_secs[i].size;
        }
        seg_spans.push((seg_start, align_up(addr - seg_start, page), filesz));
    }
    let data_vmsize = seg_spans.iter().map(|s| s.1).sum::<u64>();

    // File offsets: __TEXT at 0, __DATA right after, __LINKEDIT after __DATA.
    for &i in &text_out {
        out_secs[i].offset = (out_secs[i].addr - base) as u32;
    }
    let data_fileoff = text_filesize;
    for &i in &data_out {
        if out_secs[i].zerofill {
            out_secs[i].offset = 0;
        } else {
            out_secs[i].offset = (data_fileoff + (out_secs[i].addr - data_vmaddr)) as u32;
        }
    }
    // The emitted segments, which layout above has now fixed.
    let mut data_segs: Vec<SegOut> = data_seg_names
        .iter()
        .zip(data_groups.iter())
        .zip(seg_spans.iter())
        .map(|((name, members), &(vmaddr, vmsize, filesz))| SegOut {
            name: name.clone(),
            vmaddr,
            vmsize,
            fileoff: data_fileoff + (vmaddr - data_vmaddr),
            // The CONTENT size, not the vm size. A segment must declare that
            // the file backs only its initialised part so dyld zero-fills the
            // rest; saying otherwise turned every __bss byte into a file byte
            // and made a Rust binary 13 MB against rustc's 0.5 MB.
            filesize: align_up(filesz, page),
            maxprot: VM_PROT_READ | VM_PROT_WRITE,
            initprot: VM_PROT_READ | VM_PROT_WRITE,
            // SG_READ_ONLY: dyld applies this segment's fixups and then drops
            // write permission. It stays RW in the load command because the
            // fixups have to land first.
            flags: if name == "__DATA_CONST" {
                SG_READ_ONLY
            } else {
                0
            },
            members: members.clone(),
        })
        .collect();
    // -segprot overrides whatever the defaults chose. Applied last, so it
    // wins over the SG_READ_ONLY treatment __DATA_CONST gets above — the
    // caller asking for particular protections means it.
    for (name, mx, ip) in opts.segprot {
        for sg in data_segs.iter_mut().filter(|s| &s.name == name) {
            sg.maxprot = *mx;
            sg.initprot = *ip;
        }
    }
    let data_segs = data_segs;

    // __LINKEDIT's file offset must clear __DATA's WHOLE vm span, not just the
    // part with file content.
    //
    // __bss and __common are zerofill: they take vm space and no file space,
    // so data_vmsize exceeds data_filesize. Starting __LINKEDIT at
    // data_fileoff + data_filesize put its bytes at the file offsets that the
    // zerofill vm range maps to, and the loader handed those bytes to the
    // program as the initial contents of __bss. A C++ program then found a
    // ManagedStatic's pointer already non-null, skipped constructing it, and
    // dereferenced whatever the LINKEDIT blob happened to contain — a crash
    // in a static initializer, before main, with no bad relocation anywhere.
    //
    // ld64 keeps the two in lockstep (its file-to-vm delta is constant across
    // every segment); this does the same, at the cost of a zerofill-sized run
    // of zero bytes in the file. Those bytes are what __bss is supposed to
    // read.
    let linkedit_fileoff = data_fileoff + data_vmsize;
    // filesize stays the CONTENT size, not the vm size.
    //
    // Only the file OFFSET of what follows has to clear the zerofill; __DATA
    // must still declare that the file backs just its initialised part, so
    // dyld zero-fills the rest instead of the file carrying it. Setting
    // filesize = vmsize made a Rust binary 13 MB against rustc's 0.5 MB —
    // 11.9 MB of it literal zeros for __bss — because every zerofill byte
    // became a file byte.
    // --- Stub / GOT addresses and the import→address maps. -----------------
    let stubs_addr = stubs_sec.map(|i| out_secs[i].addr).unwrap_or(0);
    let objc_stubs_addr = objc_stubs_sec
        .map(|i| out_secs[i].addr + objc_stubs_base)
        .unwrap_or(0);
    let got_addr = got_sec.map(|i| out_secs[i].addr).unwrap_or(0);
    let mut imports = Imports::default();
    for (n, name) in stub_names.iter().enumerate() {
        imports
            .stub
            .insert(name.clone(), stubs_addr + (n * stub_size) as u64);
    }
    for (n, name) in objc_stub_names.iter().enumerate() {
        imports
            .objc_stub
            .insert(name.clone(), objc_stubs_addr + (n * OBJC_STUB_SIZE) as u64);
    }
    for (n, name) in got_names.iter().enumerate() {
        imports.got.insert(name.clone(), got_addr + (n * 8) as u64);
    }
    // Local slots follow the import slots in the same section.
    let local_got_base = got_addr + (got_names.len() * 8) as u64;
    for (n, name) in local_got_names.iter().enumerate() {
        imports
            .local_got
            .insert(name.clone(), local_got_base + (n * 8) as u64);
    }
    let tlvp_addr = tlvp_sec.map(|i| out_secs[i].addr).unwrap_or(0);
    for (n, name) in tlvp_names.iter().enumerate() {
        imports.tlv.insert(name.clone(), tlvp_addr + (n * 8) as u64);
    }
    imports.names = import_all;

    // Common symbols are now defined at their __common address. Record their
    // (name, address, section number) for the symbol table / exports too.
    // Section numbers are positions in the order the segments emit their
    // sections, which is these two lists back to back.
    let sec_order: Vec<usize> = text_out.iter().chain(data_out.iter()).copied().collect();
    let mut common_syms: Vec<(Vec<u8>, u64, u8)> = Vec::new();
    if let Some(cs) = common_sec {
        let base_addr = out_secs[cs].addr;
        let nsect = out_sec_number(&sec_order, cs) as u8;
        for (name, off) in &common_layout {
            let addr = base_addr + off;
            globals.insert(*name, Def::Common { addr });
            common_syms.push((name.to_vec(), addr, nsect));
        }
    }
    for (alias, target) in alias_common_targets {
        let Some(Def::Common { addr }) = globals.get(&target).copied() else {
            unreachable!("resolved common alias has no allocated target")
        };
        globals.insert(alias, Def::Common { addr });
    }

    // --- Resolve the entry symbol (executables only). ----------------------
    let entry_addr = if dylib {
        0
    } else {
        // Try `_<entry>`, then the Mach-O convention `_main`, then bare names.
        let candidates = [
            format!("_{}", opts.entry),
            "_main".to_string(),
            opts.entry.to_string(),
            "main".to_string(),
        ];
        let entry_def = candidates
            .iter()
            .find_map(|c| globals.get(c.as_bytes()))
            .copied()
            .ok_or_else(|| anyhow::anyhow!("entry symbol `{}` (or _main) not found", opts.entry))?;
        final_addr(&out_secs, &placements, &objects, entry_def)
    };

    // --- Build the output image. -------------------------------------------
    // Backstop against a malformed object whose section sizes inflate the
    // computed image past anything real: a huge value would either abort on a
    // multi-terabyte allocation or stall for seconds zero-filling the buffer.
    // 512 MiB is far beyond any debug-build link this linker targets, and small
    // enough that the buffer allocation can never itself stall.
    if linkedit_fileoff > (512u64 << 20) {
        bail!("output image size {linkedit_fileoff} is implausibly large (malformed input?)");
    }
    let total_file = align_up(linkedit_fileoff, page);
    let mut out = vec![0u8; total_file as usize];

    // Copy section contents into place.
    for os in &out_secs {
        if os.zerofill {
            continue;
        }
        for &(oi, si, off) in &os.parts {
            let sec = &objects[oi].sections[si];
            let bytes = objects[oi].section_bytes(sec);
            let dst = os.offset as usize + off as usize;
            out[dst..dst + bytes.len()].copy_from_slice(bytes);
        }
    }

    for &(si, data) in &sectcreate_secs {
        let at = out_secs[si].offset as usize;
        out[at..at + data.len()].copy_from_slice(data);
    }

    if let (Some(si), Some(name)) = (init_sec, opts.init) {
        let addr = match globals.get(name.as_bytes()) {
            Some(&Def::Section { obj, sect, value }) => placements[obj][sect].map(|p| {
                out_secs[p.out_sec].addr + p.offset + (value - objects[obj].sections[sect].addr)
            }),
            Some(&Def::Common { addr }) => Some(addr),
            None => None,
        };
        // Refusing beats emitting an initialiser that jumps to zero, and ld64
        // reports the same thing ("Undefined symbols ... referenced from:
        // -init").
        let Some(addr) = addr else {
            bail!("-init symbol `{name}` is not defined in this link");
        };
        let at = out_secs[si].offset as usize;
        write32(&mut out[..], at, (addr - base) as u32);
    }

    let mut local_got_rebases: Vec<u64> = Vec::new();

    // Emit stub entries (arm64: adrp x16, got@page; ldr x16, [x16, off]; br x16).
    if let Some(si) = stubs_sec {
        let base_off = out_secs[si].offset as u64;
        for (n, name) in stub_names.iter().enumerate() {
            let stub_at = stubs_addr + (n * stub_size) as u64;
            let slot = imports.got[name];
            let field = (base_off + (n * stub_size) as u64) as usize;
            write_stub(&mut out, arch, field, stub_at, slot);
        }
    }

    if let (Some(mi), Some(si), Some(ri)) = (objc_methname_sec, objc_stubs_sec, objc_selrefs_sec) {
        let mut meth_offset = 0usize;
        for (n, name) in objc_stub_names.iter().enumerate() {
            let selector = &name[b"_objc_msgSend$".len()..];
            let meth_field =
                out_secs[mi].offset as usize + objc_methname_base as usize + meth_offset;
            out[meth_field..meth_field + selector.len()].copy_from_slice(selector);

            let meth_addr = out_secs[mi].addr + objc_methname_base + meth_offset as u64;
            let selref_addr = out_secs[ri].addr + objc_selrefs_base + (n * 8) as u64;
            let selref_field = out_secs[ri].offset as usize + objc_selrefs_base as usize + n * 8;
            out[selref_field..selref_field + 8].copy_from_slice(&meth_addr.to_le_bytes());
            local_got_rebases.push(selref_addr);

            let stub_addr = objc_stubs_addr + (n * OBJC_STUB_SIZE) as u64;
            let stub_field =
                out_secs[si].offset as usize + objc_stubs_base as usize + n * OBJC_STUB_SIZE;
            write_objc_stub(
                &mut out,
                stub_field,
                stub_addr,
                selref_addr,
                imports.got[b"_objc_msgSend".as_slice()],
            );
            meth_offset += selector.len() + 1;
        }
    }

    // Fill the local GOT slots with their symbols' linked addresses. Like the
    // __thread_ptrs slots below they hold in-image pointers, so each one needs
    // a rebase — dyld has nothing to bind here.
    if let Some(gi) = got_sec {
        let base_off = out_secs[gi].offset as u64 + (got_names.len() * 8) as u64;
        for (n, name) in local_got_names.iter().enumerate() {
            let Some(def) = globals.get(name.as_slice()).copied().or(local_got_def[n]) else {
                continue;
            };
            let addr = final_addr(&out_secs, &placements, &objects, def);
            let field = (base_off + (n * 8) as u64) as usize;
            out[field..field + 8].copy_from_slice(&addr.to_le_bytes());
            local_got_rebases.push(local_got_base + (n * 8) as u64);
        }
    }

    // Fill __thread_ptrs slots with their TLV descriptor addresses, and record
    // the slot locations to rebase (they hold in-image pointers).
    let mut tlvp_rebases: Vec<(u64, u64)> = Vec::new(); // (slot file offset, slot vmaddr)
    // (slot index, symbol) for thread-locals imported from another image.
    let mut tlvp_imports: Vec<(usize, Vec<u8>)> = Vec::new();
    if let Some(ti) = tlvp_sec {
        let base_off = out_secs[ti].offset as u64;
        let base_addr = out_secs[ti].addr;
        for (n, name) in tlvp_names.iter().enumerate() {
            let field = (base_off + (n * 8) as u64) as usize;
            // Exported definition first, then the object-local one recorded
            // when the slot was allocated. A slot left at zero is a null
            // descriptor: dyld loads it, calls through it, and the process
            // dies on the first access to that variable.
            if let Some(def) = globals.get(name.as_slice()).copied().or(tlvp_local[n]) {
                let addr = final_addr(&out_secs, &placements, &objects, def);
                out[field..field + 8].copy_from_slice(&addr.to_le_bytes());
                tlvp_rebases.push((field as u64, base_addr + (n * 8) as u64));
            } else if import_ord_of(name).is_some() {
                // A thread-local defined in ANOTHER image. There is no address
                // to write and nothing to rebase: dyld has to bind the slot to
                // the descriptor over there, and the export is flagged
                // per-thread so it knows what that means. Leaving it out is
                // what the comment above warns of — the slot stays null, dyld
                // calls through it, and the process dies on the first access.
                tlvp_imports.push((n, name.clone()));
            }
        }
    }

    phase("macho-layout");
    // Apply relocations, in PARALLEL.
    //
    // Each input section patches only its own slot in the output, so the
    // writes are disjoint and a raw-pointer view can hand every job the whole
    // slice — the same argument the ELF writer's ContentView rests on.
    //
    // Note this is NOT the section copy, which measured 8.9% SLOWER when
    // parallelised (round 158): that one runs over a FRESH buffer, and its
    // cost is page faults, which serialise in the kernel no matter how many
    // threads touch them. By the time relocations run, the copy has already
    // faulted every page in, so this phase is doing arithmetic over resident
    // memory and has nothing to serialise on.
    {
        use rayon::prelude::*;
        struct OutView(*mut u8, usize);
        // SAFETY: jobs write disjoint ranges — one per placed input section.
        unsafe impl Sync for OutView {}
        impl OutView {
            /// SAFETY: callers must write only their own disjoint range.
            #[allow(clippy::mut_from_ref)]
            unsafe fn slice(&self) -> &mut [u8] {
                unsafe { std::slice::from_raw_parts_mut(self.0, self.1) }
            }
        }
        let view = OutView(out.as_mut_ptr(), out.len());
        // Borrow the STRUCT, not its fields: disjoint closure capture would
        // otherwise take the raw pointer directly and lose the Sync impl.
        let view = &view;
        // Built with plain loops: a `move` closure over `placements`/`out_secs`
        // would try to take them by value.
        let mut jobs: Vec<(usize, usize, Placement)> = Vec::new();
        for (oi, obj) in objects.iter().enumerate() {
            for (si, sec) in obj.sections.iter().enumerate() {
                let Some(pl) = placements[oi][si] else {
                    continue;
                };
                if out_secs[pl.out_sec].zerofill || sec.relocs.is_empty() {
                    continue;
                }
                // A folded atom shares its representative's placement, so
                // relocating it would patch the SAME bytes a second time.
                // The results agree — that is what folding proved — but a
                // pcrel field is computed from its own site, and two jobs
                // writing one range is exactly the aliasing the parallel
                // apply below assumes cannot happen.
                if folds.contains_key(&(oi, si)) {
                    continue;
                }
                jobs.push((oi, si, pl));
            }
        }
        let reloc_context = RelocContext {
            out_secs: &out_secs,
            placements: &placements,
            objects: &objects,
            globals: &globals,
            imports: &imports,
        };
        jobs.into_par_iter()
            .try_for_each(|(oi, si, pl)| -> Result<()> {
                // SAFETY: this job owns `pl`'s range; no other job overlaps it.
                let out = unsafe { view.slice() };
                match arch {
                    Arch::Arm64 => apply_relocs_arm64(out, &reloc_context, oi, si, pl),
                    Arch::X86_64 => apply_relocs_x86_64(out, &reloc_context, oi, si, pl),
                }
            })?;
    }

    if opts.optimize_hints && arch == Arch::Arm64 {
        apply_optimization_hints_arm64(&mut out, &out_secs, &placements, &objects);
    }

    // Rewrite each thread-local descriptor's third word from an ADDRESS to an
    // OFFSET within the thread-local region.
    //
    // A tlv_descriptor is { thunk, key, offset }. The relocation on that third
    // field names the thread-local's symbol, so applying it normally leaves
    // the variable's linked address there — and dyld reads it as an offset
    // into a region that is only a few bytes long, refusing to load the image:
    //
    //   dyld: malformed thread-local, offset=0x104670010 is larger than
    //         total size=0x4
    //
    // ld64 stores 0 for the first variable in the region. The region begins at
    // the first thread-local data section (__thread_data, or __thread_bss when
    // there is no initialised data), and the descriptors are the only place
    // this conversion applies.
    if let Some(vi) = out_secs
        .iter()
        .position(|s| s.flags & SECTION_TYPE == S_THREAD_LOCAL_VARIABLES)
    {
        // dyld takes the region as the single span from the lowest to the
        // highest thread-local data section, so an offset is just the distance
        // from that base. The section ordering above is what makes the span
        // hold nothing else; check it here rather than trust it, because the
        // failure is silent — the image loads and every variable past the gap
        // reads a neighbour's bytes.
        let tls: Vec<(u64, u64)> = out_secs
            .iter()
            .filter(|s| {
                matches!(
                    s.flags & SECTION_TYPE,
                    S_THREAD_LOCAL_REGULAR | S_THREAD_LOCAL_ZEROFILL
                )
            })
            .map(|s| (s.addr, s.size))
            .collect();
        if let Some(tls_base) = tls.iter().map(|&(a, _)| a).min() {
            let end = tls.iter().map(|&(a, sz)| a + sz).max().unwrap();
            // What must hold is that nothing FOREIGN sits in the span, not
            // that the sizes add up exactly.
            //
            // This used to demand the latter, and a real C++ link failed on
            // it: 0x45 bytes of span against 0x41 bytes of sections, four
            // bytes of alignment padding between __thread_data and
            // __thread_bss. That padding is harmless — dyld copies
            // [tls_base, end) as the template and every descriptor's offset
            // is measured from tls_base, so the gap costs four bytes per
            // thread and nothing else. Rejecting it turned a legal layout
            // (any two thread-locals whose alignments differ) into a failed
            // link.
            //
            // A section that is NOT thread-local landing inside the span is
            // the actual bug the check exists for — __thread_vars among the
            // data, say — because then a variable past it reads a
            // neighbour's bytes, and the image still loads.
            if let Some(bad) = out_secs.iter().find(|s| {
                s.size > 0
                    && !matches!(
                        s.flags & SECTION_TYPE,
                        S_THREAD_LOCAL_REGULAR | S_THREAD_LOCAL_ZEROFILL
                    )
                    && s.addr < end
                    && s.addr + s.size > tls_base
            }) {
                bail!(
                    "{},{} lies inside the thread-local span {:#x}..{:#x} — dyld copies \
                     that span into every thread's TLS block, so a variable past it \
                     would read this section's bytes",
                    bad.segname,
                    bad.sectname,
                    tls_base,
                    end
                );
            }
            let off = out_secs[vi].offset as usize;
            let size = out_secs[vi].size as usize;
            // 3 pointer-sized words per descriptor; the offset is the third.
            for d in (0..size).step_by(24) {
                let f = off + d + 16;
                if f + 8 > off + size {
                    break;
                }
                let v = u64::from_le_bytes(out[f..f + 8].try_into().unwrap());
                // Only convert a real in-image address; a 0 is already relative.
                if v >= tls_base && v < end {
                    out[f..f + 8].copy_from_slice(&(v - tls_base).to_le_bytes());
                }
            }
        }
    }

    phase("macho-relocate");
    // Build __TEXT,__unwind_info from the objects' __compact_unwind records.
    if let Some(ui) = unwind_sec {
        // Where each function's FDE ended up, for the DWARF-mode entries.
        // Read from the OUTPUT section: pc_begin is only meaningful once the
        // eh_frame relocations have been applied, which happened above.
        let fde_at: FxHashMap<u64, u32> = out_secs
            .iter()
            .find(|s| s.sectname == "__eh_frame" && !s.zerofill)
            .map(|s| {
                let (o, n) = (s.offset as usize, s.size as usize);
                bald_macho_unwind::fde_offsets(&out[o..o + n], s.addr)
                    .into_iter()
                    .collect()
            })
            .unwrap_or_default();
        write_unwind_info(
            &mut out,
            UnwindInfoInputs {
                unwind_sec: ui,
                out_secs: &out_secs,
                placements: &placements,
                objects: &objects,
                imports: &imports,
                personality_indices: &pers_idx,
                fde_offsets: &fde_at,
                base,
            },
        )?;
    }

    phase("macho-unwind");
    // --- __LINKEDIT: dyld metadata, then symbol/string/indirect tables. -----
    // Segment index in emission order: a dylib has no __PAGEZERO.
    let text_seg_idx = if dylib { 0u8 } else { 1 };
    // Which segment holds an address, and where that segment starts. Rebases
    // and binds name a segment by INDEX and an offset within it, and with
    // more than one data segment "the one after __TEXT" is no longer the
    // answer — the GOT in particular now lives in __DATA_CONST.
    let seg_of = |addr: u64| -> (u8, u64) {
        for (k, sg) in data_segs.iter().enumerate() {
            if addr >= sg.vmaddr && addr < sg.vmaddr + sg.vmsize {
                return (text_seg_idx + 1 + k as u8, sg.vmaddr);
            }
        }
        // Not in a data segment: __TEXT, which holds no fixed-up pointers.
        (text_seg_idx, base)
    };
    // Ordinal for every referenced import (its dylib, or flat lookup).
    let import_set: FxHashMap<Vec<u8>, i64> = imports
        .names
        .iter()
        .map(|n| {
            (
                n.clone(),
                import_ord_of(n).unwrap_or(BIND_SPECIAL_DYLIB_FLAT_LOOKUP as i64),
            )
        })
        .collect();

    let mut rebase_blob = Vec::new();
    let mut bind_blob = Vec::new();
    let mut export_blob = Vec::new();
    let mut chained_blob = Vec::new();
    // Function starts: every symbol that begins code, as image-relative
    // offsets. Taken from the INPUT symbol tables rather than the output one,
    // because locals belong here too — the table exists to symbolicate a
    // stripped image, where the symbol table is gone. `L`-prefixed names are
    // assembler temporaries (jump-table labels and the like), not functions.
    let mut func_starts: Vec<u64> = Vec::new();
    for (oi, obj) in objects.iter().enumerate() {
        for (syi, sym) in obj.symbols.iter().enumerate() {
            if sym.is_stab() || !sym.is_defined_sect() {
                continue;
            }
            let sect = obj.sym_sect[syi] as usize;
            let Some(pl) = placements[oi].get(sect).copied().flatten() else {
                continue;
            };
            if out_secs[pl.out_sec].flags & S_ATTR_PURE_INSTRUCTIONS == 0 {
                continue;
            }
            if obj.sym_name(sym).starts_with(b"L") {
                continue;
            }
            let in_sec = &obj.sections[sect];
            let addr = out_secs[pl.out_sec].addr + pl.offset + (sym.n_value - in_sec.addr);
            func_starts.push(addr - base);
        }
    }
    let func_starts_blob = macho_dyld::encode_function_starts(func_starts);
    // The fixup SITES, kept whichever encoding is used: the classic opcode
    // streams and the chained-fixup chain are two renderings of the same list.
    let mut all_rebases: Vec<Rebase> = Vec::new();
    let mut all_binds: Vec<Bind> = Vec::new();
    // Ordered undefined imports for the symbol table (stubs, then GOT-only,
    // then direct binds) so the indirect table can reference them by index.
    let mut import_syms: Vec<Vec<u8>> = Vec::new();
    let mut import_seen: FxHashMap<Vec<u8>, ()> = FxHashMap::default();
    let push_import = |name: &[u8], v: &mut Vec<Vec<u8>>, seen: &mut FxHashMap<Vec<u8>, ()>| {
        if seen.insert(name.to_vec(), ()).is_none() {
            v.push(name.to_vec());
        }
    };

    if dylib || dynamic_exe {
        // Rebase internal absolute pointers (both dylibs and PIE executables).
        let mut rebases = collect_rebases(RebaseInputs {
            out_sections: &out_secs,
            placements: &placements,
            objects: &objects,
            imports: &import_set,
            text_segment_index: text_seg_idx,
            data_segments: &data_segs,
            image_base: base,
            text_vmsize,
        })?;
        // __thread_ptrs slots hold in-image descriptor addresses too.
        for &(_, slot_addr) in &tlvp_rebases {
            let (sg, sg_base) = seg_of(slot_addr);
            rebases.push(Rebase {
                seg: sg,
                seg_off: slot_addr - sg_base,
                auth: None,
            });
        }
        for &slot_addr in &local_got_rebases {
            let (sg, sg_base) = seg_of(slot_addr);
            rebases.push(Rebase {
                seg: sg,
                seg_off: slot_addr - sg_base,
                auth: None,
            });
        }
        all_rebases = rebases.clone();
        if !chained {
            rebase_blob = macho_dyld::encode_rebase(rebases);
        }
    }
    if dylib {
        // Export every defined external symbol (image-relative address).
        let mut exports: Vec<Export> = Vec::new();
        for (oi, obj) in objects.iter().enumerate() {
            for (syi, sym) in obj.symbols.iter().enumerate() {
                if sym.is_stab() || !sym.is_ext() || !sym.is_defined_sect() || sym.is_private_ext()
                {
                    continue;
                }
                let sect = obj.sym_sect[syi] as usize;
                let Some(pl) = placements[oi].get(sect).copied().flatten() else {
                    continue;
                };
                let in_sec = &objects[oi].sections[sect];
                let addr = out_secs[pl.out_sec].addr + pl.offset + (sym.n_value - in_sec.addr);
                exports.push(Export {
                    name: obj.sym_name(sym).to_vec(),
                    addr: addr - base,
                    weak: sym.is_weak_def(),
                });
            }
        }
        // Common symbols are exported too.
        for (name, addr, _) in &common_syms {
            exports.push(Export {
                name: name.clone(),
                addr: addr - base,
                weak: false,
            });
        }
        // -alias names must be in the trie too, or dlsym cannot find them:
        // the symbol table entry alone is what `nm` shows, the trie is what
        // dyld binds and looks up against.
        for (real, as_name) in opts.aliases {
            if let Some(&def) = globals.get(real.as_bytes()) {
                let addr = final_addr(&out_secs, &placements, &objects, def);
                exports.push(Export {
                    name: as_name.as_bytes().to_vec(),
                    addr: addr - base,
                    weak: false,
                });
            }
        }
        // -exported_symbols_list restricts the trie to the named symbols.
        // A trailing `*` is a prefix wildcard, which is how ld64 reads it.
        if let Some(list) = opts.exported_symbols {
            exports.retain(|e| {
                let name = std::str::from_utf8(&e.name).unwrap_or_default();
                list.iter().any(|pat| match pat.strip_suffix('*') {
                    Some(prefix) => name.starts_with(prefix),
                    None => name == pat,
                })
            });
        }
        // ...and -unexported_symbols_list takes them back out.
        if let Some(list) = opts.unexported_symbols {
            exports.retain(|e| {
                let name = std::str::from_utf8(&e.name).unwrap_or_default();
                !list.iter().any(|pat| match pat.strip_suffix('*') {
                    Some(prefix) => name.starts_with(prefix),
                    None => name == pat,
                })
            });
        }
        export_blob = macho_dyld::encode_exports(exports);
    }
    if has_dyld {
        // Binds: one per GOT slot, then direct 64-bit pointer imports. The GOT
        // slots precede the direct binds so the indirect table matches.
        let mut binds: Vec<Bind> = Vec::new();
        for (n, name) in got_names.iter().enumerate() {
            push_import(name, &mut import_syms, &mut import_seen);
            binds.push(Bind {
                seg: seg_of(got_addr + (n * 8) as u64).0,
                seg_off: (got_addr + (n * 8) as u64) - seg_of(got_addr + (n * 8) as u64).1,
                auth: None,
                dylib_ordinal: import_set.get(name).copied().unwrap_or(0),
                name: name.clone(),
                addend: 0,
                weak: weak_imports.contains(name),
            });
        }
        // Imported thread-local descriptors: one bind per __thread_ptrs slot.
        for (n, name) in &tlvp_imports {
            push_import(name, &mut import_syms, &mut import_seen);
            binds.push(Bind {
                seg: seg_of(tlvp_addr + (*n * 8) as u64).0,
                seg_off: (tlvp_addr + (*n * 8) as u64) - seg_of(tlvp_addr + (*n * 8) as u64).1,
                auth: None,
                dylib_ordinal: import_set.get(name).copied().unwrap_or(0),
                name: name.clone(),
                addend: 0,
                weak: weak_imports.contains(name),
            });
        }
        for (di, direct) in collect_direct_binds(
            &out_secs,
            &placements,
            &objects,
            &import_set,
            text_seg_idx,
            &data_segs,
            &weak_imports,
        )?
        .into_iter()
        .enumerate()
        {
            let _ = di;
            push_import(&direct.name, &mut import_syms, &mut import_seen);
            binds.push(direct);
        }
        all_binds = binds.clone();
        if !chained {
            bind_blob = macho_dyld::encode_bind(&binds);
        }
    }

    // --- chained fixups ----------------------------------------------------
    //
    // Same sites, different rendering: instead of an opcode program telling
    // dyld where to write, each slot carries its own packed record and a
    // `next` stride to the following fixup on its page. Writing the chain
    // OVERWRITES the slot, so this must come after every other writer — the
    // packed value replaces the address that was there, and for a rebase that
    // address is where the target is read from.
    if chained {
        use macho_dyld::chained::{Fixup, FixupKind, Import, SegmentSpan};
        let mut imports: Vec<Import> = Vec::new();
        let mut import_ix: FxHashMap<Vec<u8>, u32> = FxHashMap::default();
        let mut fixups: Vec<Fixup> = Vec::new();
        // A rebase or bind names its segment by INDEX and an offset within
        // it, so turning one back into an image address has to go through the
        // segment it names. Assuming the first data segment was correct only
        // while there was one; with __DATA_CONST split out it silently placed
        // every __DATA fixup a segment early, which is a wrong address the
        // chained-fixup writer then dutifully records.
        let seg_addr = |seg: u8| -> (u64, u64) {
            let k = (seg as usize).saturating_sub(text_seg_idx as usize + 1);
            match data_segs.get(k) {
                Some(sg) => (sg.vmaddr, sg.fileoff),
                None => (data_vmaddr, data_fileoff),
            }
        };
        for b in &all_binds {
            let ix = *import_ix.entry(b.name.clone()).or_insert_with(|| {
                imports.push(Import {
                    name: b.name.clone(),
                    lib_ordinal: b.dylib_ordinal,
                    weak: b.weak,
                });
                (imports.len() - 1) as u32
            });
            fixups.push(Fixup {
                offset: seg_addr(b.seg).0 + b.seg_off - base,
                kind: FixupKind::Bind {
                    import: ix,
                    addend: b.addend,
                },
                auth: b.auth,
            });
        }
        for r in &all_rebases {
            // The slot still holds the absolute address the earlier writers
            // put there; the chained record wants it as a runtime offset.
            let (sg_vmaddr, sg_fileoff) = seg_addr(r.seg);
            let file_at = (sg_fileoff + r.seg_off) as usize;
            let cur = u64::from_le_bytes(out[file_at..file_at + 8].try_into().unwrap());
            fixups.push(Fixup {
                offset: sg_vmaddr + r.seg_off - base,
                kind: FixupKind::Rebase {
                    target: cur.saturating_sub(base),
                },
                auth: r.auth,
            });
        }
        // Segments in load-command order. __PAGEZERO is given a zero span: it
        // is unmapped and can hold no fixups, and its real size (4 GiB) would
        // otherwise allocate a page-start entry per page for nothing.
        let mut spans: Vec<SegmentSpan> = Vec::new();
        if !dylib {
            spans.push(SegmentSpan { offset: 0, size: 0 }); // __PAGEZERO
        }
        spans.push(SegmentSpan {
            offset: 0,
            size: text_vmsize,
        });
        for sg in &data_segs {
            spans.push(SegmentSpan {
                offset: sg.vmaddr - base,
                size: sg.vmsize,
            });
        }
        // __LINKEDIT gets a zero span for the same reason as __PAGEZERO: it
        // holds metadata, never a fixed-up pointer. Its entry still has to
        // exist, because dyld walks seg_info_offset[] parallel to the segment
        // load commands.
        spans.push(SegmentSpan {
            offset: (data_vmaddr - base) + data_vmsize,
            size: 0,
        });
        chained_blob =
            macho_dyld::chained::build(&mut out, &spans, &mut fixups, &imports, page, arm64e)
                .map_err(anyhow::Error::msg)?;
    }

    phase("macho-blobs");
    // Symbol table: defined externals, then undefined imports (contiguous for
    // the dysymtab index ranges). The indirect table references imports by
    // their symtab index.
    let BuiltSymtab {
        nlists,
        strtab,
        import_index,
        nlocal,
        ndef,
    } = build_symtab(SymtabInputs {
        out_secs: &out_secs,
        sec_order: &sec_order,
        placements: &placements,
        objects: &objects,
        common_syms: &common_syms,
        import_syms: &import_syms,
        import_ordinal: &import_set,
        globals: &globals,
        dylib,
        base,
        discard_locals: opts.discard_locals,
        debug_map: !opts.strip_debug,
        exported: opts.exported_symbols,
        unexported: opts.unexported_symbols,
        aliases: opts.aliases,
    });

    // -map: written from here because this is the only place that has the
    // inputs, the final addresses and the placements at once.
    if let Some(path) = opts.map_file {
        let text = render_map(MapInputs {
            output,
            arch,
            objects: &objects,
            dylibs: &dylibs,
            out_secs: &out_secs,
            sec_order: &sec_order,
            placements: &placements,
            common_syms: &common_syms,
        });
        std::fs::write(path, text)
            .map_err(|e| anyhow::anyhow!("cannot write map file {}: {e}", path.display()))?;
    }
    let symtab_bytes: &[u8] = bytemuck::cast_slice(&nlists);

    phase("macho-symtab");
    // Indirect symbol table: __stubs entries (in stub order), then __got.
    let mut indirect: Vec<u32> = Vec::new();
    if stubs_sec.is_some() {
        for name in &stub_names {
            indirect.push(import_index[name]);
        }
    }
    if got_sec.is_some() {
        for name in &got_names {
            indirect.push(import_index[name]);
        }
        // The indirect table has one entry per slot in the section, so the
        // local slots need entries too — but they name no undefined symbol.
        // INDIRECT_SYMBOL_LOCAL is the marker for "this slot is a local
        // pointer, there is no symtab index here"; without it the table would
        // be short and every consumer would misread the section.
        indirect.extend(std::iter::repeat_n(
            INDIRECT_SYMBOL_LOCAL,
            local_got_names.len(),
        ));
    }
    // __thread_ptrs is an indirect-pointer section too (type
    // S_THREAD_LOCAL_VARIABLE_POINTERS), so it needs its own run of entries
    // and a reserved1 pointing at them. Left at zero, reserved1 aliased the
    // stubs' range and every tool read the section against the wrong symbols:
    // `nm` and dyld_info attributed the thread-local slots to whatever stub
    // happened to sit at the same index. Each slot holds the address of a
    // descriptor in THIS image, which is what INDIRECT_SYMBOL_LOCAL means.
    if tlvp_sec.is_some() {
        // ...except a slot bound to another image's descriptor, which names
        // the imported symbol like any other indirect entry.
        let imported: FxHashMap<usize, &Vec<u8>> =
            tlvp_imports.iter().map(|(n, name)| (*n, name)).collect();
        for n in 0..tlvp_names.len() {
            match imported.get(&n).and_then(|name| import_index.get(*name)) {
                Some(&ix) => indirect.push(ix),
                None => indirect.push(INDIRECT_SYMBOL_LOCAL),
            }
        }
    }
    let indirect_bytes: &[u8] = bytemuck::cast_slice(&indirect);

    // LINKEDIT layout: [rebase][bind][export][symtab][indirect][strtab].
    // __LINKEDIT order. Classic: [rebase][bind][export][symtab][indirect][str].
    // Chained:  [fixups][exports trie][symtab][indirect][str] — the opcode
    // streams are gone, so their blobs are empty and contribute nothing.
    let rebase_off = linkedit_fileoff as u32;
    let bind_off = rebase_off + rebase_blob.len() as u32;
    let chained_off = bind_off + bind_blob.len() as u32;
    let export_off = chained_off + chained_blob.len() as u32;
    let func_starts_off = export_off + export_blob.len() as u32;
    let symoff = func_starts_off + func_starts_blob.len() as u32;
    let indirect_off = symoff + symtab_bytes.len() as u32;
    let stroff = indirect_off + indirect_bytes.len() as u32;
    // The code signature sits last in __LINKEDIT, 16-byte aligned; it hashes
    // every page of the file before it (codeLimit = its own offset).
    let sig_ident = output
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("a.out")
        .to_string();
    let code_sig_off = align_u32(stroff + strtab.len() as u32, 16);
    let n_slots = bald_macho_sign::n_code_slots(code_sig_off as u64);
    let code_sig_size = bald_macho_sign::signature_size(&sig_ident, n_slots) as u32;
    let linkedit_size = (code_sig_off + code_sig_size) as u64 - linkedit_fileoff;
    // The image ends exactly where the signature does — NOT at the next page
    // boundary. Padding past the last segment leaves bytes no load command
    // accounts for, and the kernel's strict validation rejects that:
    // `codesign -v` reports "main executable failed strict validation" on an
    // otherwise well-formed binary. Both ld64 and ld64.lld end the file on
    // the signature's last byte (measured: 0 trailing bytes; bald padded
    // 15897). Only __LINKEDIT's *vmsize* is page-rounded, which it already is.
    let file_end = code_sig_off as u64 + code_sig_size as u64;
    out.resize(file_end as usize, 0);
    out[rebase_off as usize..][..rebase_blob.len()].copy_from_slice(&rebase_blob);
    out[bind_off as usize..][..bind_blob.len()].copy_from_slice(&bind_blob);
    out[chained_off as usize..][..chained_blob.len()].copy_from_slice(&chained_blob);
    out[export_off as usize..][..export_blob.len()].copy_from_slice(&export_blob);
    out[func_starts_off as usize..][..func_starts_blob.len()].copy_from_slice(&func_starts_blob);
    out[symoff as usize..][..symtab_bytes.len()].copy_from_slice(symtab_bytes);
    out[indirect_off as usize..][..indirect_bytes.len()].copy_from_slice(indirect_bytes);
    out[stroff as usize..][..strtab.len()].copy_from_slice(&strtab);
    let linkedit_vmaddr = data_vmaddr + data_vmsize;
    let linkedit_vmsize = align_up(linkedit_size, page);

    // Fill the synthetic sections' indirect-table start indices (reserved1).
    let mut ind_cursor = 0u32;
    if let Some(si) = stubs_sec {
        out_secs[si].reserved1 = ind_cursor;
        ind_cursor += stub_names.len() as u32;
    }
    if let Some(gi) = got_sec {
        out_secs[gi].reserved1 = ind_cursor;
        ind_cursor += (got_names.len() + local_got_names.len()) as u32;
    }
    if let Some(ti) = tlvp_sec {
        out_secs[ti].reserved1 = ind_cursor;
    }

    // --- Write header + load commands. -------------------------------------
    let cmds = CommandInputs {
        flat_namespace: opts.flat_namespace,
        compatibility_version: opts.compatibility_version,
        current_version: opts.current_version,
        platform_version: opts.platform_version,
        dylib,
        dynamic_exe,
        install_name: &install_name,
        bundle,
        weak_dylibs: weak_dylib.clone(),
        dylib_names: dylibs.iter().map(|d| d.install_name.clone()).collect(),
        dylib_versions: dylibs
            .iter()
            .map(|d| (d.compatibility_version, d.current_version))
            .collect(),
        rpaths: opts.rpaths.to_vec(),
        sizeofcmds,
        text_vmsize,
        text_filesize,
        data_segs: data_segs.clone(),
        linkedit_fileoff,
        linkedit_vmaddr,
        linkedit_vmsize,
        linkedit_size,
        rebase_off,
        rebase_size: rebase_blob.len() as u32,
        bind_off,
        bind_size: bind_blob.len() as u32,
        export_off,
        export_size: export_blob.len() as u32,
        chained,
        chained_off,
        chained_size: chained_blob.len() as u32,
        func_starts_off,
        func_starts_size: func_starts_blob.len() as u32,
        symoff,
        nsyms: nlists.len() as u32,
        nlocal,
        ndef,
        nundef: import_syms.len() as u32,
        indirect_off,
        nindirect: indirect.len() as u32,
        stroff,
        strsize: strtab.len() as u32,
        code_sig_off,
        code_sig_size,
        entry_addr,
        base,
        page,
        cputype: arch.cputype(),
        cpusubtype: arch.cpusubtype(),
        arch,
    };
    write_header_and_commands(&mut out, &cmds, &out_secs, &text_out, &data_out);

    // Fill LC_UUID now the image is otherwise final.
    //
    // The UUID is a digest OF the image, so it cannot be written when the load
    // command is laid out — it is emitted as zeros and patched here, with the
    // signature (which hashes everything, this field included) still to come.
    // Hashing the image with the field zeroed is what keeps it deterministic:
    // the same inputs give the same UUID, and any change to the output changes
    // it. dyld identifies images by this, and a crash report on a binary
    // without one says "<no uuid>" and cannot symbolicate.
    if let Some(at) = find_uuid_field(&out) {
        let digest = image_digest(&out[..code_sig_off as usize]);
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&digest[..16]);
        // RFC 4122 version 4 / variant 1, which is what ld64 stamps too: the
        // bytes are a hash rather than random, but tools expect a well-formed
        // UUID and reject or mis-display one that is not.
        uuid[6] = (uuid[6] & 0x0f) | 0x40;
        uuid[8] = (uuid[8] & 0x3f) | 0x80;
        out[at..at + 16].copy_from_slice(&uuid);
    }

    phase("macho-commands");
    // Ad-hoc code signature: hashes the finished file up to code_sig_off.
    let sig = bald_macho_sign::build(
        &sig_ident,
        &out[..code_sig_off as usize],
        code_sig_off as u64,
        0,             // exec segment file base (__TEXT starts at file offset 0)
        text_filesize, // exec segment limit
        !dylib,        // main binary flag for executables
    );
    out[code_sig_off as usize..][..sig.len()].copy_from_slice(&sig);

    phase("macho-sign");
    write_executable(output, &out)?;
    phase("macho-write");
    Ok(())
}

/// SHA-256 of the whole image, hashed in parallel.
///
/// A flat `sha256` over the image was the largest single item in the link once
/// the other phases were parallelised — 1.7 ms of serial hashing on a 3.5 MB
/// C++ image, while the code signature was hashing the SAME bytes at x7.8 cpus
/// a moment later. The per-chunk hashes are combined by hashing their
/// concatenation, which keeps the result a deterministic function of the
/// content: the chunk size is fixed, so the same bytes always give the same
/// digest.
fn image_digest(data: &[u8]) -> [u8; 32] {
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
fn find_uuid_field(out: &[u8]) -> Option<usize> {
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
fn write_executable(output: &Path, out: &[u8]) -> Result<()> {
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
struct RebaseInputs<'a> {
    out_sections: &'a [OutSec],
    placements: &'a [Vec<Option<Placement>>],
    objects: &'a [MachoObject],
    imports: &'a FxHashMap<Vec<u8>, i64>,
    text_segment_index: u8,
    data_segments: &'a [SegOut],
    image_base: u64,
    text_vmsize: u64,
}

fn collect_rebases(input: RebaseInputs<'_>) -> Result<Vec<Rebase>> {
    let RebaseInputs {
        out_sections,
        placements,
        objects,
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
                    macho_dyld::chained::decode_auth(f).0
                });
                if reloc_is_import(obj, *r, imports) {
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
pub fn collect_direct_binds(
    out_secs: &[OutSec],
    placements: &[Vec<Option<Placement>>],
    objects: &[MachoObject],
    imports: &FxHashMap<Vec<u8>, i64>,
    text_seg_idx: u8,
    data_segs: &[SegOut],
    weak: &FxHashSet<Vec<u8>>,
) -> Result<Vec<Bind>> {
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
                    macho_dyld::chained::decode_auth(f)
                });
                let Some(ord) = import_ord(obj, *r, imports) else {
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
                    weak: weak.contains(obj.sym_name(&obj.symbols[r.symbolnum() as usize])),
                    auth: auth_and_addend.map(|(auth, _)| auth),
                });
            }
        }
    }
    Ok(binds)
}
