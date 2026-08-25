use anyhow::{Result, bail};
use bald_macho::*;
use bald_macho_core::*;
use bald_macho_input::{MachoDylib, MachoObject};
use rustc_hash::{FxHashMap, FxHashSet};

pub struct Prepared {
    pub arch: Arch,
    pub page: u64,
    pub stub_size: usize,
    pub bundle: bool,
    pub dylib: bool,
    pub dynamic_exe: bool,
    pub base: u64,
    pub has_dyld: bool,
    pub weak_dylib: Vec<bool>,
    pub import_ordinal: FxHashMap<Vec<u8>, i64>,
    pub flat_ok: bool,
    pub objects: Vec<MachoObject>,
    pub dylibs: Vec<MachoDylib>,
    pub folds: bald_macho_icf::Folds,
    pub live: Option<Vec<Vec<bool>>>,
    pub out_secs: Vec<OutSec>,
    pub placements: Vec<Vec<Option<Placement>>>,
    pub globals: FxHashMap<Vec<u8>, Def>,
    pub commons: FxHashMap<Vec<u8>, (u64, u32)>,
    pub alias_common_targets: FxHashMap<Vec<u8>, Vec<u8>>,
    pub weak_imports: FxHashSet<Vec<u8>>,
}

pub fn prepare(
    opts: &MachoOpts<'_>,
    mut objects: Vec<MachoObject>,
    mut dylibs: Vec<MachoDylib>,
    weak_dylibs: &[bool],
    phase: &mut dyn FnMut(&str),
) -> Result<Prepared> {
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
    let mut globals: FxHashMap<Vec<u8>, Def> = FxHashMap::default();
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
            match globals.get(name) {
                Some(_) if sym.is_weak_def() => {}
                Some(_) if weak_defs.remove(&name) => {
                    globals.insert(name.to_vec(), def);
                }
                Some(_) => {
                    bail!("duplicate symbol: {}", String::from_utf8_lossy(name));
                }
                None => {
                    if sym.is_weak_def() {
                        weak_defs.insert(name);
                    }
                    globals.insert(name.to_vec(), def);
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
        .entry(b"___dso_handle".to_vec())
        .or_insert(Def::Common { addr: base });
    // The mach-header symbol has to be RESOLVABLE too, not merely present in
    // the output symbol table. It was written straight into the symbol table
    // and never entered here, so an object referring to it — which is how a
    // program finds its own header — failed to link with "undefined symbol
    // __mh_execute_header" even though the finished image contained one.
    globals
        .entry(if dylib {
            b"__mh_dylib_header".to_vec()
        } else {
            b"__mh_execute_header".to_vec()
        })
        .or_insert(Def::Common { addr: base });

    // Common (tentative) symbols: allocate one slot per name in __common,
    // largest size and alignment across objects win.
    let mut commons: FxHashMap<Vec<u8>, (u64, u32)> = FxHashMap::default();
    for obj in &objects {
        for sym in &obj.symbols {
            if !sym.is_common() {
                continue;
            }
            let name = obj.sym_name(sym);
            // A real definition overrides a tentative one.
            if globals.contains_key(name) {
                continue;
            }
            let e = commons.entry(name.to_vec()).or_insert((0, 0));
            e.0 = e.0.max(sym.n_value);
            e.1 = e.1.max(sym.comm_align());
        }
    }

    // `-alias real alternate` defines `alternate` for this link too: an
    // input relocation may name it, and aliases may chain in either command
    // line order. A common does not have its final address yet, so give its
    // aliases a placeholder and update them once __common is laid out.
    let mut alias_common_targets: FxHashMap<Vec<u8>, Vec<u8>> = FxHashMap::default();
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
                .cloned()
                .or_else(|| {
                    commons
                        .contains_key(real.as_bytes())
                        .then(|| real.as_bytes().to_vec())
                });
            if let Some(target) = common_target {
                globals.insert(as_name.as_bytes().to_vec(), Def::Common { addr: 0 });
                alias_common_targets.insert(as_name.as_bytes().to_vec(), target);
                progressed = true;
            } else if let Some(&def) = globals.get(real.as_bytes()) {
                globals.insert(as_name.as_bytes().to_vec(), def);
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
    Ok(Prepared {
        arch,
        page,
        stub_size,
        bundle,
        dylib,
        dynamic_exe,
        base,
        has_dyld,
        weak_dylib,
        import_ordinal,
        flat_ok,
        objects,
        dylibs,
        folds,
        live,
        out_secs,
        placements,
        globals,
        commons,
        alias_common_targets,
        weak_imports,
    })
}
