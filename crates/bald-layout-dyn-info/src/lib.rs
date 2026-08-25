use anyhow::{Result, bail};
use bald_elf::*;
use bald_input_types::FileRef;
use bald_layout_dyn_common::{dynamic_symbol_hashes, is_version_lookup_key, split_symver};
use bald_layout_dyn_select::{DynamicSelection, EffectiveDynamic, RefFlags};
use bald_layout_types::*;
use bald_resolve::{Definition, Resolution};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

pub struct DynInfoRequest<'a, 'opts> {
    pub files: &'a [FileRef],
    pub dsos: &'a [bald_dynamic::SharedObject],
    pub resolution: &'a Resolution,
    pub outsecs: &'a mut OutSecs,
    pub opts: &'a Options<'opts>,
    pub import_flags: &'a FxHashMap<u32, RefFlags>,
    pub import_order: &'a [u32],
    pub exports: Vec<u32>,
    pub export_node: FxHashMap<u32, usize>,
    pub explicit_ver: FxHashMap<u32, (Vec<u8>, bool)>,
    pub preemptible: &'a GlobalSet,
    pub selection: DynamicSelection,
    pub relr_provider: Option<u32>,
}

pub fn build_dyn_info(
    request: DynInfoRequest<'_, '_>,
    smark: &mut impl FnMut(&str),
) -> Result<DynInfo> {
    let DynInfoRequest {
        files,
        dsos,
        resolution,
        outsecs,
        opts,
        import_flags,
        import_order,
        exports,
        export_node,
        explicit_ver,
        preemptible,
        selection,
        relr_provider,
    } = request;
    let Options {
        hash_style,
        shared,
        soname,
        rpath,
        ref audit,
        ref depaudit,
        filter,
        auxiliary,
        version_script,
        output_basename,
        ..
    } = *opts;
    let DynamicSelection {
        used_dsos,
        dso_identities,
        participating_naked,
        effective_dynamic,
    } = selection;
    let dynamic_metadata = |gidx: u32| {
        effective_dynamic.get(&gidx).copied().or_else(|| {
            let g = &resolution.globals[gidx as usize];
            match g.def {
                Definition::Dynamic {
                    dso,
                    sym_type,
                    size,
                    ..
                } => Some(EffectiveDynamic {
                    dso,
                    sym_type,
                    size,
                }),
                Definition::WeakUndef | Definition::DeferredUndef => Some(EffectiveDynamic {
                    dso: bald_resolve::NO_DSO,
                    sym_type: g.unresolved_type(),
                    size: 0,
                }),
                _ => None,
            }
        })
    };
    let mut d = DynInfo {
        arch: opts.arch,
        shared,
        preemptible: preemptible.clone(),
        dt_flags: 0,
        dt_flags_1: 0,
        relacount: 0,
        plt_syms: Vec::new(),
        plt_map: FxHashMap::default(),
        canonical_plts: GlobalSet::default(),
        glob_dat: Vec::new(),
        copies: Vec::new(),
        exports: Vec::new(),
        abs_imports: Vec::new(),
        dynsyms: Vec::new(),
        dynsym_undef_overrides: FxHashMap::default(),
        dynsym_hashes: Vec::new(),
        dynsym_map: DynsymMap::default(),
        dynstr: vec![0],
        dynsym_name_offs: Vec::new(),
        needed_off: Vec::new(),
        copy_aliases: Vec::new(),
        interp_sec: None,
        init_name: None,
        fini_name: None,
        soname_off: None,
        runpath_off: None,
        audit_off: None,
        depaudit_off: None,
        filter_offs: Vec::new(),
        auxiliary_offs: Vec::new(),
        dynsym_sec: 0,
        dynstr_sec: 0,
        hash_sec: None,
        gnu_hash_sec: None,
        gnu_hash_symoffset: 0,
        gnu_hash_nexports: 0,
        rela_dyn_sec: None,
        relr_dyn_sec: None,
        rela_plt_sec: None,
        plt_sec: None,
        got_plt_sec: None,
        dynamic_sec: 0,
        init_sec: None,
        fini_sec: None,
        init_array_sec: None,
        fini_array_sec: None,
        versym: Vec::new(),
        verneeds: Vec::new(),
        verdefs: Vec::new(),
        gnu_version_sec: None,
        gnu_version_r_sec: None,
        gnu_version_d_sec: None,
        dyn_count: 0,
    };
    for (&gidx, metadata) in &effective_dynamic {
        let original = match resolution.globals[gidx as usize].def {
            Definition::Dynamic { sym_type, size, .. } => (sym_type, size),
            Definition::WeakUndef | Definition::DeferredUndef => {
                (resolution.globals[gidx as usize].unresolved_type(), 0)
            }
            _ => continue,
        };
        let effective = (metadata.sym_type, metadata.size);
        if effective != original {
            d.dynsym_undef_overrides.insert(gidx, effective);
        }
    }
    let mut canonical: Vec<u32> = Vec::new();
    for &gidx in import_order {
        let f = import_flags[&gidx];
        let g = &resolution.globals[gidx as usize];
        // A gidx lands here either as a DSO import or as a preemptible
        // export of this shared library (interposable_gidx).
        // A referenced weak undefined symbol earns its dynsym entry (the
        // writer emits WEAK/NOTYPE/UND) and, for a GOT reference, a
        // GLOB_DAT slot the loader fills if anything defines it. Calls
        // are left alone: they resolve to zero as before, which is the
        // one case a canonical PLT would turn into a published address
        // for a symbol that has no definition.
        if matches!(g.def, bald_resolve::Definition::WeakUndef) {
            if f.got {
                d.glob_dat.push(gidx);
            }
            continue;
        }
        let (sym_type, size, is_import) = match dynamic_metadata(gidx) {
            Some(metadata) => (metadata.sym_type, metadata.size, true),
            None => match g.def {
                bald_resolve::Definition::Section(r) => {
                    let sym = &files[r.file as usize].symbols[r.sym as usize];
                    (sym.sym_type(), sym.st_size, false)
                }
                bald_resolve::Definition::Common { size, .. } => (STT_OBJECT, size, false),
                _ => continue,
            },
        };
        if f.tls {
            // Imported/preemptible thread-local: it needs only its dynsym
            // entry (created below); the TPOFF64/DTPMOD64/DTPOFF64
            // records are derived from the GOT entries directly.
            continue;
        }
        if f.got {
            d.glob_dat.push(gidx);
        }
        if shared {
            // Shared library: calls go through a PLT (JUMP_SLOT), data
            // pointers through a symbolic R_X86_64_64 (bare dynsym entry).
            // No COPY relocations in a library.
            if f.plt_call || f.direct {
                if sym_type == STT_OBJECT && f.direct {
                    bail!(
                        "direct reference to interposable data symbol `{}` cannot be \
                         used when making a shared object (recompile with -fPIC, or \
                         bind it locally with -Bsymbolic or a version script)",
                        String::from_utf8_lossy(g.name)
                    );
                }
                let i = d.plt_syms.len() as u32;
                d.plt_map.insert(gidx, i);
                d.plt_syms.push(gidx);
            } else if f.abs_ref && is_import {
                d.abs_imports.push(gidx);
            }
        } else if f.direct || f.plt_call || f.abs_ref {
            // Executable: canonical PLT for functions, COPY for data.
            // (On x86-64 a call is R_X86_64_PLT32 → Direct; on aarch64 a
            // CALL26 → PltCall. Data references are always Direct.)
            //
            // An absolute reference counts here too. x86-64 classifies one
            // as Direct as well, but aarch64's ABS64 and RISC-V's
            // R_RISCV_64 are AbsRef alone, and ignoring them left an
            // address-taken import with no PLT entry and an imported data
            // object with no copy: the executable resolved both against
            // its own image while the library kept its definition, so
            // pointer identity silently failed and a write through an
            // imported data symbol faulted.
            if sym_type == STT_OBJECT && (f.direct || f.abs_ref) {
                if size == 0 {
                    bail!(
                        "cannot copy-relocate zero-sized object {} from a shared library",
                        String::from_utf8_lossy(g.name)
                    );
                }
                d.copies.push((gidx, 0)); // address assigned below
            } else {
                let i = d.plt_syms.len() as u32;
                d.plt_map.insert(gidx, i);
                d.plt_syms.push(gidx);
                // Only an address-taking reference needs this stub to be
                // the symbol's process-wide address; a call does not, and
                // publishing it there makes the library's own references
                // resolve back into this executable. GNU ld's aarch64
                // backend agrees with x86-64 here — a call-only import
                // carries st_value 0 — while its RISC-V backend publishes
                // the stub for any non-weak reference. Both were measured
                // against the real linkers rather than assumed.
                if f.abs_ref || opts.arch == Arch::Riscv64 {
                    canonical.push(gidx);
                }
            }
        }
    }
    d.canonical_plts = GlobalSet::from_indices(canonical, resolution.globals.len());
    smark("import-classify");
    // --version-script: assign a version index to each node. Named nodes
    // get indices 2.. (index 1 is the base "filename" version, defined only
    // when at least one named version exists); anonymous nodes map to
    // VER_NDX_GLOBAL. export_ver records the version each exported gidx
    // carries, consumed when the versym array is built below.
    let mut export_ver: FxHashMap<u32, u16> = FxHashMap::default();
    let mut node_ndx: Vec<u16> = Vec::new();
    // Version name -> versym index, for resolving explicit .symver versions.
    let mut ver_by_name: FxHashMap<Vec<u8>, u16> = FxHashMap::default();
    if let Some(vs) = version_script {
        if vs.has_named_version() {
            // Base version (index 1): identifies this object; named after
            // the soname, or the output file if none.
            let base_name = soname.unwrap_or(output_basename);
            let name_off = d.dynstr.len() as u32;
            d.dynstr.extend_from_slice(base_name.as_bytes());
            d.dynstr.push(0);
            d.verdefs.push(VerDef {
                ndx: VER_NDX_GLOBAL,
                flags: VER_FLG_BASE,
                name_off,
                hash: elf_hash(base_name.as_bytes()),
                parent_name_off: None,
            });
            let mut next: u16 = 2;
            // First pass: allocate indices + record name offsets by name.
            let mut name_offs: FxHashMap<&str, u32> = FxHashMap::default();
            for node in &vs.nodes {
                match &node.name {
                    Some(n) => {
                        let off = d.dynstr.len() as u32;
                        d.dynstr.extend_from_slice(n.as_bytes());
                        d.dynstr.push(0);
                        name_offs.insert(n.as_str(), off);
                        ver_by_name.insert(n.clone().into_bytes(), next);
                        node_ndx.push(next);
                        next += 1;
                    }
                    None => node_ndx.push(VER_NDX_GLOBAL),
                }
            }
            // Second pass: emit a Verdef per named node, resolving parents.
            for (i, node) in vs.nodes.iter().enumerate() {
                if node.name.is_some() {
                    let n = node.name.as_deref().unwrap();
                    d.verdefs.push(VerDef {
                        ndx: node_ndx[i],
                        flags: 0,
                        name_off: name_offs[n],
                        hash: elf_hash(n.as_bytes()),
                        parent_name_off: node
                            .parent
                            .as_deref()
                            .and_then(|p| name_offs.get(p).copied()),
                    });
                }
            }
        } else {
            node_ndx = vec![VER_NDX_GLOBAL; vs.nodes.len()];
        }
    }

    // Exported defined symbols were classified before the relocation
    // scan (the preemptible set derives from them); attach each export's
    // version-script node index here, where the Verdef table exists.
    d.exports = exports;
    for (&gidx, &node) in &export_node {
        let v = node_ndx.get(node).copied().unwrap_or(VER_NDX_GLOBAL);
        if v != VER_NDX_GLOBAL {
            export_ver.insert(gidx, v);
        }
    }
    // An explicit `.symver` version wins over the node-derived one. A
    // non-default (single-@) binding sets VERSYM_HIDDEN so the loader only
    // matches it on an explicit version request; the default (@@) stays
    // visible and satisfies unversioned references.
    for (&gidx, (ver, default)) in &explicit_ver {
        if let Some(&idx) = ver_by_name.get(ver) {
            export_ver.insert(gidx, if *default { idx } else { idx | VERSYM_HIDDEN });
        }
    }
    // dynsym: undefined imports first (plt, glob_dat, tls), then the
    // symbols we define and export (copies). This keeps every exported
    // symbol contiguous at the tail, which .gnu.hash requires (its symbol
    // offset splits imports from the hashed exports). Aliases, also
    // exports, are appended after in the writer.
    // One dynsym entry per symbol: undefined imports first (a gidx may sit
    // in several slot lists — plt and glob for one function — but is
    // imported once), then the defined tail (copies for an executable /
    // exports for a shared library) which .gnu.hash requires contiguous.
    let copy_set: FxHashSet<u32> = d.copies.iter().map(|(g, _)| *g).collect();
    // Preemptible exports appear in import_order too (their references
    // are loader-mediated); their dynsym entry is the DEFINED export at
    // the tail, not an extra UNDEF at the head.
    let export_set = GlobalSet::from_slice(&d.exports, resolution.globals.len());
    // A canonical PLT is undefined but still has to be *found*: the loader
    // only searches the hashed region, so leaving one in the import prefix
    // publishes an address nothing can look up, and every other object
    // quietly keeps its own definition instead.
    let tail_import =
        |g: &u32| d.canonical_plts.contains(g) && !copy_set.contains(g) && !export_set.contains(g);
    let undef_imports: Vec<u32> = import_order
        .iter()
        .copied()
        .filter(|g| !copy_set.contains(g) && !export_set.contains(g) && !tail_import(g))
        .collect();
    let canonical_imports: Vec<u32> = import_order.iter().copied().filter(tail_import).collect();
    let canonical_dynsyms = canonical_imports.len() as u32;
    let dynsym_order: Vec<u32> = undef_imports
        .iter()
        .copied()
        .chain(canonical_imports)
        .chain(d.copies.iter().map(|(g, _)| *g))
        .chain(d.exports.iter().copied())
        .collect();
    // At ordinary dynsym sizes the writer's hash walk overlaps the much
    // larger content copy and retaining another vector is counter-
    // productive. Export-dynamic Rust executables can publish hundreds
    // of thousands of symbols, making the two serial name scans the
    // write-phase tail; cache only that qualitatively different shape.
    let cache_dynsym_hashes = d.copies.len() + d.exports.len() >= 4_096;
    let dynsym_count = dynsym_order.len();
    if cache_dynsym_hashes {
        d.dynsym_map.make_dense(resolution.globals.len());
    } else {
        d.dynsyms.reserve(dynsym_count);
        d.dynsym_name_offs.reserve(dynsym_count);
        d.dynsym_map.reserve(dynsym_count);
    }
    if cache_dynsym_hashes {
        // At this scale the names occupy many MiB. Determine their exact
        // offsets in dynsym order, resize once, then copy and hash the
        // disjoint strings in parallel. The serial fold below only fills
        // the index table; it no longer scans or copies name bytes.
        // For a shared or -E link, export classification already parsed
        // every `.symver` spelling and populated `explicit_ver`. When that
        // table is empty, the contiguous export tail is therefore known
        // to contain no `@` suffixes: use its names directly instead of
        // rescanning hundreds of thousands of byte strings. Imports, COPY
        // definitions and executable auto-exports are not covered by that
        // invariant and retain the general parser.
        let names: Vec<&[u8]> = if (shared || opts.export_dynamic) && explicit_ver.is_empty() {
            let export_start = dynsym_order.len() - d.exports.len();
            let (prefix, exports) = dynsym_order.split_at(export_start);
            prefix
                .par_iter()
                .map(|&gidx| split_symver(resolution.globals[gidx as usize].name).0)
                .chain(exports.par_iter().map(|&gidx| {
                    let name = resolution.globals[gidx as usize].name;
                    debug_assert!(!name.contains(&b'@'));
                    name
                }))
                .collect()
        } else {
            dynsym_order
                .par_iter()
                .map(|&gidx| split_symver(resolution.globals[gidx as usize].name).0)
                .collect()
        };
        let mut name_offsets = Vec::with_capacity(names.len());
        let mut next = d.dynstr.len();
        for name in &names {
            name_offsets.push(next as u32);
            next += name.len() + 1;
        }
        // Leave room for DT_NEEDED/version strings appended below. An
        // exact-capacity resize made the first small append reallocate
        // and copy the entire multi-MiB dynstr.
        d.dynstr.reserve(next - d.dynstr.len() + (64 << 10));
        d.dynstr.resize(next, 0);
        struct DynstrOut(*mut u8);
        unsafe impl Sync for DynstrOut {}
        impl DynstrOut {
            unsafe fn write(&self, off: usize, name: &[u8]) {
                // SAFETY: guaranteed by the caller.
                unsafe {
                    std::ptr::copy_nonoverlapping(name.as_ptr(), self.0.add(off), name.len());
                    *self.0.add(off + name.len()) = 0;
                }
            }
        }
        let dynstr = DynstrOut(d.dynstr.as_mut_ptr());
        d.dynsym_hashes = names
            .par_iter()
            .zip(name_offsets.par_iter())
            .map(|(&name, &off)| {
                // SAFETY: the prefix sum assigns every name its own
                // in-bounds range, including one trailing NUL byte.
                unsafe {
                    dynstr.write(off as usize, name);
                }
                dynamic_symbol_hashes(name, hash_style)
            })
            .collect();
        let first_idx = d.dynsyms.len() as u32 + 1;
        for (i, &gidx) in dynsym_order.iter().enumerate() {
            d.dynsym_map.insert(gidx, first_idx + i as u32);
        }
        d.dynsyms = dynsym_order;
        d.dynsym_name_offs = name_offsets;
    } else {
        for gidx in dynsym_order {
            let idx = d.dynsyms.len() as u32 + 1;
            d.dynsym_map.insert(gidx, idx);
            d.dynsyms.push(gidx);
            let off = d.dynstr.len() as u32;
            d.dynsym_name_offs.push(off);
            // .dynsym carries the base name; any .symver version lives in
            // the parallel .gnu.version (versym) entry, not the string.
            let base = split_symver(resolution.globals[gidx as usize].name).0;
            d.dynstr.extend_from_slice(base);
            d.dynstr.push(0);
        }
    }
    smark("dynsym-names");
    // Insert participating names at the end of the ordinary undefined
    // prefix, then rebuild the dynsym indices shifted by that insertion.
    if !participating_naked.is_empty() {
        let insertion = undef_imports.len();
        let mut name_offsets = Vec::with_capacity(participating_naked.len());
        let mut hashes = Vec::with_capacity(participating_naked.len());
        for &gidx in &participating_naked {
            let name = split_symver(resolution.globals[gidx as usize].name).0;
            name_offsets.push(d.dynstr.len() as u32);
            if cache_dynsym_hashes {
                hashes.push(dynamic_symbol_hashes(name, hash_style));
            }
            d.dynstr.extend_from_slice(name);
            d.dynstr.push(0);
        }
        d.dynsyms
            .splice(insertion..insertion, participating_naked.iter().copied());
        d.dynsym_name_offs
            .splice(insertion..insertion, name_offsets);
        if cache_dynsym_hashes {
            d.dynsym_hashes.splice(insertion..insertion, hashes);
        }
        d.dynsym_map = DynsymMap::default();
        if cache_dynsym_hashes {
            d.dynsym_map.make_dense(resolution.globals.len());
        } else {
            d.dynsym_map.reserve(d.dynsyms.len());
        }
        for (index, &gidx) in d.dynsyms.iter().enumerate() {
            d.dynsym_map.insert(gidx, index as u32 + 1);
        }
    }
    let mut emitted_dsos: FxHashSet<u32> = FxHashSet::default();
    for (i, dso) in dsos.iter().enumerate() {
        if dso.as_needed && !used_dsos.contains(&(i as u32)) {
            continue;
        }
        if !emitted_dsos.insert(dso_identities[i]) {
            continue;
        }
        d.needed_off.push(d.dynstr.len() as u32);
        d.dynstr.extend_from_slice(dso.soname.as_bytes());
        d.dynstr.push(0);
    }
    // DT_SONAME for a shared library built with -soname.
    if let Some(name) = soname {
        let off = d.dynstr.len() as u32;
        d.dynstr.extend_from_slice(name.as_bytes());
        d.dynstr.push(0);
        d.soname_off = Some(off);
    }
    // DT_RUNPATH: colon-separated loader search paths from -rpath. We emit
    // the modern DT_RUNPATH (searched after LD_LIBRARY_PATH, not applied to
    // transitive deps) rather than legacy DT_RPATH, matching --enable-new-dtags.
    if let Some(paths) = rpath.filter(|p| !p.is_empty()) {
        let off = d.dynstr.len() as u32;
        d.dynstr.extend_from_slice(paths.as_bytes());
        d.dynstr.push(0);
        d.runpath_off = Some(off);
    }
    // Audit and filter names: the loader reads them out of .dynamic, so
    // the linker's whole job is to intern the strings.
    let mut intern = |text: &str| -> u32 {
        let off = d.dynstr.len() as u32;
        d.dynstr.extend_from_slice(text.as_bytes());
        d.dynstr.push(0);
        off
    };
    d.audit_off = audit.as_deref().map(&mut intern);
    d.depaudit_off = depaudit.as_deref().map(&mut intern);
    d.filter_offs = filter.iter().map(|f| intern(f)).collect();
    d.auxiliary_offs = auxiliary.iter().map(|f| intern(f)).collect();

    // DSO-side aliases of copy-relocated objects must be exported at the
    // same copy address: glibc writes environ through __environ, and both
    // live at one address in libc.so — every alias has to resolve to the
    // executable's copy or such writes land in the DSO's own storage.
    let mut copy_alias_versions: Vec<Option<(u32, &'static [u8])>> = Vec::new();
    for ci in 0..d.copies.len() {
        let gidx = d.copies[ci].0;
        let g = &resolution.globals[gidx as usize];
        let Some(metadata) = dynamic_metadata(gidx) else {
            continue;
        };
        let dso = metadata.dso;
        if dso == bald_resolve::NO_DSO {
            continue;
        }
        let src = &dsos[dso as usize];
        let Some(orig) = src.defs.get(g.name) else {
            continue;
        };
        let (copy_base, explicit_version) = split_symver(g.name);
        for (name, ds) in &src.defs {
            // If the regular object explicitly requested the provider's
            // default version, g.name is itself the synthetic lookup key
            // and the base-name entry is the other half of that same
            // symbol. Neither direction is a genuine ELF alias.
            let is_explicit_base = *name == copy_base
                && explicit_version.is_some_and(|(version, _)| ds.version == Some(version));
            if ds.value == orig.value
                && *name != g.name
                && ds.sym_type == STT_OBJECT
                && !is_version_lookup_key(name, ds.version)
                && !is_explicit_base
            {
                let off = d.dynstr.len() as u32;
                if cache_dynsym_hashes {
                    d.dynsym_hashes
                        .push(dynamic_symbol_hashes(name, hash_style));
                }
                d.dynstr.extend_from_slice(name);
                d.dynstr.push(0);
                d.copy_aliases.push((off, ci as u32, ds.sym_type, ds.size));
                copy_alias_versions.push(ds.version.map(|version| (dso, version)));
            }
        }
    }
    smark("copy-aliases");

    // Symbol versioning: assign an index to each (DSO, version) an import
    // binds to, grouped into per-DSO Verneed entries, and build the
    // versym array (one u16 per .dynsym entry). Undefined imports carry
    // their provider version. Ordinary definitions we export use their
    // output version-script node (or VER_NDX_GLOBAL).
    {
        let mut versym: Vec<u16> = vec![VER_NDX_LOCAL]; // null dynsym entry
        let mut per_dso: FxHashMap<u32, Vec<(u32, u16, u32)>> = FxHashMap::default();
        let mut seen: FxHashMap<(u32, &'static [u8]), u16> = FxHashMap::default();
        // The versym index space is SHARED between .gnu.version_d and
        // .gnu.version_r: the named verdef nodes above took 2..2+n, so
        // needed-version indices continue after them. Starting both at
        // 2 collided the spaces — found by zlib (version script +
        // versioned libc imports): free@GLIBC_2.2.5 read back as
        // free@ZLIB_1.2.0 and the loader refused to bind it.
        let mut next_ver: u16 = 2 + d
            .verdefs
            .iter()
            .filter(|v| v.flags & VER_FLG_BASE == 0)
            .count() as u16;
        let dynsyms = d.dynsyms.clone();
        for gidx in dynsyms {
            let g = &resolution.globals[gidx as usize];
            let ver = match dynamic_metadata(gidx) {
                // NO_DSO: a symbol left undefined in a shared library or
                // mentioned only by another DSO (no owning definition,
                // hence no version) — bound at load time.
                Some(metadata) if metadata.dso != bald_resolve::NO_DSO => dsos
                    [metadata.dso as usize]
                    .defs
                    .get(g.name)
                    .and_then(|s| s.version)
                    .map(|v| (metadata.dso, v)),
                _ => None,
            };
            match ver {
                Some((dso, v)) => {
                    let idx = *seen.entry((dso, v)).or_insert_with(|| {
                        let i = next_ver;
                        next_ver += 1;
                        let name_off = d.dynstr.len() as u32;
                        d.dynstr.extend_from_slice(v);
                        d.dynstr.push(0);
                        per_dso
                            .entry(dso)
                            .or_default()
                            .push((elf_hash(v), i, name_off));
                        i
                    });
                    versym.push(idx);
                }
                // A defined export carries the version its --version-script
                // node assigned (else the base/global version).
                None => versym.push(export_ver.get(&gidx).copied().unwrap_or(VER_NDX_GLOBAL)),
            }
        }
        for version in copy_alias_versions {
            match version {
                Some((dso, v)) => {
                    let idx = *seen.entry((dso, v)).or_insert_with(|| {
                        let i = next_ver;
                        next_ver += 1;
                        let name_off = d.dynstr.len() as u32;
                        d.dynstr.extend_from_slice(v);
                        d.dynstr.push(0);
                        per_dso
                            .entry(dso)
                            .or_default()
                            .push((elf_hash(v), i, name_off));
                        i
                    });
                    versym.push(idx);
                }
                None => versym.push(VER_NDX_GLOBAL),
            }
        }
        // RELR bare version dependency: add GLIBC_ABI_DT_RELR to the
        // providing DSO's verneed. No versym references it — it exists
        // only so the loader verifies DT_RELR support before mapping.
        if let Some(dso) = relr_provider {
            const RELR_VER: &[u8] = b"GLIBC_ABI_DT_RELR";
            seen.entry((dso, RELR_VER)).or_insert_with(|| {
                let i = next_ver;
                next_ver += 1;
                let name_off = d.dynstr.len() as u32;
                d.dynstr.extend_from_slice(RELR_VER);
                d.dynstr.push(0);
                per_dso
                    .entry(dso)
                    .or_default()
                    .push((elf_hash(RELR_VER), i, name_off));
                i
            });
        }
        // Emit versioning if any import is versioned or we define our own
        // versions (a --version-script with named nodes).
        if next_ver > 2 || !d.verdefs.is_empty() {
            d.versym = versym;
            // Verneed entries in DSO order for determinism.
            for (dso, obj) in dsos.iter().enumerate() {
                if let Some(auxes) = per_dso.remove(&(dso as u32)) {
                    let soname_off = d.dynstr.len() as u32;
                    d.dynstr.extend_from_slice(obj.soname.as_bytes());
                    d.dynstr.push(0);
                    d.verneeds.push(VerNeed { soname_off, auxes });
                }
            }
        }
    }
    smark("versions");

    // Reserve .bss space for COPY-relocated objects (offsets for now;
    // converted to addresses once .bss has one). Copies of aliased DSO
    // symbols (same source address) share one .bss slot.
    if !d.copies.is_empty() {
        let bss = outsecs.get_sec(b".bss", SHF_ALLOC | SHF_WRITE, SHT_NOBITS);
        let mut by_src: FxHashMap<(u32, u64), u64> = FxHashMap::default();
        for i in 0..d.copies.len() {
            let gidx = d.copies[i].0;
            let metadata =
                dynamic_metadata(gidx).expect("COPY relocation without a dynamic provider");
            let dso = metadata.dso;
            let size = metadata.size;
            debug_assert_ne!(dso, bald_resolve::NO_DSO);
            let src_val = dsos[dso as usize]
                .defs
                .get(resolution.globals[gidx as usize].name)
                .map(|s| s.value)
                .unwrap_or(0);
            if let Some(&shared) = by_src.get(&(dso, src_val)) {
                d.copies[i].1 = shared;
                continue;
            }
            let align = if size >= 32 { 32 } else { 16 };
            let osec = &mut outsecs[bss as usize];
            osec.align = osec.align.max(align);
            osec.size = align_up(osec.size, align);
            d.copies[i].1 = osec.size;
            osec.size += size;
            by_src.insert((dso, src_val), d.copies[i].1);
        }
    }
    smark("copies");
    // Defined exports (copies + aliases for an executable, or the export
    // set for a shared library) occupy the dynsym tail; the preceding
    // entries (null + undefined imports) are not hashed.
    let defined = (d.copies.len() + d.exports.len()) as u32 + canonical_dynsyms;
    d.gnu_hash_nexports = defined + d.copy_aliases.len() as u32;
    d.gnu_hash_symoffset = 1 + d.dynsyms.len() as u32 - defined;
    Ok(d)
}
