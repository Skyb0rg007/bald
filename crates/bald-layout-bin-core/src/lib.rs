//! Classification fold and placement scatter for binary layout.

use anyhow::{Result, bail};
use rayon::prelude::*;

use bald_elf::*;
use bald_input_storage::{arena_slice, arena_slice_zeroed, par_collect_ok};
use bald_input_types::FileRef;
use bald_layout_bin_classify::{FileBin, PreClass, SecClass, classify_file, pack_file};
use bald_layout_bin_merge_core::*;
use bald_layout_bin_merge_dedup::{PreDedup, Prescanned, record_and_dedup};
use bald_layout_bin_merge_scan::{is_mergeable, scan_merge_sections_dispatch};
use bald_layout_bin_names::{
    incremental_pad_eligible, incremental_slot, is_linker_ir_section, is_placed,
    name_irrelevant_type, named_by_default_script, output_name_from,
};
use bald_layout_bin_script::{Contrib, ORPHAN_RANK, apply_script_order};
use bald_layout_bin_types::BinCore;
use bald_layout_types::*;

/// Passes A–C of binning (classify, fold, scatter) plus the concurrent
/// merge-section prescan — everything before the serial tail.
/// Direct-mapped slots for the fold's (name pointer, len) -> outsec cache.
/// A null key never matches a real name pointer, so zero-init is "empty".
const SEC_CACHE_BITS: u32 = 6;
const SEC_CACHE_SLOTS: usize = 1 << SEC_CACHE_BITS;

pub fn bin_core(
    files: &[FileRef],
    discarded: &[Option<Vec<bool>>],
    opts: &Options,
    deletions: &Deletions,
    pre: Option<PreClass>,
    prescanned_in: Option<Prescanned>,
) -> Result<BinCore> {
    let strip_debug = opts.strip_debug;
    let execstack = opts.execstack;
    let relocatable = opts.relocatable;
    let script = opts.script;

    let mut outsecs = OutSecs::default();
    let mut placements: Vec<&'static mut [Placement]>;
    let mut merge_inputs: Vec<(u32, u32)> = Vec::new();
    let mut property_inputs: Vec<(u32, u32)> = Vec::new();
    let mut riscv_attribute_inputs: Vec<(u32, u32)> = Vec::new();
    let mut priority_inputs: Vec<(u32, u32)> = Vec::new();
    let mut link_order_inputs: Vec<(u32, u32)> = Vec::new();
    let stack_exec;
    // Parallel binning pays for itself once there is enough classification
    // work; below the cutoff the single serial walk is cheaper than three
    // rayon passes. The threshold counts SECTIONS, not files: a 300-file C++
    // link built with -ffunction-sections carries ~60 sections per file with
    // ~130-byte mangled section names, and classifying it serially measured
    // ~7M instructions (20% of that link) on one core — the same per-file
    // count as a plain-C link a tenth the classify cost. -r always takes the
    // serial walk (it needs per-group add_unique placement).
    let total_sections: usize = files.iter().map(|o| o.sections.len()).sum();
    // BALD_BIN_PATH=serial|parallel overrides the cutoff. The two paths must
    // produce the same image byte for byte — that is the invariant the
    // parallel one is allowed to exist under — and a knob is how a test can
    // link the same inputs both ways and diff them.
    let forced = std::env::var("BALD_BIN_PATH").ok();
    let parallel = match forced.as_deref() {
        Some("serial") => false,
        Some("parallel") => true,
        _ => total_sections >= PARALLEL_BIN_SECTION_CUTOFF,
    };
    // --unique gives matching sections an output section each, which the
    // chunked parallel walk (one chunk per output name) cannot express; the
    // serial walk can, and a link asking for this is not asking for speed.
    if !relocatable && parallel && opts.unique.is_none() {
        // --- Parallel binning. Pass A classifies every file independently,
        // packing placed sections into per-file, per-output-name chunks with
        // relative offsets. Pass B is a cheap serial fold in command-line
        // order — intern each chunk's name, merge flags, align the chunk base
        // — so output-section numbering and every offset are identical to a
        // fully serial walk. Pass C scatters the final placements per file.
        let dbg = std::env::var_os("BALD_BIN_STATS").is_some();
        let mut t0 = std::time::Instant::now();
        let mut mark = |what: &str| {
            if dbg {
                let now = std::time::Instant::now();
                eprintln!("bin.{what}: {:.3} ms", (now - t0).as_secs_f64() * 1e3);
                t0 = now;
            }
        };
        // A pre-computed classification (overlapped with resolve in main)
        // is only valid for the un-relaxed, un-gc'd first layout pass —
        // callers pass None otherwise.
        let file_bins: Vec<&'static mut FileBin> = match pre {
            // Pre-pass computed earlier (overlapped with resolve); only the
            // cheap chunk packing runs here, against the CURRENT discard
            // masks — which may now include gc-sections' additions.
            Some(p) => {
                par_collect_ok(files.par_iter().enumerate().map(|(fi, obj)| {
                    let pf = p.per_file[fi];
                    pack_file(
                        fi,
                        obj,
                        script,
                        pf,
                        discarded[fi].as_deref(),
                        deletions,
                        opts.incremental,
                    )
                }))?
            }
            None => par_collect_ok(files.par_iter().enumerate().map(|(fi, obj)| {
                classify_file(
                    fi,
                    obj,
                    discarded[fi].as_deref(),
                    strip_debug,
                    deletions,
                    opts.incremental,
                    script,
                )
            }))?,
        };
        mark("classify");
        stack_exec = execstack.unwrap_or_else(|| file_bins.iter().any(|fb| fb.stack_exec));

        // Merge inputs are known as soon as classification is (deterministic
        // file order), so the heavy merge-section scan can run CONCURRENTLY
        // with the serial chunk fold below — the fold reads none of it, and
        // draining the workers through a serial stretch was measured idle
        // time on every -g link.
        for (fi, fb) in file_bins.iter().enumerate() {
            for &shndx in fb.merge_secs {
                merge_inputs.push((fi as u32, shndx));
            }
            priority_inputs.extend(fb.priority_secs.iter().map(|&shndx| (fi as u32, shndx)));
            link_order_inputs.extend(fb.link_order_secs.iter().map(|&shndx| (fi as u32, shndx)));
        }

        // Serial fold: chunk bases, in file order. Chunk names are the
        // canonical `output_name` constants for almost every section, so a
        // pointer-identity cache resolves repeat names without touching
        // the by_name hash map — with thousands of files, hashing the same
        // dozen names per file was several percent of the link. The cache
        // is a fixed direct-mapped table, NOT a growing list: non-canonical
        // names (`.debug_*`, `.comment`, ...) have a distinct pointer per
        // file that never recurs, and appending each one made the old
        // linear scan quadratic — 15% of a 300-file C++ -g link.
        let mut sec_cache: [(usize, usize, u32); SEC_CACHE_SLOTS] = [(0, 0, 0); SEC_CACHE_SLOTS];
        let mut has_eh_frame = false;
        let mut chunk_places: Vec<&'static [(u32, u64)]> = Vec::with_capacity(files.len());
        let fold = |outsecs: &mut OutSecs,
                    chunk_places: &mut Vec<&'static [(u32, u64)]>,
                    property_inputs: &mut Vec<(u32, u32)>,
                    riscv_attribute_inputs: &mut Vec<(u32, u32)>,
                    has_eh_frame: &mut bool,
                    sec_cache: &mut [(usize, usize, u32); SEC_CACHE_SLOTS]| {
            for (fi, fb) in file_bins.iter().enumerate() {
                let chunks = fb.chunks.as_slice();
                let places = arena_slice_zeroed::<(u32, u64)>(chunks.len());
                for (ci, c) in chunks.iter().enumerate() {
                    let key = (c.name.as_ptr() as usize, c.name.len());
                    let slot =
                        key.0.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> (usize::BITS - SEC_CACHE_BITS);
                    let e = &mut sec_cache[slot];
                    let idx = if (e.0, e.1) == key {
                        e.2
                    } else {
                        let idx = outsecs.get_sec(c.name, c.first_flags, c.sh_type);
                        *e = (key.0, key.1, idx);
                        idx
                    };
                    let osec = &mut outsecs[idx as usize];
                    osec.flags |= c.wx;
                    if osec.sh_type == SHT_NOBITS && c.sh_type != SHT_NOBITS {
                        osec.sh_type = c.sh_type;
                    }
                    osec.align = osec.align.max(c.align);
                    osec.size = align_up(osec.size, c.align);
                    places[ci] = (idx, osec.size);
                    osec.size += c.size;
                }
                chunk_places.push(places);
                *has_eh_frame |= fb.has_eh_frame;
                // Side-band inputs, still gathered in deterministic file
                // order (merge inputs were collected before the fold).
                for &shndx in fb.special_secs {
                    let shndx = shndx as usize;
                    match fb.classes[shndx] {
                        SecClass::Property => property_inputs.push((fi as u32, shndx as u32)),
                        SecClass::RiscvAttrs => {
                            riscv_attribute_inputs.push((fi as u32, shndx as u32));
                        }
                        _ => {}
                    }
                }
            }
        };
        if let Some(ps) = &prescanned_in {
            // Computed concurrently with the gc mark; both sides derive the
            // merge-input list identically from the classification pre-pass.
            // Fragment filtering happens only after this identity check.
            debug_assert_eq!(ps.merge_inputs, merge_inputs);
        }
        if dbg {
            let mut sz: Vec<u64> = merge_inputs
                .iter()
                .map(|&(f, sh)| files[f as usize].sections[sh as usize].sh_size)
                .collect();
            sz.sort_unstable_by(|a, b| b.cmp(a));
            let tot: u64 = sz.iter().sum();
            let top: u64 = sz.iter().take(16).sum();
            eprintln!(
                "bin.merge_inputs: {} sections, {:.1} MB total, top16 {:.1} MB ({:.0}%), largest {:.2} MB",
                sz.len(),
                tot as f64 / 1e6,
                top as f64 / 1e6,
                100.0 * top as f64 / tot.max(1) as f64,
                sz.first().copied().unwrap_or(0) as f64 / 1e6
            );
        }
        let prescanned: Option<PreDedup>;
        if let Some(ps) = prescanned_in {
            fold(
                &mut outsecs,
                &mut chunk_places,
                &mut property_inputs,
                &mut riscv_attribute_inputs,
                &mut has_eh_frame,
                &mut sec_cache,
            );
            prescanned = Some(ps.dedup);
        } else {
            // The two arms and the dedup that follows are timed separately:
            // one `fold` mark over all three hid which of them was the 2.3 ms.
            let (ft, r) = rayon::join(
                || {
                    let t = std::time::Instant::now();
                    fold(
                        &mut outsecs,
                        &mut chunk_places,
                        &mut property_inputs,
                        &mut riscv_attribute_inputs,
                        &mut has_eh_frame,
                        &mut sec_cache,
                    );
                    t.elapsed()
                },
                || {
                    let t = std::time::Instant::now();
                    let r = scan_merge_sections_dispatch(files, &merge_inputs);
                    (r, t.elapsed())
                },
            );
            let (r, st) = r;
            let dt = std::time::Instant::now();
            // Dedup here too: bin_core runs inside resolve's window on
            // non-gc links, so the whole content half of the merge phase
            // stays off layout's critical path.
            prescanned = Some(record_and_dedup(files, &merge_inputs, r?));
            if dbg {
                eprintln!(
                    "bin.fold_serial: {:.3} ms  bin.merge_scan: {:.3} ms  bin.dedup_frags: {:.3} ms",
                    ft.as_secs_f64() * 1e3,
                    st.as_secs_f64() * 1e3,
                    dt.elapsed().as_secs_f64() * 1e3
                );
            }
        }

        mark("fold");
        // Pass C: final placements per file (parallel scatter).
        placements = files
            .par_iter()
            .enumerate()
            .map(|(fi, _)| {
                let fb = &file_bins[fi];
                let places = &chunk_places[fi];
                let out = arena_slice(
                    fb.classes.len(),
                    Placement {
                        out_sec: DROPPED,
                        offset: 0,
                    },
                );
                let placement = |_shndx: usize, class: SecClass| match class {
                    SecClass::Dropped | SecClass::Property => Placement {
                        out_sec: DROPPED,
                        offset: 0,
                    },
                    SecClass::Merge => Placement {
                        out_sec: MERGE_SEC,
                        offset: 0,
                    },
                    SecClass::EhFrame => Placement {
                        out_sec: EH_FRAME_SEC,
                        offset: 0,
                    },
                    SecClass::RiscvAttrs => Placement {
                        out_sec: DROPPED,
                        offset: 0,
                    },
                    SecClass::Normal { chunk, rel } => {
                        let (idx, base) = places[chunk as usize];
                        Placement {
                            out_sec: idx,
                            offset: base + rel as u64,
                        }
                    }
                };
                if let Some(active) = fb.active_secs {
                    for (shndx, _) in active.iter() {
                        out[shndx] = placement(shndx, fb.classes[shndx]);
                    }
                } else {
                    for (shndx, &class) in fb.classes.iter().enumerate() {
                        out[shndx] = placement(shndx, class);
                    }
                }
                out
            })
            .collect();
        mark("scatter");
        // A script needs the contributions of the sections it named, in one
        // list, to replay each output section's body over them. The per-file
        // half is parallel; only the sort and the plan build are serial, and
        // both are proportional to what the script actually claimed.
        let script_plans = match script {
            None => Vec::new(),
            Some(sc) => {
                let named: rustc_hash::FxHashSet<u32> = outsecs
                    .secs
                    .iter()
                    .enumerate()
                    .filter(|(_, o)| sc.output(o.name).is_some())
                    .map(|(i, _)| i as u32)
                    .collect();
                let per_file: Vec<Vec<Contrib>> = files
                    .par_iter()
                    .enumerate()
                    .map(|(fi, obj)| {
                        let fb = &file_bins[fi];
                        let places = &chunk_places[fi];
                        let mut out = Vec::new();
                        let mut visit = |shndx: usize| {
                            let SecClass::Normal { chunk, .. } = fb.classes[shndx] else {
                                return;
                            };
                            let (out_sec, _) = places[chunk as usize];
                            if !named.contains(&out_sec) {
                                return;
                            }
                            let c = &fb.chunks.as_slice()[chunk as usize];
                            let shdr = &obj.sections[shndx];
                            let (sec_size, align) = obj.section_geometry(shndx);
                            let sec_size = sec_size - deletions.total(fi as u32, shndx as u32);
                            let advance = if opts.incremental
                                && incremental_pad_eligible(shdr.sh_type, shdr.sh_flags, c.name)
                            {
                                incremental_slot(sec_size)
                            } else {
                                sec_size
                            };
                            out.push(Contrib {
                                out_sec,
                                rank: c.rank,
                                name: obj.section_name(shdr),
                                file: fi as u32,
                                shndx: shndx as u32,
                                align,
                                advance,
                            });
                        };
                        match fb.active_secs {
                            Some(active) => {
                                for (shndx, _) in active.iter() {
                                    visit(shndx);
                                }
                            }
                            None => {
                                for shndx in 0..fb.classes.len() {
                                    visit(shndx);
                                }
                            }
                        }
                        out
                    })
                    .collect();
                // One allocation, one memcpy per file: `flatten().collect()`
                // cannot know the total and regrows a megabyte-scale buffer
                // several times on a link this size.
                let total: usize = per_file.iter().map(|v| v.len()).sum();
                let mut contribs: Vec<Contrib> = Vec::with_capacity(total);
                for v in &per_file {
                    contribs.extend_from_slice(v);
                }
                apply_script_order(sc, &mut outsecs, &contribs, opts, files, &link_order_inputs)?
            }
        };
        mark("script_plans");
        return Ok(BinCore {
            outsecs,
            placements,
            script_plans,
            merge_inputs,
            property_inputs,
            riscv_attribute_inputs,
            priority_inputs,
            link_order_inputs,
            stack_exec,
            has_eh_frame,
            prescanned,
        });
    }

    // --- The original serial walk: -r links, script links, and small links.
    let mut contribs: Vec<Contrib> = Vec::new();
    stack_exec = execstack.unwrap_or_else(|| {
        files.iter().any(|obj| {
            obj.sections.iter().any(|s| {
                s.sh_type == SHT_PROGBITS
                    && s.sh_flags & SHF_EXECINSTR != 0
                    && obj.section_name(s) == b".note.GNU-stack"
            })
        })
    });
    placements = Vec::with_capacity(files.len());
    let mut has_eh_frame = false;
    for (file_idx, obj) in files.iter().enumerate() {
        let file_placements = arena_slice(
            obj.sections.len(),
            Placement {
                out_sec: DROPPED,
                offset: 0,
            },
        );
        let comdat_mask = discarded[file_idx].as_deref();
        // Under -r, members of surviving COMDAT groups must remain whole
        // sections so the re-emitted SHT_GROUP can reference them; bin them
        // into their own (unmerged) output sections.
        let mut group_member = vec![false; obj.sections.len()];
        if relocatable {
            for (gsec, _) in obj
                .sections
                .iter()
                .enumerate()
                .filter(|(_, shdr)| shdr.sh_type == SHT_GROUP)
            {
                let content = obj.group_content(gsec)?;
                if content.first().is_none_or(|&f| f & GRP_COMDAT == 0) {
                    continue;
                }
                let survives = !content[1..]
                    .iter()
                    .any(|&m| comdat_mask.is_some_and(|msk| msk[m as usize]));
                if survives {
                    for &m in &content[1..] {
                        if (m as usize) < group_member.len() {
                            group_member[m as usize] = true;
                        }
                    }
                }
            }
        }
        for (shndx, shdr) in obj.sections.iter().enumerate() {
            let comdat_dropped = comdat_mask.is_some_and(|m| m[shndx]);
            if name_irrelevant_type(shdr.sh_type) || comdat_dropped {
                file_placements[shndx] = Placement {
                    out_sec: DROPPED,
                    offset: 0,
                };
                continue;
            }
            // Legacy -gz=zlib-gnu sections decompress at parse; their output
            // section carries the modern name (.zdebug_info → .debug_info),
            // since the contents are no longer in the ZLIB-header format.
            let in_name = match obj.section_name(shdr) {
                n if n.starts_with(b".zdebug_")
                    && obj
                        .decompressed
                        .is_some_and(|m| m.contains_key(&(shndx as u32))) =>
                {
                    let renamed = [b".debug_", &n[b".zdebug_".len()..]].concat();
                    Box::leak(renamed.into_boxed_slice()) as &'static [u8]
                }
                n => n,
            };
            if !is_placed(shdr, in_name, strip_debug)
                && !(relocatable
                    && (is_linker_ir_section(in_name)
                        || shdr.sh_flags & SHF_EXCLUDE != 0
                        // A `-r` output is an input to a later link, and
                        // that link is the one meant to deliver the message.
                        || in_name.starts_with(b".gnu.warning.")))
            {
                file_placements[shndx] = Placement {
                    out_sec: DROPPED,
                    offset: 0,
                };
                continue;
            }
            // Where the script sends this section, asked once: the answer
            // is a walk over its input specs, and the walk below needs it
            // too. `/DISCARD/` outranks every special case in between — a
            // script that discards `.note.*` means the merged property note
            // as well.
            let script_place = script.and_then(|sc| sc.place(obj.name, in_name, shdr.sh_flags));
            if script_place == Some(bald_script::Place::Discard) {
                file_placements[shndx] = Placement {
                    out_sec: DROPPED,
                    offset: 0,
                };
                continue;
            }
            // A section a script explicitly routed is placed where the
            // script put it, whole: the dedup machinery names output
            // sections for itself, deep inside a parallel scan that never
            // sees the script, and its fragments would land at the end of
            // the output section rather than between the specs that asked
            // for them — inside any symbols the script wrapped around them.
            // Everything the script did NOT name still deduplicates, which
            // is what keeps an `INSERT` script's ordinary `.rodata` from
            // growing by every duplicated string in the link.
            //
            // Gate on the SHF_MERGE flag before fetching the section bytes and
            // relocations: is_mergeable needs them, but only ~1% of sections
            // are mergeable, and `&&` short-circuits, so the other 99% skip the
            // section_bytes hashmap lookup and the relas_for slice build.
            if !relocatable
                && !matches!(script_place, Some(bald_script::Place::Into { .. }))
                && shdr.sh_flags & SHF_MERGE != 0
                && is_mergeable(
                    shdr,
                    obj.section_bytes(shndx)?,
                    !obj.relas_for(shndx)?.is_empty(),
                )
            {
                merge_inputs.push((file_idx as u32, shndx as u32));
                file_placements[shndx] = Placement {
                    out_sec: MERGE_SEC,
                    offset: 0,
                };
                continue;
            }
            // Program property notes are not concatenated: their properties
            // merge (AND for feature bits, OR for ISA sets) into one
            // synthetic note built below.
            if in_name == b".note.gnu.property" {
                property_inputs.push((file_idx as u32, shndx as u32));
                file_placements[shndx] = Placement {
                    out_sec: DROPPED,
                    offset: 0,
                };
                continue;
            }
            if in_name == b".riscv.attributes" {
                riscv_attribute_inputs.push((file_idx as u32, shndx as u32));
                file_placements[shndx] = Placement {
                    out_sec: DROPPED,
                    offset: 0,
                };
                continue;
            }
            if !relocatable
                && (in_name == b".eh_frame"
                    || (in_name.starts_with(b".eh_frame") && in_name.get(9) == Some(&b'.')))
            {
                file_placements[shndx] = Placement {
                    out_sec: EH_FRAME_SEC,
                    offset: 0,
                };
                has_eh_frame = true;
                continue;
            }
            // A relocatable output is an input to a later link, and every
            // input section name it collapses is granularity that link can
            // never get back. GNU ld merges only exactly-equal names in -r,
            // so `.text.dead_alpha` stays its own section and a later
            // --gc-sections can still drop it; collapsing it into `.text`
            // fused the live and dead functions into one indivisible blob and
            // the final link kept all of them.
            let mut name = if relocatable {
                in_name
            } else {
                output_name_from(obj.name, in_name)
            };
            // A SECTIONS command decides where this section goes; only the
            // sections it never names fall back to the rule above.
            let mut rank = ORPHAN_RANK;
            if let Some(bald_script::Place::Into {
                name: into,
                rank: r,
                ..
            }) = script_place
            {
                name = into;
                rank = r;
            }
            let init_name = output_name_from(obj.name, in_name);
            if init_name == b".init_array" || init_name == b".fini_array" {
                // A relocatable output is an input to a later link, and the
                // number in `.init_array.00101` is that link's sort key.
                // Collapsing the suffix here spends it: the entries keep
                // their order among themselves and lose it against every
                // other object, so a two-stage build initializes in the
                // wrong order, still links, and still runs. GNU ld keeps
                // each priority section distinct in `-r` output for exactly
                // this reason. Only the final link may collapse them.
                if !relocatable && script.is_none() {
                    priority_inputs.push((file_idx as u32, shndx as u32));
                }
            }
            if shdr.sh_flags & SHF_LINK_ORDER != 0 {
                link_order_inputs.push((file_idx as u32, shndx as u32));
            }
            // Bare `--unique`: an orphan input section gets an output
            // section to itself. Under a SECTIONS command an orphan is what
            // the script did not name; without one it is what ld's built-in
            // script does not name, which is the same question asked of a
            // script nobody wrote down.
            // Lazily, because answering it means walking the default
            // script's name table and nothing else on the link needs the
            // answer: the flag is off in every ordinary one.
            let orphan = || {
                if script.is_some() {
                    script_place.is_none()
                } else {
                    !named_by_default_script(in_name)
                }
            };
            let idx = if group_member[shndx]
                || (opts.unique_orphans && orphan())
                || opts.unique.as_ref().is_some_and(|p| p.matches(in_name))
            {
                outsecs.add_unique(in_name, shdr.sh_flags, shdr.sh_type)
            } else {
                outsecs.get_sec(name, shdr.sh_flags, shdr.sh_type)
            };
            let osec = &mut outsecs[idx as usize];
            // Merge flags; a NOBITS output section becomes PROGBITS if any
            // contributor has file contents.
            osec.flags |= shdr.sh_flags & (SHF_WRITE | SHF_EXECINSTR);
            if relocatable {
                // Everything else a contributor declared travels too. Dropping
                // SHF_MERGE|SHF_STRINGS and the entsize left `.rodata.str1.8`
                // looking like plain data, so the final link could no longer
                // merge the strings a staged bundle had duplicated — 90 bytes
                // of `.rodata` where GNU ld's partial yielded 53, and no way
                // to recover it downstream.
                osec.flags |= shdr.sh_flags;
                osec.entsize = osec.entsize.max(shdr.sh_entsize);
            }
            if osec.sh_type == SHT_NOBITS && shdr.sh_type != SHT_NOBITS {
                osec.sh_type = shdr.sh_type;
            }
            let (sec_size, align) = obj.section_geometry(shndx);
            // riscv relaxation removes bytes from this section; its output is
            // that much shorter (zero for every non-relaxed section).
            let sec_size = sec_size - deletions.total(file_idx as u32, shndx as u32);
            if !align.is_power_of_two() {
                bail!(
                    "{}: section alignment {} is not a power of two",
                    obj.name,
                    align
                );
            }
            osec.align = osec.align.max(align);
            osec.size = align_up(osec.size, align);
            file_placements[shndx] = Placement {
                out_sec: idx,
                offset: osec.size,
            };
            let advance = if opts.incremental
                && incremental_pad_eligible(shdr.sh_type, shdr.sh_flags, name)
            {
                incremental_slot(sec_size)
            } else {
                sec_size
            };
            osec.size += advance;
            if script.is_some() {
                contribs.push(Contrib {
                    out_sec: idx,
                    rank,
                    name: in_name,
                    file: file_idx as u32,
                    shndx: shndx as u32,
                    align,
                    advance,
                });
            }
        }
        placements.push(file_placements);
    }
    // The walk laid every output section out in input order. Where a script
    // named the section, its input specs decide the order instead: replay
    // the section's body over the contributions it collected.
    let script_plans = match script {
        Some(sc) => {
            apply_script_order(sc, &mut outsecs, &contribs, opts, files, &link_order_inputs)?
        }
        None => Vec::new(),
    };
    Ok(BinCore {
        outsecs,
        placements,
        script_plans,
        merge_inputs,
        property_inputs,
        riscv_attribute_inputs,
        priority_inputs,
        link_order_inputs,
        stack_exec,
        has_eh_frame,
        prescanned: None,
    })
}
