//! Identical code folding (--icf): fold executable sections whose machine
//! code AND relocation structure are identical, so different-named clones
//! (C++ template instantiations across TUs, most famously) share one copy.
//!
//! Classic partition refinement: an initial class from the
//! relocation-masked content plus relocation structure, then iterate each
//! class through the CLASSES of its relocation targets until a fixpoint —
//! two sections are foldable iff their bytes match and their references
//! are pairwise equivalent, recursively. Final classes are then verified
//! by exact comparison (bytes, relocation metadata, targets) against the
//! representative, so a hash collision can only cost a fold, never
//! correctness.
//!
//! `safe` folds only sections proven address-insignificant by the
//! compiler's SHT_LLVM_ADDRSIG table (clang -faddrsig, the default);
//! objects without the table contribute no folds in safe mode — matching
//! lld. `all` folds everything identical and may legally change the
//! observable result of function-pointer equality comparisons; that is
//! the documented contract of the flag everywhere it exists.

use bald_elf::*;
use bald_input::FileRef;
use bald_resolve::{Definition, Resolution};
use rayon::prelude::*;
use rustc_hash::FxHashMap;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IcfMode {
    None,
    Safe,
    All,
}

/// (folded (file, shndx)) -> (representative (file, shndx)).
pub type Folds = Vec<((u32, u32), (u32, u32))>;

const SHT_LLVM_ADDRSIG: u32 = 0x6fff_4c03;

/// Bytes a relocation writes at its site, x86-64. The masked-content
/// digest zeroes exactly these; anything unknown masks 4 conservatively.
fn reloc_width(r_type: u32) -> usize {
    match r_type {
        R_X86_64_64 | R_X86_64_PC64 | 25 | 26 | 27 | 28 | 33 | 34 => 8, // GOTOFF64/GOTPC64/GOT64/GOTPCREL64/TPOFF64/DTPOFF64-class
        12 | 13 => 2,
        14 | 15 => 1,
        _ => 4,
    }
}

fn h(mut x: u64, v: u64) -> u64 {
    x ^= v;
    x = x.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    x ^ (x >> 29)
}

/// A relocation's target, pre-resolved once. `Cand` targets participate in
/// refinement; `Stable` tokens never change across rounds.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Target {
    /// (candidate index, offset within it): the referenced symbol's
    /// st_value — the addend is already folded into the stable part.
    Cand(u32, u64),
    Stable(u64),
}

struct Cand {
    file: u32,
    shndx: u32,
    /// Masked-content + structure digest (round-0 class seed).
    seed: u64,
    /// One entry per relocation, in table order.
    targets: Vec<Target>,
}

/// Address-significant section set for one file under `safe`: sections
/// containing any symbol listed in SHT_LLVM_ADDRSIG. Files WITHOUT the
/// table return None — every section is treated address-significant.
fn addrsig_sections(obj: &bald_input::ObjectFile) -> Option<Vec<bool>> {
    let (idx, _) = obj
        .sections
        .iter()
        .enumerate()
        .find(|(_, s)| s.sh_type == SHT_LLVM_ADDRSIG)?;
    let data = obj.section_bytes(idx).ok()?;
    let mut sig = vec![false; obj.sections.len()];
    let mut pos = 0usize;
    while pos < data.len() {
        // ULEB128 symbol index.
        let mut v: u64 = 0;
        let mut shift = 0u32;
        loop {
            let b = *data.get(pos)?;
            pos += 1;
            v |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                break;
            }
            shift += 7;
            if shift > 63 {
                return None;
            }
        }
        if (v as usize) < obj.symbols.len()
            && let Some(x) = obj.sym_real_shndx(v as usize)
            && (x as usize) < sig.len()
        {
            sig[x as usize] = true;
        }
    }
    Some(sig)
}

pub fn compute(
    files: &[FileRef],
    discarded: &[Option<Vec<bool>>],
    resolution: &Resolution,
    mode: IcfMode,
) -> Folds {
    if mode == IcfMode::None {
        return Vec::new();
    }
    // --- Candidate collection.
    let per_file: Vec<Vec<u32>> = files
        .par_iter()
        .enumerate()
        .map(|(fi, obj)| {
            let sig = if mode == IcfMode::Safe {
                match addrsig_sections(obj) {
                    Some(s) => Some(s),
                    // No addrsig table: nothing in this object is provably
                    // address-insignificant.
                    None => return Vec::new(),
                }
            } else {
                None
            };
            let dead = discarded[fi].as_deref();
            obj.sections
                .iter()
                .enumerate()
                .filter(|(si, s)| {
                    // Whole functions only: .text / .text.*. This
                    // structurally excludes .init/.fini, whose sections are
                    // FRAGMENTS the linker concatenates positionally —
                    // folding crtn.o's .fini epilogue into its .init
                    // epilogue (byte-identical!) was the first thing --icf
                    // tried on a real glibc link, and _dl_fini jumped into
                    // the void.
                    let name = obj.section_name(s);
                    (name == b".text" || name.starts_with(b".text."))
                        && s.sh_type == SHT_PROGBITS
                        && s.sh_flags & SHF_EXECINSTR != 0
                        && s.sh_flags & SHF_ALLOC != 0
                        && s.sh_flags & SHF_WRITE == 0
                        && s.sh_size > 0
                        && !dead.is_some_and(|d| d[*si])
                        && !sig.as_ref().is_some_and(|g| g[*si])
                })
                .map(|(si, _)| si as u32)
                .collect()
        })
        .collect();
    let mut cand_id: FxHashMap<(u32, u32), u32> = FxHashMap::default();
    let mut order: Vec<(u32, u32)> = Vec::new();
    for (fi, secs) in per_file.iter().enumerate() {
        for &si in secs {
            cand_id.insert((fi as u32, si), order.len() as u32);
            order.push((fi as u32, si));
        }
    }
    if order.len() < 2 {
        return Vec::new();
    }

    // --- Per-candidate digest + resolved target list. A candidate whose
    // relocations can't be walked cleanly is simply not folded.
    let cands: Vec<Option<Cand>> = order
        .par_iter()
        .map(|&(fi, si)| {
            let obj = &files[fi as usize];
            let bytes = obj.section_bytes(si as usize).ok()?;
            let relas = obj.relas_for(si as usize).ok()?;
            let mut seed = h(0xB0_1D, bytes.len() as u64);
            // Masked content: hash the gaps between relocation sites.
            let mut pos = 0usize;
            let hash_gap = |from: usize, to: usize, seed: &mut u64| {
                // Sites can abut or overlap (and need not be sorted in
                // pathological objects); an empty or inverted gap hashes
                // nothing.
                let to = to.min(bytes.len());
                let from = from.min(to);
                for &b in &bytes[from..to] {
                    *seed = h(*seed, b as u64);
                }
            };
            let mut targets = Vec::with_capacity(relas.len());
            for r in relas {
                let off = r.r_offset as usize;
                let w = reloc_width(r.rtype());
                hash_gap(pos, off, &mut seed);
                pos = off + w;
                seed = h(seed, r.r_offset);
                seed = h(seed, r.rtype() as u64);
                seed = h(seed, r.r_addend as u64);
                // Resolve the target once.
                let si_idx = r.sym() as usize;
                if si_idx >= obj.symbols.len() {
                    return None;
                }
                let t = if si_idx < obj.first_global {
                    match obj.sym_real_shndx(si_idx) {
                        Some(x) => {
                            let v = obj.symbols[si_idx].st_value;
                            match cand_id.get(&(fi, x)) {
                                Some(&c) => Target::Cand(c, v),
                                None => Target::Stable(h(h(h(1, fi as u64), x as u64), v)),
                            }
                        }
                        None => Target::Stable(h(2, obj.symbols[si_idx].st_value)),
                    }
                } else {
                    let gidx =
                        resolution.file_globals[fi as usize][si_idx - obj.first_global];
                    match resolution.globals[gidx as usize].def {
                        Definition::Section(sr) => {
                            let dobj = &files[sr.file as usize];
                            match dobj.sym_real_shndx(sr.sym as usize) {
                                Some(x) => {
                                    let v = dobj.symbols[sr.sym as usize].st_value;
                                    match cand_id.get(&(sr.file, x)) {
                                        Some(&c) => Target::Cand(c, v),
                                        None => Target::Stable(h(
                                            h(h(3, sr.file as u64), x as u64),
                                            v,
                                        )),
                                    }
                                }
                                None => Target::Stable(h(4, gidx as u64)),
                            }
                        }
                        _ => Target::Stable(h(5, gidx as u64)),
                    }
                };
                targets.push(t);
            }
            hash_gap(pos, bytes.len(), &mut seed);
            Some(Cand { file: fi, shndx: si, seed, targets })
        })
        .collect();

    // --- Partition refinement over class hashes.
    let n = cands.len();
    let mut class: Vec<u64> = cands
        .iter()
        .map(|c| c.as_ref().map_or(0, |c| c.seed))
        .collect();
    let mut distinct_prev = 0usize;
    for _round in 0..16 {
        let next: Vec<u64> = (0..n)
            .into_par_iter()
            .map(|i| {
                let Some(c) = &cands[i] else { return 0 };
                let mut x = class[i];
                for t in &c.targets {
                    x = match *t {
                        Target::Cand(j, off) => h(h(x, class[j as usize]), off),
                        Target::Stable(s) => h(x, s),
                    };
                }
                x
            })
            .collect();
        class = next;
        let mut sorted = class.clone();
        sorted.sort_unstable();
        sorted.dedup();
        if sorted.len() == distinct_prev {
            break;
        }
        distinct_prev = sorted.len();
    }

    // --- Group, verify exactly against each group's representative.
    let mut groups: FxHashMap<u64, Vec<u32>> = FxHashMap::default();
    for (i, c) in cands.iter().enumerate() {
        if c.is_some() {
            groups.entry(class[i]).or_default().push(i as u32);
        }
    }
    let equal_exact = |a: u32, b: u32| -> bool {
        let (ca, cb) = (cands[a as usize].as_ref().unwrap(), cands[b as usize].as_ref().unwrap());
        let (oa, ob) = (&files[ca.file as usize], &files[cb.file as usize]);
        let (sa, sb) = (&oa.sections[ca.shndx as usize], &ob.sections[cb.shndx as usize]);
        if sa.sh_size != sb.sh_size || sa.sh_addralign != sb.sh_addralign {
            return false;
        }
        let (ba, bb) = match (
            oa.section_bytes(ca.shndx as usize),
            ob.section_bytes(cb.shndx as usize),
        ) {
            (Ok(x), Ok(y)) => (x, y),
            _ => return false,
        };
        let (ra, rb) = match (oa.relas_for(ca.shndx as usize), ob.relas_for(cb.shndx as usize)) {
            (Ok(x), Ok(y)) => (x, y),
            _ => return false,
        };
        if ra.len() != rb.len() || ca.targets.len() != cb.targets.len() {
            return false;
        }
        // Bytes between relocation sites must match exactly.
        let mut pos = 0usize;
        for (x, y) in ra.iter().zip(rb.iter()) {
            if x.r_offset != y.r_offset
                || x.rtype() != y.rtype()
                || x.r_addend != y.r_addend
            {
                return false;
            }
            let off = x.r_offset as usize;
            if ba.get(pos..off.min(ba.len())) != bb.get(pos..off.min(bb.len())) {
                return false;
            }
            pos = off + reloc_width(x.rtype());
        }
        if ba.get(pos.min(ba.len())..) != bb.get(pos.min(bb.len())..) {
            return false;
        }
        // Targets: identical stable token, or same final class + offset.
        ca.targets.iter().zip(cb.targets.iter()).all(|(x, y)| match (x, y) {
            (Target::Stable(p), Target::Stable(q)) => p == q,
            (Target::Cand(p, po), Target::Cand(q, qo)) => {
                class[*p as usize] == class[*q as usize] && po == qo
            }
            _ => false,
        })
    };
    let mut folds: Folds = Vec::new();
    let mut gs: Vec<(&u64, &Vec<u32>)> = groups.iter().collect();
    gs.sort_by_key(|(k, _)| **k);
    for (_, members) in gs {
        if members.len() < 2 {
            continue;
        }
        // Deterministic representative: lowest (file, shndx).
        let mut m = members.clone();
        m.sort_by_key(|&i| order[i as usize]);
        let rep = m[0];
        for &i in &m[1..] {
            if equal_exact(rep, i) {
                folds.push((order[i as usize], order[rep as usize]));
            }
        }
    }
    folds
}
