//! PE input identity and deliberately empty GNU script fragments.
mod buckets;
mod identity;
use anyhow::{Result, ensure};
use bald_coff::CoffObject;
use bald_script_sections::Sections;
use identity::file_identity;
use rayon::iter::{IntoParallelRefIterator as _, ParallelIterator as _};
use std::path::PathBuf;

/// Check exact PE target spellings; machine agreement is checked after loading.
pub fn target_machine(target: &str) -> Result<u16> {
    Ok(match target {
        "pei-x86-64" | "pe-x86-64" | "i386:x86-64" => 0x8664,
        "pei-i386" | "pe-i386" | "i386" => 0x14c,
        "pei-aarch64-little" | "pe-aarch64-little" | "aarch64" => 0xaa64,
        _ => anyhow::bail!("unsupported PE linker-script target `{target}`"),
    })
}

/// Only byte-identical candidates need a filesystem identity query. The fixed
/// sample separates ordinary inputs without hashing their whole contents or
/// adding per-file metadata syscalls to the normal loader.
#[derive(Default)]
pub struct Aliases {
    pub duplicates: Vec<(usize, usize)>,
    pub contents: rustc_hash::FxHashMap<usize, usize>,
}
pub fn identity_aliases(paths: &[PathBuf], data: &[&[u8]]) -> Aliases {
    if paths.len() < 2 {
        return Aliases::default();
    }
    let mut samples = rustc_hash::FxHashMap::<(usize, [u8; 16]), buckets::Bucket>::default();
    let mut next = None;
    let mut identities = rustc_hash::FxHashMap::default();
    let mut aliases = Aliases::default();
    // Reading each mapped input's tail faults its last page in: thousands of
    // inputs cost Blender ~150 ms on one thread, so sample them in parallel.
    let tails: Vec<[u8; 16]> = data
        .par_iter()
        .map(|bytes| {
            let mut sample = [0; 16];
            if bytes.len() >= 16 {
                sample.copy_from_slice(&bytes[bytes.len() - 16..]);
            } else {
                sample[..bytes.len()].copy_from_slice(bytes);
            }
            sample
        })
        .collect();
    for (i, (bytes, &sample)) in data.iter().zip(&tails).enumerate() {
        let bucket = samples.entry((bytes.len(), sample)).or_insert(buckets::Bucket::One(i));
        if let Some(candidate) = buckets::find(bucket, i, data, &mut next) {
            if bald_coff::is_coff(bytes) {
                aliases.contents.insert(bytes.as_ptr() as usize, data[candidate].as_ptr() as usize);
            }
            if let Some(first) = equal_file(&mut identities, paths, candidate, i) {
                aliases.duplicates.push((first, i));
            }
        }
    }
    aliases
}
/// Equal content shares one identity table, so distinct empty objects cost
/// one metadata query each rather than pairwise probes against earlier files.
#[cold]
fn equal_file(
    groups: &mut rustc_hash::FxHashMap<usize, rustc_hash::FxHashMap<(u64, u64), usize>>,
    paths: &[PathBuf],
    representative: usize,
    input: usize,
) -> Option<usize> {
    if paths[representative].as_os_str() == paths[input].as_os_str() {
        return Some(representative);
    }
    let identities = groups.entry(representative).or_insert_with(|| {
        file_identity(&paths[representative]).into_iter().map(|identity| (identity, representative)).collect()
    });
    let identity = file_identity(&paths[input])?;
    match identities.entry(identity) {
        std::collections::hash_map::Entry::Occupied(first) => Some(*first.get()),
        std::collections::hash_map::Entry::Vacant(first) => {
            first.insert(input);
            None
        }
    }
}

pub fn script(
    targets: &[String],
    arch: Option<&str>,
    _sections: Option<&Sections>,
    objects: &[CoffObject<'_>],
) -> Result<()> {
    for target in targets.iter().map(String::as_str).chain(arch) {
        ensure!(
            target_machine(target)? == objects[0].header.machine,
            "PE linker-script target `{target}` does not match the input machine"
        );
    }
    Ok(())
}
