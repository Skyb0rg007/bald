//! Bind data-copy digests before any output writer reads their bodies.
use bald_elf_types::SHF_ALLOC;
use bald_input_cache_state as cache;
use bald_input_types::FileRef;
use bald_output_apply_types::Job;

fn input_hash_plans<'link>(
    cache: cache::CacheRecorder<'link>,
) -> Option<&'link bald_input_copy_hash::Plans<'link>> {
    Some(cache.copy_hashes()?.get_or_init(|| {
        cache.read().with_recorded_inputs(|notes| {
            bald_input_copy_hash::Plans::new(notes.iter().filter_map(|n| n.content_hash.plan()))
        })
    }))
}

pub fn prepare<'link>(
    cache: cache::CacheRecorder<'link>,
    files: &[FileRef<'link>],
    jobs: &[Job],
    fused: bool,
) {
    let Some(plans) = input_hash_plans(cache).filter(|p| !p.is_empty()) else {
        return;
    };
    let candidates: Vec<_> = files.iter().map(|f| plans.within(f.data)).collect();
    let sources = jobs.iter().filter_map(|job| {
        let file = job.section.file().index();
        if !candidates[file] {
            return None;
        }
        let object = files[file];
        let section = job.section.section().index();
        let header = &object.sections[section];
        if header.sh_type != bald_elf_types::SHT_PROGBITS
            || header.sh_flags != SHF_ALLOC | bald_elf_types::SHF_WRITE
        {
            return None;
        }
        let bytes = object.section_bytes(section).ok()?;
        (bytes.len() == job.output.len()).then_some((bytes.as_ptr() as usize, bytes.len()))
    });
    plans.prepare(sources, fused);
}

pub fn copy(cache: cache::CacheRecorder<'_>, source: &[u8], output: &mut [u8]) -> bool {
    source.len() >= bald_input_copy_hash::MIN_COPY_BYTES
        && input_hash_plans(cache).is_some_and(|p| p.copy(source, output))
}
