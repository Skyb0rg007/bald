//! Prepare bounded patch fingerprints for direct encoding into the cache image.
use bald_input_cache_fingerprint::{PatchBlobInputs, PatchBlobPlan};
use bald_input_cache_state::Record;
use bald_input_fingerprint::{Fingerprint, RelaRecords, fingerprint_for_cache, size_dependencies};

#[derive(Clone, Copy)]
pub struct OutputGeometry {
    pub incremental: bool,
    /// With `incremental`: each `.text` section sits in a slot to grow in.
    pub slots: bool,
    pub has_dynsym: bool,
    pub symtab_off: u64,
    pub dynsym_off: u64,
}

pub enum Prepared {
    Encoded(Vec<u8>),
    Deferred { fingerprint: Box<Fingerprint>, len: usize },
}

impl Prepared {
    pub fn encoded_len(&self) -> usize {
        match self {
            Self::Encoded(bytes) => bytes.len(),
            Self::Deferred { len, .. } => *len,
        }
    }

    pub fn encode_into(&self, record: &Record<'_>, output: OutputGeometry, bytes: &mut [u8]) -> Option<()> {
        match self {
            Self::Encoded(encoded) if encoded.len() == bytes.len() => {
                bytes.copy_from_slice(encoded);
                Some(())
            }
            Self::Encoded(_) => None,
            Self::Deferred { fingerprint, len } if *len == bytes.len() => {
                plan(record, fingerprint, output)?.encode_into(bytes)
            }
            Self::Deferred { .. } => None,
        }
    }
}

fn plan<'a>(record: &'a Record<'_>, fingerprint: &'a Fingerprint, output: OutputGeometry) -> Option<PatchBlobPlan<'a>> {
    PatchBlobPlan::new(PatchBlobInputs {
        fingerprint,
        jobs: &record.jobs,
        deletions: &record.deletions,
        symtab_slots: &record.sym_slots,
        dynsym_slots: &record.dynsym_slots,
        fde_slots: &record.fde_slots,
        incremental: output.incremental,
        data: record.data,
        has_dynsym: output.has_dynsym,
        symtab_off: output.symtab_off,
        dynsym_off: output.dynsym_off,
    })
}

/// `immutable` permits later snapshot reads only from a private input generation.
/// Borrowed sources finish encoding before the caller's final identity check.
pub fn fresh(
    record: &Record<'_>,
    data: &[u8],
    output: OutputGeometry,
    immutable: bool,
) -> std::io::Result<(Option<Prepared>, bool)> {
    let mut placed = Vec::new();
    for job in &record.jobs {
        let index = job.section.index();
        if placed.len() <= index {
            placed.resize(index + 1, false);
        }
        placed[index] = true;
    }
    let Some(mut fingerprint) =
        fingerprint_for_cache(data, output.incremental, &|i| placed.get(i) == Some(&true), &record.opaque)
    else {
        return Ok((None, size_dependencies(record.data) != Some(false)));
    };
    // The fingerprint says which sections a layout pads by their names;
    // only the link knows whether this one did.
    for section in fingerprint.secs.iter_mut().filter(|_| !output.slots) {
        section.pad = false;
    }
    let sized = fingerprint.size_relocations;
    let Some(plan) = plan(record, &fingerprint, output) else {
        return Ok((None, sized));
    };
    let len = plan.encoded_len();
    let prepared = if immutable && retained_bytes(&fingerprint) <= len {
        Prepared::Deferred { fingerprint: Box::new(fingerprint), len }
    } else {
        let mut bytes = vec![0; len];
        plan.encode_into(&mut bytes)
            .ok_or_else(|| std::io::Error::other("patch cache write diverged from its plan"))?;
        Prepared::Encoded(bytes)
    };
    Ok((Some(prepared), sized))
}

// Keep no more fingerprint storage than the encoded buffer it replaces.
fn retained_bytes(fp: &Fingerprint) -> usize {
    let mut bytes = std::mem::size_of::<Fingerprint>() + 16;
    for (capacity, width) in [
        (fp.secs.capacity(), std::mem::size_of::<bald_input_fingerprint::SecFp>()),
        (fp.sym_sizes.capacity(), std::mem::size_of::<u32>()),
        (fp.rela_target.capacity(), std::mem::size_of::<Option<bald_input_types::SectionId>>()),
        (fp.eh.as_ref().map_or(0, |eh| eh.fdes.capacity()), std::mem::size_of::<bald_input_fingerprint::FdeRec>()),
    ] {
        bytes = bytes.saturating_add(capacity.saturating_mul(width));
    }
    for section in &fp.secs {
        if let Some(RelaRecords::Decoded(records)) = &section.rela {
            bytes = bytes.saturating_add(records.capacity());
        }
    }
    bytes
}
