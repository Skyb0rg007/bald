//! lld-link's data CRC of each input section (`bald_pdb_model::data_crc`),
//! for a PDB's section contributions. The relocation pass computes it as it
//! copies a section's bytes into the image, while they are in cache: read
//! again later, cold, the inputs' bytes cost a large link measurable time.
use bald_coff::CoffObject;
use std::sync::atomic::{AtomicU32, Ordering};

pub struct DataCrcs {
    /// Each object's first section's slot.
    starts: Vec<usize>,
    crcs: Vec<AtomicU32>,
}

impl DataCrcs {
    /// PDB contribution CRCs are collected during relocation, while bytes are hot.
    #[inline]
    pub fn for_debug(prepared: &crate::Prepared<'_>, objects: &[CoffObject<'_>]) -> Option<Self> {
        prepared
            .debug_plan
            .as_ref()
            .is_some_and(|debug| debug.has_pdb())
            .then(|| Self::new(objects))
    }

    pub fn new(objects: &[CoffObject<'_>]) -> DataCrcs {
        let mut starts = Vec::with_capacity(objects.len());
        let mut total = 0;
        for object in objects {
            starts.push(total);
            total += object.sections.len();
        }
        DataCrcs {
            starts,
            crcs: (0..total).map(|_| AtomicU32::new(0)).collect(),
        }
    }

    /// Compute and keep the CRC of `object`'s section `section`.
    pub fn record(&self, objects: &[CoffObject<'_>], object: usize, section: usize) {
        let header = &objects[object].sections[section];
        let crc = bald_pdb_model::data_crc(
            objects[object].data,
            header.pointer_to_raw_data,
            header.size_of_raw_data,
        );
        self.crcs[self.starts[object] + section].store(crc, Ordering::Relaxed);
    }

    /// The CRC [`DataCrcs::record`] kept.
    pub fn get(&self, object: usize, section: usize) -> u32 {
        self.crcs[self.starts[object] + section].load(Ordering::Relaxed)
    }
}
