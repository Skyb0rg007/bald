//! A replacing GNU script collects unwind inputs unless a GC root retains them.
use crate::Live;
use bald_input_types::{FileRef, InputSectionId};

/// Trace personality/LSDA dependencies first, as GNU does even for a swept
/// table. KEEP, retained sections and ordinary symbol roots already mark Live.
/// Ordinary/default and INSERT scripts do not enter this path.
#[cold]
pub fn sweep(live: &Live, files: &[FileRef<'_>], discarded: &mut [Option<Vec<bool>>]) {
    for (fi, object) in files.iter().enumerate() {
        for (si, header) in object.sections.iter().enumerate() {
            let name = object.section_name(header);
            if (name == b".eh_frame" || name.starts_with(b".eh_frame."))
                && !live.get(InputSectionId::from_usize_unchecked(fi, si))
            {
                discarded[fi].get_or_insert_with(|| vec![false; object.sections.len()])[si] = true;
            }
        }
    }
}
