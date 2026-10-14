//! Merge inputs indexed by file and section.

use crate::MergeInputId;

/// Merge inputs by file, each file's sorted by section: a lookup is a short
/// binary search instead of a slot for every input section of the link.
pub struct MergeIndex {
    starts: Vec<u32>,
    sections: Vec<(u32, MergeInputId)>,
}

impl MergeIndex {
    pub fn new(files: usize, sections: impl Iterator<Item = (usize, usize)>) -> Self {
        let mut keyed: Vec<(u32, u32, MergeInputId)> = (sections.enumerate())
            .map(|(si, (file, shndx))| {
                (
                    file as u32,
                    shndx as u32,
                    MergeInputId::from_usize_unchecked(si),
                )
            })
            .collect();
        keyed.sort_unstable_by_key(|&(file, shndx, _)| (file, shndx));
        let mut starts = vec![0u32; files + 1];
        for &(file, _, _) in &keyed {
            starts[file as usize + 1] += 1;
        }
        for file in 0..files {
            starts[file + 1] += starts[file];
        }
        let sections = keyed
            .into_iter()
            .map(|(_, shndx, id)| (shndx, id))
            .collect();
        Self { starts, sections }
    }

    pub fn file(&self, file: usize) -> &[(u32, MergeInputId)] {
        &self.sections[self.starts[file] as usize..self.starts[file + 1] as usize]
    }

    pub fn get(&self, file: usize, shndx: usize) -> Option<MergeInputId> {
        let sections = self.file(file);
        let at = sections
            .binary_search_by_key(&(shndx as u32), |&(s, _)| s)
            .ok()?;
        Some(sections[at].1)
    }
}
