//! Preserve loaded native input chronology across replacement of IR files.
use bald_input_types::FileRef;
use rustc_hash::FxHashMap;

pub fn order(files: &mut [FileRef<'_>], inputs: &mut [usize], extracted: &[u32], archives: &[usize]) {
    let mut anchors = FxHashMap::default();
    let mut following = Vec::new();
    if !archives.is_empty()
        && files.iter().zip(&*inputs).any(|(&file, &input)| file.origin.load_order() == 0 && extracted[input] != 0)
    {
        for (&file, &input) in files.iter().zip(&*inputs) {
            if file.origin.archive_name_len() != 0 && file.origin.load_order() != 0 {
                let rank = anchors.entry(archives[input]).or_insert(0);
                *rank = (*rank).max(file.origin.load_order());
            }
        }
        following.extend(files.iter().zip(&*inputs).filter_map(|(&file, &input)| {
            (file.origin.load_order() != 0).then_some((input, file.origin.load_order()))
        }));
        following.sort_unstable();
    }
    let key = |file: FileRef<'_>, input: usize| {
        let rank = file.origin.load_order();
        if rank != 0 {
            (rank, 1, 0)
        } else if extracted[input] != 0 && !archives.is_empty() {
            if let Some(&rank) = anchors.get(&archives[input]) {
                (rank, 2, extracted[input])
            } else {
                // An archive containing only claimed IR has no retained
                // native member. Its BFD still precedes the next native read.
                let at = following.partition_point(|&(position, _)| position < archives[input]);
                (following.get(at).map_or(extracted[input], |&(_, rank)| rank), 0, extracted[input])
            }
        } else {
            (extracted[input], 1, 0)
        }
    };
    let mut previous = (0, 0, 0);
    if files.iter().zip(&*inputs).all(|(&file, &input)| {
        let rank = key(file, input);
        if rank.0 == 0 {
            return true;
        }
        let forward = rank >= previous;
        previous = rank;
        forward
    }) {
        return;
    }
    // Generated files retain their plugin insertion point. Only known native
    // read slots participate. New members join the archive's last retained
    // member, retaining their rescan order within that archive.
    let mut loaded: Vec<_> =
        files.iter().copied().zip(inputs.iter().copied()).filter(|&(file, input)| key(file, input).0 != 0).collect();
    loaded.sort_by_key(|&(file, input)| key(file, input));
    let mut loaded = loaded.into_iter();
    for (file, input) in files.iter_mut().zip(inputs) {
        if key(*file, *input).0 != 0 {
            (*file, *input) = loaded.next().unwrap();
        }
    }
}
