//! Preserve loaded native input chronology across replacement of IR files.
use bald_input_types::FileRef;
use bald_lto_extraction_history::reads::ReadOrder;

pub fn order(files: &mut [FileRef<'_>], inputs: &mut [usize], extracted: &[u32], reads: Option<&ReadOrder<'_>>) {
    if let Some(reads) = reads {
        let sources: Vec<_> = files.iter().map(|file| file.origin.source(file.name)).collect();
        let fresh: Vec<_> = inputs.iter().map(|&input| extracted[input]).collect();
        let mut ranks = reads.placements(&sources, &fresh);
        let last = ranks.iter().copied().max().unwrap_or(0);
        for (rank, order) in ranks.iter_mut().zip(fresh) {
            // Libraries introduced by the backend follow original inputs.
            if *rank == 0 && order != 0 {
                *rank = last + order as usize;
            }
        }
        if ranks.iter().copied().filter(|&rank| rank != 0).is_sorted() {
            return;
        }
        let mut loaded: Vec<_> = files
            .iter()
            .copied()
            .zip(inputs.iter().copied())
            .zip(&ranks)
            .filter_map(|((file, input), &rank)| (rank != 0).then_some((rank, file, input)))
            .collect();
        loaded.sort_by_key(|&(rank, _, _)| rank);
        let mut loaded = loaded.into_iter();
        for ((file, input), rank) in files.iter_mut().zip(inputs).zip(ranks) {
            if rank != 0 {
                let (_, next_file, next_input) = loaded.next().unwrap();
                (*file, *input) = (next_file, next_input);
            }
        }
        return;
    }
    let key = |file: FileRef<'_>, input: usize| {
        let rank = file.origin.load_order();
        if rank != 0 { rank } else { extracted[input] }
    };
    let mut previous = 0;
    if files.iter().zip(&*inputs).all(|(&file, &input)| {
        let rank = key(file, input);
        if rank == 0 {
            return true;
        }
        let forward = rank >= previous;
        previous = rank;
        forward
    }) {
        return;
    }
    // Generated files retain their plugin insertion point. Reorder only
    // original native reads when no new member needs a rescan insertion.
    let mut loaded: Vec<_> =
        files.iter().copied().zip(inputs.iter().copied()).filter(|&(file, input)| key(file, input) != 0).collect();
    loaded.sort_by_key(|&(file, input)| key(file, input));
    let mut loaded = loaded.into_iter();
    for (file, input) in files.iter_mut().zip(inputs) {
        if key(*file, *input) != 0 {
            (*file, *input) = loaded.next().unwrap();
        }
    }
}
