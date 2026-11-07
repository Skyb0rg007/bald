//! Preserve loaded native input chronology across replacement of IR files.
use bald_input_types::FileRef;

pub fn order(files: &mut [FileRef<'_>], inputs: &mut [usize], extracted: &[u32]) {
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
    // Generated files retain their plugin insertion point. Only known native
    // read slots participate; new archive loads follow all pre-plugin reads.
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
