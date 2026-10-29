//! Whole-output constraint decisions and the phase whose inputs they describe.
#[derive(Clone, Debug)]
pub struct Decision {
    pub dropped: Vec<bool>,
    pub after_gc: bool,
}

pub fn decide(
    wanted: impl ExactSizeIterator<Item = Option<bool>>,
    met: &[(bool, Vec<u32>)],
    after_gc: bool,
) -> Decision {
    let mut dropped = vec![false; wanted.len()];
    for (index, want) in wanted.enumerate() {
        let reject = want.is_some_and(|want| {
            let writable = met.iter().any(|(writable, descriptions)| {
                *writable
                    && descriptions
                        .iter()
                        .take_while(|&&i| i as usize != index)
                        .all(|&i| dropped[i as usize])
                    && descriptions.contains(&(index as u32))
            });
            writable != want
        });
        dropped[index] = reject;
    }
    Decision { dropped, after_gc }
}
