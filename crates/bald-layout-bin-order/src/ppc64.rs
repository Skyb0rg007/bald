//! Keep small-code-model TOC contributors inside the signed 16-bit window.
use anyhow::Result;
use bald_elf_ppc64::toc_relative16;
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::{Deletions, Placement};

pub fn sort_toc(
    files: &[FileRef],
    deletions: &Deletions,
    outsecs: &mut [OutputSection],
    placements: &mut [&mut [Placement]],
    incremental: bool,
) -> Result<()> {
    let Some(section) = outsecs.iter().position(|section| section.name.as_ref() == b".toc") else {
        return Ok(());
    };
    let section = OutputSectionId::from_usize_unchecked(section);
    let mut inputs: Vec<_> = placements
        .iter()
        .enumerate()
        .flat_map(|(fi, rows)| {
            rows.iter().enumerate().filter_map(move |(si, row)| {
                (row.out_sec.output_section() == Some(section))
                    .then_some((row.offset, InputSectionId::from_usize_unchecked(fi, si)))
            })
        })
        .collect();
    if inputs.len() < 2 {
        return Ok(());
    }
    inputs.sort_unstable_by_key(|&(offset, input)| (offset, input));
    let mut small = vec![None; files.len()];
    let mut is_small = |&(_, input): &(u64, InputSectionId)| -> Result<bool> {
        let fi = input.file().index();
        if let Some(needed) = small[fi] {
            return Ok(needed);
        }
        let mut needed = false;
        for (si, row) in placements[fi].iter().enumerate() {
            if row.out_sec.output_section().is_some()
                && files[fi].relas_for(si)?.iter().any(|rela| toc_relative16(rela.rtype()))
            {
                needed = true;
                break;
            }
        }
        small[fi] = Some(needed);
        Ok(needed)
    };
    if !needs_sort(&inputs, &mut is_small)? {
        return Ok(());
    }
    for input in &inputs {
        is_small(input)?;
    }
    inputs.sort_by_key(|&(offset, input)| (small[input.file().index()] != Some(true), offset, input));
    outsecs[section].size = super::lay_out(
        files,
        deletions,
        placements,
        inputs.into_iter().map(|(_, input)| input),
        incremental.then_some(outsecs[section].name.as_ref()),
    );
    Ok(())
}

/// A final contributor cannot violate a prefix made entirely of small inputs.
/// Leave it unclassified: a medium-model TOC can contain thousands of entries.
fn needs_sort<T>(inputs: &[T], mut is_small: impl FnMut(&T) -> Result<bool>) -> Result<bool> {
    let mut large = false;
    for (index, input) in inputs.iter().enumerate() {
        if !large && index + 1 == inputs.len() {
            return Ok(false);
        }
        if is_small(input)? {
            if large {
                return Ok(true);
            }
        } else {
            large = true;
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::needs_sort;

    #[test]
    fn small_prefix_does_not_inspect_the_final_contributor() {
        let mut inspected = Vec::new();
        assert!(
            !needs_sort(&[0, 1, 2], |&index| {
                assert_ne!(index, 2);
                inspected.push(index);
                Ok(true)
            })
            .unwrap()
        );
        assert_eq!(inspected, [0, 1]);
    }

    #[test]
    fn every_inversion_requires_sorting() {
        for bits in 0..16 {
            let kinds: Vec<_> = (0..4).map(|index| bits & (1 << index) != 0).collect();
            let expected = kinds.windows(2).any(|pair| !pair[0] && pair[1]);
            assert_eq!(needs_sort(&kinds, |&small| Ok(small)).unwrap(), expected, "{kinds:?}");
        }
    }

    #[test]
    fn required_classification_errors_are_preserved() {
        assert!(
            needs_sort(&[false, true], |&small| {
                anyhow::ensure!(!small, "invalid relocation table");
                Ok(small)
            })
            .is_err()
        );
    }
}
