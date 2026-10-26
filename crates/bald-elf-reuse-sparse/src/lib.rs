//! Compact complete transformation results for large, sparsely relocated data.
//! The key authenticates the input words and complete relocation bindings;
//! unchanged-by-transformation bytes are copied from the current source.
use bald_elf_types::{Arch, R_X86_64_64, SHF_ALLOC, SHF_EXECINSTR};
use bald_output_apply_types::{Job, RelocationLayout};
use bald_relink_reuse::Session;
use std::ops::Range;

/// Only absolute x86-64 data words can change on this route. Instruction
/// relaxation, deletion streams and legacy array reversal keep full results.
pub fn ranges(job: &Job, layout: RelocationLayout<'_, '_>) -> Option<Vec<Range<usize>>> {
    if layout.arch != Arch::X86_64
        || job.output.len() <= 4 << 20
        || layout.deletions.section(job.section).is_some()
    {
        return None;
    }
    let file = job.section.file().index();
    let section = job.section.section().index();
    let object = layout.files.get(file)?;
    let header = object.sections.get(section)?;
    let placement = layout.placements[file][section];
    let name: &[u8] = &layout.outsecs[placement.out_sec.output_index()].name;
    if header.sh_flags & SHF_ALLOC == 0
        || header.sh_flags & SHF_EXECINSTR != 0
        || header.sh_size != job.output.len() as u64
        || matches!(name, b".init_array" | b".fini_array")
    {
        return None;
    }
    let relas = object.relas_for(section).ok()?;
    if relas.is_empty() || relas.len() > 512 {
        return None;
    }
    relas
        .iter()
        .map(|rela| {
            let start = usize::try_from(rela.r_offset).ok()?;
            let end = start.checked_add(8)?;
            (rela.rtype() == R_X86_64_64 && end <= job.output.len()).then_some(start..end)
        })
        .collect()
}

/// Check the entire cached payload before modifying the destination. Repeated
/// or overlapping sites contain the same final bytes, preserving application order.
pub fn replay(
    session: &Session,
    key: [u8; 16],
    source: &[u8],
    output: &mut [u8],
    ranges: &[Range<usize>],
) -> bool {
    let Some(bytes) = session.probe(key).filter(|b| b.len() == ranges.len() * 8) else {
        return false;
    };
    if !restore(source, output, ranges, &bytes) {
        return false;
    }
    session.accept(key, bytes, true);
    true
}

fn restore(source: &[u8], output: &mut [u8], ranges: &[Range<usize>], bytes: &[u8]) -> bool {
    if source.len() != output.len()
        || bytes.len() != ranges.len() * 8
        || ranges
            .iter()
            .any(|r| r.len() != 8 || output.get(r.clone()).is_none())
    {
        return false;
    }
    output.copy_from_slice(source);
    for (range, word) in ranges.iter().zip(bytes.as_chunks::<8>().0) {
        output[range.clone()].copy_from_slice(word);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::restore;
    #[test]
    fn sparse_words_preserve_plain_bytes_and_overlapping_final_values() {
        let source = [3; 64];
        let mut output = [9; 64];
        let words: Vec<_> = (10..22).collect();
        let mut payload = words[..8].to_vec();
        payload.extend_from_slice(&words[4..]);
        assert!(restore(&source, &mut output, &[8..16, 12..20], &payload));
        assert_eq!(&output[..8], &[3; 8]);
        assert_eq!(&output[8..20], &words);
        assert_eq!(&output[20..], &[3; 44]);
        let before = output;
        for range in [60..68, 8..15] {
            assert!(!restore(
                &source,
                &mut output,
                std::slice::from_ref(&range),
                &[0; 8]
            ));
            assert_eq!(output, before);
        }
        assert!(!restore(
            &source,
            &mut output,
            std::slice::from_ref(&(8..16)),
            &[0; 7]
        ));
        assert_eq!(output, before);
    }
}
