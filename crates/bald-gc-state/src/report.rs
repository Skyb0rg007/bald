//! Report the sections newly removed by a GC sweep.
use anyhow::Result;
use bald_input_types::FileRef;
/// GNU ld (`elf_gc_sweep`) names only collected sections with a nonzero
/// size; LLD names every one.
pub fn collected_sections(
    files: &[FileRef<'_>],
    before: &[Option<Vec<bool>>],
    after: &[Option<Vec<bool>>],
    gnu: bool,
    writer: &mut dyn std::io::Write,
) -> Result<()> {
    for (file_index, object) in files.iter().enumerate() {
        let Some(now) = &after[file_index] else {
            continue;
        };
        let was = before[file_index].as_deref().unwrap_or(&[]);
        for (shndx, section) in object.sections.iter().enumerate() {
            if now.get(shndx) == Some(&true) && was.get(shndx) != Some(&true) && !(gnu && section.sh_size == 0) {
                writeln!(
                    writer,
                    "bald: removing unused section '{}' in file '{}'",
                    String::from_utf8_lossy(object.section_name(section)),
                    object.name
                )?;
            }
        }
    }
    Ok(())
}
