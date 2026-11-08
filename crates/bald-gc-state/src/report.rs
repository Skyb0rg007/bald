//! Report the sections newly removed by a GC sweep.
use anyhow::Result;
use bald_input_types::FileRef;
pub fn collected_sections(
    files: &[FileRef<'_>],
    before: &[Option<Vec<bool>>],
    after: &[Option<Vec<bool>>],
    lld: bool,
    writer: &mut dyn std::io::Write,
) -> Result<()> {
    for (file_index, object) in files.iter().enumerate() {
        let Some(now) = &after[file_index] else {
            continue;
        };
        let was = before[file_index].as_deref().unwrap_or(&[]);
        for (shndx, section) in object.sections.iter().enumerate() {
            if (lld || section.sh_size != 0) && now.get(shndx) == Some(&true) && was.get(shndx) != Some(&true) {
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
