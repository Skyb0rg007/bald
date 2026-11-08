//! Fragment GC is decided during binning, after the ordinary section report.
use anyhow::Result;
use bald_args_elf::LinkArgs;
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_merge_types::FragMap;
use std::io::Write;

pub fn merge_sections(
    args: &LinkArgs<'_, '_>,
    files: &[FileRef<'_>],
    discarded: &[Option<Vec<bool>>],
    inputs: &[InputSectionId],
    maps: &[FragMap<'_>],
) -> Result<()> {
    if !args.elf.linking.print_gc_sections || !args.elf.layout.gc_sections {
        return Ok(());
    }
    let mut writer: Box<dyn Write> = match &args.elf.linking.print_gc_sections_file {
        Some(path) => Box::new(std::io::BufWriter::new(std::fs::OpenOptions::new().append(true).open(path)?)),
        None => Box::new(std::io::stdout().lock()),
    };
    for (input, map) in inputs.iter().zip(maps) {
        let (file, section) = (input.file().index(), input.section().index());
        let object = files[file];
        let shdr = &object.sections[section];
        if shdr.sh_flags & bald_elf_types::SHF_ALLOC != 0
            && !discarded[file].as_deref().is_some_and(|mask| mask[section])
            && map.fragments().iter().all(|fragment| fragment.discarded)
        {
            writeln!(
                writer,
                "bald: removing unused section '{}' in file '{}'",
                String::from_utf8_lossy(object.section_name(shdr)),
                object.name
            )?;
        }
    }
    writer.flush().map_err(Into::into)
}
