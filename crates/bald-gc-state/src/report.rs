//! Report the sections newly removed by a GC sweep.
use anyhow::Result;
use bald_input_types::FileRef;
/// Each file's section liveness, where the sweep recorded it.
type Liveness<'a> = &'a [Option<Vec<bool>>];
/// GNU ld (`elf_gc_sweep`) names only collected sections with a nonzero
/// size; LLD names every one. `commons` lists the files of collected
/// common symbols, in file order: LLD names one `COMMON` per symbol ahead of
/// every section, GNU one per file after that file's sections.
pub fn collected_sections(
    files: &[FileRef<'_>],
    (before, after): (Liveness<'_>, Liveness<'_>),
    commons: &[usize],
    gnu: bool,
    writer: &mut dyn std::io::Write,
) -> Result<()> {
    if !gnu {
        for &file in commons {
            writeln!(writer, "removing unused section {}:(COMMON)", files[file].name)?;
        }
    }
    for (file_index, object) in files.iter().enumerate() {
        let common = gnu && commons.binary_search(&file_index).is_ok();
        let Some(now) = &after[file_index] else {
            if common {
                writeln!(writer, "bald: removing unused section 'COMMON' in file '{}'", object.name)?;
            }
            continue;
        };
        let was = before[file_index].as_deref().unwrap_or(&[]);
        for (shndx, section) in object.sections.iter().enumerate() {
            // Relocation sections go with their targets, unnamed by either
            // linker; lld names no group sections either.
            let silent = matches!(section.sh_type, bald_elf_types::SHT_REL | bald_elf_types::SHT_RELA)
                || !gnu && section.sh_type == bald_elf_types::SHT_GROUP;
            if now.get(shndx) == Some(&true)
                && was.get(shndx) != Some(&true)
                && !silent
                && !(gnu && section.sh_size == 0)
            {
                let name = String::from_utf8_lossy(object.section_name(section));
                if gnu {
                    writeln!(writer, "bald: removing unused section '{name}' in file '{}'", object.name)?;
                } else {
                    writeln!(writer, "removing unused section {}:({name})", object.name)?;
                }
            }
        }
        if common {
            writeln!(writer, "bald: removing unused section 'COMMON' in file '{}'", object.name)?;
        }
    }
    Ok(())
}
