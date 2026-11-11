//! A sparse remerge uses the full link's policy, never an old aggregate.
use bald_elf_replace::Changed;
use bald_elf_replace_image::Image;
pub mod population;
use bald_input_types::{FileRef, InputSectionId};
use population::Population;

pub struct Options {
    cet: bald_args_elf::CetOptions,
    donors: Vec<String>,
    seal: Option<bool>,
    stack: u64,
    sysroot: String,
}
impl Options {
    pub fn of(elf: &bald_args_elf::ElfArgs) -> Self {
        let z = &elf.linking.z_flags;
        Self {
            cet: z.cet,
            donors: elf.linking.just_symbols.clone(),
            seal: z.memory_seal,
            stack: z.stack_size.unwrap_or(0),
            sysroot: elf
                .linking
                .sysroot
                .as_deref()
                .map(|p| p.to_string_lossy().trim_end_matches('/').to_string())
                .unwrap_or_default(),
        }
    }
}

pub fn verify(
    image: &mut Image<'_>,
    changed: &[Changed<'_>],
    population: &Population<'_, '_, '_>,
    options: &Options,
    lld: bool,
) -> Result<(), String> {
    if image.elf.header.machine != bald_elf_types::EM_X86_64 {
        return Err("changed GNU properties need a full link".into());
    }
    let context = population.context;
    let sources = population.sources(changed, &options.donors)?;
    let configs = bald_elf_needed::paths::configuration_files(context, &options.sysroot).map_err(|e| e.to_string())?;
    let mut files: Vec<FileRef<'_>> = Vec::new();
    let mut inputs = Vec::new();
    for (name, data) in sources {
        if configs.iter().any(|path| path == std::path::Path::new(name)) {
            if data.starts_with(b"\x7fELF") || data.contains(&0) || std::str::from_utf8(data).is_err() {
                return Err(format!("binary loader configuration {name} needs a full link"));
            }
            continue;
        }
        if data.starts_with(b"!<thin>\n") {
            return Err(format!("thin archive property population {name} needs a full link"));
        }
        // Unextracted archive descriptors and scripts are not objects.
        if data.starts_with(b"!<arch>\n") {
            continue;
        }
        // Another machine's shared library, or the 32-bit kind of this one
        // (x32), is one the link's search passed over: it has no part in
        // the image.
        let field = |at: usize| data.get(at..at + 2).map(|field| u16::from_le_bytes([field[0], field[1]]));
        if data.starts_with(b"\x7fELF")
            && field(16) == Some(bald_elf_types::ET_DYN)
            && (field(18) != Some(bald_elf_types::EM_X86_64) || data.get(4) != Some(&2))
        {
            continue;
        }
        let Some(elf) = bald_elf_replace_elf::Elf::parse(data) else {
            if bald_input_script::parse_for(data, None, lld).is_ok_and(|script| script.is_some()) {
                continue;
            }
            return Err(format!("unclassified property input {name} needs a full link"));
        };
        if elf.header.kind == bald_elf_types::ET_DYN {
            continue;
        }
        if elf.header.kind != bald_elf_types::ET_REL || elf.header.machine != bald_elf_types::EM_X86_64 {
            return Err(format!("unclassified property target {name} needs a full link"));
        }
        let file =
            bald_input_parse::parse_object(context.storage(), "<property proof>", data).map_err(|e| e.to_string())?;
        for (section, header) in file.sections.iter().enumerate() {
            if file.section_name(header) == b".note.gnu.property" {
                if header.sh_flags
                    & (bald_elf_types::SHF_EXCLUDE | bald_elf_types::SHF_GROUP | bald_elf_types::SHF_LINK_ORDER)
                    != 0
                {
                    return Err("conditional property sections need a full link".into());
                }
                inputs.push(InputSectionId::from_usize_unchecked(files.len(), section));
            }
        }
        files.push(file);
    }
    let mut merged = bald_gnu_properties::merge(
        &bald_args_diagnostics::Diagnostics::default(),
        &files,
        &inputs,
        &options.donors,
        options.cet,
        bald_gnu_properties::Target::new(true, false, lld),
    )
    .map_err(|e| e.to_string())?;
    if !lld {
        if let Some(seal) = options.seal {
            bald_layout_bin_attrs::memory_seal(&mut merged, seal);
        }
        if options.stack != 0 {
            bald_layout_bin_attrs::stack_size(&mut merged, options.stack, false, !inputs.is_empty());
        }
        // Resolution can clear this promise for COPY/canonical PLT bindings;
        // their new membership needs the full binding and property pipeline.
        if merged.iter().any(|p| p.kind == bald_elf_types::GNU_PROPERTY_1_NEEDED) {
            return Err("indirect-external-access properties need a full link".into());
        }
    }
    let payloads: Vec<_> = merged
        .iter()
        .map(|property| {
            let mut bytes = vec![0; property.encoded_size(false) as usize];
            property.encode_into(&mut bytes, false);
            (property.kind, bytes[8..8 + property.size as usize].to_vec())
        })
        .collect();
    image.verify_properties(&payloads)
}
