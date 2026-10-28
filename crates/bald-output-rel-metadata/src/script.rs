//! Emission metadata for evaluated script symbols in partial links.
use crate::{SymbolOptions, SymbolSection, section_offset};
use anyhow::{Context, Result};
use bald_elf_types::{SHN_ABS, SHN_UNDEF, STB_GLOBAL, STB_LOCAL, STT_NOTYPE};
use bald_input_types::{FileRef, GlobalId};
use bald_layout_merge_types::OutputSection;
use bald_layout_script_state::ScriptSymbols;
use bald_resolve_types::Resolution;
use bald_script_env::SectionRef;
use bald_script_expr::eval::SymbolSection as Kind;

type Record = (u8, u8, SymbolSection, u64, u64);
pub struct Inputs<'a, 'link> {
    pub files: &'a [FileRef<'link>],
    pub resolution: &'a Resolution<'link>,
    pub outputs: &'a [OutputSection],
    pub indices: &'a [u32],
    pub symbols: ScriptSymbols<'a>,
    pub options: SymbolOptions<'a>,
}

pub fn symbol(input: Inputs<'_, '_>, global: GlobalId, value: u64) -> Result<(Record, bool)> {
    let Inputs {
        files,
        resolution,
        outputs,
        indices,
        symbols,
        options,
    } = input;
    let g = &resolution.globals[global.index()];
    let kind = symbols.sections.get(g.name);
    let section = kind.and_then(|kind| match kind {
        Kind::Section(section)
        | Kind::Input(section)
        | Kind::BodyDot(section)
        | Kind::DotIn(section) => match section {
            SectionRef::Undefined => None,
            SectionRef::Name(name) => outputs
                .iter()
                .position(|output| output.name.as_ref() == name.as_bytes()),
            SectionRef::Output(index) => Some(*index as usize),
        },
        Kind::Absolute | Kind::Dot => None,
    });
    let undefined = matches!(
        kind,
        Some(
            Kind::Section(SectionRef::Undefined)
                | Kind::Input(SectionRef::Undefined)
                | Kind::BodyDot(SectionRef::Undefined)
        )
    );
    let binding = resolution
        .rejected_symbols
        .get(&global)
        .map_or(STB_GLOBAL, |original| {
            bald_script_rejected::binding(
                original,
                files,
                g.strong_reference().is_some() || !undefined,
            )
        });
    let localized = !options.lld && g.visibility() == 2 && !undefined;
    let binding = if localized { STB_LOCAL } else { binding };
    let sym_type = resolution
        .script_symbol(global)
        .map_or(STT_NOTYPE, |symbol| symbol.sym_type);
    let visibility = if binding == STB_LOCAL {
        0
    } else {
        g.visibility()
    };
    let record = match section {
        Some(index) => {
            // DotIn captured before placement is already an output offset.
            let base = if options.lld && matches!(kind, Some(Kind::DotIn(_))) {
                0
            } else {
                outputs[index].addr
            };
            let offset = value.wrapping_sub(base);
            let offset =
                if options.lld && !matches!(kind, Some(Kind::Input(_))) && offset == u64::MAX {
                    if matches!(kind, Some(Kind::DotIn(_))) {
                        0
                    } else {
                        outputs[index].size
                    }
                } else {
                    offset
                };
            (
                (binding << 4) | sym_type,
                visibility,
                SymbolSection::Real(*indices.get(index).context("missing output section")?),
                section_offset(offset, 0, options),
                0,
            )
        }
        None => (
            (binding << 4) | sym_type,
            visibility,
            SymbolSection::Reserved(if undefined { SHN_UNDEF } else { SHN_ABS }),
            if options.elf32 {
                u64::from(value as u32)
            } else {
                value
            },
            0,
        ),
    };
    Ok((record, localized))
}
