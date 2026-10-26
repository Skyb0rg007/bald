//! Non-layout directives of scripts read as input files.
use anyhow::{Context, Result, bail};
use bald_args_common::CommonArgs;
use bald_args_elf::ElfArgs;
use bald_input_script::ImplicitScript;

pub fn apply(
    common: &mut CommonArgs<'_>,
    elf: &mut ElfArgs,
    script: &mut ImplicitScript,
) -> Result<()> {
    if elf.linking.ld_lld
        && elf.script.script_targets.is_empty()
        && let Some((explicit, format)) = script.output_format.take()
    {
        let name = format
            .selected_text(elf.optimization.big_endian)
            .map_err(|error| error.into_anyhow())?;
        // Existing Bald raw-format extensions were applied during argument parsing.
        if !(explicit
            && format.uniform()
            && bald_args_elf_formats::RawFormat::from_name(name).is_some())
        {
            elf.script.script_targets.push(name.to_owned());
        }
    }
    if let Some(output) = script.output.take()
        && elf.linking.ld_lld
        && !common.output_explicit
    {
        common.output_name = output;
        common.output = common.output_name.clone();
        common.output_explicit = true;
    }
    if script.startup.take().is_some() {
        if elf.script.startup_declared {
            bail!("{}: multiple STARTUP files", script.path);
        }
        // GNU validates positional STARTUP declarations but does not load them.
        elf.script.startup_declared = true;
    }
    elf.linking.force_common |= script.force_common;
    elf.linking.no_define_common |= script.inhibit_common;
    elf.script.force_group_allocation |= script.force_group_allocation;
    if elf.linking.no_define_common && !common.shared {
        bail!(
            "{}: INHIBIT_COMMON_ALLOCATION requires -shared",
            script.path
        );
    }
    for group in std::mem::take(&mut script.no_cross_refs) {
        elf.linking.no_cross_refs.push((
            group.to_only,
            group
                .sections
                .into_iter()
                .map(|name| name.into_bytes())
                .collect(),
        ));
    }
    if !script.version.is_empty() {
        let text = std::mem::take(&mut script.version);
        let checked = script.implicit_version.take();
        let result = if let Some(checked) = checked {
            match &mut elf.dynamic.version_script {
                Some(version) => version.append_tokenized(&checked.text, checked.tokens),
                None => bald_version_script::VersionScript::parse_tokenized(
                    &checked.text,
                    checked.tokens,
                    elf.linking.ld_lld,
                )
                .map(|version| elf.dynamic.version_script = Some(version)),
            }
        } else {
            let text = text.join(&b'\n');
            match &mut elf.dynamic.version_script {
                Some(version) => version.append_bytes(&text),
                None => {
                    bald_version_script::VersionScript::parse_bytes_with(&text, elf.linking.ld_lld)
                        .map(|version| elf.dynamic.version_script = Some(version))
                }
            }
        };
        result.with_context(|| format!("{}: VERSION", script.path))?;
        if let Some(version) = &mut elf.dynamic.version_script {
            version.lld = elf.linking.ld_lld;
        }
    }
    Ok(())
}

/// Explicit and positional format records are interleaved by input expansion.
pub fn prepare_formats(elf: &mut ElfArgs, scripts: &[ImplicitScript]) {
    if elf.linking.ld_lld && scripts.iter().any(|script| script.output_format.is_some()) {
        elf.script.script_targets.clear();
    }
}
