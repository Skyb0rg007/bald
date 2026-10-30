//! lld-link option values, as the command line and `.drectve` sections both
//! spell them: numbers, version pairs, sizes, subsystems and `/DEBUG` kinds.
pub mod mingw;
use anyhow::{Result, bail};
use bald_args_pe::PeArgs;

/// A subsystem is a lowercase name; `None` (DEFAULT) leaves it to inference.
pub type Subsystem = (Option<String>, Option<(u16, u16)>);

/// `/SUBSYSTEM:name[,major[.minor]]`.
pub fn subsystem(value: &str) -> Result<Subsystem> {
    let (name, version) = value
        .split_once(',')
        .map_or((value, None), |(a, b)| (a, Some(b)));
    let lower = name.to_ascii_lowercase();
    if !matches!(
        lower.as_str(),
        "boot_application"
            | "console"
            | "default"
            | "efi_application"
            | "efi_boot_service_driver"
            | "efi_rom"
            | "efi_runtime_driver"
            | "native"
            | "posix"
            | "windows"
            | "xbox"
    ) {
        bail!("unknown subsystem: {name}");
    }
    Ok((
        (lower != "default").then_some(lower),
        version
            .filter(|text| !text.is_empty())
            .map(version_pair)
            .transpose()?,
    ))
}

/// `/STACK` and `/HEAP`: `reserve[,commit]`.
pub fn size_pair(value: &str) -> Result<(u64, Option<u64>)> {
    numbers(value, true)
}

/// lld-link's parseNumbers ignores the comma tail when only one number is
/// requested, and leaves a missing or empty second number at its default.
pub fn numbers(value: &str, with_commit: bool) -> Result<(u64, Option<u64>)> {
    let (reserve, commit) = value.split_once(',').unwrap_or((value, ""));
    Ok((
        number(reserve)?,
        if with_commit && !commit.is_empty() {
            Some(number(commit)?)
        } else {
            None
        },
    ))
}

/// `YES` (or nothing) and `NO`.
pub fn boolean(value: Option<&str>) -> Result<bool> {
    match value.unwrap_or("yes").to_ascii_lowercase().as_str() {
        "yes" => Ok(true),
        "no" => Ok(false),
        value => bail!("expected YES or NO, got {value}"),
    }
}

/// A number as lld-link reads one (LLVM's `getAsInteger(0)`): `0x` hex,
/// `0b` binary, `0o` or a leading `0` octal, else decimal.
pub fn number(value: &str) -> Result<u64> {
    bald_args_spelling::numbers::llvm_unsigned(value, 0)
        .ok_or_else(|| anyhow::anyhow!("invalid number: {value}"))
}

/// `major[.minor]`.
pub fn version_pair(value: &str) -> Result<(u16, u16)> {
    let (major, minor) = value.split_once('.').unwrap_or((value, "0"));
    Ok((
        version_component(major)?,
        version_component(if minor.is_empty() { "0" } else { minor })?,
    ))
}

/// A decimal u32 narrowed to the version field, as LLVM's PE readers do.
pub fn version_component(value: &str) -> Result<u16> {
    bald_args_spelling::numbers::decimal_version(value)
        .ok_or_else(|| anyhow::anyhow!("invalid version component: {value}"))
}

/// Apply `/DEBUG[:values]` as lld-link does: each comma-separated value in
/// turn, NONE resetting the rest. `warn` hears about FASTLINK, which means
/// FULL.
pub fn debug(pe: &mut PeArgs, values: Option<&str>, mut warn: impl FnMut(&str)) -> Result<()> {
    let values = values.unwrap_or("full").to_ascii_lowercase();
    for value in values.split(',') {
        let value = if value == "fastlink" {
            warn("/debug:fastlink unsupported; using /debug:full");
            "full"
        } else {
            value
        };
        match value {
            "none" => {
                pe.debug_directory = false;
                pe.debug = false;
                pe.debug_dwarf = false;
                pe.debug_symtab = false;
                pe.debug_keep_sections = false;
            }
            "full" | "ghash" | "noghash" => {
                pe.debug_directory = true;
                pe.debug = true;
                pe.debug_dwarf = true;
                pe.debug_keep_sections = true;
            }
            "dwarf" => {
                pe.debug_dwarf_given = true;
                pe.debug_directory = true;
                pe.debug_dwarf = true;
                pe.debug_symtab = true;
                pe.debug_keep_sections = true;
            }
            "nodwarf" => pe.debug_dwarf = false,
            "symtab" => {
                pe.debug_symtab = true;
                pe.debug_keep_sections = true;
            }
            "nosymtab" => pe.debug_symtab = false,
            other => bail!("/debug: unknown option: {other}"),
        }
    }
    Ok(())
}

/// Trim LLVM ASCII list whitespace without changing symbol bytes.
pub fn trim_order_record(mut line: &[u8]) -> &[u8] {
    while line
        .first()
        .is_some_and(|byte| byte.is_ascii_whitespace() || *byte == 0x0b)
    {
        line = &line[1..];
    }
    while line
        .last()
        .is_some_and(|byte| byte.is_ascii_whitespace() || *byte == 0x0b)
    {
        line = &line[..line.len() - 1];
    }
    line
}
