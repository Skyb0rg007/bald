//! The lld-link options the PE driver applies to its inputs and settings.
use anyhow::{Result, bail};
use bald_args_pe::PeArgs;
use bald_coff::CoffObject;

/// `/DISCARD-SECTION`: drop every input section with one of these names.
pub fn discard_sections(objects: &mut [CoffObject<'_>], names: &[String]) {
    if names.is_empty() {
        return;
    }
    for object in objects {
        for index in 0..object.sections.len() {
            let name = object.section_name_at(index);
            if names.iter().any(|discard| discard.as_bytes() == name) {
                object.discard_section(index);
            }
        }
    }
}

/// `/FUNCTIONPADMIN`: the padding, given to every object compiled for hot
/// patching (an S_COMPILE3 record with the HotPatch flag), as lld-link pads.
pub fn function_padding(
    objects: &mut [CoffObject<'_>],
    pe_args: &PeArgs,
    machine: u16,
) -> Result<u32> {
    let arm64 = machine == bald_coff_types::IMAGE_FILE_MACHINE_ARM64;
    let padding = match pe_args.function_pad_min {
        None => 0,
        Some(u32::MAX) => {
            // lld-link's hot-patch padding: x86's `mov edi, edi` is 5.
            if arm64 {
                8
            } else if machine == bald_coff_types::IMAGE_FILE_MACHINE_I386 {
                5
            } else {
                6
            }
        }
        Some(padding) => padding,
    };
    if pe_args.ex_dll_characteristics & 0x80 != 0 && padding < 6 {
        bail!("/hotpatchcompatible: requires at least 6 bytes of /functionpadmin");
    }
    if padding != 0 {
        for object in objects.iter_mut().filter(|object| hot_patchable(object)) {
            object.hotpatch_padding = padding;
        }
    }
    Ok(padding)
}

/// Whether the object's CodeView compile record says it was built for hot
/// patching (`/hotpatch`, clang's `-fms-hotpatch`).
fn hot_patchable(object: &CoffObject<'_>) -> bool {
    const DEBUG_S_SYMBOLS: u32 = 0xf1;
    const S_COMPILE3: u16 = 0x113c;
    const HOT_PATCH: u32 = 1 << 14;
    let u16_at = |bytes: &[u8], at: usize| {
        bytes
            .get(at..at + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
    };
    let u32_at = |bytes: &[u8], at: usize| {
        bytes
            .get(at..at + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    for (index, section) in object.sections.iter().enumerate() {
        if object.section_name_at(index) != b".debug$S" {
            continue;
        }
        let data = object.section_data(section);
        let mut at = 4;
        while let (Some(kind), Some(len)) = (u32_at(data, at), u32_at(data, at + 4)) {
            let start = at + 8;
            let end = start.saturating_add(len as usize).min(data.len());
            if kind == DEBUG_S_SYMBOLS {
                let mut record = start;
                while let (Some(size), Some(record_kind)) =
                    (u16_at(data, record), u16_at(data, record + 2))
                {
                    if record + 2 + usize::from(size) > end || size < 2 {
                        break;
                    }
                    if record_kind == S_COMPILE3 {
                        return u32_at(data, record + 4)
                            .is_some_and(|flags| flags & HOT_PATCH != 0);
                    }
                    record += 2 + usize::from(size);
                }
            }
            at = (end + 3) & !3;
        }
    }
    false
}

/// The COFF Characteristics bits the options add.
pub fn file_characteristics(pe_args: &PeArgs) -> u16 {
    let mut bits = 0;
    if pe_args.driver_uponly {
        bits |= 0x4000; // IMAGE_FILE_UP_SYSTEM_ONLY
    }
    if pe_args.swaprun_cd {
        bits |= 0x0400; // IMAGE_FILE_REMOVABLE_RUN_FROM_SWAP
    }
    if pe_args.swaprun_net {
        bits |= 0x0800; // IMAGE_FILE_NET_RUN_FROM_SWAP
    }
    bits
}

/// The optional header's DllCharacteristics bits the options add.
pub fn dll_characteristics(pe_args: &PeArgs, dll: bool) -> u16 {
    let mut bits = 0;
    if pe_args.app_container {
        bits |= 0x1000; // APPCONTAINER
    }
    if pe_args.driver_wdm {
        bits |= 0x2000; // WDM_DRIVER
    }
    if !pe_args.allow_bind {
        bits |= 0x0800; // NO_BIND
    }
    if !pe_args.allow_isolation {
        bits |= 0x0200; // NO_ISOLATION
    }
    if pe_args.integrity_check {
        bits |= 0x0080; // FORCE_INTEGRITY
    }
    // lld-link and link.exe mark EXEs (only) Terminal Server aware by
    // default; GNU ld marks any image that asks.
    if (!dll || !pe_args.lld_link) && pe_args.terminal_server_aware.unwrap_or(pe_args.lld_link) {
        bits |= 0x8000; // TERMINAL_SERVER_AWARE
    }
    // lld-link's /NOSEH is x86's (see `no_seh`); GNU ld's --no-seh marks
    // any image.
    if !pe_args.lld_link && pe_args.no_seh {
        bits |= 0x0400; // NO_SEH
    }
    bits
}

/// `/ORDER` names that lead no COMDAT section, which lld-link warns about.
pub fn missing_order_symbols<'a>(objects: &[CoffObject<'_>], order: &'a [String]) -> Vec<&'a str> {
    if order.is_empty() {
        return Vec::new();
    }
    let leaders: rustc_hash::FxHashSet<&[u8]> = objects
        .iter()
        .flat_map(bald_pe_section_order::order_file::comdat_leaders)
        .map(|(_, name)| name)
        .collect();
    order
        .iter()
        .filter(|name| !leaders.contains(name.as_bytes()))
        .map(String::as_str)
        .collect()
}

/// `/LINKREPROFULLPATHRSP`: each input by absolute path, quoted, one a line.
pub fn full_path_rsp(paths: &[std::path::PathBuf]) -> Vec<u8> {
    let mut out = String::new();
    for path in paths {
        let text = path.to_string_lossy();
        if text.starts_with('<') {
            continue;
        }
        let absolute = std::path::absolute(path).unwrap_or_else(|_| path.clone());
        out.push_str(&format!("\"{}\"\n", absolute.display()));
    }
    out.into_bytes()
}

/// lld-link's `* Linker *` environment block: the working directory (or
/// `/PDBSOURCEPATH`), the program and PDB paths made absolute under it as
/// pdbMakeAbsolute() makes them, and the options, quoted.
pub fn pdb_environment(
    pdb: &std::path::Path,
    source_path: Option<&std::path::Path>,
    inputs: &[bald_args_common::Input<'_>],
) -> [String; 4] {
    let cwd =
        std::env::current_dir().map_or_else(|_| String::new(), |cwd| cwd.display().to_string());
    let base = source_path.map_or_else(|| cwd.clone(), |path| path.display().to_string());
    let exe = std::env::args().next().unwrap_or_default();
    // Response files expanded and inputs left out, as link.exe does; so
    // are Bald's own process controls, which say nothing about the link.
    let inputs: rustc_hash::FxHashSet<&str> = inputs
        .iter()
        .filter_map(|input| match &input.kind {
            bald_args_common::InputKind::File(path) => Some(path.as_ref()),
            _ => None,
        })
        .collect();
    let option = |arg: &&str| {
        const PROCESS: [&str; 5] = ["--no-fork", "--fork", "--stats", "--perf", "--threads"];
        !inputs.contains(arg)
            && !PROCESS.iter().any(|control| {
                arg.strip_prefix(control)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('='))
            })
    };
    let args: Vec<String> = bald_response::Arguments::load()
        .map(|arguments| arguments.iter().filter(option).map(str::to_owned).collect())
        .unwrap_or_default();
    [
        base.clone(),
        bald_pe_write_types::pdb_absolute_path(&base, &exe),
        bald_pe_write_types::pdb_absolute_path(&base, &pdb.display().to_string()),
        bald_pdb_linker::command_line(&args),
    ]
}

/// The PDB path the CodeView debug record names: GNU ld's `pdb` as given;
/// lld-link's `pdb` made absolute without its `.` components, or its
/// `/PDBALTPATH` with `%_PDB%` (the PDB's file name) and `%_EXT%` (the
/// output's extension) expanded in any case, as parsePDBAltPath() does.
pub fn pdb_record_path(
    pdb: &std::path::Path,
    alt_path: Option<&str>,
    output: &std::path::Path,
    lld_link: bool,
) -> String {
    let Some(pattern) = alt_path else {
        if !lld_link {
            return pdb.to_string_lossy().into_owned();
        }
        let absolute = std::path::absolute(pdb).unwrap_or_else(|_| pdb.to_owned());
        return absolute.to_string_lossy().into_owned();
    };
    // Both separators end a Windows-style file name.
    let file_name = |path: &std::path::Path| {
        let path = path.to_string_lossy();
        path.rsplit(['/', '\\'])
            .next()
            .unwrap_or_default()
            .to_owned()
    };
    let name = file_name(pdb);
    let output = file_name(output);
    let extension = output
        .rsplit_once('.')
        .map_or("", |(_, extension)| extension);
    let mut out = String::with_capacity(pattern.len());
    let mut rest = pattern;
    // Each `%...%` fragment is a variable; an unknown one stays literal.
    while let Some((first, second)) = rest
        .find('%')
        .and_then(|first| Some((first, first + 1 + rest[first + 1..].find('%')?)))
    {
        out.push_str(&rest[..first]);
        let var = &rest[first..=second];
        if var.eq_ignore_ascii_case("%_pdb%") {
            out.push_str(&name);
        } else if var.eq_ignore_ascii_case("%_ext%") {
            out.push_str(extension);
        } else {
            out.push_str(var);
        }
        rest = &rest[second + 1..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::pdb_record_path;
    use std::path::Path;

    #[test]
    fn pdb_alt_paths_expand_as_lld_links() {
        let path = |alt| pdb_record_path(Path::new("out/x.pdb"), alt, Path::new("o/a.dll"), true);
        assert_eq!(path(Some("%_PDB%")), "x.pdb");
        assert_eq!(path(Some("s/%_Pdb%.%_ext%")), "s/x.pdb.dll");
        assert_eq!(path(Some("%X%%_pdb%%")), "%X%x.pdb%");
        let absolute = path(None);
        assert!(absolute.ends_with("/out/x.pdb") && Path::new(&absolute).is_absolute());
        let dotted = pdb_record_path(Path::new("./out/./x.pdb"), None, Path::new("a.exe"), true);
        assert_eq!(dotted, absolute);
        let gnu = pdb_record_path(Path::new("./x.pdb"), None, Path::new("a.exe"), false);
        assert_eq!(gnu, "./x.pdb");
    }
}
