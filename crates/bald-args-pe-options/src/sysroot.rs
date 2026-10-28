//! Library search paths from `/WINSYSROOT`, `/VCTOOLSDIR`, `/WINSDKDIR` and
//! `/DIASDKDIR`, derived as lld-link derives them from the command line
//! (LLVM's MSVCPaths): no environment, registry or Visual Studio setup query.
use crate::lld::Pending;
use bald_args_state::ParseState;
use std::path::{Path, PathBuf};

pub fn add_search_paths(pending: &Pending, state: &mut ParseState<'_>) {
    // Without a VC toolchain lld-link adds none of these paths.
    let vc = match (&pending.win_sysroot, &pending.vc_tools_dir) {
        (Some(root), _) => {
            let tools = Path::new(root).join("VC").join("Tools").join("MSVC");
            let version = pending
                .vc_tools_version
                .clone()
                .or_else(|| highest_version(&tools))
                .unwrap_or_default();
            tools.join(version)
        }
        (None, Some(dir)) => PathBuf::from(dir),
        (None, None) => return,
    };
    // x86's legacy directory is the library root itself.
    let (vc_arch, legacy_arch) = match state.pe.machine {
        Some(0xaa64) => ("arm64", "arm64"),
        Some(0x14c) => ("x86", ""),
        _ => ("x64", "amd64"),
    };
    let pe = &mut state.pe;
    // lld-link reads %LIB% only without /winsysroot.
    if pending.win_sysroot.is_some() {
        pe.ignore_env = true;
    }
    let mut paths = Vec::new();
    let dia = match (&pending.dia_sdk_dir, &pending.win_sysroot) {
        (Some(dir), _) => Some(PathBuf::from(dir)),
        (None, Some(root)) => Some(Path::new(root).join("DIA SDK")),
        (None, None) => None,
    };
    if let Some(dia) = dia {
        paths.push(dia.join("lib").join(legacy_arch));
    }
    let lib_env = std::env::var_os("LIB").is_some();
    if pe.ignore_env || !lib_env || pending.vc_tools_dir.is_some() || pending.win_sysroot.is_some()
    {
        paths.push(vc.join("lib").join(vc_arch));
        paths.push(vc.join("atlmfc").join("lib").join(vc_arch));
    }
    if (pe.ignore_env || !lib_env || pending.win_sdk_dir.is_some() || pending.win_sysroot.is_some())
        && let Some((sdk, version)) = windows_sdk(pending)
    {
        // Windows 8 and later SDKs: Lib/<version>/{ucrt,um}/<arch>.
        let lib = sdk.join("Lib").join(&version);
        paths.push(lib.join("ucrt").join(vc_arch));
        paths.push(lib.join("um").join(vc_arch));
    }
    // The directories name the MSVC and SDK versions found on disk, which
    // the command line does not: installing a newer one must miss the
    // relink cache, as a fresh link would search it.
    for path in &paths {
        state.common.aux_hash = state.common.aux_hash.rotate_left(3)
            ^ (path.as_os_str().as_encoded_bytes().iter())
                .fold(0xcbf2_9ce4_8422_2325u64, |hash, &byte| {
                    (hash ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3)
                });
    }
    if state.pe.machine.is_none() {
        state.pe.provisional_sysroot_dirs = paths.clone();
    }
    state.input.lib_dirs.extend(paths);
}

/// The Windows SDK directory and version named on the command line.
fn windows_sdk(pending: &Pending) -> Option<(PathBuf, String)> {
    let version = pending.win_sdk_version.clone();
    let path = match (&pending.win_sysroot, &pending.win_sdk_dir) {
        (Some(root), _) => {
            let kits = Path::new(root).join("Windows Kits");
            let major = match &version {
                Some(version) => version.split('.').next().unwrap_or("").to_owned(),
                None => highest_version(&kits)?,
            };
            kits.join(major)
        }
        (None, Some(dir)) => PathBuf::from(dir),
        (None, None) => return None,
    };
    let version = version.or_else(|| highest_version(&path.join("Include")))?;
    Some((path, version))
}

/// The directory entry with the highest dotted numeric name.
fn highest_version(dir: &Path) -> Option<String> {
    std::fs::read_dir(dir)
        .ok()?
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter_map(|name| {
            let parts: Option<Vec<u64>> = name.split('.').map(|part| part.parse().ok()).collect();
            parts
                .filter(|parts| parts.len() <= 4)
                .map(|parts| (parts, name))
        })
        .max()
        .map(|(_, name)| name)
}
