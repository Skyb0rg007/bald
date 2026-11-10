//! Mach-O dependency search and path expansion.
use std::path::{Path, PathBuf};

/// Where ld64 keeps public libraries, which a client links directly when a
/// library it links re-exports one: `/usr/lib/<name>`, or the top level of
/// a framework in `/System/Library/Frameworks`.
pub fn is_public_location(path: &str) -> bool {
    if let Some(rest) = path.strip_prefix("/usr/lib/") {
        return !rest.contains('/');
    }
    let Some(rest) = path.strip_prefix("/System/Library/Frameworks/") else {
        return false;
    };
    rest.split_once('.')
        .is_some_and(|(framework, _)| (path.strip_suffix(framework)).is_some_and(|head| head.ends_with('/')))
}

/// The stub file for a library's install name, under the SDK.
///
/// An SDK ships `.tbd` stubs, not the binaries — the real library is in the
/// dyld shared cache — and the stub sits at the framework's top level rather
/// than under `Versions/A`, so the install name needs rewriting rather than
/// just rooting.
pub fn tbd_for_install_name(
    syslibroot: &[PathBuf],
    install: &str,
    mut exists: impl FnMut(&Path) -> bool,
) -> Option<PathBuf> {
    if !install.starts_with(['/', '@']) {
        let path = PathBuf::from(install);
        if let Some(found) = [path.with_extension("tbd"), path].into_iter().find(|p| exists(p)) {
            return Some(found);
        }
    }
    let roots = if syslibroot.is_empty() { &[PathBuf::from("/")][..] } else { syslibroot };
    let rel = install.trim_start_matches('/');
    for root in roots {
        let joined = root.join(rel);
        if let Some(found) = [joined.with_extension("tbd"), joined].into_iter().find(|p| exists(p)) {
            return Some(found);
        }
        // Framework stubs also live at the unversioned top level.
        if let Some(name) = Path::new(rel).file_name() {
            let mut path = PathBuf::from(rel);
            path.pop();
            if path.file_name().is_some_and(|v| v != "Versions") {
                path.pop();
            }
            if path.file_name().is_some_and(|v| v == "Versions") {
                path.pop();
                let base = root.join(path).join(name);
                if let Some(found) = [base.with_extension("tbd"), base].into_iter().find(|p| exists(p)) {
                    return Some(found);
                }
            }
        }
    }
    None
}

/// Resolve the basename before considering the original install location.
pub fn find_reexport_search(
    install: &str,
    libraries: &[PathBuf],
    frameworks: &[PathBuf],
    search: &bald_macho_driver_paths::Search<'_>,
    mut exists: impl FnMut(&Path) -> bool,
) -> Option<PathBuf> {
    let stem = Path::new(install).file_stem()?.to_str()?;
    let marker = format!("/{stem}.framework/");
    if let Some(at) = install.rfind(&marker) {
        let relative = &install[at + 1..];
        for dir in search.dirs(frameworks, ["Library/Frameworks", "System/Library/Frameworks"]) {
            let candidate = dir.join(relative);
            for path in [candidate.with_extension("tbd"), candidate] {
                if exists(&path) {
                    return Some(path);
                }
            }
        }
    } else {
        for dir in search.dirs(libraries, ["usr/lib", "usr/local/lib"]) {
            for extension in ["tbd", "dylib", "so"] {
                let path = dir.join(format!("{stem}.{extension}"));
                if exists(&path) {
                    return Some(path);
                }
            }
        }
    }
    None
}

/// Where ld64 looks for a re-exported library that is not under the SDK:
/// at its install name itself, or with an `@executable_path`,
/// `@loader_path` or `@rpath` prefix expanded, the last two relative to the
/// library re-exporting it (`from`, whose bytes give its `LC_RPATH`s).
pub fn find_reexport_fallback(
    syslibroot: &[PathBuf],
    install: &str,
    (from, from_data, cputype, subtype): (&Path, &[u8], i32, Option<i32>),
    executable: Option<&Path>,
    runtime_paths: &[String],
    arch: Option<&str>,
    mut exists: impl FnMut(&Path) -> bool,
) -> Option<PathBuf> {
    if !install.starts_with('@') {
        return (!syslibroot.is_empty()).then(|| tbd_for_install_name(&[], install, exists)).flatten();
    }
    let real_from = std::fs::canonicalize(from).unwrap_or_else(|_| from.to_owned());
    let parent = |path: &Path| path.parent().map(Path::to_path_buf).unwrap_or_default();
    // `@loader_path` or `@executable_path`, alone or followed by a path.
    let expand = |path: &str| {
        let (base, rest) = if let Some(rest) = path.strip_prefix("@loader_path") {
            (parent(&real_from), rest)
        } else {
            (parent(executable?), path.strip_prefix("@executable_path")?)
        };
        match rest.strip_prefix('/') {
            Some(rest) => Some(base.join(rest)),
            None => rest.is_empty().then_some(base),
        }
    };
    let candidates: Vec<PathBuf> = match install.strip_prefix("@rpath/") {
        Some(rest) => bald_macho_dylib::rpaths(from_data, cputype, subtype, arch)
            .iter()
            .chain(runtime_paths)
            .filter_map(|rpath| match rpath.starts_with('@') {
                true => expand(rpath),
                false => Some(PathBuf::from(rpath)),
            })
            .map(|dir| dir.join(rest))
            .collect(),
        None => expand(install).into_iter().collect(),
    };
    candidates.into_iter().flat_map(|path| [path.with_extension("tbd"), path]).find(|candidate| exists(candidate))
}

/// Validate the platform of the selected binary slice, and gather flat-namespace
/// dependencies. A dylib without version metadata is platform-neutral.
pub fn binary_dependencies(
    data: &[u8],
    name: &str,
    cpu: i32,
    subtype: Option<i32>,
    platform: u32,
    flat: bool,
) -> anyhow::Result<Vec<String>> {
    binary_dependencies_with_minimum(data, name, cpu, subtype, platform, flat).map(|(dependencies, _)| dependencies)
}

/// The matching platform's deployment minimum, gathered during validation.
pub fn binary_dependencies_with_minimum(
    data: &[u8],
    name: &str,
    cpu: i32,
    subtype: Option<i32>,
    platform: u32,
    flat: bool,
) -> anyhow::Result<(Vec<String>, u32)> {
    use bald_macho_read::{command_iter, read_at};
    use bald_macho_types::{LC_BUILD_VERSION, LC_LOAD_DYLIB, MachHeader64};
    let data =
        if bald_macho_fat::is_fat(data) { bald_macho_fat::fat_slice_for(name, data, cpu, subtype)? } else { data };
    let header: MachHeader64 = read_at(data, 0, "Mach-O dylib header")?;
    let family = |p| match p {
        7 => 2,
        8 => 3,
        9 => 4,
        12 => 11,
        p => p,
    };
    let mut has_platform = false;
    let mut compatible = false;
    let mut minimum = 0;
    let mut dependencies = Vec::new();
    for (_, command, bytes) in command_iter(data, &header)? {
        let found = match command.cmd {
            LC_BUILD_VERSION => Some(read_at::<u32>(bytes, 8, "dylib platform")?),
            0x24 => Some(1),
            0x25 => Some(2),
            0x2f => Some(3),
            0x30 => Some(4),
            _ => None,
        };
        if let Some(found) = found {
            has_platform = true;
            compatible |= family(found) == family(platform);
            if family(found) == family(platform) {
                let at = if command.cmd == LC_BUILD_VERSION { 12 } else { 8 };
                minimum = minimum.max(read_at::<u32>(bytes, at, "dylib minimum OS")?);
            }
        }
        if flat && command.cmd == LC_LOAD_DYLIB {
            let offset = read_at::<u32>(bytes, 8, "dependency name")? as usize;
            let rest = bytes
                .get(offset..)
                .filter(|_| offset >= 24)
                .ok_or_else(|| anyhow::anyhow!("bad dependency name offset"))?;
            let end =
                rest.iter().position(|&b| b == 0).ok_or_else(|| anyhow::anyhow!("unterminated dependency name"))?;
            dependencies.push(std::str::from_utf8(&rest[..end])?.to_owned());
        }
    }
    anyhow::ensure!(
        !has_platform || compatible || platform == 0,
        "{name}: dylib platform differs from target platform {platform}"
    );
    Ok((dependencies, minimum))
}
