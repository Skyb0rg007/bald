//! Mach-O path resolution, input loading, LTO, and archive extraction.

use anyhow::Result;
use bald_archive_extract as archive_extract;
use bald_args_common::{Input, InputKind};
use bald_args_macho::MachoArgs;
use bald_input_archive as archive;
use bald_input_cache_state as cache;
use bald_input_load::{InputContext, mmap_input, mmap_input_meta};
use bald_input_storage::{LinkStorage, par_collect_ok};
use bald_macho as macho;
use bald_macho_core::Arch;
use bald_macho_fat::{fat_slice, is_fat};
use bald_macho_input as macho_input;
use rayon::prelude::*;

/// Where the toolchain's `libLTO.dylib` lives, when the driver did not say.
///
/// clang passes `-lto_library` on every link it drives, so this is only for a
/// linker invoked directly. `xcrun -f clang` locates the active toolchain.
fn default_lto_library() -> Option<std::path::PathBuf> {
    let out = std::process::Command::new("xcrun")
        .args(["-f", "clang"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let clang = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let p = std::path::Path::new(&clang)
        .parent()?
        .parent()?
        .join("lib/libLTO.dylib");
    p.exists().then_some(p)
}

/// Resolve `-l<name>` to a file, or None.
fn find_lib(
    input_context: &InputContext<'_>,
    name: &str,
    lib_dirs: &[std::path::PathBuf],
    syslibroot: &Option<std::path::PathBuf>,
) -> Option<std::path::PathBuf> {
    let root = syslibroot
        .clone()
        .unwrap_or_else(|| std::path::PathBuf::from("/"));
    let defaults: Vec<std::path::PathBuf> = ["usr/lib", "usr/local/lib"]
        .iter()
        .map(|d| root.join(d))
        .collect();
    for dir in search_dirs(syslibroot, lib_dirs)
        .iter()
        .chain(defaults.iter())
    {
        for ext in ["dylib", "tbd", "a"] {
            let p = dir.join(format!("lib{name}.{ext}"));
            if p.exists() {
                return Some(p);
            }
            cache::note_miss(input_context.cache(), &p);
        }
    }
    None
}

/// Resolve `-framework <name>` to a file, or None.
fn find_framework(
    input_context: &InputContext<'_>,
    name: &str,
    fw_dirs: &[std::path::PathBuf],
    syslibroot: &Option<std::path::PathBuf>,
) -> Option<std::path::PathBuf> {
    let root = syslibroot
        .clone()
        .unwrap_or_else(|| std::path::PathBuf::from("/"));
    let defaults: Vec<std::path::PathBuf> = ["System/Library/Frameworks", "Library/Frameworks"]
        .iter()
        .map(|d| root.join(d))
        .collect();
    for dir in search_dirs(syslibroot, fw_dirs)
        .iter()
        .chain(defaults.iter())
    {
        let base = dir.join(format!("{name}.framework"));
        for cand in [
            base.join(format!("{name}.tbd")),
            base.join(name),
            base.join("Versions/Current").join(format!("{name}.tbd")),
            base.join("Versions/Current").join(name),
        ] {
            if cand.exists() {
                return Some(cand);
            }
            cache::note_miss(input_context.cache(), &cand);
        }
    }
    None
}

/// Search directories for a `-L`/`-F` path, honouring `-syslibroot`.
///
/// ld64 re-roots search paths under the SDK, and it has to: a modern macOS
/// has no `/usr/lib/swift/libswiftCore.dylib` on disk at all — the runtime
/// lives in the dyld shared cache and only the SDK carries a `.tbd` stub. So
/// `swiftc`'s `-L/usr/lib/swift` means `<sdk>/usr/lib/swift`, and taking it
/// literally finds nothing and fails the link.
///
/// The re-rooted path is tried first and the literal one kept as a fallback,
/// which costs a stat on a miss and keeps a `-L` pointing at a real directory
/// outside the SDK working.
fn search_dirs(
    syslibroot: &Option<std::path::PathBuf>,
    dirs: &[std::path::PathBuf],
) -> Vec<std::path::PathBuf> {
    let mut out = Vec::with_capacity(dirs.len() * 2);
    for d in dirs {
        if let Some(root) = syslibroot
            && !d.starts_with(root)
            && let Ok(rel) = d.strip_prefix("/")
        {
            out.push(root.join(rel));
        }
        out.push(d.clone());
    }
    out
}

/// The cputype whose slice we want out of any universal input.
///
/// Only ever consulted for universal files: a thin input carries its own
/// cputype, and the link's target still comes from the objects.
fn macho_target_cputype(
    requested_arch: Option<&str>,
    paths: &[(std::path::PathBuf, bool, bool)],
) -> i32 {
    const HOST: i32 = if cfg!(target_arch = "aarch64") {
        macho::CPU_TYPE_ARM64
    } else {
        macho::CPU_TYPE_X86_64
    };
    match requested_arch {
        Some("arm64" | "arm64e") => return macho::CPU_TYPE_ARM64,
        Some("x86_64" | "x86_64h") => return macho::CPU_TYPE_X86_64,
        // An -arch we do not model says nothing useful; keep looking.
        _ => {}
    }
    for (p, _, _) in paths {
        // 32 bytes: enough for a Mach-O header, and read only until the first
        // thin object answers — normally the very first input.
        let Ok(mut f) = std::fs::File::open(p) else {
            continue;
        };
        use std::io::Read;
        let mut hdr = [0u8; 32];
        if f.read_exact(&mut hdr).is_err() {
            continue;
        }
        // Fields read directly rather than through `filetype()`: that one
        // goes via bytemuck::from_bytes, which PANICS on a slice not aligned
        // to the header's 4 bytes, and this buffer is a 1-aligned stack
        // array. Everywhere else it is handed a page-aligned mapping.
        // cputype is at 4, filetype at 12 (mach_header_64).
        let Some(file_type) = bald_binary_read::read_u32_le(&hdr, 12) else {
            continue;
        };
        let Some(cputype) = bald_binary_read::read_u32_le(&hdr, 4) else {
            continue;
        };
        if macho_input::is_macho(&hdr) && file_type == macho::MH_OBJECT {
            let ct = cputype as i32;
            if Arch::from_cputype(ct).is_some() {
                return ct;
            }
        }
    }
    HOST
}

/// Pull the archive members a link actually needs, and only those.
///
/// Classic lazy extraction: seed the wanted set with the undefined externals
/// of the explicitly-listed objects, pull any member that defines one of them,
/// and repeat with that member's own undefined externals until nothing new is
/// wanted. Because it iterates to a fixpoint rather than making one ordered
/// pass, members that reference each other in either direction resolve without
/// the caller having to order the archives (GNU's `--start-group`).
///
/// A member is only consulted for symbols still undefined after the real
/// objects, so an archive that happens to also define something a dylib
/// exports does not get dragged in by that alone.
fn macho_archive_symbols(o: &macho_input::MachoObject) -> archive_extract::Symbols<Vec<u8>> {
    let mut symbols = archive_extract::Symbols::default();
    for s in &o.symbols {
        if s.is_stab() || !s.is_ext() {
            continue;
        }
        if s.is_defined_sect() || s.is_common() {
            symbols.defined.push(o.sym_name(s).to_vec());
        } else if s.is_undef() {
            symbols.undefined.push(o.sym_name(s).to_vec());
        }
    }
    symbols
}

fn extract_archive_members<'link>(
    objects: &mut Vec<macho_input::MachoObject<'link>>,
    members: Vec<macho_input::MachoObject<'link>>,
    // -why_load: name the symbol that pulled each member in. The reason is
    // only knowable HERE — by the time the member is an ordinary object,
    // nothing records why it joined.
    why_load: bool,
    // Symbols named directly by linker options. They are roots even though no
    // relocation names them: the linker itself is the thing that needs them.
    //
    // Without this, `main` living in a static library — gtest_main, Catch2's
    // main, and every project whose test harness ships one, {fmt}'s among
    // them — is never pulled in, and the link dies with "entry symbol not
    // found" while the definition sits unexamined in an archive on the
    // command line.
    link_roots: &[String],
) -> Result<()> {
    if members.is_empty() {
        return Ok(());
    }
    // symbol -> index of the first member defining it. A common symbol counts:
    // it satisfies a reference just as a section definition does.
    let mut defines: rustc_hash::FxHashMap<Vec<u8>, usize> = Default::default();
    for (i, m) in members.iter().enumerate() {
        for s in &m.symbols {
            if s.is_stab() || !s.is_ext() || !(s.is_defined_sect() || s.is_common()) {
                continue;
            }
            defines.entry(m.sym_name(s).to_vec()).or_insert(i);
        }
    }

    let mut eager = archive_extract::Symbols::default();
    for name in link_roots {
        eager.undefined.push(name.as_bytes().to_vec());
    }
    for o in objects.iter() {
        let symbols = macho_archive_symbols(o);
        eager.defined.extend(symbols.defined);
        eager.undefined.extend(symbols.undefined);
    }

    let defined = eager.defined.into_iter().collect();
    let pulled = archive_extract::extract(defined, eager.undefined, &defines, |i, reason| {
        if why_load {
            println!(
                "'{}' caused load of {}",
                String::from_utf8_lossy(reason),
                members[i].name
            );
        }
        Ok(macho_archive_symbols(&members[i]))
    })?;
    for (i, m) in members.into_iter().enumerate() {
        if pulled.contains(&i) {
            objects.push(m);
        }
    }
    Ok(())
}

pub struct LoadRequest<'view, 'arg> {
    pub inputs: &'view [Input<'arg>],
    pub lib_dirs: &'view [std::path::PathBuf],
    pub entry: &'view str,
    pub shared: bool,
    pub relocatable: bool,
    pub init: Option<&'view str>,
    pub trace: bool,
    pub why_load: bool,
    pub options: &'view MachoArgs,
}

#[derive(Clone, Copy)]
pub enum DylibKind {
    Binary,
    Tbd,
}

pub struct LoadedInputs<'link> {
    pub paths: Vec<std::path::PathBuf>,
    pub objects: Vec<macho_input::MachoObject<'link>>,
    pub dylib_paths: Vec<(std::path::PathBuf, DylibKind, bool, &'link [u8])>,
    pub target_cputype: i32,
    pub explicit_dylibs: usize,
}
enum LoadedInput<'link> {
    Object(macho_input::MachoObject<'link>),
    Dylib(std::path::PathBuf, DylibKind, bool, &'link [u8]),
    Archive(Vec<macho_input::MachoObject<'link>>),
    WholeArchive(Vec<macho_input::MachoObject<'link>>),
    ObjcArchive(
        Vec<macho_input::MachoObject<'link>>,
        Vec<macho_input::MachoObject<'link>>,
    ),
    Bitcode(&'link [u8]),
    ArchiveBitcode(
        Vec<macho_input::MachoObject<'link>>,
        Vec<(String, &'link [u8])>,
        bool,
    ),
}

#[derive(Default)]
struct LoadedState<'link> {
    objects: Vec<macho_input::MachoObject<'link>>,
    dylibs: Vec<(std::path::PathBuf, DylibKind, bool, &'link [u8])>,
    archive_members: Vec<macho_input::MachoObject<'link>>,
    bitcode: Vec<&'link [u8]>,
    bitcode_members: Vec<(String, &'link [u8])>,
}

pub fn load<'link>(
    input_context: &InputContext<'link>,
    request: LoadRequest<'_, '_>,
    phase: &mut dyn FnMut(&str),
) -> Result<LoadedInputs<'link>> {
    let paths = resolve_input_paths(input_context, &request)?;
    let target_cputype = macho_target_cputype(request.options.arch.as_deref(), &paths);
    let loaded = load_resolved_inputs(
        input_context,
        &paths,
        target_cputype,
        request.options.objc_load,
    )?;
    let mut state = partition_loaded_inputs(loaded);
    let explicit_dylibs = state.dylibs.len();

    add_autolinked_dylibs(input_context, &mut state, &request)?;
    phase("parse");
    run_lto(input_context.storage(), &mut state, &request, phase)?;

    let roots = archive_link_roots(&request);
    extract_archive_members(
        &mut state.objects,
        state.archive_members,
        request.why_load,
        &roots,
    )?;
    phase("extract");

    if request.trace {
        trace_loaded_inputs(&state.objects, &state.dylibs);
    }

    Ok(LoadedInputs {
        paths: paths.into_iter().map(|(path, _, _)| path).collect(),
        objects: state.objects,
        dylib_paths: state.dylibs,
        target_cputype,
        explicit_dylibs,
    })
}

fn resolve_input_paths(
    input_context: &InputContext<'_>,
    request: &LoadRequest<'_, '_>,
) -> Result<Vec<(std::path::PathBuf, bool, bool)>> {
    let mut paths = Vec::with_capacity(request.inputs.len());
    for input in request.inputs {
        let path = match &input.kind {
            InputKind::File(path) => std::path::PathBuf::from(path.as_ref()),
            InputKind::Lib(name) => find_lib(
                input_context,
                name,
                request.lib_dirs,
                &request.options.syslibroot,
            )
            .ok_or_else(|| anyhow::anyhow!("library -l{name} not found"))?,
            InputKind::Framework(name) => find_framework(
                input_context,
                name,
                &request.options.framework_dirs,
                &request.options.syslibroot,
            )
            .ok_or_else(|| anyhow::anyhow!("framework {name} not found"))?,
        };
        paths.push((path, input.whole_archive, input.weak));
    }
    Ok(paths)
}

fn load_resolved_inputs<'link>(
    input_context: &InputContext<'link>,
    paths: &[(std::path::PathBuf, bool, bool)],
    target_cputype: i32,
    objc_load: bool,
) -> Result<Vec<LoadedInput<'link>>> {
    // Collection remains ordered: first definition wins and section layout
    // follows command-line order even though parsing happens in parallel.
    par_collect_ok(paths.par_iter().map(|(path, whole, weak)| {
        load_resolved_input(
            input_context,
            path,
            *whole,
            *weak,
            target_cputype,
            objc_load,
        )
    }))
}

fn load_resolved_input<'link>(
    input_context: &InputContext<'link>,
    path: &std::path::Path,
    whole_archive: bool,
    weak: bool,
    target_cputype: i32,
    objc_load: bool,
) -> Result<LoadedInput<'link>> {
    let data = mmap_input_meta(input_context, path)?.0;
    let data = if is_fat(data) {
        fat_slice(&path.display().to_string(), data, target_cputype)?
    } else {
        data
    };

    if bald_macho_lto::is_bitcode(data) {
        return Ok(LoadedInput::Bitcode(data));
    }
    if macho_input::is_tbd(data) {
        return Ok(LoadedInput::Dylib(
            path.to_path_buf(),
            DylibKind::Tbd,
            weak,
            data,
        ));
    }
    if macho_input::filetype(data) == macho::MH_DYLIB {
        return Ok(LoadedInput::Dylib(
            path.to_path_buf(),
            DylibKind::Binary,
            weak,
            data,
        ));
    }
    if data.starts_with(archive::ARCHIVE_MAGIC) || data.starts_with(archive::THIN_MAGIC) {
        return load_archive(input_context, path, data, whole_archive, objc_load);
    }

    Ok(LoadedInput::Object(macho_input::parse_bytes(
        path.display().to_string(),
        data,
    )?))
}

fn load_archive<'link>(
    input_context: &InputContext<'link>,
    path: &std::path::Path,
    data: &'link [u8],
    whole_archive: bool,
    objc_load: bool,
) -> Result<LoadedInput<'link>> {
    let thin = data.starts_with(archive::THIN_MAGIC);
    let name = input_context
        .storage()
        .retain(path.display().to_string())
        .as_str();
    let members = archive::parse_archive(input_context, name, data, thin)?;
    let (bitcode, macho): (Vec<_>, Vec<_>) = members
        .into_iter()
        .partition(|member| bald_macho_lto::is_bitcode(member.data));
    let bitcode: Vec<(String, &'link [u8])> = bitcode
        .into_iter()
        .map(|member| (member.name.to_string(), member.data))
        .collect();
    let parsed = par_collect_ok(
        macho
            .into_par_iter()
            .map(|member| macho_input::parse_bytes(member.name.to_string(), member.data)),
    )?;

    if !bitcode.is_empty() {
        return Ok(LoadedInput::ArchiveBitcode(parsed, bitcode, whole_archive));
    }
    if whole_archive {
        return Ok(LoadedInput::WholeArchive(parsed));
    }
    if objc_load {
        let (objc, rest) = parsed.into_iter().partition(|object| {
            object.sections.iter().any(|section| {
                section.sectname.starts_with("__objc_") || section.sectname == "__cfstring"
            })
        });
        return Ok(LoadedInput::ObjcArchive(objc, rest));
    }
    Ok(LoadedInput::Archive(parsed))
}

fn partition_loaded_inputs<'link>(loaded: Vec<LoadedInput<'link>>) -> LoadedState<'link> {
    let mut state = LoadedState {
        objects: Vec::with_capacity(loaded.len()),
        ..LoadedState::default()
    };
    for input in loaded {
        match input {
            LoadedInput::Object(object) => state.objects.push(object),
            LoadedInput::Dylib(path, kind, weak, data) => {
                state.dylibs.push((path, kind, weak, data));
            }
            LoadedInput::Bitcode(data) => state.bitcode.push(data),
            LoadedInput::ArchiveBitcode(members, bitcode, whole) => {
                state.archive_members.extend(members);
                if whole {
                    state
                        .bitcode
                        .extend(bitcode.into_iter().map(|(_, data)| data));
                } else {
                    state.bitcode_members.extend(bitcode);
                }
            }
            LoadedInput::Archive(members) => state.archive_members.extend(members),
            LoadedInput::WholeArchive(members) => state.objects.extend(members),
            LoadedInput::ObjcArchive(objc, rest) => {
                state.objects.extend(objc);
                state.archive_members.extend(rest);
            }
        }
    }
    state
}

fn add_autolinked_dylibs<'link>(
    input_context: &InputContext<'link>,
    state: &mut LoadedState<'link>,
    request: &LoadRequest<'_, '_>,
) -> Result<()> {
    let mut seen: rustc_hash::FxHashSet<String> = state
        .dylibs
        .iter()
        .map(|(path, _, _, _)| path.display().to_string())
        .collect();
    let wanted: Vec<Vec<String>> = state
        .objects
        .iter()
        .chain(&state.archive_members)
        .flat_map(|object| object.linker_options.iter().cloned())
        .collect();

    for option in wanted {
        let resolved = match option.split_first() {
            Some((flag, rest)) if flag == "-framework" => rest.first().and_then(|name| {
                find_framework(
                    input_context,
                    name,
                    &request.options.framework_dirs,
                    &request.options.syslibroot,
                )
            }),
            Some((flag, _)) if flag.starts_with("-l") => find_lib(
                input_context,
                &flag[2..],
                request.lib_dirs,
                &request.options.syslibroot,
            ),
            _ => None,
        };
        let Some(path) = resolved else {
            continue;
        };
        if !seen.insert(path.display().to_string()) {
            continue;
        }
        let data = mmap_input(input_context, &path)?;
        let kind = if macho_input::is_tbd(data) {
            DylibKind::Tbd
        } else {
            DylibKind::Binary
        };
        state.dylibs.push((path, kind, false, data));
    }
    Ok(())
}

fn run_lto<'link>(
    storage: &'link LinkStorage,
    state: &mut LoadedState<'link>,
    request: &LoadRequest<'_, '_>,
    phase: &mut dyn FnMut(&str),
) -> Result<()> {
    if state.bitcode.is_empty() && state.bitcode_members.is_empty() {
        return Ok(());
    }
    let library = request
        .options
        .lto_library
        .clone()
        .or_else(default_lto_library)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "this link has LLVM bitcode inputs but no LTO library; pass -lto_library"
            )
        })?;
    let lto = bald_macho_lto::Session::open(&library)?;

    select_bitcode_archive_members(state, request, &lto)?;
    if state.bitcode.is_empty() {
        return Ok(());
    }

    let preserve = lto_preserve_set(state, request, &lto)?;
    let object = lto.compile(&state.bitcode, &preserve)?;
    let generated = storage.retain(object).as_slice();
    state
        .objects
        .push(macho_input::parse_bytes("<lto>".to_string(), generated)?);
    phase("lto");
    Ok(())
}

fn select_bitcode_archive_members(
    state: &mut LoadedState<'_>,
    request: &LoadRequest<'_, '_>,
    lto: &bald_macho_lto::Session,
) -> Result<()> {
    if state.bitcode_members.is_empty() {
        return Ok(());
    }
    let mut wanted: rustc_hash::FxHashSet<Vec<u8>> = state
        .objects
        .iter()
        .flat_map(|object| {
            object
                .symbols
                .iter()
                .filter(|symbol| {
                    !symbol.is_stab() && symbol.is_ext() && symbol.is_undef() && !symbol.is_common()
                })
                .map(|symbol| object.sym_name(symbol).to_vec())
        })
        .collect();
    if let Some(init) = request.init {
        wanted.insert(init.as_bytes().to_vec());
    }
    wanted.extend(
        request
            .options
            .aliases
            .iter()
            .map(|(real, _)| real.as_bytes().to_vec()),
    );
    for module in &state.bitcode {
        wanted.extend(lto.module_symbols(module)?.undefined);
    }

    let symbols: Vec<bald_macho_lto::ModuleSymbols> = state
        .bitcode_members
        .iter()
        .map(|(_, module)| lto.module_symbols(module))
        .collect::<Result<_>>()?;
    let mut selected = vec![false; state.bitcode_members.len()];
    loop {
        let mut progress = false;
        for (index, symbols) in symbols.iter().enumerate() {
            if selected[index] || !symbols.defined.iter().any(|name| wanted.contains(name)) {
                continue;
            }
            selected[index] = true;
            progress = true;
            wanted.extend(symbols.undefined.iter().cloned());
        }
        if !progress {
            break;
        }
    }
    for (index, selected) in selected.into_iter().enumerate() {
        if selected {
            state.bitcode.push(state.bitcode_members[index].1);
        }
    }
    Ok(())
}

fn lto_preserve_set(
    state: &LoadedState<'_>,
    request: &LoadRequest<'_, '_>,
    lto: &bald_macho_lto::Session,
) -> Result<Vec<Vec<u8>>> {
    let mut preserve: Vec<Vec<u8>> = state
        .objects
        .iter()
        .flat_map(|object| {
            object
                .symbols
                .iter()
                .filter(|symbol| !symbol.is_stab() && symbol.is_ext() && symbol.is_undef())
                .map(|symbol| object.sym_name(symbol).to_vec())
        })
        .collect();
    preserve.push(format!("_{}", request.entry).into_bytes());
    preserve.push(b"_main".to_vec());
    if let Some(init) = request.init {
        preserve.push(init.as_bytes().to_vec());
    }
    preserve.extend(
        request
            .options
            .aliases
            .iter()
            .map(|(real, _)| real.as_bytes().to_vec()),
    );
    if request.shared {
        for module in &state.bitcode {
            preserve.extend(lto.module_defined_symbols(module)?);
        }
    }
    preserve.sort_unstable();
    preserve.dedup();
    Ok(preserve)
}

fn archive_link_roots(request: &LoadRequest<'_, '_>) -> Vec<String> {
    let mut roots = if request.shared || request.options.bundle || request.relocatable {
        Vec::new()
    } else {
        vec![
            format!("_{}", request.entry),
            "_main".to_string(),
            request.entry.to_string(),
            "main".to_string(),
        ]
    };
    if let Some(init) = request.init {
        roots.push(init.to_string());
    }
    roots.extend(request.options.aliases.iter().map(|(real, _)| real.clone()));
    roots
}

fn trace_loaded_inputs(
    objects: &[macho_input::MachoObject<'_>],
    dylibs: &[(std::path::PathBuf, DylibKind, bool, &[u8])],
) {
    for object in objects {
        println!("{}", object.name);
    }
    for (path, _, _, _) in dylibs {
        println!("{}", path.display());
    }
}
