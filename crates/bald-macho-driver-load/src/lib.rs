//! Mach-O path resolution, input loading, LTO, and archive extraction.

use anyhow::Result;
use bald_archive_extract as archive_extract;
use bald_args_common::{Input, InputKind};
use bald_args_macho::MachoArgs;
use bald_input_archive as archive;
use bald_input_cache as cache;
use bald_input_load::{mmap_input, mmap_input_meta};
use bald_input_storage::par_collect_ok;
use bald_macho as macho;
use bald_macho_input as macho_input;
use bald_macho_link as macho_layout;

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
            cache::note_miss(&p);
        }
    }
    None
}

/// Resolve `-framework <name>` to a file, or None.
fn find_framework(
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
            cache::note_miss(&cand);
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
        let le32 = |o: usize| u32::from_le_bytes([hdr[o], hdr[o + 1], hdr[o + 2], hdr[o + 3]]);
        if macho_input::is_macho(&hdr) && le32(12) == macho::MH_OBJECT {
            let ct = le32(4) as i32;
            if macho_layout::Arch::from_cputype(ct).is_some() {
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

fn extract_archive_members(
    objects: &mut Vec<macho_input::MachoObject>,
    members: Vec<macho_input::MachoObject>,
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

pub struct LoadRequest<'a> {
    pub inputs: &'a [Input],
    pub lib_dirs: &'a [std::path::PathBuf],
    pub entry: &'a str,
    pub shared: bool,
    pub relocatable: bool,
    pub init: Option<&'a str>,
    pub trace: bool,
    pub why_load: bool,
    pub options: &'a MachoArgs,
}

#[derive(Clone, Copy)]
pub enum DylibKind {
    Binary,
    Tbd,
}

pub struct LoadedInputs {
    pub paths: Vec<std::path::PathBuf>,
    pub objects: Vec<macho_input::MachoObject>,
    pub dylib_paths: Vec<(std::path::PathBuf, DylibKind, bool, &'static [u8])>,
    pub target_cputype: i32,
    pub explicit_dylibs: usize,
}

pub fn load(request: LoadRequest<'_>, phase: &mut dyn FnMut(&str)) -> Result<LoadedInputs> {
    let LoadRequest {
        inputs,
        lib_dirs,
        entry,
        shared,
        relocatable,
        init,
        trace,
        why_load,
        options: macho_args,
    } = request;
    // Two passes: objects parse first so the target arch is known, then
    // dylibs — binary or TAPI text stubs (.tbd), which are what macOS SDKs
    // actually ship — with export lists filtered to that arch.
    // Inputs load in two passes: a serial one that turns every argument into
    // a concrete path (a `-l` search is a handful of stats and must keep
    // command-line order), then a PARALLEL one that reads and parses them.
    //
    // Parsing dominated this backend completely — 33.2 ms of a 36.2 ms
    // 2000-object link, at x1.00 cpus on a 10-core machine, while every other
    // phase was under 1 ms (round 153). Two causes, both here: the work was
    // serial, and each input was read TWICE, once to classify it and again
    // inside macho_input::parse. The classifying read now hands its bytes
    // straight to parse_bytes.
    // (path, whole_archive): -force_load and -all_load make an archive
    // contribute every member instead of only the reachable ones, and that is
    // per-input, so the flag has to travel with the path.
    // (path, whole_archive, weak)
    let mut paths: Vec<(std::path::PathBuf, bool, bool)> = Vec::with_capacity(inputs.len());
    for input in inputs {
        match &input.kind {
            InputKind::File(path) => paths.push((
                std::path::PathBuf::from(path),
                input.whole_archive,
                input.weak,
            )),
            InputKind::Lib(name) => {
                // -lfoo → libfoo.dylib, .tbd, then .a, in the search path.
                // ld64 prefers a dylib over an archive of the same name, and
                // an SDK ships .tbd stubs where the dylib itself is in the
                // shared cache. Every probe that missed is recorded too: if
                // `libfoo.dylib` did not exist last time and does now, the
                // link genuinely changes and the null path must not fire.
                match find_lib(name, lib_dirs, &macho_args.syslibroot) {
                    Some(p) => paths.push((p, input.whole_archive, input.weak)),
                    None => anyhow::bail!("library -l{name} not found"),
                }
            }
            InputKind::Framework(name) => {
                match find_framework(name, &macho_args.framework_dirs, &macho_args.syslibroot) {
                    Some(p) => paths.push((p, input.whole_archive, input.weak)),
                    None => anyhow::bail!("framework {name} not found"),
                }
            }
        }
    }

    // Which slice of a universal input do we want?
    //
    // The link's target arch is normally inferred from the first object, but
    // that is circular here: a universal file cannot be parsed until the arch
    // is known. Resolved in the order the information is trustworthy —
    // the driver's -arch, then the first THIN Mach-O object on the line
    // (drivers pass thin objects and universal libraries, so this is almost
    // always input #1), then the host.
    let target_cputype = macho_target_cputype(macho_args.arch.as_deref(), &paths);

    enum Loaded {
        Object(macho_input::MachoObject),
        Dylib(std::path::PathBuf, DylibKind, bool, &'static [u8]),
        Archive(Vec<macho_input::MachoObject>),
        /// -force_load / -all_load: every member joins the link outright.
        WholeArchive(Vec<macho_input::MachoObject>),
        /// -ObjC: (members with ObjC metadata, the rest).
        ObjcArchive(Vec<macho_input::MachoObject>, Vec<macho_input::MachoObject>),
        /// An LTO input: bitcode, compiled to a real object once every one of
        /// them is known and the set of symbols to preserve can be computed.
        Bitcode(&'static [u8]),
        /// An archive holding bitcode members: (Mach-O members, bitcode
        /// members, whole-archive).
        ArchiveBitcode(
            Vec<macho_input::MachoObject>,
            Vec<(String, &'static [u8])>,
            bool,
        ),
    }

    // Order is load-bearing — first definition wins, and section layout
    // follows input order — so this collects into an ordered Vec rather than
    // pushing from the workers.
    let loaded: Vec<Loaded> = {
        use rayon::prelude::*;
        let pending = paths
            .par_iter()
            .map(|(path, whole, weak)| -> Result<Loaded> {
                // mmap rather than read: bald_input maps larger files and
                // stages small ones into a thread-local arena, so the bytes
                // are borrowed for the life of the process instead of copied
                // into a Vec per object.
                // _meta rather than plain mmap: it records the file in the
                // null-link ledger with the identity the next invocation
                // re-checks. Without that the fast path above can never fire.
                let data: &'static [u8] = mmap_input_meta(path)?.0;
                // A universal file is an index, not an input: unwrap it to the
                // slice for this target and classify THAT. The slice may be an
                // object, a dylib, or (as in libclang_rt.osx.a) a whole ar
                // archive, so this has to happen before the dispatch below.
                let data: &'static [u8] = if macho_input::is_fat(data) {
                    macho_input::fat_slice(&path.display().to_string(), data, target_cputype)?
                } else {
                    data
                };
                if bald_macho_lto::is_bitcode(data) {
                    return Ok(Loaded::Bitcode(data));
                }
                if macho_input::is_tbd(data) {
                    Ok(Loaded::Dylib(path.clone(), DylibKind::Tbd, *weak, data))
                } else if macho_input::filetype(data) == macho::MH_DYLIB {
                    Ok(Loaded::Dylib(path.clone(), DylibKind::Binary, *weak, data))
                } else if data.starts_with(archive::ARCHIVE_MAGIC)
                    || data.starts_with(archive::THIN_MAGIC)
                {
                    // A linker leaks by design (see bald-input): the members
                    // borrow the archive's bytes for the rest of the process.
                    let thin = data.starts_with(archive::THIN_MAGIC);
                    let name: &'static str = String::leak(path.display().to_string());
                    let members = archive::parse_archive(name, data, thin)?;
                    // A member built with -flto is BITCODE, not Mach-O. Parsing
                    // it as Mach-O fails the whole link ("not a 64-bit Mach-O
                    // object"), which is what any static library built with LTO
                    // does — the normal result of `ar` over -flto objects.
                    let (bc, mach): (Vec<_>, Vec<_>) = members
                        .into_iter()
                        .partition(|m| bald_macho_lto::is_bitcode(m.data));
                    let bc: Vec<(String, &'static [u8])> = bc
                        .into_iter()
                        .map(|m| (m.name.to_string(), m.data))
                        .collect();
                    let parsed = par_collect_ok(
                        mach.into_par_iter()
                            // m.data already borrows the archive's mapping.
                            .map(|m| macho_input::parse_bytes(m.name.to_string(), m.data)),
                    )?;
                    if !bc.is_empty() {
                        // Whole-archive and -ObjC take every member; otherwise
                        // the fixpoint below decides which are needed.
                        return Ok(Loaded::ArchiveBitcode(parsed, bc, *whole));
                    }
                    if *whole {
                        Ok(Loaded::WholeArchive(parsed))
                    } else if macho_args.objc_load {
                        // -ObjC: a member carrying Objective-C metadata joins
                        // the link outright; the rest stay on-demand.
                        // Recognised by section, because a category defines no
                        // symbol anyone refers to — that is the whole problem.
                        let (objc, rest): (Vec<_>, Vec<_>) = parsed.into_iter().partition(|o| {
                            o.sections.iter().any(|s| {
                                s.sectname.starts_with("__objc_") || s.sectname == "__cfstring"
                            })
                        });
                        Ok(Loaded::ObjcArchive(objc, rest))
                    } else {
                        Ok(Loaded::Archive(parsed))
                    }
                } else {
                    Ok(Loaded::Object(macho_input::parse_bytes(
                        path.display().to_string(),
                        data,
                    )?))
                }
            });
        par_collect_ok(pending)?
    };

    let mut objects = Vec::with_capacity(loaded.len());
    let mut dylib_paths: Vec<(std::path::PathBuf, DylibKind, bool, &'static [u8])> = Vec::new();
    // Archive members are parsed but NOT linked in: which ones are pulled is
    // decided by the reachability fixpoint below.
    let mut archive_members: Vec<macho_input::MachoObject> = Vec::new();
    let mut bitcode: Vec<&'static [u8]> = Vec::new();
    // Bitcode archive members, pulled in only if the link needs them.
    let mut bitcode_members: Vec<(String, &'static [u8])> = Vec::new();
    for l in loaded {
        match l {
            Loaded::Object(o) => objects.push(o),
            Loaded::Dylib(p, k, w, d) => dylib_paths.push((p, k, w, d)),
            Loaded::Bitcode(d) => bitcode.push(d),
            Loaded::ArchiveBitcode(ms, bc, whole) => {
                archive_members.extend(ms);
                if whole {
                    bitcode.extend(bc.into_iter().map(|(_, d)| d));
                } else {
                    bitcode_members.extend(bc);
                }
            }
            Loaded::Archive(ms) => archive_members.extend(ms),
            Loaded::WholeArchive(ms) => objects.extend(ms),
            Loaded::ObjcArchive(objc, rest) => {
                objects.extend(objc);
                archive_members.extend(rest);
            }
        }
    }
    // Counted before autolinking appends to the list, so a -r link can warn
    // about a dylib the USER named without complaining about the ones an
    // object's own LC_LINKER_OPTION asked for.
    let explicit_dylibs = dylib_paths.len();

    // AUTOLINKING. Objects carry LC_LINKER_OPTION commands naming libraries
    // they need, and the compiler relies on the linker to honour them:
    // `swiftc` passes only -lswiftCore and leaves the other dozen runtime
    // libraries to these, so ignoring them left every Swift program with
    // undefined `__swift_FORCE_LOAD_$_*` symbols. Clang modules use the same
    // mechanism.
    //
    // Resolved AFTER the explicit inputs and appended, so an explicitly named
    // library keeps its position and precedence. Duplicates are dropped —
    // every object of a Swift program repeats the same requests.
    {
        let mut seen: rustc_hash::FxHashSet<String> = dylib_paths
            .iter()
            .map(|(p, _, _, _)| p.display().to_string())
            .collect();
        let mut wanted_opts: Vec<Vec<String>> = Vec::new();
        for o in objects.iter().chain(archive_members.iter()) {
            for opt in &o.linker_options {
                wanted_opts.push(opt.clone());
            }
        }
        for opt in wanted_opts {
            let resolved = match opt.split_first() {
                Some((flag, rest)) if flag == "-framework" => rest.first().and_then(|n| {
                    find_framework(n, &macho_args.framework_dirs, &macho_args.syslibroot)
                }),
                Some((flag, _)) if flag.starts_with("-l") => {
                    find_lib(&flag[2..], lib_dirs, &macho_args.syslibroot)
                }
                // Anything else (e.g. -weak-l..., -needed_framework) is not
                // modelled; skipping it can only cost a library, and an
                // unresolved symbol will say so by name.
                _ => None,
            };
            if let Some(p) = resolved
                && seen.insert(p.display().to_string())
            {
                let data = mmap_input(&p)?;
                let kind = if macho_input::is_tbd(data) {
                    DylibKind::Tbd
                } else {
                    DylibKind::Binary
                };
                dylib_paths.push((p, kind, false, data));
            }
        }
    }
    phase("parse");
    // --- Link-time optimisation. -------------------------------------------
    //
    // Every bitcode input is compiled together into ONE Mach-O object, which
    // then joins the link as an ordinary one. Doing it here, rather than as
    // each input is read, is what allows the preserve set below to be
    // computed from the whole command line.
    if !bitcode.is_empty() || !bitcode_members.is_empty() {
        let lib = macho_args
            .lto_library
            .clone()
            .or_else(default_lto_library)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "this link has LLVM bitcode inputs but no LTO library; pass -lto_library"
                )
            })?;
        // Which bitcode ARCHIVE members the link actually needs. An archive
        // member joins only when it defines something still wanted, and a
        // bitcode member has no Mach-O symbol table to decide that from —
        // libLTO is the only thing that can say what it defines.
        //
        // To a fixpoint, because one bitcode member may need another, exactly
        // as ordinary members do.
        if !bitcode_members.is_empty() {
            let mut wanted: rustc_hash::FxHashSet<Vec<u8>> = objects
                .iter()
                .flat_map(|o| {
                    o.symbols
                        .iter()
                        .filter(|s| !s.is_stab() && s.is_ext() && s.is_undef() && !s.is_common())
                        .map(|s| o.sym_name(s).to_vec())
                        .collect::<Vec<_>>()
                })
                .collect();
            if let Some(init) = init {
                wanted.insert(init.as_bytes().to_vec());
            }
            wanted.extend(
                macho_args
                    .aliases
                    .iter()
                    .map(|(real, _)| real.as_bytes().to_vec()),
            );
            for d in &bitcode {
                wanted.extend(bald_macho_lto::module_symbols(&lib, d)?.undefined);
            }
            let syms: Vec<bald_macho_lto::ModuleSymbols> = bitcode_members
                .iter()
                .map(|(_, d)| bald_macho_lto::module_symbols(&lib, d))
                .collect::<Result<Vec<_>>>()?;
            let mut taken = vec![false; bitcode_members.len()];
            loop {
                let mut progress = false;
                for (i, s) in syms.iter().enumerate() {
                    if taken[i] || !s.defined.iter().any(|n| wanted.contains(n)) {
                        continue;
                    }
                    taken[i] = true;
                    progress = true;
                    wanted.extend(s.undefined.iter().cloned());
                }
                if !progress {
                    break;
                }
            }
            for (i, take) in taken.iter().enumerate() {
                if *take {
                    bitcode.push(bitcode_members[i].1);
                }
            }
        }

        // What must survive optimisation. libLTO is otherwise free to
        // internalise a definition and delete it, and the link then fails on
        // a symbol the bitcode plainly defined.
        //
        //  * anything a NON-bitcode object still refers to;
        //  * the entry point;
        //  * for a dylib, everything it could export — its whole purpose is
        //    to be called by name from outside, and nothing in this image
        //    refers to those.
        let mut preserve: Vec<Vec<u8>> = Vec::new();
        for obj in &objects {
            for sym in &obj.symbols {
                if !sym.is_stab() && sym.is_ext() && sym.is_undef() {
                    preserve.push(obj.sym_name(sym).to_vec());
                }
            }
        }
        preserve.push(format!("_{entry}").into_bytes());
        preserve.push(b"_main".to_vec());
        if let Some(init) = init {
            preserve.push(init.as_bytes().to_vec());
        }
        preserve.extend(
            macho_args
                .aliases
                .iter()
                .map(|(real, _)| real.as_bytes().to_vec()),
        );
        if shared {
            for d in &bitcode {
                preserve.extend(bald_macho_lto::module_defined_symbols(&lib, d)?);
            }
        }
        preserve.sort_unstable();
        preserve.dedup();

        // An archive whose bitcode nobody needs leaves nothing to compile.
        if !bitcode.is_empty() {
            let obj = bald_macho_lto::compile(&lib, &bitcode, &preserve)?;
            // The result is an ordinary Mach-O object. Leaked for the same
            // reason every other input is: the parsed object borrows these
            // bytes.
            let leaked: &'static [u8] = Box::leak(obj.into_boxed_slice());
            objects.push(macho_input::parse_bytes("<lto>".to_string(), leaked)?);
            phase("lto");
        }
    }

    // The same candidates the Mach-O backend resolves the entry against, so
    // whichever of them a program actually uses is a root here too. A dylib,
    // a bundle and -r start without entry roots, but `-init` and `-alias`
    // still name symbols the linker must pull from archives.
    let mut link_roots: Vec<String> = if shared || macho_args.bundle || relocatable {
        Vec::new()
    } else {
        vec![
            format!("_{entry}"),
            "_main".to_string(),
            entry.to_string(),
            "main".to_string(),
        ]
    };
    if let Some(init) = init {
        link_roots.push(init.to_string());
    }
    link_roots.extend(macho_args.aliases.iter().map(|(real, _)| real.clone()));
    extract_archive_members(&mut objects, archive_members, why_load, &link_roots)?;
    phase("extract");

    // -t: name each input as it is read. Printed after archive extraction so
    // the list is what the link actually TOOK, which is the question it is
    // usually asked to answer — an archive contributes only the members that
    // resolved something.
    if trace {
        for o in &objects {
            println!("{}", o.name);
        }
        for (p, _, _, _) in &dylib_paths {
            println!("{}", p.display());
        }
    }

    Ok(LoadedInputs {
        paths: paths.into_iter().map(|(path, _, _)| path).collect(),
        objects,
        dylib_paths,
        target_cputype,
        explicit_dylibs,
    })
}
