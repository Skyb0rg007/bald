//! LTO orchestration: if any input is IR and a linker plugin is available,
//! run the ld-plugin.h handshake (claim IR files, answer symbol
//! resolutions, collect the plugin's compiled objects) and splice the
//! generated machine-code objects back into the raw input list. Non-IR
//! inputs pass through untouched.

#![cfg_attr(windows, allow(dead_code))]

use anyhow::{Context, Result, bail};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::ffi::c_int;

use bald_args_common::{Input, InputKind};
use bald_args_elf::LinkArgs;
pub use bald_gcc_lto_route::*;
use bald_input::{
    LazySym, RawInput, expand_inputs, mmap_input, parse_object, parse_relocatable_lto_object,
    scan_lazy_symbols,
};
use bald_lto::{
    InputFdPolicy, LDPK_COMMON, LDPK_DEF, LDPK_UNDEF, LDPK_WEAKDEF, LDPK_WEAKUNDEF, LDPO_DYN,
    LDPO_EXEC, LDPO_PIE, LDPO_REL, LDPR_PREEMPTED_IR, LDPR_PREEMPTED_REG, LDPR_PREVAILING_DEF,
    LDPR_PREVAILING_DEF_IRONLY, LDPR_RESOLVED_DYN, LDPR_RESOLVED_EXEC, LDPR_RESOLVED_IR,
    LDPR_UNDEF, LtoPlugin, PluginSym,
};

/// Candidate GCC plugin locations when the driver didn't pass -plugin.
fn default_plugin() -> Option<String> {
    for base in [
        "/usr/libexec/gcc/x86_64-linux-gnu",
        "/usr/lib/gcc/x86_64-linux-gnu",
    ] {
        if let Ok(rd) = std::fs::read_dir(base) {
            let mut versions: Vec<_> = rd.flatten().map(|e| e.path()).collect();
            versions.sort();
            for v in versions.into_iter().rev() {
                let p = v.join("liblto_plugin.so");
                if p.exists() {
                    return Some(p.display().to_string());
                }
            }
        }
    }
    None
}

/// Run LTO over the expanded inputs. Returns the rewritten input list and,
/// when the plugin ran, the live plugin handle (kept so its temp files
/// survive until the output is written, then cleaned up by the caller).
/// Symbol names an --exclude-libs archive defined in IR.
///
/// The ordinary check matches the defining file's `archive.a(member.o)` name,
/// but the plugin replaces those members with its own objects, so by export
/// time the provenance is a temporary file in /tmp and the exclusion silently
/// stops applying. Recording the names while the members are still
/// identifiable is what keeps it working across LTO.
pub type ExcludedLtoSymbols = rustc_hash::FxHashSet<Vec<u8>>;

fn excluded_archive(file_name: &str, exclude_libs: &[String]) -> bool {
    if exclude_libs.is_empty() {
        return false;
    }
    let Some(paren) = file_name.rfind('(') else {
        return false;
    };
    let archive = &file_name[..paren];
    let base = archive.rsplit('/').next().unwrap_or(archive);
    exclude_libs
        .iter()
        .any(|e| e == "ALL" || base == e || base == format!("lib{e}.a") || base == format!("{e}.a"))
}

pub fn run(
    raw: Vec<RawInput>,
    args: &LinkArgs<'_>,
) -> Result<(Vec<RawInput>, Option<LtoPlugin>, ExcludedLtoSymbols)> {
    // A linker plugin should see only archive IR members selected by ordinary
    // symbol reachability. Offering every member makes GCC deserialize and
    // optimize code that a conventional archive scan never extracts (and can
    // incorrectly retain constructors from otherwise-unused members). The
    // expansion pass already preserved each GCC LTO member's embedded IR
    // symbol summary, so run the same archive fixpoint used after code
    // generation and discard only unreachable lazy IR. Keep regular lazy
    // members: the generated machine-code objects still perform the
    // authoritative final extraction pass over them. Raw LLVM bitcode has no
    // such summary, and the selector returns None so this optional
    // optimization fails closed.
    let (raw, archive_live) = if raw
        .iter()
        .any(|unit| matches!(unit, RawInput::Lto(lto) if lto.lazy))
    {
        match bald_resolve::select_live_raw(&raw, &args.undefined, &args.wrap) {
            Some(live) => {
                if std::env::var_os("BALD_LTO_STATS").is_some() {
                    let total = raw
                        .iter()
                        .filter(|unit| matches!(unit, RawInput::Lto(lto) if lto.lazy))
                        .count();
                    let selected = raw
                        .iter()
                        .zip(&live)
                        .filter(|(unit, selected)| {
                            **selected && matches!(unit, RawInput::Lto(lto) if lto.lazy)
                        })
                        .count();
                    let regular_total = raw
                        .iter()
                        .filter(|unit| matches!(unit, RawInput::Member(_)))
                        .count();
                    let regular_selected = raw
                        .iter()
                        .zip(&live)
                        .filter(|(unit, selected)| {
                            **selected && matches!(unit, RawInput::Member(_))
                        })
                        .count();
                    eprintln!(
                        "lto.archive: selected {selected}/{total} lazy IR members, \
                         {regular_selected}/{regular_total} regular members"
                    );
                }
                let mut kept = Vec::with_capacity(raw.len());
                let mut kept_live = Vec::with_capacity(raw.len());
                for (unit, live) in raw.into_iter().zip(live) {
                    if live || !matches!(&unit, RawInput::Lto(lto) if lto.lazy) {
                        kept.push(unit);
                        kept_live.push(live);
                    }
                }
                (kept, Some(kept_live))
            }
            None => (raw, None),
        }
    } else {
        (raw, None)
    };
    // Expansion already classified LTO candidates (bitcode / .gnu.lto_*
    // objects), so detecting IR is a variant check, not a byte scan.
    let lto_count = raw.iter().filter(|u| matches!(u, RawInput::Lto(_))).count();
    if lto_count == 0 {
        return Ok((raw, None, ExcludedLtoSymbols::default()));
    }
    let stats = std::env::var_os("BALD_LTO_STATS").is_some();
    let setup_started = stats.then(std::time::Instant::now);
    let Some(plugin_path) = args.plugin.clone().or_else(default_plugin) else {
        bail!(
            "LTO input present but no linker plugin found (pass -plugin <liblto_plugin.so>, \
             or recompile without -flto / with -ffat-lto-objects)"
        );
    };

    let output_type = if args.common.relocatable {
        LDPO_REL
    } else if args.common.shared {
        LDPO_DYN
    } else if args.pie {
        LDPO_PIE
    } else {
        LDPO_EXEC
    };
    let output_name = args.common.output.display().to_string();

    // GCC's liblto_plugin and LLVM's LLVMgold differ in how they turn IR back
    // into machine code, so the setup below is plugin-specific. GCC's plugin
    // shells out to `lto-wrapper` (which re-runs the compiler) and reports its
    // symbol resolutions through a `-fresolution=<file>`; LLVMgold does codegen
    // in-process and drives resolutions through the get_symbols callback,
    // rejecting any option it doesn't recognize (including `-fresolution`).
    let is_gcc_plugin = std::path::Path::new(&plugin_path)
        .file_name()
        .and_then(|f| f.to_str())
        .is_some_and(|f| f.contains("lto_plugin"));
    let mut opts = args.plugin_opts.clone();
    let mut res_path: Option<std::path::PathBuf> = None;
    if is_gcc_plugin {
        // A compiler driver (collect2) passes the lto-wrapper path and a
        // -fresolution=<file>. When bald is invoked directly they are absent,
        // so synthesize them: the wrapper sits beside the plugin, and the
        // plugin writes the get_symbols resolutions to the file itself.
        let have_wrapper = opts.iter().any(|o| o.ends_with("lto-wrapper"));
        let have_resolution = opts.iter().any(|o| o.starts_with("-fresolution="));
        if !have_wrapper && let Some(dir) = std::path::Path::new(&plugin_path).parent() {
            let wrapper = dir.join("lto-wrapper");
            if wrapper.exists() {
                opts.insert(0, wrapper.display().to_string());
            }
        }
        if !have_resolution {
            let p = std::env::temp_dir().join(format!("bald-lto-{}.res", std::process::id()));
            std::fs::write(&p, b"").ok();
            opts.push(format!("-fresolution={}", p.display()));
            res_path = Some(p);
        }
        // lto-wrapper re-invokes the compiler to turn IR back into machine code
        // and reads these from the environment (a compiler driver sets them).
        // SAFETY: single-threaded at this point — no other thread reads the env.
        unsafe {
            if std::env::var_os("COLLECT_GCC").is_none() {
                std::env::set_var("COLLECT_GCC", "gcc");
            }
            if std::env::var_os("COLLECT_GCC_OPTIONS").is_none() {
                std::env::set_var("COLLECT_GCC_OPTIONS", "'-flto'");
            }
        }
        let has_regular = raw
            .iter()
            .any(|unit| matches!(unit, RawInput::Object(_) | RawInput::Member(_)));
        if args.common.relocatable
            && let Ok(options) = std::env::var("COLLECT_GCC_OPTIONS")
            && let Some(routed) = route_gcc_relocatable_options(&options, has_regular)
        {
            // Otherwise liblto_plugin appends its output-type default (`rel`)
            // after COLLECT_GCC_OPTIONS and overrides the mixed-input route.
            if !opts.iter().any(|option| option == "-linker-output-known") {
                opts.push("-linker-output-known".to_string());
            }
            // SAFETY: plugin setup is serial; the wrapper inherits this value.
            unsafe { std::env::set_var("COLLECT_GCC_OPTIONS", routed) };
        }
    }

    let input_fd_policy = if is_gcc_plugin {
        InputFdPolicy::ReleaseAfterClaim
    } else {
        InputFdPolicy::RetainThroughFinish
    };
    let mut plugin = LtoPlugin::load(
        &plugin_path,
        &opts,
        &output_name,
        output_type,
        input_fd_policy,
    )?;
    if let Some(started) = setup_started {
        eprintln!("lto.setup: {:.3} ms", started.elapsed().as_secs_f64() * 1e3);
    }

    // GCC's lto-wrapper re-opens each claimed IR file *by name* to recompile
    // it, so an input that is not a real file on disk — an archive member,
    // named `libfoo.a(member.o)` — must be extracted to a temp file first, or
    // the wrapper fails with "open ... failed: No such file or directory".
    // LLVMgold reads through the fd and needs no extraction; keeping its
    // original name also avoids a serial stat and String allocation per IR
    // unit. The temp dir lives until this function returns, past the finish()
    // call where GCC's recompilation happens.
    let tmp_dir = std::env::temp_dir().join(format!("bald-lto-in-{}", std::process::id()));
    let mut tmp_made = false;
    let mut extract = |name: &str, data: &[u8], idx: usize| -> Result<String> {
        if std::path::Path::new(name).is_file() {
            return Ok(name.to_string());
        }
        if !tmp_made {
            std::fs::create_dir_all(&tmp_dir)?;
            tmp_made = true;
        }
        let p = tmp_dir.join(format!("m{idx}.o"));
        std::fs::write(&p, data)
            .with_context(|| format!("cannot write LTO temporary {}", p.display()))?;
        Ok(p.display().to_string())
    };

    // Offer every object-like unit to the plugin; it claims IR (slim or
    // fat), leaving regular objects for us. Record claimed handles in order.
    let raw_count = raw.len();
    let mut claimed: Vec<(usize, Vec<PluginSym>)> = Vec::with_capacity(lto_count);
    // Recorded while the member name is still in hand: after code generation
    // these symbols live in the plugin's objects, where nothing connects them
    // to the archive --exclude-libs named.
    let mut excluded_symbols = ExcludedLtoSymbols::default();
    let mut claimed_bytes = 0usize;
    let mut kept: Vec<RawInput> = Vec::with_capacity(raw_count - lto_count);
    // Names defined by the regular (non-claimed) objects, to preempt IR.
    // Every name already lives in a leaked input mapping or the caller's Args,
    // so borrowing it avoids allocating and copying every symbol a second time.
    let mut regular_defs: FxHashSet<&[u8]> = Default::default();
    // Names supplied by shared objects. An undefined IR reference resolved by
    // a DSO must be reported as LDPR_RESOLVED_DYN rather than LDPR_UNDEF: GCC
    // uses that distinction for interposition and visibility decisions.
    let mut dynamic_defs: FxHashSet<&[u8]> = Default::default();
    // Names strongly referenced by regular objects. An IR definition in this
    // set is a real root that must stay visible; one that is not can be marked
    // IR-only so the plugin may dead-strip it if optimization leaves it
    // unreachable (without this, dead code pulled from an archive keeps dangling
    // references to symbols absent from the link, and the final link fails).
    let mut regular_refs: FxHashSet<&[u8]> = Default::default();
    // The entry point and any -u/--undefined names are roots even when no
    // object references them: keep their (possibly IR) definitions visible.
    regular_refs.insert(args.common.entry.as_bytes());
    for u in &args.undefined {
        regular_refs.insert(u.as_bytes());
    }
    // --wrap renames undefined references, and that rename happens after the
    // plugin has been told how every symbol resolves. A regular object's
    // reference to `foo` is really a reference to `__wrap_foo`, and the
    // wrapper's `__real_foo` is really `foo`, but under the names the plugin
    // sees neither definition is referenced by anything: left IR-only they are
    // internalized, and the final link fails on a symbol the plugin deleted.
    // All three names are rare and cheap to keep.
    for w in &args.wrap {
        regular_refs.insert(w.as_bytes());
        for name in [format!("__wrap_{w}"), format!("__real_{w}")] {
            regular_refs.insert(Box::leak(name.into_bytes().into_boxed_slice()));
        }
    }
    // --defsym name=other aliases a symbol nothing else need reference. The
    // alias is resolved long after the plugin has had its say, so an IR
    // target left IR-only is gone by then and the link fails on a definition
    // it was told to alias.
    for (_, target) in &args.defsym_aliases {
        regular_refs.insert(target.as_bytes());
    }

    let mut record_regular = |s: LazySym| match s {
        LazySym::Def(n) | LazySym::StrongDef(n) | LazySym::Common(n) => {
            regular_defs.insert(n);
        }
        LazySym::StrongUndef(n) => {
            regular_refs.insert(n);
        }
        LazySym::WeakUndef(_) => {}
    };
    let claim_started = stats.then(std::time::Instant::now);
    for (idx, unit) in raw.into_iter().enumerate() {
        match unit {
            // Expansion already proved that this is compiler IR. Ordinary
            // objects and archive members must not be offered to the plugin:
            // GCC still probes every offered file serially before declining
            // it, and their regular-symbol summaries are already available.
            RawInput::Lto(u) => {
                let handle = if is_gcc_plugin {
                    let claim_name = extract(u.name, u.data, idx)?;
                    plugin.claim(&claim_name, u.data)?
                } else {
                    plugin.claim(u.name, u.data)?
                };
                if let Some(handle) = handle {
                    let syms = plugin.take_symbols(handle);
                    if excluded_archive(u.name, &args.exclude_libs) {
                        for sym in &syms {
                            if matches!(sym.kind, LDPK_DEF | LDPK_WEAKDEF | LDPK_COMMON) {
                                excluded_symbols.insert(sym.name.clone());
                            }
                        }
                    }
                    claimed_bytes = claimed_bytes.saturating_add(u.data.len());
                    claimed.push((handle, syms));
                    // claimed IR unit: dropped from the regular input list
                } else {
                    if let Ok(syms) = scan_lazy_symbols(u.name, u.data) {
                        syms.iter().copied().for_each(&mut record_regular);
                    }
                    kept.push(RawInput::Lto(u));
                }
            }
            RawInput::Member(u) => {
                // Only members reached before the plugin ran can participate
                // in plugin symbol resolution. Unselected regular members
                // remain in `kept` so references introduced by generated
                // code can still extract them in the authoritative final
                // pass, but treating all of their definitions as eager here
                // can incorrectly preempt a selected IR definition.
                if archive_live.as_ref().is_none_or(|live| live[idx]) {
                    u.syms.iter().copied().for_each(&mut record_regular);
                }
                kept.push(RawInput::Member(u));
            }
            RawInput::Object(obj) => {
                obj.for_each_lazy_symbol(&mut record_regular);
                kept.push(RawInput::Object(obj));
            }
            RawInput::Dso(dso) => {
                dynamic_defs.extend(dso.defs.keys().copied());
                kept.push(RawInput::Dso(dso));
            }
        }
    }
    if let Some(started) = claim_started {
        let symbols: usize = claimed.iter().map(|(_, syms)| syms.len()).sum();
        eprintln!(
            "lto.claim: {:.3} ms, {} units, {symbols} symbols",
            started.elapsed().as_secs_f64() * 1e3,
            claimed.len(),
        );
    }
    if claimed.is_empty() {
        // Fat LTO objects the plugin declined, or a false positive: nothing
        // to do. (The plugin is dropped; its onload state is torn down.)
        plugin.cleanup();
        return Ok((kept, None, ExcludedLtoSymbols::default()));
    }

    // Prevailing IR copy per symbol name: the first (command-line order)
    // non-weak definition, else the first weak/comdat one.
    let mut prevail: FxHashMap<&[u8], (usize, usize)> = Default::default();
    for (ci, (_, syms)) in claimed.iter().enumerate() {
        for (si, s) in syms.iter().enumerate() {
            let defining = matches!(s.kind, LDPK_DEF | LDPK_WEAKDEF | LDPK_COMMON);
            if !defining {
                continue;
            }
            let strong = s.kind == LDPK_DEF;
            prevail
                .entry(s.name.as_slice())
                .and_modify(|e| {
                    let cur_weak = claimed[e.0].1[e.1].kind != LDPK_DEF;
                    if strong && cur_weak {
                        *e = (ci, si); // a strong def displaces a weak one
                    }
                })
                .or_insert((ci, si));
        }
    }
    // When the link exports its symbols to a dynamic table (a shared library,
    // -E/--export-dynamic, or a relocatable merge), every prevailing IR
    // definition may be needed by another module, so none can be dead-stripped.
    // A plain executable exports nothing, so unreferenced IR defs are internal.
    let exports_all = args.common.shared || args.export_dynamic || args.common.relocatable;
    // A dynamic list exports its symbols too, and nothing in the link may
    // reference them: GDB names the libthread_db entry points this way, and
    // the debugger's own code never calls them. Left IR-only, the plugin sees
    // no use at all and internalizes them, so they vanish from .dynsym and
    // the program silently loses the interface it asked to publish.
    // Only the names a list spells out can be claimed: a plugin symbol does
    // not carry its ELF type, so --dynamic-list-data's rule cannot be applied
    // at this point. GNU ld has the same limitation and resolves it the same
    // way — under LTO it exports named list symbols and drops unreferenced
    // data the type rule alone would have covered.
    let dynamic_list = args.dynamic_list.as_ref();
    let resolution_context = LtoResolutionContext {
        prevailing: &prevail,
        regular_definitions: &regular_defs,
        dynamic_definitions: &dynamic_defs,
        regular_references: &regular_refs,
        exports_all,
        dynamic_list,
    };

    // Per-symbol resolutions, in the same order the plugin reported them.
    let resolve_started = stats.then(std::time::Instant::now);
    let resolutions: Vec<(usize, Vec<c_int>)> = claimed
        .iter()
        .enumerate()
        .map(|(ci, (handle, syms))| {
            let res = syms
                .iter()
                .enumerate()
                .map(|(si, s)| resolve_one(s, ci, si, &resolution_context))
                .collect();
            (*handle, res)
        })
        .collect();
    if let Some(started) = resolve_started {
        eprintln!(
            "lto.resolve: {:.3} ms, {} prevailing definitions",
            started.elapsed().as_secs_f64() * 1e3,
            prevail.len(),
        );
    }
    // lto-wrapper reads COLLECT_GCC_OPTIONS when finish invokes it. Route
    // sufficiently large executable links after claims reveal their exact IR
    // shape. Shared and relocatable outputs stay on their setup-time policy.
    let mut options_routed = false;
    if is_gcc_plugin
        && !args.common.shared
        && !args.common.relocatable
        && let Ok(options) = std::env::var("COLLECT_GCC_OPTIONS")
    {
        let cpus = std::thread::available_parallelism().map_or(1, usize::from);
        if let Some(routed) = route_gcc_lto_options(&options, cpus, claimed.len(), claimed_bytes) {
            options_routed = true;
            // SAFETY: this serial handshake owns its scope; Bald's idle Rayon
            // workers do not read the environment before wrapper inheritance.
            unsafe {
                std::env::set_var("COLLECT_GCC_OPTIONS", routed);
                if let Some(tunables) = route_gcc_lto_tunables(
                    std::env::var_os("GLIBC_TUNABLES").as_deref(),
                    claimed_bytes,
                ) {
                    // glibc reads tunables at exec startup, so this changes
                    // only lto-wrapper and its compiler children. Bald's own
                    // allocator was initialized before main.
                    std::env::set_var("GLIBC_TUNABLES", tunables);
                }
            };
        }
    }
    let ltrans_route = install_gcc_ltrans_route(
        is_gcc_plugin,
        options_routed,
        args,
        claimed.len(),
        claimed_bytes,
    );
    let finish_started = stats.then(std::time::Instant::now);
    let finish = plugin.finish(resolutions);
    drop(ltrans_route);
    let (objs, libs, extra_paths) = finish?;
    if let Some(started) = finish_started {
        eprintln!(
            "lto.backend: {:.3} ms, {} generated objects",
            started.elapsed().as_secs_f64() * 1e3,
            objs.len(),
        );
    }
    if let Some(p) = res_path {
        std::fs::remove_file(p).ok();
    }
    // Splice: keep regular units, append the plugin's compiled objects
    // (always live, like named objects), then any pass-through libraries.
    let integrate_started = stats.then(std::time::Instant::now);
    let mut out = kept;
    let parse_generated = |path: &std::path::PathBuf| -> Result<RawInput> {
        let data = mmap_input(path)
            .with_context(|| format!("reading LTO-generated object {}", path.display()))?;
        // Few per link; leak the generated path for the 'static name.
        let name = String::leak(path.display().to_string());
        Ok(RawInput::Object(if args.common.relocatable {
            parse_relocatable_lto_object(name, data)?
        } else {
            parse_object(name, data)?
        }))
    };
    let generated: Vec<RawInput> = if objs.len() >= 4 {
        objs.par_iter()
            .map(parse_generated)
            .collect::<Result<_>>()?
    } else {
        objs.iter().map(parse_generated).collect::<Result<_>>()?
    };
    out.extend(generated);
    // A relocatable link produces an object, not a program, so the plugin's
    // pass-through libraries have nothing to contribute: their archives are
    // not extracted under -r, and -lgcc_s resolves to a shared object, which
    // is invalid in a relocatable link and rejected as such. GCC's own
    // `-flto -r` line carries those pass-throughs, so materializing them
    // turned every driver-run relocatable LTO link into an error while the
    // same link succeeded when invoked directly.
    if !libs.is_empty() && !args.common.relocatable {
        let mut lib_dirs = args.common.lib_dirs.clone();
        lib_dirs.extend(extra_paths);
        let inputs: Vec<Input> = libs
            .iter()
            .map(|l| Input {
                weak: false,
                kind: InputKind::Lib(l.trim_start_matches("-l").to_string()),
                direct: false,
                as_needed: false,
                whole_archive: false,
                link_static: false,
                binary: false,
                lazy: false,
            })
            .collect();
        out.extend(expand_inputs(&inputs, &lib_dirs, args.static_mode)?);
    }
    if let Some(started) = integrate_started {
        eprintln!(
            "lto.integrate: {:.3} ms",
            started.elapsed().as_secs_f64() * 1e3,
        );
    }
    // The plugin has finished reading the IR, and every generated object has
    // now been mapped. Under -save-temps GCC can place a generated
    // `.debug.temp.o` beside an extracted archive member, so deleting this
    // directory immediately after finish() made that valid output disappear
    // before the mmap above.
    if tmp_made {
        std::fs::remove_dir_all(&tmp_dir).ok();
    }
    Ok((out, Some(plugin), excluded_symbols))
}

struct LtoResolutionContext<'a> {
    prevailing: &'a FxHashMap<&'a [u8], (usize, usize)>,
    regular_definitions: &'a FxHashSet<&'a [u8]>,
    dynamic_definitions: &'a FxHashSet<&'a [u8]>,
    regular_references: &'a FxHashSet<&'a [u8]>,
    exports_all: bool,
    dynamic_list: Option<&'a bald_version_script::DynamicList>,
}

fn resolve_one(s: &PluginSym, ci: usize, si: usize, context: &LtoResolutionContext<'_>) -> c_int {
    let LtoResolutionContext {
        prevailing,
        regular_definitions,
        dynamic_definitions,
        regular_references,
        exports_all,
        dynamic_list,
    } = context;
    let name = s.name.as_slice();
    let reg = regular_definitions.contains(name);
    match s.kind {
        LDPK_UNDEF | LDPK_WEAKUNDEF => {
            if reg {
                LDPR_RESOLVED_EXEC
            } else if prevailing.contains_key(name) {
                LDPR_RESOLVED_IR
            } else if dynamic_definitions.contains(name) {
                LDPR_RESOLVED_DYN
            } else {
                LDPR_UNDEF
            }
        }
        // A definition. A regular object always wins over IR.
        LDPK_DEF | LDPK_WEAKDEF | LDPK_COMMON => {
            if reg {
                LDPR_PREEMPTED_REG
            } else if prevailing.get(name) == Some(&(ci, si)) {
                // The prevailing IR copy. If a regular object references it, or
                // the link exports its symbols, it is a root the plugin must
                // keep visible. Otherwise it is referenced only by other IR:
                // mark it IR-only so the plugin owns it and may dead-strip it
                // when optimization makes it unreachable.
                // A definition that shadows one a linked shared library
                // exports becomes dynamic on its own — the executable's copy
                // has to be the one the library's references reach — so it is
                // a root even though nothing in this link names it. Left
                // IR-only, the plugin deletes it and the export disappears
                // with it, which is the same failure as an unclaimed
                // dynamic-list symbol one level up.
                if *exports_all
                    || regular_references.contains(name)
                    || dynamic_definitions.contains(name)
                    || dynamic_list.is_some_and(|list| list.matches(name, false))
                {
                    LDPR_PREVAILING_DEF
                } else {
                    LDPR_PREVAILING_DEF_IRONLY
                }
            } else {
                LDPR_PREEMPTED_IR
            }
        }
        _ => LDPR_UNDEF,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ltrans_shape_elf(second_payload: bool) -> Vec<u8> {
        fn put_u16(data: &mut [u8], offset: usize, value: u16) {
            data[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
        }
        fn put_u32(data: &mut [u8], offset: usize, value: u32) {
            data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        fn put_u64(data: &mut [u8], offset: usize, value: u64) {
            data[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }

        let mut names = b"\0.shstrtab\0".to_vec();
        let first_name = names.len() as u32;
        names.extend_from_slice(b".gnu.lto_large_function\0");
        let second_name = names.len() as u32;
        names.extend_from_slice(if second_payload {
            b".gnu.lto_large_table\0"
        } else {
            b".gnu.lto_.decls\0"
        });

        let section_offset = 64usize;
        let string_offset = section_offset + 4 * 64;
        let mut data = vec![0u8; string_offset];
        data.extend_from_slice(&names);
        data[..4].copy_from_slice(b"\x7fELF");
        data[4] = 2;
        data[5] = 1;
        put_u64(&mut data, 0x28, section_offset as u64);
        put_u16(&mut data, 0x3a, 64);
        put_u16(&mut data, 0x3c, 4);
        put_u16(&mut data, 0x3e, 1);

        let string_header = section_offset + 64;
        put_u32(&mut data, string_header, 1);
        put_u64(&mut data, string_header + 24, string_offset as u64);
        put_u64(&mut data, string_header + 32, names.len() as u64);
        for (index, name) in [(2usize, first_name), (3, second_name)] {
            let header = section_offset + index * 64;
            put_u32(&mut data, header, name);
            put_u64(
                &mut data,
                header + 32,
                GCC_LTRANS_CACHE_PRESSURE_SECTION_BYTES as u64,
            );
        }
        data
    }

    #[test]
    fn isolates_only_co_located_large_lto_payloads() {
        assert!(gcc_ltrans_elf_has_cache_pressure(&ltrans_shape_elf(true)));
        assert!(!gcc_ltrans_elf_has_cache_pressure(&ltrans_shape_elf(false)));
    }

    #[test]
    fn isolates_gccs_first_ltrans_make_target() {
        let makefile = concat!(
            "/tmp/x.ltrans0.ltrans.o:\n",
            "\t@/usr/bin/g++ '-fltrans' '-o' '/tmp/x.ltrans0.ltrans.o'\n",
            "/tmp/x.ltrans1.ltrans.o:\n",
            "\t@/usr/bin/g++ '-fltrans' '-o' '/tmp/x.ltrans1.ltrans.o'\n",
            "all: \\\n",
            "\t/tmp/x.ltrans1.ltrans.o \\\n",
            "\t/tmp/x.ltrans0.ltrans.o\n",
        );
        let routed = route_gcc_ltrans_makefile(makefile, "0", "1-7").unwrap();
        assert!(routed.contains(
            "\t@/usr/bin/taskset -c 0 /usr/bin/g++ '-fltrans' '-o' \
             '/tmp/x.ltrans1.ltrans.o'"
        ));
        assert!(routed.contains(
            "\t@/usr/bin/taskset -c 1-7 /usr/bin/g++ '-fltrans' '-o' \
             '/tmp/x.ltrans0.ltrans.o'"
        ));
    }

    #[test]
    fn undefined_ir_symbol_reports_dynamic_resolution() {
        let symbol = PluginSym {
            name: b"from_dso".to_vec(),
            kind: LDPK_UNDEF,
            visibility: 0,
            size: 0,
            has_comdat: false,
        };
        let empty_map = FxHashMap::default();
        let empty_set = FxHashSet::default();
        let dynamic_defs = FxHashSet::from_iter([b"from_dso".as_slice()]);
        let context = LtoResolutionContext {
            prevailing: &empty_map,
            regular_definitions: &empty_set,
            dynamic_definitions: &dynamic_defs,
            regular_references: &empty_set,
            exports_all: false,
            dynamic_list: None,
        };
        assert_eq!(resolve_one(&symbol, 0, 0, &context), LDPR_RESOLVED_DYN);
    }

    #[test]
    fn routes_large_auto_lto_on_many_core_hosts() {
        let options = "'-O3' '-flto=auto' '-fno-fat-lto-objects'";
        assert_eq!(
            route_gcc_lto_options(options, 96, 34, 4_747_472).as_deref(),
            Some(
                "'-O3' '-flto=auto' '-fno-fat-lto-objects' \
                 '--param=lto-min-partition=2000'"
            )
        );
    }

    #[test]
    fn scales_auto_lto_grain_with_ir_shape() {
        let options = "'-O3' '-flto=auto'";
        for (units, bytes, minimum) in [
            (14, 22_253_392, 6_000),
            (81, 20_625_664, 4_000),
            (87, 2_411_216, 2_000),
            (156, 65_473_856, 2_000),
        ] {
            assert_eq!(
                route_gcc_lto_options(options, 96, units, bytes).as_deref(),
                Some(format!("{options} '--param=lto-min-partition={minimum}'").as_str()),
                "unexpected route for {units} units and {bytes} bytes"
            );
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn routes_large_lto_malloc_without_overriding_the_user() {
        assert_eq!(
            route_gcc_lto_tunables(None, 22_253_392).as_deref(),
            Some(GCC_LTO_ROUTE_GLIBC_TUNABLES)
        );
        assert_eq!(
            route_gcc_lto_tunables(
                Some(std::ffi::OsStr::new("glibc.cpu.hwcaps=-AVX512F")),
                22_253_392,
            )
            .as_deref(),
            Some(concat!(
                "glibc.cpu.hwcaps=-AVX512F:",
                "glibc.malloc.hugetlb=1:glibc.malloc.mmap_threshold=67108864"
            ))
        );
        assert_eq!(route_gcc_lto_tunables(None, (16 << 20) - 1), None);
        for existing in [
            "glibc.malloc.hugetlb=0",
            "glibc.malloc.mmap_threshold=131072",
        ] {
            assert_eq!(
                route_gcc_lto_tunables(Some(std::ffi::OsStr::new(existing)), 22_253_392),
                None,
                "overrode {existing}"
            );
        }
        use std::os::unix::ffi::OsStrExt;
        assert_eq!(
            route_gcc_lto_tunables(Some(std::ffi::OsStr::from_bytes(b"other=\xff")), 22_253_392),
            None
        );
    }

    #[test]
    fn limits_saturated_lto_backend_concurrency() {
        let options = "'-O3' '-flto=auto'";
        assert_eq!(
            route_gcc_lto_options(options, 96, 168, 145_108_448).as_deref(),
            Some("'-O3' '-flto=auto' '--param=lto-min-partition=2000' '-flto=48'")
        );
        assert_eq!(
            route_gcc_lto_options(options, 48, 168, 145_108_448).as_deref(),
            Some("'-O3' '-flto=auto' '--param=lto-min-partition=2000'")
        );
        assert_eq!(
            route_gcc_lto_options(options, 96, 127, 145_108_448).as_deref(),
            Some("'-O3' '-flto=auto' '--param=lto-min-partition=2000'")
        );
        assert_eq!(
            route_gcc_lto_options(options, 96, 168, (128 << 20) - 1).as_deref(),
            Some("'-O3' '-flto=auto' '--param=lto-min-partition=2000'")
        );
    }

    #[test]
    fn leaves_explicit_lto_partition_routing_alone() {
        for options in [
            "'-flto=auto' '-flto-partition=1to1'",
            "'-flto=auto' '--param=lto-min-partition=4000'",
            "'-flto=auto' '--param=lto-partitions=64'",
            "'-flto=8'",
        ] {
            assert_eq!(
                route_gcc_lto_options(options, 96, 34, 4_747_472),
                None,
                "unexpected route for {options}"
            );
        }
    }

    #[test]
    fn honors_the_effective_lto_mode() {
        assert_eq!(
            route_gcc_lto_options("'-flto=auto' '-flto=8'", 96, 34, 4_747_472),
            None
        );
        assert!(route_gcc_lto_options("'-flto=8' '-flto=auto'", 96, 34, 4_747_472).is_some());
    }

    #[test]
    fn routes_only_implicit_mixed_relocatable_lto() {
        assert_eq!(
            route_gcc_relocatable_options("'-O2' '-flto'", true).as_deref(),
            Some("'-O2' '-flto' '-flinker-output=nolto-rel'")
        );
        assert_eq!(route_gcc_relocatable_options("'-flto'", false), None);
        assert_eq!(
            route_gcc_relocatable_options("'-flto' '-flinker-output=rel'", true),
            None
        );
    }

    #[test]
    fn leaves_small_or_low_parallelism_lto_alone() {
        let options = "'-flto=auto'";
        assert_eq!(route_gcc_lto_options(options, 31, 34, 4_747_472), None);
        assert_eq!(route_gcc_lto_options(options, 96, 7, 4_747_472), None);
        assert_eq!(route_gcc_lto_options(options, 96, 34, 262_143), None);
    }
}
