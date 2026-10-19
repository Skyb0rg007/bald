//! PE relink differential fuzzing: generated C programs compiled for
//! x86_64-pc-windows-msvc, edited step by step, and linked `/incremental`
//! through the relink cache and from scratch after every edit. In-place
//! patches must write the scratch link's bytes; a re-placing patch matches
//! it in behaviour only, so then the PDB publics must agree and the
//! programs, run under Wine, must print the same: their checksum, and what
//! stack walks through `RtlCaptureStackBackTrace` and
//! `RtlLookupFunctionEntry` found. See `bald-test-support-relink` and the
//! long mode in `scripts/README.md`.
//!
//! Without Wine the programs also call imports, which edits add and remove:
//! through thunks and `__declspec(dllimport)`, from two DLLs, and from a
//! delay-loaded third. A re-placing patch's PDB must then hold the records a
//! fresh link's does, under `pdb_summary`'s normalisation: the same modules,
//! symbols, contributions, globals and publics, addresses and type indices
//! aside.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_base::bald_executable;
use bald_test_support_pe::pe::pdb_streams_without_invocation;
use bald_test_support_relink::exec::{available, checked};
use bald_test_support_relink::session::{Format, LinkRun, Same, Spec, bytes_equal, fuzz, scenario};
use bald_test_support_relink_program::edits::{DEFAULT_ONLY, Edit};
use bald_test_support_relink_program::program::Dialect;

/// The entry point: print the checksum and the stack walks' findings.
const ENTRY: &str = r#"
typedef unsigned long long u64;
__declspec(dllimport) void *__stdcall GetStdHandle(unsigned long);
__declspec(dllimport) int __stdcall WriteFile(void *, const void *, unsigned long, unsigned long *, void *);
__declspec(dllimport) void __stdcall ExitProcess(unsigned);
__declspec(dllimport) unsigned short __stdcall RtlCaptureStackBackTrace(unsigned long, unsigned long, void **, unsigned long *);
__declspec(dllimport) void *__stdcall RtlLookupFunctionEntry(u64, u64 *, void *);
static unsigned walks, frames, found;
__attribute__((noinline)) unsigned fuzz_walk(void) {
    void *trace[32];
    unsigned n = RtlCaptureStackBackTrace(0, 32, trace, 0);
    for (unsigned i = 0; i < n; i++) {
        u64 base;
        if (RtlLookupFunctionEntry((u64)trace[i], &base, 0)) found++;
    }
    walks++;
    frames += n;
    return 0;
}
static void hex(unsigned v) {
    char text[9];
    for (int i = 0; i < 8; i++) text[i] = "0123456789abcdef"[(v >> (28 - 4 * i)) & 15];
    text[8] = '\n';
    unsigned long written;
    WriteFile(GetStdHandle((unsigned long)-11), text, 9, &written, 0);
}
void entry(void) {
    hex(fuzz_check());
    hex(walks);
    hex(frames);
    hex(found);
    ExitProcess(0);
}
void *__delayLoadHelper2(const void *descriptor, void **slot) {
    (void)descriptor;
    return *slot;
}
"#;

/// The imports units call without Wine (whose programs would need them):
/// (DLL, name, declared `__declspec(dllimport)`, delay-loaded).
const IMPORTS: &[(&str, &str, bool)] = &[
    ("fuzzk", "fuzz_k1", false),
    ("fuzzk", "fuzz_k2", false),
    ("fuzzk", "fuzz_k3", false),
    ("fuzzk", "fuzz_i1", true),
    ("fuzzk", "fuzz_i2", true),
    ("fuzzn", "fuzz_n1", false),
    ("fuzzn", "fuzz_n2", false),
    ("fuzzn", "fuzz_m1", true),
    ("fuzzd", "fuzz_d1", false),
    ("fuzzd", "fuzz_d2", false),
    ("fuzzd", "fuzz_d3", false),
];

/// A unit's source with import calls: each function picks none, one or two
/// by a hash of its text, so the edits that change a body change them.
fn with_imports(source: &str) -> String {
    if !source.starts_with("/* unit") {
        return source.to_owned();
    }
    let mut declarations = BTreeSet::new();
    let mut body = String::new();
    let mut function = String::new();
    for line in source.lines() {
        if line.contains("__attribute__((noinline))") {
            function.clear();
        }
        function.push_str(line);
        if line.trim() == "a += fuzz_walk();" {
            let hash = function.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
                (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
            });
            let picks: &[usize] = match hash % 10 {
                0..=3 => &[],
                4 => &[(hash >> 8) as usize % 3],
                5 => &[3 + (hash >> 8) as usize % 2],
                6 => &[5 + (hash >> 8) as usize % 3],
                7 => &[8 + (hash >> 8) as usize % 3],
                _ => &[(hash >> 8) as usize % 3, 8 + (hash >> 16) as usize % 3],
            };
            for &pick in picks {
                let (_, name, dllimport) = IMPORTS[pick];
                let attribute = if dllimport {
                    "__declspec(dllimport) "
                } else {
                    ""
                };
                declarations.insert(format!("{attribute}unsigned {name}(unsigned);\n"));
                body.push_str(&format!("  a += {name}(a);\n"));
            }
        }
        body.push_str(line);
        body.push('\n');
    }
    declarations.into_iter().collect::<String>() + &body
}

const FLAGS: &[&str] = &["/debug:full", "/opt:ref", "/guard:cf", "/dynamicbase:no"];

struct Pe {
    dialect: Dialect,
    wine: bool,
}

impl Pe {
    fn new() -> Option<Self> {
        let probe = tempfile::tempdir().ok()?;
        let clang = Command::new("clang")
            .args([
                "--target=x86_64-pc-windows-msvc",
                "-c",
                "-x",
                "c",
                "-",
                "-o",
            ])
            .arg(probe.path().join("probe.obj"))
            .stdin(std::process::Stdio::null())
            .output()
            .is_ok_and(|o| o.status.success());
        if !clang || !available("llvm-lib") || !available("llvm-dlltool") {
            eprintln!("skipping: needs clang for COFF, llvm-lib and llvm-dlltool");
            return None;
        }
        let wine = cfg!(windows) || available("wine");
        static SERVER: std::sync::Once = std::sync::Once::new();
        if wine && !cfg!(windows) {
            // Keep one Wine server up between runs: each program then
            // starts in a tenth of a second rather than seconds. It stays
            // in the foreground, so leave it running.
            SERVER.call_once(|| {
                let _ = Command::new("wineserver")
                    .arg("-p30")
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn();
            });
        }
        Some(Pe {
            dialect: Dialect {
                tls: false,
                weak: false,
                visibilities: DEFAULT_ONLY,
                opt_levels: &["-O1", "-O2", "-Os", "-g"],
                hub_tail: ENTRY,
                call_hook: Some("fuzz_walk"),
            },
            wine,
        })
    }
}

impl Format for Pe {
    fn name(&self) -> String {
        "pe x64".into()
    }

    fn dialect(&self) -> &Dialect {
        &self.dialect
    }

    fn object_suffix(&self) -> &'static str {
        "obj"
    }

    fn archive_name(&self) -> &'static str {
        "fuzz.lib"
    }

    fn setup(&self, dir: &Path) -> Result<(), String> {
        let mut libraries = vec![
            (
                "kernel32",
                "GetStdHandle\nWriteFile\nExitProcess\n".to_owned(),
            ),
            (
                "ntdll",
                "RtlCaptureStackBackTrace\nRtlLookupFunctionEntry\n".to_owned(),
            ),
        ];
        for dll in ["fuzzk", "fuzzn", "fuzzd"]
            .into_iter()
            .filter(|_| !self.wine)
        {
            let names = IMPORTS.iter().filter(|i| i.0 == dll).map(|i| i.1);
            libraries.push((dll, names.map(|name| format!("{name}\n")).collect()));
        }
        for (dll, exports) in libraries {
            let def = dir.join(format!("aux/{dll}.def"));
            std::fs::write(&def, format!("LIBRARY {dll}.dll\nEXPORTS\n{exports}"))
                .map_err(|e| e.to_string())?;
            checked(
                Command::new("llvm-dlltool")
                    .args(["-m", "i386:x86-64", "-d"])
                    .arg(&def)
                    .arg("-l")
                    .arg(dir.join(format!("aux/{dll}.lib"))),
                60,
            )?;
        }
        Ok(())
    }

    fn compile(&self, source: &Path, object: &Path, flags: &[&str]) -> Result<(), String> {
        let mut command = Command::new("clang");
        command.args(["--target=x86_64-pc-windows-msvc", "-c", "-fno-builtin"]);
        for flag in flags {
            match *flag {
                "-g" => command.args(["-O0", "-g", "-gcodeview"]),
                flag => command.arg(flag),
            };
        }
        let mut source = source.to_owned();
        if !self.wine {
            let text = std::fs::read_to_string(&source).map_err(|e| e.to_string())?;
            source.set_extension("imports.c");
            std::fs::write(&source, with_imports(&text)).map_err(|e| e.to_string())?;
        }
        checked(command.arg(source).arg("-o").arg(object), 120).map(drop)
    }

    fn archive(&self, archive: &Path, members: &[PathBuf]) -> Result<(), String> {
        checked(
            Command::new("llvm-lib")
                .arg(format!("/out:{}", archive.display()))
                .args(members),
            60,
        )
        .map(drop)
    }

    fn link_flags(&self) -> &[&'static str] {
        FLAGS
    }

    fn has_order(&self) -> bool {
        true
    }

    fn write_aux(&self, spec: &Spec) -> Result<(), String> {
        if let Some(names) = spec.ordered_functions() {
            let path = spec.aux.join("order.txt");
            let text = names.join("\n") + "\n";
            bald_test_support_base::fs::write_if_changed(&path, &text)
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    fn link(&self, spec: &Spec, out: &Path, cache: bool) -> LinkRun {
        let mut command = Command::new(bald_executable());
        if cache {
            command.env_remove("BALD_CACHE");
        } else {
            command.env("BALD_CACHE", "0");
        }
        let debug = spec.flags(FLAGS).contains(&"/debug:full");
        command
            .args(["--no-fork", "--stats", "/incremental", "/entry:entry"])
            .args(["/subsystem:console", "/nodefaultlib"])
            .args(spec.flags(FLAGS))
            .arg(format!("/out:{}", out.join("prog.exe").display()));
        if debug {
            command
                .arg(format!("/pdb:{}", out.join("prog.pdb").display()))
                .arg("/pdbaltpath:prog.pdb");
        }
        if spec.config.order.is_some() {
            command.arg(format!("/order:@{}", spec.aux.join("order.txt").display()));
        }
        command
            .arg(spec.hub)
            .args(spec.objects)
            .args(spec.archive)
            .arg(spec.aux.join("kernel32.lib"))
            .arg(spec.aux.join("ntdll.lib"));
        if !self.wine {
            command
                .args(["fuzzk", "fuzzn", "fuzzd"].map(|dll| spec.aux.join(format!("{dll}.lib"))))
                .arg("/delayload:fuzzd.dll");
        }
        let mut run = LinkRun::default();
        run.run(&mut command);
        run.outputs.push("prog.exe".into());
        if debug {
            run.outputs.push("prog.pdb".into());
        }
        run
    }

    fn compare(
        &self,
        live: &Path,
        scratch: &Path,
        verdicts: &[&str],
        _spec: &Spec,
    ) -> Result<Same, String> {
        let bytes = if live.extension().is_some_and(|e| e == "pdb") {
            pdb_equal(live, scratch)
        } else {
            bytes_equal(live, scratch)
        };
        let replaced = verdicts.iter().any(|v| *v == "replace" || *v == "diverged");
        // Tail reserves grow for objects patches touched, so a full link
        // with a history lays sections out differently from a scratch one
        // (pe-incremental.md); within one layout, bytes must agree.
        let relaid = bytes.is_err()
            && section_table(&live.with_extension("exe"))?
                != section_table(&scratch.with_extension("exe"))?;
        if bytes.is_ok() || !(replaced || relaid) {
            return bytes.map(|()| Same::Bytes);
        }
        // The scratch link's records, and (in `run`) the same behaviour.
        if live.extension().is_some_and(|e| e == "pdb") && available("llvm-pdbutil") {
            let (a, b) = (pdb_summary(live)?, pdb_summary(scratch)?);
            same_records(&a, &b).map_err(|e| format!("{}: {e}", live.display()))?;
        }
        Ok(Same::Behaviour)
    }

    fn run(&self, out: &Path) -> Option<Result<String, String>> {
        if !self.wine {
            return None;
        }
        let exe = out.join("prog.exe");
        let mut command = if cfg!(windows) {
            Command::new(&exe)
        } else {
            let mut command = Command::new("wine");
            command.arg(&exe).env("WINEDEBUG", "-all");
            command
        };
        Some(checked(&mut command, 120))
    }
}

/// Each section's name, address and sizes.
/// A PDB records the invocation that wrote it (lld-link's `* Linker *`
/// module), and the live and scratch links write to different directories:
/// their PDBs must agree in every stream but that record.
fn pdb_equal(live: &Path, scratch: &Path) -> Result<(), String> {
    let bytes = bytes_equal(live, scratch);
    if bytes.is_err() {
        let read =
            |path: &Path| std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()));
        if pdb_streams_without_invocation(&read(live)?)
            == pdb_streams_without_invocation(&read(scratch)?)
        {
            return Ok(());
        }
    }
    bytes
}

/// One PDB module's records, normalised: its object, its symbol records
/// and its section contributions, each a sorted list of text.
#[derive(Debug, Default, PartialEq, Clone)]
struct ModuleRecords {
    object: String,
    symbols: Vec<String>,
    contributions: Vec<String>,
}

/// What `llvm-pdbutil dump` shows of a PDB's modules (by name), their
/// symbols and contributions, its globals and its publics' names, with
/// what differs between equivalent layouts masked: addresses, sizes of
/// output sections, stream offsets and type indices.
#[derive(Debug, Default)]
struct PdbSummary {
    modules: BTreeMap<String, ModuleRecords>,
    globals: Vec<String>,
    publics: BTreeSet<String>,
}

/// `line` with addresses (`0001:0040`), hexadecimal numbers (type indices)
/// and the values of layout-dependent fields masked.
fn mask(line: &str) -> String {
    const FIELDS: &[&str] = &[
        "end = ",
        "parent = ",
        "next = ",
        "offset = ",
        "module = ",
        "length = ",
        "rva = ",
        "addr = ",
        "size = ",
    ];
    let bytes = line.as_bytes();
    let mut out = String::new();
    let mut at = 0;
    while at < bytes.len() {
        let rest = &line[at..];
        let digit_run = |from: usize| {
            from + rest[from..]
                .find(|c: char| !(c.is_ascii_hexdigit() || c == 'x' || c == ':'))
                .unwrap_or(rest.len() - from)
        };
        if let Some(field) = FIELDS.iter().find(|f| rest.starts_with(**f))
            && rest[field.len()..].starts_with(|c: char| c.is_ascii_digit())
            && !rest.starts_with("size = ")
        {
            out.push_str(field);
            out.push('_');
            at += digit_run(field.len());
        } else if rest.starts_with("0x") {
            out.push_str("0x_");
            at += digit_run(2);
        } else if rest.len() >= 6
            && rest.as_bytes()[..4].iter().all(u8::is_ascii_digit)
            && rest.as_bytes()[4] == b':'
            && (at == 0 || !bytes[at - 1].is_ascii_alphanumeric())
        {
            out.push_str("S:O");
            at += digit_run(0);
        } else {
            let c = rest.chars().next().unwrap();
            out.push(c);
            at += c.len_utf8();
        }
    }
    out
}

fn pdb_summary(pdb: &Path) -> Result<PdbSummary, String> {
    let text = checked(
        Command::new("llvm-pdbutil")
            .args([
                "dump",
                "--modules",
                "--symbols",
                "--section-contribs",
                "--globals",
                "--publics",
            ])
            .arg(pdb),
        120,
    )?;
    let quoted = |line: &str| line.split('`').nth(1).unwrap_or("").to_owned();
    let mut summary = PdbSummary::default();
    let mut names: Vec<String> = Vec::new();
    let mut part = "";
    let mut current = String::new();
    // The record being read: where it goes and its text.
    let mut record: Option<(u8, String, String)> = None;
    let flush = |summary: &mut PdbSummary, record: &mut Option<(u8, String, String)>| {
        if let Some((kind, module, text)) = record.take() {
            match kind {
                0 => summary
                    .modules
                    .entry(module)
                    .or_default()
                    .symbols
                    .push(text),
                1 => summary
                    .modules
                    .entry(module)
                    .or_default()
                    .contributions
                    .push(text),
                _ => summary.globals.push(text),
            }
        }
    };
    let module_of = |names: &[String], line: &str| -> String {
        line.trim_start_matches("Mod ")
            .split(' ')
            .next()
            .and_then(|n| n.parse::<usize>().ok())
            .and_then(|n| names.get(n).cloned())
            .unwrap_or_default()
    };
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with("====") {
            continue;
        }
        if matches!(
            t,
            "Modules" | "Symbols" | "Section Contributions" | "Global Symbols" | "Public Symbols"
        ) {
            flush(&mut summary, &mut record);
            part = match t {
                "Modules" => "modules",
                "Symbols" => "symbols",
                "Section Contributions" => "contributions",
                "Global Symbols" => "globals",
                _ => "publics",
            };
            continue;
        }
        let header = t.split_once(" | S_").map(|(_, rest)| format!("S_{rest}"));
        let header = header.map(|h| match h.split_once(" [size = ") {
            Some((kind, rest)) => {
                let rest = rest.split_once("] ").map_or("", |(_, rest)| rest);
                mask(&format!("{kind} {rest}"))
            }
            None => mask(&h),
        });
        match part {
            "modules" if t.starts_with("Mod ") => {
                let mut name = quoted(t);
                while summary.modules.contains_key(&name) {
                    name.push('+');
                }
                summary
                    .modules
                    .insert(name.clone(), ModuleRecords::default());
                names.push(name);
            }
            "modules" if t.starts_with("Obj: ") => {
                if let Some(name) = names.last() {
                    summary.modules.get_mut(name).unwrap().object = quoted(t);
                }
            }
            "symbols" if t.starts_with("Mod ") => {
                flush(&mut summary, &mut record);
                current = module_of(&names, t);
            }
            "symbols" if header.is_some() => {
                flush(&mut summary, &mut record);
                record = Some((0, current.clone(), header.unwrap()));
            }
            "symbols" if t.starts_with("Error loading") => {}
            "contributions" if t.starts_with("SC[") => {
                flush(&mut summary, &mut record);
                let module = t
                    .split("mod = ")
                    .nth(1)
                    .and_then(|m| m.split(',').next())
                    .and_then(|m| m.parse::<usize>().ok())
                    .and_then(|m| names.get(m).cloned())
                    .unwrap_or_default();
                let section = t.split(']').next().unwrap_or("");
                let field = |name: &str| {
                    let value = t.split(name).nth(1).and_then(|s| s.split(',').next());
                    value.unwrap_or("").to_owned()
                };
                // Its size, then the CRC of its section's bytes, which a
                // patch must give a re-placed object's contributions too.
                let (size, crc) = (field("size = "), field("data crc = "));
                record = Some((1, module, format!("{section}] {size} | crc {crc}")));
            }
            "globals" if header.is_some() => {
                flush(&mut summary, &mut record);
                record = Some((2, String::new(), header.unwrap()));
            }
            "publics" if header.is_some() => {
                summary.publics.insert(quoted(t));
            }
            "symbols" | "contributions" | "globals" => {
                if let Some((_, _, text)) = record.as_mut() {
                    text.push_str(" | ");
                    text.push_str(&mask(t));
                }
            }
            _ => {}
        }
    }
    flush(&mut summary, &mut record);
    for module in summary.modules.values_mut() {
        module.symbols.sort();
        module.contributions.sort();
    }
    summary.globals.sort();
    Ok(summary)
}

/// Whether a re-placing patch's PDB (`live`) holds the records a fresh
/// link's (`scratch`) does. What patches leave behind may stay, as for the
/// image (pe-incremental.md): publics of definitions nothing uses, import
/// thunks no code calls any more (and their DLLs' modules), the modules of
/// objects that are gone (defining nothing, their contributions empty), and
/// `S_COFFGROUP`s a patch's sections no longer need. The linker module's
/// contributions describe each image's own layout: the live ones must name
/// every output section the scratch ones do.
fn same_records(live: &PdbSummary, scratch: &PdbSummary) -> Result<(), String> {
    let missing: Vec<&String> = scratch.publics.difference(&live.publics).collect();
    if !missing.is_empty() {
        return Err(format!("publics missing: {missing:?}"));
    }
    if live.globals != scratch.globals {
        let gone: Vec<_> = scratch
            .globals
            .iter()
            .filter(|g| !live.globals.contains(g))
            .collect();
        let extra: Vec<_> = live
            .globals
            .iter()
            .filter(|g| !scratch.globals.contains(g))
            .collect();
        return Err(format!("globals differ: missing {gone:?}, extra {extra:?}"));
    }
    let contains = |big: &[String], small: &[String]| {
        let mut big = big.to_vec();
        small.iter().all(|s| {
            big.iter()
                .position(|b| b == s)
                .map(|i| big.remove(i))
                .is_some()
        })
    };
    let same = |name: &str, have: &ModuleRecords, want: &ModuleRecords| {
        if have.object != want.object {
            return false;
        }
        if name == "* Linker *" {
            let kept = |m: &ModuleRecords| -> Vec<String> {
                m.symbols
                    .iter()
                    .filter(|s| {
                        !["S_ENVBLOCK", "S_COFFGROUP", "S_SECTION"]
                            .iter()
                            .any(|k| s.starts_with(k))
                    })
                    .cloned()
                    .collect()
            };
            // Sections (their numbers aside) and groups: a patched image
            // may keep a section a fresh link no longer needs (a delay-load
            // table no code uses any more).
            let groups = |m: &ModuleRecords| -> Vec<String> {
                let mut g: Vec<String> = m
                    .symbols
                    .iter()
                    .filter(|s| s.starts_with("S_COFFGROUP") || s.starts_with("S_SECTION"))
                    .map(|s| match s.split_once("section # = ") {
                        Some((head, tail)) => {
                            let tail = tail.trim_start_matches(|c: char| c.is_ascii_digit());
                            format!("{head}section # = _{tail}")
                        }
                        None => s.clone(),
                    })
                    .collect();
                g.dedup();
                g
            };
            let sections = |m: &ModuleRecords| -> BTreeSet<String> {
                m.contributions
                    .iter()
                    .map(|c| c.split(']').next().unwrap_or("").to_owned())
                    .collect()
            };
            kept(have) == kept(want)
                && contains(&groups(have), &groups(want))
                && sections(want).is_subset(&sections(have))
        } else if name.starts_with("Import:") {
            contains(&have.symbols, &want.symbols)
        } else {
            // Zero-length contributions describe no bytes. A new output
            // section can make a scratch link add one for an unchanged
            // module, just as a retained output can leave one behind.
            // Symbols and all nonempty contributions must still agree.
            let meaningful = |module: &ModuleRecords| ModuleRecords {
                contributions: module
                    .contributions
                    .iter()
                    .filter(|c| {
                        c.split_once("] ")
                            .is_none_or(|(_, rest)| rest.split(" |").next() != Some("0"))
                    })
                    .cloned()
                    .collect(),
                ..module.clone()
            };
            meaningful(have) == meaningful(want)
        }
    };
    // A patch adds a module for an object it re-places under a new path,
    // and the old path's may stay (`name+` for a second module of a name):
    // any live module of the name may be the one a fresh link writes.
    let base = |name: &str| name.trim_end_matches('+').to_owned();
    let mut matched = BTreeSet::new();
    for (name, want) in &scratch.modules {
        let candidates: Vec<(&String, &ModuleRecords)> = (live.modules.iter())
            .filter(|(key, _)| base(key) == base(name) && !matched.contains(*key))
            .collect();
        let Some(&(_, first)) = candidates.first() else {
            return Err(format!("module {name} missing"));
        };
        let Some(&(key, _)) = candidates.iter().find(|(_, have)| same(name, have, want)) else {
            return Err(format!(
                "module {name} differs:\nlive {first:#?}\nscratch {want:#?}"
            ));
        };
        matched.insert(key.clone());
    }
    for (name, have) in &live.modules {
        if matched.contains(name) {
            continue;
        }
        // A gone object is re-placed as one that defines nothing: its
        // module may keep contributions, all empty.
        let empty = have.contributions.iter().all(|c| {
            c.split_once("] ")
                .is_some_and(|(_, rest)| rest.split(" |").next() == Some("0"))
        }) && have.symbols.iter().all(|s| {
            ["S_OBJNAME", "S_COMPILE3", "S_BUILDINFO"]
                .iter()
                .any(|k| s.starts_with(k))
        });
        let import =
            name.starts_with("Import:") || live.modules.contains_key(&format!("Import:{name}"));
        if !empty && !import {
            return Err(format!("extra module {name}: {have:#?}"));
        }
    }
    Ok(())
}

fn section_table(image: &Path) -> Result<Vec<String>, String> {
    let text = checked(
        Command::new("llvm-readobj").arg("--sections").arg(image),
        60,
    )?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|l| {
            ["Name:", "VirtualSize:", "VirtualAddress:", "RawDataSize:"]
                .iter()
                .any(|k| l.starts_with(k))
        })
        .map(str::to_owned)
        .collect())
}

#[test]
fn pe_relinks_match_scratch_links() {
    if let Some(pe) = Pe::new() {
        fuzz(&pe, 2, 10);
    }
}

const SCENARIO: &[Edit] = &[
    Edit::BodyConstant(0, 0),
    Edit::DataValues(0, 0),
    Edit::BodyResize(0, 0),
    Edit::BodyResize(1, 0),
    Edit::AddFunc(0),
    Edit::Rewire(0, 0),
    Edit::RemoveFunc(1, 0),
    Edit::AddGlobal(1),
    Edit::GlobalResize(0, 0),
    Edit::ToggleArchive(1),
    Edit::BodyConstant(1, 0),
    Edit::Touch(0),
    Edit::Racy(0, 0),
    Edit::ToggleSymlink(0),
    Edit::BodyConstant(0, 0),
    Edit::Revert(0),
    Edit::LinkFlag(0),
    Edit::BodyResize(0, 0),
    Edit::Order,
    Edit::BodyResize(0, 1),
    Edit::AddUnit,
    Edit::ReorderUnits,
    Edit::RemoveUnit(0),
];

#[test]
fn pe_scenarios_match_scratch_links() {
    if let Some(pe) = Pe::new() {
        eprintln!("{:?}", scenario(&pe, 301, SCENARIO));
    }
}

#[test]
fn empty_pdb_contributions_do_not_mask_real_record_differences() {
    let summary = |contributions: &[&str]| PdbSummary {
        modules: BTreeMap::from([(
            "unit".into(),
            ModuleRecords {
                object: "unit.obj".into(),
                contributions: contributions.iter().map(|s| (*s).into()).collect(),
                ..Default::default()
            },
        )]),
        ..Default::default()
    };
    let empty = summary(&["SC[.data] 0 | crc 0"]);
    let absent = summary(&[]);
    assert!(same_records(&empty, &absent).is_ok());
    assert!(same_records(&absent, &empty).is_ok());
    let nonempty = summary(&["SC[.data] 4 | crc 1"]);
    assert!(same_records(&nonempty, &empty).is_err());
    assert!(same_records(&empty, &nonempty).is_err());
    assert!(same_records(&nonempty, &summary(&["SC[.data] 4 | crc 2"])).is_err());
}
