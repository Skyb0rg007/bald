//! PE relink differential fuzzing: generated C programs compiled for
//! x86_64-pc-windows-msvc, edited step by step, and linked `/incremental`
//! through the relink cache and from scratch after every edit. In-place
//! patches must write the scratch link's bytes; a re-placing patch matches
//! it in behaviour only, so then the PDB publics must agree and the
//! programs, run under Wine, must print the same: their checksum, and what
//! stack walks through `RtlCaptureStackBackTrace` and
//! `RtlLookupFunctionEntry` found. See `bald-test-support-relink` and the
//! long mode in `scripts/README.md`.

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
"#;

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
        for (dll, exports) in [
            ("kernel32", "GetStdHandle\nWriteFile\nExitProcess\n"),
            (
                "ntdll",
                "RtlCaptureStackBackTrace\nRtlLookupFunctionEntry\n",
            ),
        ] {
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
            if std::fs::read_to_string(&path).ok() != Some(text.clone()) {
                std::fs::write(path, text).map_err(|e| e.to_string())?;
            }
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
        // The scratch link's public names, and (in `run`) the same
        // behaviour.
        if live.extension().is_some_and(|e| e == "pdb") && available("llvm-pdbutil") {
            let publics = |pdb: &Path| {
                let text = checked(
                    Command::new("llvm-pdbutil")
                        .args(["dump", "--publics"])
                        .arg(pdb),
                    60,
                )?;
                let mut names: Vec<String> = text
                    .lines()
                    .filter_map(|line| line.split('`').nth(1).map(str::to_owned))
                    .collect();
                names.sort();
                Ok::<_, String>(names)
            };
            // A definition nothing uses may stay behind (pe-incremental.md),
            // so the live PDB may name more; it must name every scratch one.
            let (a, b) = (publics(live)?, publics(scratch)?);
            let missing: Vec<&String> = b.iter().filter(|name| !a.contains(name)).collect();
            if !missing.is_empty() {
                return Err(format!("{}: publics missing: {missing:?}", live.display()));
            }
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
