//! WebAssembly relink differential fuzzing: generated C programs compiled
//! for wasm32, edited step by step, and linked through a relink cache and
//! from scratch after every edit. Null links, patches and full links must
//! all write the scratch link's bytes, and programs run under Node when it
//! is installed. See `bald-test-support-relink` and the long mode in
//! `scripts/README.md`.

use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_base::bald_executable;
use bald_test_support_relink::exec::{available, checked};
use bald_test_support_relink::session::{Format, LinkRun, Spec, fuzz, scenario};
use bald_test_support_relink_program::edits::{Edit, HIDDEN_VISIBILITIES};
use bald_test_support_relink_program::program::Dialect;

struct Wasm {
    dialect: Dialect,
    /// `--experimental-pic --shared` with `-fPIC` objects, which nothing
    /// runs.
    shared: bool,
    node: bool,
}

const FLAGS: &[&str] = &[
    "--incremental",
    "--emit-relocs",
    "--no-gc-sections",
    "--export-dynamic",
    "--export-all",
    "--strip-debug",
    "--build-id=0x1234",
    "--no-merge-data-segments",
];

impl Wasm {
    fn new(shared: bool) -> Option<Self> {
        let probe = tempfile::tempdir().ok()?;
        let clang = Command::new("clang")
            .args(["--target=wasm32", "-c", "-x", "c", "-", "-o"])
            .arg(probe.path().join("probe.o"))
            .stdin(std::process::Stdio::null())
            .output()
            .is_ok_and(|o| o.status.success());
        if !clang || !available("llvm-ar") {
            eprintln!("skipping: clang without the WebAssembly backend, or no llvm-ar");
            return None;
        }
        Some(Wasm {
            dialect: Dialect {
                tls: false,
                weak: true,
                visibilities: HIDDEN_VISIBILITIES,
                opt_levels: &["-O1", "-O2", "-Os", "-g"],
                hub_tail: "__attribute__((export_name(\"run\"))) unsigned run(void) \
                           { return fuzz_check(); }\n",
                call_hook: None,
            },
            shared,
            node: available("node"),
        })
    }
}

impl Format for Wasm {
    fn name(&self) -> String {
        format!("wasm32 shared={}", self.shared)
    }

    fn dialect(&self) -> &Dialect {
        &self.dialect
    }

    fn compile(&self, source: &Path, object: &Path, flags: &[&str]) -> Result<(), String> {
        let mut command = Command::new("clang");
        command.args(["--target=wasm32", "-c"]).args(flags);
        if self.shared {
            command.arg("-fPIC");
        }
        checked(command.arg(source).arg("-o").arg(object), 120).map(drop)
    }

    fn archive(&self, archive: &Path, members: &[PathBuf]) -> Result<(), String> {
        checked(
            Command::new("llvm-ar")
                .arg("rcs")
                .arg(archive)
                .args(members),
            60,
        )
        .map(drop)
    }

    fn link_flags(&self) -> &[&'static str] {
        FLAGS
    }

    fn link(&self, spec: &Spec, out: &Path, cache: bool) -> LinkRun {
        let mut command = Command::new(bald_executable());
        // Wasm caches only with --incremental or a named cache.
        if cache {
            command.env("BALD_CACHE", out.join("prog.wasm.cache"));
        } else {
            command.env("BALD_CACHE", "0");
        }
        command.args(["--wasm", "--stats", "--no-entry"]);
        if self.shared {
            command.args(["--experimental-pic", "--shared"]);
        }
        command
            .args(spec.flags(FLAGS))
            .arg("-o")
            .arg(out.join("prog.wasm"))
            .arg(spec.hub)
            .args(spec.objects)
            .args(spec.archive);
        let mut run = LinkRun::default();
        run.run(&mut command);
        run.outputs.push("prog.wasm".into());
        run
    }

    fn run(&self, out: &Path) -> Option<Result<String, String>> {
        if self.shared || !self.node {
            return None;
        }
        let script = "const m = new WebAssembly.Module(require('fs').readFileSync(process.argv[1]));\
            console.log((new WebAssembly.Instance(m, {}).exports.run() >>> 0).toString(16))";
        Some(checked(
            Command::new("node")
                .args(["-e", script])
                .arg(out.join("prog.wasm")),
            60,
        ))
    }
}

#[test]
fn wasm_relinks_match_scratch_links() {
    if let Some(wasm) = Wasm::new(false) {
        fuzz(&wasm, 3, 15);
    }
}

#[test]
fn wasm_shared_relinks_match_scratch_links() {
    if let Some(wasm) = Wasm::new(true) {
        fuzz(&wasm, 2, 12);
    }
}

const SCENARIO: &[Edit] = &[
    Edit::BodyConstant(0, 0),
    Edit::DataValues(0, 0),
    Edit::BodyResize(0, 0),
    Edit::GlobalResize(1, 0),
    Edit::AddFunc(0),
    Edit::RemoveFunc(1, 0),
    Edit::ToggleWeak(0, 0),
    Edit::AddOverride(1),
    Edit::Visibility(0, 0),
    Edit::ToggleArchive(1),
    Edit::DataValues(1, 0),
    Edit::Touch(0),
    Edit::Racy(0, 0),
    Edit::ToggleSymlink(0),
    Edit::BodyConstant(0, 0),
    Edit::Revert(0),
    Edit::ReorderUnits,
    // --incremental pads bodies so they can grow in place.
    Edit::LinkFlag(0),
    Edit::BodyResize(0, 0),
    Edit::BodyResize(1, 1),
    Edit::BodyConstant(0, 1),
    Edit::LinkFlag(1),
    Edit::BodyResize(0, 0),
    Edit::AddUnit,
    Edit::RemoveUnit(0),
];

#[test]
fn wasm_scenarios_match_scratch_links() {
    if let Some(wasm) = Wasm::new(false) {
        for seed in [201, 202] {
            eprintln!("{:?}", scenario(&wasm, seed, SCENARIO));
        }
    }
}
