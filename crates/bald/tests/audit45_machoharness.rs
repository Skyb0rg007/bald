//! Round-45 ld64.lld differential harness findings (scratchpad/harness/macho, extended
//! with TLV, C++ unwind, ObjC category / Swift-section, ICF, order-file, alias, -r,
//! -sectcreate and -export_dynamic atoms): bald's ld64.lld personality against the
//! pinned LLD 23 ld64.lld, compared structurally (header flags, binds), arm64 and x86-64.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_macho::image::le32;
use bald_test_support_macho::macho::{Md, assert_success, have_tools, objdump};
use std::path::{Path, PathBuf};
use std::process::Command;

const TARGETS: &str = "[ arm64-macos, x86_64-macos ]";
const MH_BINDS_TO_WEAK: u32 = 0x10000;

/// A libSystem stub with what the inputs here import.
fn system_tbd(t: &Md) -> PathBuf {
    let system = t.path("libSystem.tbd");
    std::fs::write(
        &system,
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: {TARGETS}\ninstall-name: '/usr/lib/libSystem.B.dylib'\n\
             exports:\n  - targets: {TARGETS}\n    symbols: [ dyld_stub_binder, _printf ]\n...\n"
        ),
    )
    .unwrap();
    system
}

/// A one-library TAPI v4 stub exporting `_s`, strongly or as a weak definition.
fn tbd_exporting_s(t: &Md, name: &str, weak: bool) -> PathBuf {
    let path = t.path(&format!("lib{name}.tbd"));
    let key = if weak { "weak-symbols" } else { "symbols" };
    std::fs::write(
        &path,
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: {TARGETS}\ninstall-name: '@rpath/lib{name}.dylib'\n\
             exports:\n  - targets: {TARGETS}\n    {key}: [ _s ]\n...\n"
        ),
    )
    .unwrap();
    path
}

/// Links `inputs` for `arch` with `linker` into `out`, panicking on failure.
fn link(linker: &Path, arch: &str, out: &Path, inputs: &[&Path], extra: &[&str], what: &str) {
    let output = Command::new(linker)
        .env("BALD_CACHE", "0")
        .args(["-arch", arch, "-platform_version", "macos", "11.0", "11.0"])
        .args(extra)
        .arg("-o")
        .arg(out)
        .args(inputs)
        .output()
        .unwrap();
    assert_success(&output, what);
}

/// Whether the image asks dyld to coalesce `_s`: `MH_BINDS_TO_WEAK`, or a classic
/// weak-bind entry for it.
fn weak_bound(image: &Path) -> (bool, bool) {
    let bytes = std::fs::read(image).unwrap();
    let flag = le32(&bytes, 24) & MH_BINDS_TO_WEAK != 0;
    let weak_binds = objdump(&["--macho", "--weak-bind"], image);
    (flag, weak_binds.lines().any(|line| line.trim_end().ends_with(" _s")))
}

/// Severity: runtime. Input: compiler-generated (harness buckets `BIND bald+
/// _s weakbind [exe flat]` / `FLAGS bald+ BINDS_TO_WEAK [dylib flat]` (round
/// 44, 27 configs, untested until now) and `BIND bald+ _s weakbind [bundle
/// bl]`: a reference to a name one linked dylib exports strongly and another
/// exports as a weak definition, as C++ inline and template symbols are, in a
/// `-flat_namespace` image or in a plug-in bundle whose `-bundle_loader` host
/// defines the name).
///
/// ld64.lld 23 resolves the reference to one provider and takes weakness from
/// that provider only: under `-flat_namespace` the first (strong) export, so the
/// import is a plain flat-lookup bind; with `-bundle_loader` the host's strong
/// definition, so a plain main-executable bind. Neither image gets a weak-bind
/// entry (chained fixups: a weak-lookup import) or `MH_BINDS_TO_WEAK`. Bald
/// marks every import bound through a special ordinal (flat lookup, main
/// executable) weak as soon as ANY linked dylib exports the name weak
/// (bald-macho-finish `imported_weak_defs`: `ordinal.is_special() || ...`), so
/// it adds the weak-bind entry, or with `-fixup_chains` replaces the flat or
/// main-executable ordinal by `BIND_SPECIAL_DYLIB_WEAK_LOOKUP`, and sets
/// `MH_BINDS_TO_WEAK`. dyld's weak lookup searches only images with weak
/// definitions, so it skips the strong provider (the first dylib, the host) and
/// binds `_s` to the other dylib's weak copy: the program reads a different
/// variable than ld64.lld's image does.
#[test]
fn ld64_flat_or_bundle_loader_import_takes_weakness_only_from_its_provider() {
    let reference = reference_lld_path(Flavor::Ld64Lld);
    if !have_tools() || !reference.is_file() {
        eprintln!("skipping: clang/llvm tools or ld64.lld 23 missing");
        return;
    }
    let t = Md::new();
    let system = system_tbd(&t);
    let strong = tbd_exporting_s(&t, "strong", false);
    let weak = tbd_exporting_s(&t, "weak", true);
    let bald = bald_executable();
    let mut wrong = Vec::new();
    for arch in ["arm64", "x86_64"] {
        let triple = format!("{arch}-apple-macos11");
        let target = ["clang", "-target", triple.as_str()];
        let main = t.compile(
            &target,
            &format!("main-{arch}.c"),
            "extern int s[];\nint main(void) { return s[0]; }\n",
            &["-O1"],
        );
        let plugin = t.compile(
            &target,
            &format!("plugin-{arch}.c"),
            "extern int s[];\nint entry(void) { return s[0]; }\n",
            &["-O1"],
        );
        let host_o = t.compile(
            &target,
            &format!("host-{arch}.c"),
            "int s[1] = {900};\nint main(void) { return 0; }\n",
            &["-O1"],
        );
        let host = t.path(&format!("host-{arch}"));
        link(&reference, arch, &host, &[&host_o, &system], &[], "lld host");
        let host_arg = host.to_str().unwrap();
        for fixups in [&[][..], &["-fixup_chains"][..]] {
            let cases: [(&str, Vec<&Path>, Vec<&str>); 2] = [
                ("-flat_namespace exe", vec![&main, &strong, &weak, &system], vec!["-flat_namespace"]),
                ("-bundle_loader bundle", vec![&plugin, &weak, &system], vec!["-bundle", "-bundle_loader", host_arg]),
            ];
            for (label, inputs, mut extra) in cases {
                extra.extend_from_slice(fixups);
                let label = format!("{arch} {label} {}", fixups.join(" "));
                let mut seen = Vec::new();
                for (who, linker) in [("lld", &reference), ("bald", &bald)] {
                    let out = t.path(&format!("{}.{who}", label.replace([' ', '-'], "_")));
                    link(linker, arch, &out, &inputs, &extra, &format!("{who} {label}"));
                    seen.push(weak_bound(&out));
                }
                assert_eq!(seen[0], (false, false), "ld64.lld 23 {label} now weak-binds _s");
                if seen[1] != seen[0] {
                    wrong.push(format!("{label}: MH_BINDS_TO_WEAK={} weak-bind _s={}", seen[1].0, seen[1].1));
                }
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "bald weak-binds an import whose provider exports it strongly, because another dylib exports it weak:\n{}",
        wrong.join("\n")
    );
}
