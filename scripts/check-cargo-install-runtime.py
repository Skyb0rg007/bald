"""Check that ordinary Cargo installs only bald with a dynamic runtime.

Run on native x86-64 GNU/Linux. A tiny isolated package uses Bald's actual
build.rs and entry point without workspace configuration or release scripts.
Real plugins are checked separately by check-linux-release-runtime.py.
"""
import os
from pathlib import Path
import subprocess
import tempfile


def run(command, environment):
    result = subprocess.run(list(map(str, command)), env=environment,
                            capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, (command, result.stdout, result.stderr)
    return result.stdout


with tempfile.TemporaryDirectory(prefix="bald-cargo-runtime-") as temporary:
    root = Path(temporary)
    source = root / "src"
    source.mkdir()
    (root / "Cargo.toml").write_text('''[package]
name = "bald-cargo-runtime-check"
version = "0.0.0"
edition = "2024"
default-run = "bald"
[[bin]]
name = "bald"
path = "src/main.rs"
''')
    repository = Path(__file__).resolve().parents[1]
    # Use the real allocator-export policy without downloading build dependencies.
    allocator = (repository / "crates/bald-lto-build-lib/src/allocator.rs").read_text()
    build = (repository / "crates/bald/build.rs").read_text().replace("//!", "//")
    (root / "build.rs").write_text(
        "mod bald_lto_build_lib { pub mod allocator {\n" + allocator + "\n} }\n" + build)
    entry = (repository / "crates/bald/src/main.rs").read_text().replace("//!", "//")
    (source / "main.rs").write_text('''mod mold_mimalloc_sys { pub unsafe fn mi_option_set_default(_: i32, _: i64) {} }
mod bald_bumpalloc {
    pub type Bump = std::alloc::System;
    #[allow(non_upper_case_globals)]
    pub const Bump: Bump = std::alloc::System;
}
mod bald_lib {}
mod bald_native_dispatch { pub fn link() {} }
mod bald_wasm_frontend { pub fn run_one_shot() {} }
mod bald_native_process {
    static GUARDED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    pub fn configure_static_loader_guard() {
        GUARDED.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    pub fn main(_: fn(), _: Option<fn()>) {
        assert_eq!(GUARDED.load(std::sync::atomic::Ordering::Relaxed),
            cfg!(all(target_os = "linux", target_env = "gnu", target_feature = "crt-static")));
        println!("installed");
    }
}
''' + entry)
    # The real mimalloc policy needs its crates; the check is the runtime's linkage.
    (source / "allocator.rs").write_text("pub fn configure() {}\n")
    driver = root / "missing-sdk-cc"
    driver.write_text('''#!/bin/sh
case "$1" in
    -print-file-name=*) printf '%s\\n' "${1#-print-file-name=}" ;;
    *) exec cc "$@" ;;
esac
''')
    driver.chmod(0o755)
    environment = dict(os.environ)
    for name in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC_WRAPPER",
                 "RUSTC_WORKSPACE_WRAPPER",
                 "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER"):
        environment.pop(name, None)
    for name, override, extra, expected_static in (
        ("default", {}, [], False),
        ("missing-sdk", {"CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER": str(driver)}, [], False),
        ("debug", {}, ["--debug"], False),
        ("global-static", {"RUSTFLAGS": "-C target-feature=+crt-static"}, [], True),
    ):
        current = environment | override
        install = root / ("installed-" + name)
        run(["cargo", "install", "--path", root, "--root", install,
             "--target-dir", root / "target", "--offline", *extra], current)
        binaries = install / "bin"
        assert sorted(path.name for path in binaries.iterdir()) == ["bald"]
        primary = binaries / "bald"
        dynamic = run(["readelf", "-d", primary], current)
        headers = run(["readelf", "-l", primary], current)
        assert ("NEEDED" not in dynamic) == expected_static, (name, dynamic)
        assert ("INTERP" not in headers) == expected_static, (name, headers)
        assert run([primary], current).strip() == "installed"
        print("Passed ordinary Cargo install:", name, flush=True)
    # Cross builds and other targets must not run native-host probes.
    # Cargo before 1.100 keeps build/<pkg>-<hash>/build-script-build; later
    # ones build/<pkg>/<hash>/out/build_script_build.
    build = root / "target/release/build"
    script = next(path for pattern in ("*/build-script-build", "*/*/out/build_script_build")
                  for path in build.glob(pattern))
    for host, target in (("aarch64-unknown-linux-gnu", "x86_64-unknown-linux-gnu"),
                         ("aarch64-unknown-linux-gnu", "aarch64-unknown-linux-gnu")):
        output = run([script], environment | {"HOST": host, "TARGET": target, "PROFILE": "release"})
        assert "rustc-link-arg" not in output and "rustc-cfg=" not in output, output
    print("Passed cross-build and unsupported-target policy checks", flush=True)
