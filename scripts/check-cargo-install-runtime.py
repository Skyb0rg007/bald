"""Check package-local Cargo installation and static-runtime fallback policies.

Run on native x86-64 GNU/Linux with the static glibc SDK installed. A tiny
isolated package uses Bald's actual build.rs, without workspace configuration
or release scripts. The real Bald pair is checked separately by
check-linux-release-runtime.py.
"""
import os
from pathlib import Path
import shutil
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
[[bin]]
name = "bald-dynamic"
path = "src/dynamic.rs"
''')
    shutil.copy2(Path(__file__).resolve().parents[1] / "crates/bald/build.rs", root / "build.rs")
    (source / "main.rs").write_text('fn main() { println!("installed"); }\n')
    # Compile the actual companion entry point against tiny fixtures so every
    # install policy also checks whether a forced-static companion registers
    # its loader guard. The real plugin failure path is checked separately.
    companion = Path(__file__).resolve().parents[1] / "crates/bald/src/dynamic.rs"
    # Allocator bindings have their own ELF/LTO checks; keep this fixture
    # independent of registry downloads while testing runtime selection.
    (source / "dynamic.rs").write_text('''mod mold_mimalloc_sys { pub unsafe fn mi_option_set_default(_: i32, _: i64) {} }
mod bald_bumpalloc {
    pub type Bump = std::alloc::System;
    #[allow(non_upper_case_globals)]
    pub const Bump: Bump = std::alloc::System;
}
mod bald { pub fn link() {} }
mod bald_wasm { pub fn run_one_shot() {} }
mod bald_native_process {
    static GUARDED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    pub fn configure_static_companion_guard() {
        GUARDED.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    pub fn main_dynamic(_: fn(), _: Option<fn()>) {
        assert_eq!(GUARDED.load(std::sync::atomic::Ordering::Relaxed),
            cfg!(all(target_os = "linux", target_env = "gnu", target_feature = "crt-static")));
        println!("installed");
    }
}
''' + companion.read_text().replace("//!", "//"))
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
                 "RUSTC_WORKSPACE_WRAPPER", "BALD_DYNAMIC_RUNTIME",
                 "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER"):
        environment.pop(name, None)
    for name, override, extra, expected_static in (
        ("default", {}, [], True),
        ("explicit-dynamic", {"BALD_DYNAMIC_RUNTIME": "1"}, [], False),
        ("missing-sdk", {"CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER": str(driver)}, [], False),
        ("debug", {}, ["--debug"], False),
        ("global-static", {"RUSTFLAGS": "-C target-feature=+crt-static"}, [], True),
    ):
        current = environment | override
        install = root / ("installed-" + name)
        run(["cargo", "install", "--path", root, "--root", install,
             "--target-dir", root / "target", "--offline", *extra], current)
        binaries = install / "bin"
        assert sorted(path.name for path in binaries.iterdir()) == ["bald", "bald-dynamic"]
        primary = binaries / "bald"
        dynamic = run(["readelf", "-d", primary], current)
        headers = run(["readelf", "-l", primary], current)
        assert ("NEEDED" not in dynamic) == expected_static, (name, dynamic)
        assert ("INTERP" not in headers) == expected_static, (name, headers)
        companion_static = name == "global-static"
        assert ("NEEDED" not in run(["readelf", "-d", binaries / "bald-dynamic"], current)) == companion_static
        assert run([primary], current).strip() == "installed"
        assert run([binaries / "bald-dynamic"], current).strip() == "installed"
        print("Passed ordinary Cargo install:", name, flush=True)
    # Cross builds and other targets must not run native-host probes.
    script = next((root / "target/release/build").glob("*/build-script-build"))
    for host, target in (("aarch64-unknown-linux-gnu", "x86_64-unknown-linux-gnu"),
                         ("aarch64-unknown-linux-gnu", "aarch64-unknown-linux-gnu")):
        output = run([script], environment | {"HOST": host, "TARGET": target, "PROFILE": "release"})
        assert "rustc-link-arg" not in output and "rustc-cfg=" not in output, output
    print("Passed cross-build and unsupported-target policy checks", flush=True)
