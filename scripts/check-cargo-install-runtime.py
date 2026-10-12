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
    for name in ("main.rs", "dynamic.rs"):
        (source / name).write_text('fn main() { println!("installed"); }\n')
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
        assert "NEEDED" in run(["readelf", "-d", binaries / "bald-dynamic"], current)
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
