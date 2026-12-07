pub mod dynamic;

use bald_llvm_locate::compatibility::Selection;
use std::path::{Path, PathBuf};

/// Ask an installed compiler for one of its private runtime artifacts. GCC
/// may place `liblto_plugin.so` under `lib/gcc` and `lto-wrapper` under
/// `libexec/gcc`, so each path must be queried independently.
///
/// `argument` names the file with `-print-file-name=`, which searches GCC's
/// library directories, or `-print-prog-name=`, which searches its program
/// directories. GCC prints the bare name when it finds nothing.
fn compiler_artifact(argument: &str) -> Option<PathBuf> {
    ["gcc", "cc"].into_iter().find_map(|driver| {
        let output = std::process::Command::new(driver).arg(argument).output().ok()?;
        if !output.status.success() {
            return None;
        }
        let reported = std::str::from_utf8(&output.stdout).ok()?.trim();
        let path = Path::new(reported);
        path.is_file().then(|| path.to_owned())
    })
}

/// Ask the installed compiler for its matching plugin when the driver didn't
/// pass `-plugin`. This avoids baking a host architecture, multiarch tuple, or
/// GCC installation layout into the linker.
pub fn default_plugin() -> Option<String> {
    // GCC installs the plugin among its programs (`libexec/gcc/<target>/<version>`),
    // where only `-print-prog-name` looks; Debian and its derivatives also link
    // it into the library directory that `-print-file-name` searches.
    let plugin = compiler_artifact("-print-file-name=liblto_plugin.so")
        .or_else(|| compiler_artifact("-print-prog-name=liblto_plugin.so"));
    #[cfg(all(target_os = "linux", target_env = "musl"))]
    let plugin = plugin.or_else(|| {
        // Alpine installs the GCC plugin in the system binutils directory.
        let path = Path::new("/usr/lib/bfd-plugins/liblto_plugin.so");
        path.is_file().then(|| path.to_owned())
    });
    plugin.map(|path| path.display().to_string())
}

pub fn default_lto_wrapper() -> Option<PathBuf> {
    compiler_artifact("-print-prog-name=lto-wrapper")
}

/// Use the configured plugin when present. Only automatic selection may search other toolchains.
pub fn select_llvm_plugin<'a>(
    configured: Option<String>,
    bitcode: impl Iterator<Item = &'a [u8]>,
    verbose: bool,
    minimum: Option<u32>,
) -> anyhow::Result<Option<String>> {
    let Some(path) = configured else {
        return default_llvm_plugin(bitcode, verbose, minimum);
    };
    let file = Path::new(&path);
    anyhow::ensure!(file.is_file(), "BALD_LLVM_PLUGIN is not a file: {path}");
    let required = bitcode.filter_map(bald_llvm_irsymtab::producer_major).chain(minimum).max();
    if let Some(required) = required
        && let Some(major) = plugin_llvm_major(file)
    {
        anyhow::ensure!(
            major >= required,
            "BALD_LLVM_PLUGIN names an LLVM {major} plugin at {path}, but this link requires LLVM {required} or newer"
        );
    }
    if verbose {
        eprintln!("bald: using LLVM plugin {path} from BALD_LLVM_PLUGIN");
    }
    Ok(Some(path))
}

/// Only a versioned libLLVM dependency identifies the configured plugin's
/// release. Package directories and strings elsewhere in the file do not.
fn plugin_llvm_major(path: &Path) -> Option<u32> {
    let file = std::fs::File::open(path).ok()?;
    // SAFETY: like the subsequent dynamic load, the mapping requires that
    // the plugin file is not modified in place while the linker uses it.
    let data = unsafe { memmap2::Mmap::map(&file) }.ok()?;
    let dynamic = dynamic::read(&data)?;
    let mut majors = dynamic.needed.iter().filter_map(|name| soname_major(name));
    let major = majors.next()?;
    majors.all(|other| other == major).then_some(major)
}

fn soname_major(needed: &[u8]) -> Option<u32> {
    let name = std::str::from_utf8(needed.rsplit(|&b| b == b'/').next()?).ok()?;
    let version = if let Some(version) = name.strip_prefix("libLLVM.so.") {
        version
    } else {
        let (version, suffix) = name.strip_prefix("libLLVM-")?.split_once(".so")?;
        if !suffix.is_empty() && !numeric_version(suffix.strip_prefix('.')?) {
            return None;
        }
        version
    };
    if !numeric_version(version) {
        return None;
    }
    version.split('.').next()?.parse().ok()
}

fn numeric_version(version: &str) -> bool {
    version.split('.').all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

/// The LLVM gold plugin, for LLVM bitcode when the driver passed no
/// `-plugin` (as clang does for `-fuse-ld=lld`): the installed clang's own,
/// else the newest LLVM's under `/usr/lib`. LLVM reads only bitcode from its
/// own release or an older one, so when `bitcode` comes from a newer LLVM
/// than that plugin's, the nearest installed release at least as new
/// supplies it instead (see `bald_llvm_locate`), and failing that the link
/// stops with what to install.
pub fn default_llvm_plugin<'a>(
    bitcode: impl Iterator<Item = &'a [u8]>,
    verbose: bool,
    minimum: Option<u32>,
) -> anyhow::Result<Option<String>> {
    let found = installed_llvm_plugin();
    // Reading each file's producer is one block at its start.
    let producer = bitcode.filter_map(bald_llvm_irsymtab::producer_major).max();
    let Some(required) = producer.into_iter().chain(minimum).max() else {
        return Ok(found);
    };
    let producer = producer.unwrap_or(required);
    let mut selection = Selection::new(Some(required));
    let found_major = found.as_deref().and_then(|path| bald_llvm_locate::major_of_file(Path::new(path)));
    if let Some(path) = found.as_deref()
        && selection.accepts(Path::new(path), found_major)
    {
        if verbose {
            eprintln!("bald: LLVM {producer} bitcode: using {path}");
        }
        return Ok(found);
    }
    if let Some(newer) = selection.fallback(&["lib/LLVMgold.so"]) {
        if verbose {
            eprintln!("bald: LLVM {producer} bitcode: using LLVM {}'s {}", newer.major, newer.path.display());
        }
        return Ok(Some(newer.path.display().to_string()));
    }
    let found = selection.found_description();
    if minimum.is_some_and(|version| producer < version) {
        anyhow::bail!(
            "--lto requires LLVM {required} or newer's gold plugin, but {found}; \
                       install llvm-{required}-linker-tools, put clang-{required} on PATH, \
                       or set BALD_LLVM_PLUGIN"
        );
    }
    anyhow::bail!(
        "LLVM {producer} wrote this bitcode, which needs LLVMgold.so from LLVM {producer} or \
         newer, but {found}; install LLVM {producer}'s gold plugin (on Debian and Ubuntu, \
         llvm-{producer}-linker-tools, which puts it in /usr/lib/llvm-{producer}/lib), put \
         its clang-{producer} on PATH, or set BALD_LLVM_PLUGIN"
    )
}

fn installed_llvm_plugin() -> Option<String> {
    let from_clang = ["clang", "cc"].into_iter().find_map(|driver| {
        let output = std::process::Command::new(driver).arg("-print-file-name=LLVMgold.so").output().ok()?;
        let reported = std::str::from_utf8(&output.stdout).ok()?.trim().to_owned();
        Path::new(&reported).is_file().then_some(reported)
    });
    from_clang.or_else(|| {
        let mut found: Vec<(u32, PathBuf)> = std::fs::read_dir("/usr/lib")
            .ok()?
            .flatten()
            .filter_map(|entry| {
                let name = entry.file_name().into_string().ok()?;
                let version = name.strip_prefix("llvm-")?.parse().ok()?;
                let plugin = entry.path().join("lib/LLVMgold.so");
                plugin.is_file().then_some((version, plugin))
            })
            .collect();
        found.sort();
        found.pop().map(|(_, plugin)| plugin.display().to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::select_llvm_plugin;

    #[test]
    fn configured_plugin_requires_a_file_and_accepts_an_unknown_release() {
        let dir = tempfile::tempdir().unwrap();
        let lib = dir.path().join("llvm-18/lib");
        std::fs::create_dir_all(&lib).unwrap();
        let plugin = lib.join("LLVMgold.so");
        let path = plugin.to_str().unwrap();
        let select = |minimum| select_llvm_plugin(Some(path.to_owned()), std::iter::empty(), false, minimum);
        assert!(select(None).is_err());
        // Neither the directory nor an incidental library name establishes a release.
        std::fs::write(&plugin, b"libLLVM.so.18.1").unwrap();
        assert_eq!(select(Some(20)).unwrap().as_deref(), Some(path));
    }

    #[test]
    fn recognizes_versioned_llvm_sonames() {
        for (name, major) in [
            ("libLLVM.so.22.1", Some(22)),
            ("/opt/llvm/lib/libLLVM-17.so.1", Some(17)),
            ("libLLVM.so", None),
            ("libLLVM-22-tools.so", None),
            ("libLLVM-22.so.backup", None),
        ] {
            assert_eq!(super::soname_major(name.as_bytes()), major, "{name}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_needed_library_determines_the_release_in_a_mixed_prefix() {
        use std::process::Command;

        let dir = tempfile::tempdir().unwrap();
        let lib = dir.path().join("lib");
        std::fs::create_dir_all(lib.join("clang/17")).unwrap();
        std::fs::write(lib.join("fixture.c"), r#"const char name[] = "libLLVM.so.16.1";"#).unwrap();
        for args in [
            &["-Wl,-soname,libLLVM.so.22.1", "-o", "runtime.so"][..],
            &["-Wl,--no-as-needed", "runtime.so", "-o", "LLVMgold.so"][..],
        ] {
            let build = Command::new("cc")
                .current_dir(&lib)
                .args(["-shared", "-fPIC", "-nostdlib", "fixture.c"])
                .args(args)
                .output()
                .unwrap();
            assert!(build.status.success(), "{}", String::from_utf8_lossy(&build.stderr));
        }
        let plugin = lib.join("LLVMgold.so").into_os_string().into_string().unwrap();
        let select = |minimum| select_llvm_plugin(Some(plugin.clone()), std::iter::empty(), false, Some(minimum));
        assert_eq!(select(22).unwrap(), Some(plugin.clone()));
        let error = select(23).unwrap_err().to_string();
        assert!(error.contains("LLVM 22 plugin") && error.contains("requires LLVM 23"), "{error}");
    }
}
