use bald_llvm_locate::compatibility::Selection;
use std::path::{Path, PathBuf};

/// Ask an installed compiler for one of its private runtime artifacts. GCC
/// may place `liblto_plugin.so` under `lib/gcc` and `lto-wrapper` under
/// `libexec/gcc`, so each path must be queried independently.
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
    let plugin = compiler_artifact("-print-file-name=liblto_plugin.so");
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
                       or pass -plugin <LLVMgold.so>"
        );
    }
    anyhow::bail!(
        "LLVM {producer} wrote this bitcode, which needs LLVMgold.so from LLVM {producer} or \
         newer, but {found}; install LLVM {producer}'s gold plugin (on Debian and Ubuntu, \
         llvm-{producer}-linker-tools, which puts it in /usr/lib/llvm-{producer}/lib), put \
         its clang-{producer} on PATH, or pass -plugin <LLVMgold.so>"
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
