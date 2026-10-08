use std::path::{Path, PathBuf};

/// Ask an installed compiler for one of its private runtime artifacts. GCC
/// may place `liblto_plugin.so` under `lib/gcc` and `lto-wrapper` under
/// `libexec/gcc`, so each path must be queried independently.
fn compiler_artifact(argument: &str) -> Option<PathBuf> {
    ["gcc", "cc"].into_iter().find_map(|driver| {
        let output = std::process::Command::new(driver)
            .arg(argument)
            .output()
            .ok()?;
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
    compiler_artifact("-print-file-name=liblto_plugin.so").map(|path| path.display().to_string())
}

pub fn default_lto_wrapper() -> Option<PathBuf> {
    compiler_artifact("-print-prog-name=lto-wrapper")
}

/// The LLVM gold plugin, for LLVM bitcode when the driver passed no
/// `-plugin` (as clang does for `-fuse-ld=lld`): the installed clang's own,
/// else the newest LLVM's under `/usr/lib`. Bitcode reads forward, so the
/// newest plugin reads what any older compiler wrote.
pub fn default_llvm_plugin() -> Option<String> {
    let from_clang = ["clang", "cc"].into_iter().find_map(|driver| {
        let output = std::process::Command::new(driver)
            .arg("-print-file-name=LLVMgold.so")
            .output()
            .ok()?;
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
