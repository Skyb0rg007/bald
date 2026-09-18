use std::path::Path;
/// Ask an installed compiler for one of its private runtime artifacts. GCC
/// may place `liblto_plugin.so` under `lib/gcc` and `lto-wrapper` under
/// `libexec/gcc`, so each path must be queried independently.
fn compiler_artifact(argument: &str) -> Option<std::path::PathBuf> {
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

pub fn default_lto_wrapper() -> Option<std::path::PathBuf> {
    compiler_artifact("-print-prog-name=lto-wrapper")
}
