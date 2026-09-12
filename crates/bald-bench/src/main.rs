//! A small executable-copy benchmark. One loop, fixed counts, no plan generator.

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod process;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod runner;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod stats;

fn main() {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let result = runner::main();
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let result: anyhow::Result<i32> = Err(anyhow::anyhow!(
        "bald-bench currently requires Linux (pidfd) or macOS (kqueue)"
    ));
    match result {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            eprintln!("bald-bench: {error:#}");
            std::process::exit(2);
        }
    }
}
