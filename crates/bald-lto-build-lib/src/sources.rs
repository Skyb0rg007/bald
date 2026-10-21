//! The helper's C++ sources, carried in the program so that an installed
//! `bald-lto-build` (or bald's on-demand build) needs no source checkout.
use std::path::Path;

pub const SOURCES: [(&str, &str); 6] = [
    ("abi.h", include_str!("../../bald-llvm-lto/adapter/abi.h")),
    (
        "main.cpp",
        include_str!("../../bald-llvm-lto/adapter/main.cpp"),
    ),
    (
        "metadata.cpp",
        include_str!("../../bald-llvm-lto/adapter/metadata.cpp"),
    ),
    (
        "native.h",
        include_str!("../../bald-llvm-lto/adapter/native.h"),
    ),
    (
        "request.h",
        include_str!("../../bald-llvm-lto/adapter/request.h"),
    ),
    (
        "selection.h",
        include_str!("../../bald-llvm-lto/adapter/selection.h"),
    ),
];

/// Write the sources into `directory`.
pub fn write(directory: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(directory)?;
    for (name, text) in SOURCES {
        std::fs::write(directory.join(name), text)?;
    }
    Ok(())
}
