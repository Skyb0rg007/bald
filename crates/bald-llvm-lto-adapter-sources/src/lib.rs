//! The C++ sources of the LLVM LTO adapter, the helper program that runs
//! LLVM's LTO for Bald. They live in this crate's `src/` so that every crate
//! that builds or ships the helper gets them through a normal dependency.

/// Each source file's name and text.
pub const SOURCES: [(&str, &str); 6] = [
    ("abi.h", include_str!("abi.h")),
    ("main.cpp", include_str!("main.cpp")),
    ("metadata.cpp", include_str!("metadata.cpp")),
    ("native.h", include_str!("native.h")),
    ("request.h", include_str!("request.h")),
    ("selection.h", include_str!("selection.h")),
];
