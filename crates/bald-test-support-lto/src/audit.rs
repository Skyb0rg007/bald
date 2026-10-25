//! The matched compiler, runtime and helper used by LLVM API regression tests.
use crate::{helper::native_helper, llvm_config_program, llvm_toolchain};
use std::path::PathBuf;

pub struct Toolchain {
    pub library: PathBuf,
    pub helper: PathBuf,
    pub clang: PathBuf,
}

impl Toolchain {
    /// Use the ordinary native-LTO test lane instead of requiring manual setup.
    /// Explicit overrides remain strict; the validation gate requires the SDK.
    pub fn discover() -> Option<Self> {
        let library = std::env::var_os("BALD_TEST_LTO_LIBRARY").map(PathBuf::from);
        let (bin, library) = if let Some(library) = library {
            (library.parent().unwrap().join("../bin"), library)
        } else if llvm_config_program().is_some() {
            llvm_toolchain()
        } else {
            assert!(
                std::env::var_os("BALD_REQUIRE_NATIVE_LTO").is_none(),
                "LLVM API tests require an LLVM SDK; set LLVM_CONFIG"
            );
            eprintln!("skipping: LLVM API tests require an LLVM SDK; set LLVM_CONFIG");
            return None;
        };
        let clang = std::env::var_os("BALD_TEST_CLANG")
            .map(PathBuf::from)
            .unwrap_or_else(|| bin.join(format!("clang{}", std::env::consts::EXE_SUFFIX)));
        assert!(library.is_file(), "missing libLTO: {}", library.display());
        assert!(clang.is_file(), "missing Clang: {}", clang.display());
        let executable = std::env::current_exe().unwrap();
        // Keep helper builds out of deps, and share the ordinary profile lock.
        let directory = executable.parent().unwrap();
        let profile = if directory.ends_with("deps") {
            directory.parent().unwrap()
        } else {
            directory
        };
        let helper = native_helper(&profile.join("bald"))?;
        Some(Self {
            library,
            helper,
            clang,
        })
    }
}
