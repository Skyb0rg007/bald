#![cfg(not(windows))]

//! ELF end-to-end tests: shared.

use bald_test_support_base::elf_core::*;
use bald_test_support_base::elf_libc::*;
use bald_test_support_base::elf_tools::{readelf, readelf_stdout};
use bald_test_support_dynamic::driver::*;
use bald_test_support_dynamic::elf_dynamic::*;
use bald_test_support_elf::elf_fixtures::*;
use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
};

mod cet;
mod clang_lto;
mod corpus_exports;
mod crel;
mod exports;
mod ifunc_exports;
mod lto_resolution;
mod mold_regressions;
mod options;
mod parallel_symbols;
mod plugin_lto;
mod provider_audit;
mod relocatable;
mod symbol_policy;
mod textrel;
mod tls;
mod weak_calls;
