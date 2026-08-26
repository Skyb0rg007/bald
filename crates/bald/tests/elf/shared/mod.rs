use bald_test_support::elf_core::*;
use bald_test_support::elf_dynamic::*;
use bald_test_support::elf_fixtures::*;
use bald_test_support::elf_libc::*;
#[allow(unused_imports)]
use bald_test_support::elf_tools::readelf;
#[allow(unused_imports)]
use std::{
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::{Duration, Instant},
};

mod clang_lto;
mod exports;
mod lto_resolution;
mod options;
mod plugin_lto;
mod relocatable;
mod tls;
