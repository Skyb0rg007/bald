#![cfg(not(windows))]

//! ELF end-to-end tests: shared.

use bald_test_support::elf_core::*;
use bald_test_support::elf_dynamic::*;
use bald_test_support::elf_fixtures::*;
use bald_test_support::elf_libc::*;
use bald_test_support::elf_tools::readelf;
use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
};

mod clang_lto;
mod exports;
mod lto_resolution;
mod options;
mod plugin_lto;
mod relocatable;
mod tls;
