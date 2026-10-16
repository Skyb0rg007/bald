use anyhow::{Context, Result};
use bald_coff as coff;
use bald_input_load::{InputContext, mmap_input};
use std::sync::Arc;

pub type ParsedCoff<'a> = Arc<coff::CoffObject<'a>>;
pub mod comdat;
pub mod emit;
pub mod lto;
pub mod roots;
