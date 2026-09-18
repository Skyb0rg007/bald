use anyhow::{Context, Result};
use bald_coff as coff;
use bald_input_load::{InputContext, mmap_input};
use std::sync::Arc;

use bald_pe_driver_relink::relink;
pub type ParsedCoff<'a> = Arc<coff::CoffObject<'a>>;
pub mod comdat;
pub mod lto;
pub mod roots;
