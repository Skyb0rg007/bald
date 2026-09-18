#![forbid(unsafe_code)]
pub mod binary;
pub mod build_id;
pub mod debug_names;
pub type Ref = (usize, usize);
