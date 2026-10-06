//! What a re-placing PE incremental patch needs from the full link that
//! laid the image out: tail reserves, and the recorded state.
//! See docs/pe-incremental.md.
pub mod archive;
pub mod record;
pub mod reserve;
pub mod state;
