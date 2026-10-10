//! The generated programs relink fuzzing edits: a seeded generator, the
//! program model and its C rendering, and the edits. The driver that links
//! and compares them is `bald-test-support-relink`.

pub mod edits;
pub mod program;
pub mod rng;
