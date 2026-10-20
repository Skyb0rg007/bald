// We need a build script to use `links = "bald-rayon-core"`.  But we're not
// *actually* linking to anything, just making sure that we're the only
// Bald rayon-core in use, alongside the host's upstream Rayon if needed.
fn main() {
    // we don't need to rebuild for anything else
    println!("cargo:rerun-if-changed=build.rs");
}
