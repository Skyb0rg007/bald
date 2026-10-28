//! PE LTO option projection and non-image outputs.
pub mod emit;
use bald_llvm_lto_adapter::adapter::Options;
use bald_llvm_lto_types::Tuning;

pub fn adapter(tuning: &Tuning, force_multiple: bool) -> Options {
    let mut options = Options {
        force_multiple,
        ..Default::default()
    };
    if let Some(thin) = &tuning.thin_lto {
        options.index_only = thin.index_only;
        options.emit_imports = thin.emit_imports && thin.index_only;
        options.linked_objects = thin.linked_objects.clone();
        options.prefix_replace = thin.prefix_replace.clone();
        options.suffix_replace = thin.suffix_replace.clone();
        options.native_object = thin.native_object.clone().filter(|_| thin.index_only);
    }
    options
}
pub fn index_only(tuning: &Tuning) -> bool {
    tuning.thin_lto.as_ref().is_some_and(|thin| thin.index_only)
}

/// Resolve and record only profile inputs; CS generation names an output file.
pub fn profiles(
    context: &bald_input_load::InputContext<'_>,
    tuning: &mut Tuning,
) -> anyhow::Result<()> {
    let Some(profile) = tuning.profiles.as_mut() else {
        return Ok(());
    };
    for path in profile.sample.iter_mut().chain(
        profile
            .cs_profile
            .iter_mut()
            .filter(|_| !profile.generate_cs),
    ) {
        *path = context.resolve(&context.remap_path(path)).into_owned();
    }
    profile.fingerprint = Some(bald_lto_profile::fingerprint(profile, |path| {
        Ok(bald_sha256::sha256(bald_input_load::mmap_input(
            context, path,
        )?))
    })?);
    Ok(())
}
