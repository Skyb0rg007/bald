//! Distributed backend companions for lazy bitcode the link did not select.
use anyhow::Result;
use bald_error::implementation::io_context_message as io_msg;
use std::path::Path;

// An unabbreviated LLVM bitstream: MODULE(version=2), GLOBALVAL_SUMMARY
// (version=9, flags=2). Flag 2 tells the distributed backend to skip this
// module. Summary version 9 is readable by LLVM 18 and subsequent releases;
// there are no module IDs, symbol references, or version-dependent records.
const SKIP_INDEX: &[u8] =
    b"BC\xc0\xde\x21\x0c\0\0\x06\0\0\0\x0b\x02\x21\x14\x04\0\0\0\x02\0\0\0\xa3\x04\xc9\x50\x81\0\0\0\0\0\0\0";

pub fn enabled(options: &[String]) -> bool {
    options.iter().any(|option| {
        option == "thinlto-index-only"
            || option.starts_with("thinlto-index-only=")
            || bald_lto_control::Control::is(option, &[bald_lto_control::ControlKind::EmitIndexFiles])
    })
}

/// LLVMgold applies this to plain objects; archive IDs need the member suffix.
pub fn replace_object_suffix(name: &str, options: &[String]) -> Option<String> {
    let mapping = options.iter().rev().find_map(|option| option.strip_prefix("thinlto-object-suffix-replace="))?;
    let (old, new) = mapping.split_once(';')?;
    bald_llvm_lto_types::replace_module_suffix(name, old, new)
}

pub fn empty_object_suffix(options: &[String]) -> bool {
    options
        .iter()
        .rev()
        .find_map(|option| option.strip_prefix("thinlto-object-suffix-replace="))
        .is_some_and(|mapping| mapping.starts_with(';') && !mapping[1..].contains(';'))
}

pub fn emit(name: &str, options: &[String], archive_member: bool) -> Result<()> {
    let mut name = name.to_owned();
    if let Some(mapping) = options.iter().rev().find_map(|option| option.strip_prefix("thinlto-prefix-replace="))
        && let Some((old, new)) = mapping.split_once(';')
        && let Some(suffix) = name.strip_prefix(old)
    {
        name = format!("{}{suffix}", new.split(';').next().unwrap_or(new));
    }
    if let Some(replaced) = replace_object_suffix(&name, options) {
        name = replaced;
    }
    // LLD's skipped-archive backend also applies an empty OLD to the whole ID.
    if archive_member
        && empty_object_suffix(options)
        && let Some(new) =
            options.iter().rev().find_map(|option| option.strip_prefix("thinlto-object-suffix-replace=;"))
    {
        name.push_str(new);
    }
    let path = format!("{name}.thinlto.bc");
    if let Some(parent) = Path::new(&path).parent().filter(|path| !path.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|error| io_msg(error, format!("creating {}", parent.display())))?;
    }
    std::fs::write(&path, SKIP_INDEX).map_err(|error| io_msg(error, format!("writing {path}")))?;
    if options.iter().any(|option| option == "thinlto-emit-imports-files") {
        let path = format!("{name}.imports");
        std::fs::write(&path, []).map_err(|error| io_msg(error, format!("writing {path}")))?;
    }
    Ok(())
}
