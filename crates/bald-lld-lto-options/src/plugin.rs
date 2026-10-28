//! LLVMgold options whose meaning changed between LLVM releases.
use anyhow::{Result, bail};
use std::ffi::{c_char, c_uint, c_void};

/// LLVM 20 removed `labels` from `-basic-block-sections`: it interprets
/// it as a function-list filename and crashes if opening that file fails.
/// LLVMgold exposes no replacement for the LTO API's `Options.BBAddrMap`.
/// Query the loaded runtime, not a version guessed from its installation path.
///
/// # Safety
/// `handle` must be a live `dlopen` handle for the plugin. Any exported
/// `LLVMGetVersion` must implement the LLVM C API's exact signature.
pub unsafe fn check(handle: *mut c_void, options: &[String]) -> Result<()> {
    if !labels_requested(options) {
        return Ok(());
    }
    // SAFETY: the caller retains the dlopen handle through this function.
    let symbol = unsafe { libc::dlsym(handle, c"LLVMGetVersion".as_ptr()) };
    let major = if symbol.is_null() {
        unsafe { legacy_major(handle) }
    } else {
        type Version = unsafe extern "C" fn(*mut c_uint, *mut c_uint, *mut c_uint);
        // SAFETY: this name has the stable llvm-c/Core.h C API signature.
        let version: Version = unsafe { std::mem::transmute(symbol) };
        let (mut major, mut minor, mut patch) = (0, 0, 0);
        unsafe { version(&mut major, &mut minor, &mut patch) };
        (major != 0).then_some(major)
    };
    check_major(major)
}

/// LLVMGetVersion first appeared in LLVM 16. Older shared LLVM runtimes
/// identify their ABI through GNU symbol versioning instead. Looking up the
/// loader extension lazily adds no new imported symbol to ordinary links.
unsafe fn legacy_major(handle: *mut c_void) -> Option<c_uint> {
    let symbol = unsafe { libc::dlsym(handle, c"dlvsym".as_ptr()) };
    if symbol.is_null() {
        return None;
    }
    type Versioned = unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> *mut c_void;
    // SAFETY: dlvsym has this POSIX/GNU extension signature where exported.
    let versioned: Versioned = unsafe { std::mem::transmute(symbol) };
    let name = c"LLVMGetGlobalContext".as_ptr();
    // glibc also returns unversioned symbols for arbitrary version strings.
    // Reject that case: a custom static runtime says nothing about its age.
    if !unsafe { versioned(handle, name, c"BALD_UNKNOWN_LLVM_VERSION".as_ptr()) }.is_null() {
        return None;
    }
    if !unsafe { versioned(handle, name, c"LLVM_15".as_ptr()) }.is_null() {
        Some(15)
    } else if !unsafe { versioned(handle, name, c"LLVM_14".as_ptr()) }.is_null() {
        Some(14)
    } else {
        None
    }
}

fn labels_requested(options: &[String]) -> bool {
    // LLVM's scalar cl::opt accepts repeated occurrences; the last wins.
    // Raw -plugin-opt arguments may use two dashes or a separate value.
    options
        .iter()
        .enumerate()
        .rev()
        .find_map(|(index, option)| {
            let option = option
                .strip_prefix("--")
                .or_else(|| option.strip_prefix('-'))?;
            option.strip_prefix("basic-block-sections=").or_else(|| {
                (option == "basic-block-sections")
                    .then(|| options.get(index + 1).map(String::as_str))
                    .flatten()
            })
        })
        == Some("labels")
}

fn check_major(major: Option<c_uint>) -> Result<()> {
    match major {
        Some(1..=19) => Ok(()),
        Some(major) => bail!(
            "--lto-basic-block-sections=labels is not supported by LLVM {major}'s gold plugin: \
             LLVM 20 removed labels and the plugin exposes no basic-block address-map option; \
             use ld.lld or an LLVM 19 or older gold plugin"
        ),
        None => bail!(
            "--lto-basic-block-sections=labels requires a gold plugin reporting LLVM 19 or older \
             through LLVMGetVersion or the LLVM 14/15 shared ABI; cannot safely use labels with this plugin"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::check_major;

    #[test]
    fn old_plugins_keep_labels_and_new_or_unknown_plugins_are_refused() {
        for major in [17, 18, 19] {
            check_major(Some(major)).unwrap();
        }
        for major in [20, 21, 23, u32::MAX] {
            let error = check_major(Some(major)).unwrap_err().to_string();
            assert!(error.contains(&format!("LLVM {major}'s gold plugin")));
            assert!(error.contains("basic-block address-map"));
        }
        assert!(
            check_major(None)
                .unwrap_err()
                .to_string()
                .contains("cannot safely")
        );
    }

    #[test]
    fn effective_value_matches_llvm_option_precedence() {
        for options in [
            vec!["-basic-block-sections=labels"],
            vec!["--basic-block-sections=labels"],
            vec!["-basic-block-sections", "labels"],
            vec!["--basic-block-sections", "labels"],
            vec!["-basic-block-sections=all", "-basic-block-sections=labels"],
        ] {
            assert!(super::labels_requested(
                &options.into_iter().map(str::to_owned).collect::<Vec<_>>()
            ));
        }
        for options in [
            vec!["-basic-block-sections=labels", "-basic-block-sections=all"],
            vec![
                "-basic-block-sections=labels",
                "--basic-block-sections",
                "none",
            ],
            vec!["-basic-block-sections=labels.txt"],
        ] {
            assert!(!super::labels_requested(
                &options.into_iter().map(str::to_owned).collect::<Vec<_>>()
            ));
        }
    }

    #[test]
    fn unrelated_options_do_not_query_the_plugin() {
        // An invalid handle is safe here only because this option set must
        // return before accessing it. The option is not a substring match.
        unsafe {
            super::check(std::ptr::null_mut(), &[]).unwrap();
            super::check(
                std::ptr::null_mut(),
                &[
                    "-basic-block-sections=all".into(),
                    "-basic-block-sections=labels.txt".into(),
                ],
            )
            .unwrap();
        }
    }
}
