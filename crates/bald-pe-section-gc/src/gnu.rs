//! Input roots from GNU PE's built-in script; associative COMDATs keep owners.
pub(super) fn keep(name: &[u8], replacement: bool) -> bool {
    if replacement {
        return [b".ctors".as_slice(), b".dtors", b".vectors"]
            .iter()
            .any(|prefix| name.starts_with(prefix));
    }
    if name.starts_with(b".text") {
        return false;
    }
    matches!(
        name,
        b".init"
            | b".fini"
            | b".ctor"
            | b".ctors"
            | b".dtor"
            | b".dtors"
            | b".jcr"
            | b".gcc_except_table"
            | b".rdata_runtime_pseudo_reloc"
            | b".tls"
            | b".rsrc"
            | b".idata$2"
            | b".idata$3"
            | b".idata$4"
            | b".idata$5"
            | b".idata$6"
            | b".idata$7"
    ) || name.starts_with(b".ctors.")
        || name.starts_with(b".dtors.")
        || name.starts_with(b".eh_frame")
        || name.starts_with(b".pdata")
        || name.starts_with(b".xdata")
        || name.starts_with(b".CRT$")
        || name.starts_with(b".tls$")
        || name.starts_with(b".rsrc$")
}

#[cfg(test)]
mod tests {
    use super::keep;
    #[test]
    fn script_roots_do_not_root_ordinary_code_data_or_ident() {
        for name in [
            b".data$x".as_slice(),
            b".rdata$x",
            b".rdata$zzz",
            b".text$unused",
            b".bss$x",
        ] {
            assert!(!keep(name, false));
        }
        for name in [
            b".CRT$XCU".as_slice(),
            b".idata$5",
            b".tls$AAA",
            b".ctors.10",
            b".rsrc$01",
            b".pdata$f",
            b".xdata$f",
        ] {
            assert!(keep(name, false));
        }
    }
}

#[cfg(test)]
mod replacement_tests {
    #[test]
    fn replacement_script_owns_keep_policy() {
        for name in [
            b".CRT$XIU".as_slice(),
            b".tls$AAA",
            b".eh_frame",
            b".pdata",
            b".idata$5",
        ] {
            assert!(super::keep(name, false));
            assert!(!super::keep(name, true));
        }
        for name in [b".ctors".as_slice(), b".dtors.extra", b".vectors.extra"] {
            assert!(super::keep(name, true));
        }
    }
}
