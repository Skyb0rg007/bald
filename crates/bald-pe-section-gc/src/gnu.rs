//! Input roots from GNU PE's built-in script; associative COMDATs keep owners.
pub(super) fn keep(name: &[u8]) -> bool {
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
            assert!(!keep(name));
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
            assert!(keep(name));
        }
    }
}
