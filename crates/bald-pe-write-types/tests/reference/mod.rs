// Frozen lookup from main before the prefix-buffer audit.
pub fn find_mangle<'a, I>(name: &str, i386: bool, gnu: bool, defined: I) -> Option<&'a [u8]>
where
    I: IntoIterator<Item = &'a [u8]>,
    I::IntoIter: Clone,
{
    let defined = defined.into_iter();
    let find = |prefix: String| {
        defined
            .clone()
            .find(|symbol| symbol.starts_with(prefix.as_bytes()))
    };
    if !i386 {
        return if gnu {
            None
        } else {
            find(format!("?{name}@@Y"))
        };
    }
    let c_name = name.strip_prefix('_')?;
    find(format!("{name}@"))
        .or_else(|| find(format!("@{c_name}@")))
        .or_else(|| {
            if gnu {
                return None;
            }
            find(format!("{c_name}@@")).or_else(|| find(format!("?{c_name}@@Y")))
        })
}
