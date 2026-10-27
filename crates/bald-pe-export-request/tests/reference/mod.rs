//! Delimiter-scanning baseline from c45258610, with F394 contract corrections.
use anyhow::{Context, Result, bail};
use bald_pe_export_request::ExportRequest;
use bald_pe_write_types::ExportRenames;
use bstr::BString;

pub fn parse_export(value: &[u8], source: &str) -> Result<ExportRequest> {
    let spec_end = value
        .iter()
        .position(|&byte| byte == b',')
        .unwrap_or(value.len());
    let spec = &value[..spec_end];
    let (name, target, aliased) = match spec.iter().position(|&byte| byte == b'=') {
        Some(equal) => (&spec[..equal], &spec[equal + 1..], true),
        None => (spec, spec, false),
    };
    if name.is_empty() || target.is_empty() {
        bail!("{source}: /EXPORT directive has an empty public or target name");
    }
    // link.exe and LLD interpret an aliased target containing a dot as a
    // forwarder even if a COFF definition happens to have that spelling. The
    // final component is a symbol or `#ordinal`; the preceding portion names
    // the destination module.
    let forwarder = aliased && target.contains(&b'.');
    if forwarder {
        let dot = target.iter().rposition(|&byte| byte == b'.').unwrap();
        if dot == 0 || dot + 1 == target.len() {
            bail!("{source}: /EXPORT forwarder has an empty module or symbol");
        }
    }
    let text = |bytes: &[u8]| BString::from(bytes);
    let mut ordinal = None;
    let mut noname = false;
    let mut data = false;
    let mut private = false;
    let mut constant = false;
    let (mut export_as, import_name) = (None, None);
    let mut rest = value.get(spec_end + 1..);
    while let Some(remaining) = rest {
        let (option, after) = match remaining.iter().position(|&byte| byte == b',') {
            Some(comma) => (&remaining[..comma], Some(&remaining[comma + 1..])),
            None => (remaining, None),
        };
        rest = after;
        if option.eq_ignore_ascii_case(b"noname") {
            bald_pe_export_request::noname_requires_ordinal(true, ordinal)
                .with_context(|| source.to_owned())?;
            noname = true;
        } else if option.eq_ignore_ascii_case(b"data") {
            data = true;
        } else if option.eq_ignore_ascii_case(b"private") {
            private = true;
        } else if option.eq_ignore_ascii_case(b"constant") {
            constant = true;
        } else if option.eq_ignore_ascii_case(b"exportas") {
            let name = rest.unwrap_or_default();
            if name.is_empty() || name.contains(&b',') {
                bail!("{source}: invalid EXPORTAS value `{}`", text(name));
            }
            export_as = Some(text(name));
            break;
        } else if let Some(import) = option.strip_prefix(b"==").filter(|name| !name.is_empty()) {
            bail!("{source}: unsupported /EXPORT option `=={}`", text(import));
        } else if let Some(number) = option.strip_prefix(b"@") {
            let text = std::str::from_utf8(number)
                .with_context(|| format!("{source}: /EXPORT ordinal is not ASCII"))?;
            // lld-link reads the ordinal with LLVM's auto-sensed radix:
            // `@0x10` is 16 and `@010` is 8.
            let (radix, digits) = bald_args_spelling::auto_radix_digits(text);
            let parsed = (!digits.starts_with(['+', '-']))
                .then(|| u16::from_str_radix(digits, radix).ok())
                .flatten()
                .with_context(|| format!("{source}: invalid /EXPORT ordinal `{text}`"))?;
            if parsed == 0 {
                bail!("{source}: /EXPORT ordinal must be from 1 through 65535");
            }
            // lld-link keeps the last of several.
            ordinal = Some(parsed);
        } else if !option.is_empty() {
            return Err(bald_error::unsupported(format!(
                "{source}: unsupported /EXPORT option `{}`",
                text(option)
            )));
        }
    }
    Ok(ExportRequest {
        name: text(name),
        target: text(target),
        forwarder,
        ordinal,
        noname,
        data,
        private,
        constant,
        renames: (export_as.is_some() || import_name.is_some()).then(|| {
            Box::new(ExportRenames {
                export_as,
                import_name,
                ..ExportRenames::default()
            })
        }),
    })
}
