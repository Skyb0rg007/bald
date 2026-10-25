//! PE export requests: the `/EXPORT:` grammar the command line, `.drectve`
//! sections and translated `.def` files share.

use anyhow::{Context, Result, bail, ensure};
use bald_coff::CoffObject;
use bald_pe_write_types::ExportRenames;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ExportRequest {
    /// The export's name: what the DLL export table lists unless
    /// `export_as` renames it, and what import libraries name their
    /// symbols for.
    pub name: String,
    /// Local COFF definition, or the `DLL.symbol` destination of a forwarder.
    pub target: String,
    /// `name=DLL.symbol` is a PE forwarder rather than a local symbol alias.
    pub forwarder: bool,
    pub ordinal: Option<u16>,
    pub noname: bool,
    pub data: bool,
    pub private: bool,
    /// lld-link's CONSTANT: its import library's member is
    /// IMPORT_OBJECT_CONST, whose bare name is the address slot.
    pub constant: bool,
    /// The names it goes by besides `name`.
    pub renames: Option<Box<ExportRenames>>,
}

impl ExportRequest {
    pub fn export_as(&self) -> Option<&str> {
        self.renames.as_ref()?.export_as.as_deref()
    }

    pub fn import_name(&self) -> Option<&str> {
        self.renames.as_ref()?.import_name.as_deref()
    }

    /// The name the DLL export table lists.
    pub fn table_name(&self) -> &str {
        self.export_as().unwrap_or(&self.name)
    }
}

/// Export request after the ordinal-assignment phase. Downstream PE writers
/// consume this type, so an export without an ordinal cannot reach them.
pub struct AssignedExport {
    pub name: String,
    pub target: String,
    pub forwarder: bool,
    pub ordinal: u16,
    /// Whether the request named `ordinal` rather than being numbered.
    pub explicit_ordinal: bool,
    pub noname: bool,
    pub data: bool,
    pub private: bool,
    pub constant: bool,
    pub renames: Option<Box<ExportRenames>>,
}

impl AssignedExport {
    /// The name the DLL export table lists.
    pub fn table_name(&self) -> &str {
        (self.renames.as_ref())
            .and_then(|renames| renames.export_as.as_deref())
            .unwrap_or(&self.name)
    }
}

/// Parse the common grammar used by command-line and `.drectve` `/EXPORT:`
/// requests. Options after a comma (`DATA`, `NONAME`, `PRIVATE`, or an
/// ordinal) do not change which COFF definition supplies an alias's RVA.
/// `EXPORTAS,name`, as in lld-link 23, takes the rest of the value and so
/// comes last. `==name` is how a translated `.def` file passes lld-link's
/// import name.
pub fn parse_export(value: &[u8], source: &str) -> Result<ExportRequest> {
    // Ordinary names have neither delimiter. Scan them once; for an alias,
    // resume at its target rather than scanning the public name again.
    let (spec_end, equal) = match memchr::memchr2(b',', b'=', value) {
        Some(at) if value[at] == b'=' => {
            let end =
                memchr::memchr(b',', &value[at + 1..]).map_or(value.len(), |end| at + 1 + end);
            (end, Some(at))
        }
        Some(at) => (at, None),
        None => (value.len(), None),
    };
    let spec = &value[..spec_end];
    let (name, target, aliased) = match equal {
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
    let dot = aliased.then(|| memchr::memrchr(b'.', target)).flatten();
    let forwarder = dot.is_some();
    if let Some(dot) = dot
        && (dot == 0 || dot + 1 == target.len())
    {
        bail!("{source}: /EXPORT forwarder has an empty module or symbol");
    }
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    let mut ordinal = None;
    let mut noname = false;
    let mut data = false;
    let mut private = false;
    let mut constant = false;
    let (mut export_as, mut import_name) = (None, None);
    let mut rest = value.get(spec_end + 1..);
    while let Some(remaining) = rest {
        let (option, after) = match memchr::memchr(b',', remaining) {
            Some(comma) => (&remaining[..comma], Some(&remaining[comma + 1..])),
            None => (remaining, None),
        };
        rest = after;
        if option.eq_ignore_ascii_case(b"noname") {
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
            import_name = Some(text(import));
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
    // Unaliased requests use the same decoded spelling twice. Clone it
    // after validation/replacement instead of decoding UTF-8 a second time.
    let name = text(name);
    let target = if aliased { text(target) } else { name.clone() };
    Ok(ExportRequest {
        name,
        target,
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

/// Parse an explicit request, including the lossless representation emitted
/// for DEF identifiers containing command-line delimiters. This representation
/// never passes through the command-line or object-directive parser.
pub fn parse_explicit_export(value: &[u8], source: &str) -> Result<ExportRequest> {
    if value.first() == Some(&0) {
        return parse_definition_export(value, source);
    }
    parse_export(value, source)
}

#[cold]
fn parse_definition_export(value: &[u8], source: &str) -> Result<ExportRequest> {
    let text = std::str::from_utf8(value)
        .with_context(|| format!("{source}: invalid encoded DEF export"))?;
    let mut fields = text[1..].split('\0');
    let mut field = || fields.next().context("truncated encoded DEF export");
    let name = field()?;
    let target = field()?;
    let options = field()?;
    let import = field()?;
    let export = field()?;
    ensure!(
        !name.is_empty() && !target.is_empty(),
        "empty encoded DEF name"
    );
    ensure!(
        fields.next() == Some("") && fields.next().is_none(),
        "invalid encoded DEF fields"
    );
    let mut request = parse_export(options.as_bytes(), source)?;
    let aliased = options.starts_with("x=x");
    request.forwarder = aliased && target.contains('.');
    request.name = name.to_owned();
    request.target = target.to_owned();
    let rename = |value: &str| -> Result<Option<String>> {
        if value.is_empty() {
            Ok(None)
        } else {
            value
                .strip_prefix('1')
                .map(|name| Some(name.to_owned()))
                .context("invalid encoded DEF rename")
        }
    };
    let import_name = rename(import)?;
    let export_as = rename(export)?;
    if import_name.is_some() || export_as.is_some() {
        request.renames = Some(Box::new(ExportRenames {
            import_name,
            export_as,
            ..ExportRenames::default()
        }));
    }
    Ok(request)
}

pub fn collect_exports(objects: &[CoffObject], explicit: &[String]) -> Result<Vec<ExportRequest>> {
    let mut out = Vec::new();
    for object in objects {
        for value in object.directive_values(b"export") {
            let request = parse_export(value, &object.name)?;
            // Only a module-definition file names an import.
            if let Some(import) = request.import_name() {
                return Err(bald_error::unsupported(format!(
                    "{}: unsupported /EXPORT option `=={import}`",
                    object.name
                )));
            }
            out.push(request);
        }
    }
    for value in explicit {
        out.push(parse_explicit_export(value.as_bytes(), "command line")?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exportas_takes_the_rest_of_the_value() {
        let request = parse_export(b"foo=bar,@3,DATA,exportas,baz@4", "test").unwrap();
        assert_eq!(request.name, "foo");
        assert_eq!(request.target, "bar");
        assert_eq!(request.ordinal, Some(3));
        assert!(request.data);
        assert_eq!(request.export_as(), Some("baz@4"));
        assert_eq!(request.table_name(), "baz@4");
        for invalid in [&b"foo,EXPORTAS"[..], b"foo,EXPORTAS,", b"foo,EXPORTAS,a,b"] {
            let error = parse_export(invalid, "test").err().unwrap();
            assert!(error.to_string().contains("invalid EXPORTAS"), "{error}");
        }
    }

    #[test]
    fn ordinals_take_llvms_auto_sensed_radix() {
        for (value, ordinal) in [("foo,@010", 8), ("foo,@0x20", 32), ("foo,@17", 17)] {
            let request = parse_export(value.as_bytes(), "test").unwrap();
            assert_eq!(request.ordinal, Some(ordinal), "{value}");
        }
        let request = parse_export(b"foo,@1,@2", "test").unwrap();
        assert_eq!(request.ordinal, Some(2));
        for invalid in ["foo,@+3", "foo,@0x", "foo,@0x10000", "foo,@09"] {
            assert!(
                parse_export(invalid.as_bytes(), "test").is_err(),
                "{invalid}"
            );
        }
    }

    #[test]
    fn import_names_come_from_translated_definitions() {
        let request = parse_export(b"foo,@2,NONAME,==bar,EXPORTAS,baz", "test").unwrap();
        assert_eq!(request.import_name(), Some("bar"));
        assert_eq!(request.export_as(), Some("baz"));
        assert!(request.noname);
        let request = parse_export(b"foo", "test").unwrap();
        assert_eq!(request.table_name(), "foo");
        assert_eq!(request.renames, None);
    }
}
