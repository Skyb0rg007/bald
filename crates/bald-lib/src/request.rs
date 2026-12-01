use crate::{
    ElfOutput, Error, ErrorKind, LinkInput, LinkRequest, LinkTarget, MachoArchitecture, MachoOutput, MachoPlatform,
    PeSubsystem, Result, WasmAddressWidth, WasmEntry, WasmOutput,
};
use bald_args_spelling::program::Flavor;
use std::ffi::OsString;
use std::path::Path;

pub(super) fn flavor(target: &LinkTarget) -> Result<Flavor> {
    Ok(match target {
        LinkTarget::Elf(_) => Flavor::Elf,
        LinkTarget::Macho(_) => Flavor::Macho,
        LinkTarget::Pe(_) => Flavor::Coff,
        LinkTarget::Wasm(_) => Flavor::Wasm,
        _ => return Err(invalid("unsupported target format")),
    })
}

pub(super) fn arguments(request: &LinkRequest, flavor: Flavor, program: &str) -> Result<Vec<OsString>> {
    let mut argv = vec!["-flavor".into(), program.into()];
    let output = text_path(&request.output)?;
    let output = if output == "-" { "./-" } else { output };
    if flavor == Flavor::Coff {
        argv.push(format!("/out:{output}").into());
    } else {
        // Protect a name starting with `@` from response-file expansion.
        argv.extend(["-o".into(), literal_path(Path::new(output))?]);
    }
    target_arguments(&mut argv, &request.target)?;
    for dir in &request.library_paths {
        let dir = text_path(dir)?;
        let prefix = if flavor == Flavor::Coff { "/libpath:" } else { "-L" };
        if flavor == Flavor::Elf
            && (dir.starts_with('=') || dir.starts_with("$SYSROOT") || dir.starts_with("${SYSROOT}"))
        {
            argv.push(format!("{prefix}./{dir}").into());
        } else {
            argv.push(format!("{prefix}{dir}").into());
        }
    }
    for input in &request.inputs {
        match input {
            LinkInput::File(path) => argv.push(literal_path(path)?),
            LinkInput::Library(name) => {
                validate(name.as_bytes(), "library name")?;
                if flavor == Flavor::Coff {
                    let library = format!("{name}.lib");
                    argv.push(literal_path(Path::new(&library))?);
                } else {
                    argv.push(format!("-l{name}").into());
                }
            }
            LinkInput::WholeArchive(path) => match flavor {
                Flavor::Elf | Flavor::Wasm => {
                    argv.extend(["--whole-archive".into(), literal_path(path)?, "--no-whole-archive".into()]);
                }
                Flavor::Macho => {
                    text_path(path)?;
                    argv.extend(["-force_load".into(), literal_path(path)?]);
                }
                Flavor::Coff => argv.push(format!("/wholearchive:{}", text_path(path)?).into()),
            },
            _ => return Err(invalid("unsupported input type")),
        }
    }
    Ok(argv)
}

fn target_arguments(argv: &mut Vec<OsString>, target: &LinkTarget) -> Result<()> {
    let (kind, entry) = match target {
        LinkTarget::Elf(options) => {
            if options.gc_sections {
                argv.push("--gc-sections".into());
            }
            let kind = match options.kind {
                ElfOutput::Executable => None,
                ElfOutput::Pie => Some("-pie"),
                ElfOutput::Shared => Some("-shared"),
                ElfOutput::Relocatable => Some("-r"),
                _ => return Err(invalid("unsupported ELF output kind")),
            };
            (kind, options.entry.as_ref().map(|entry| ("--entry=", entry)))
        }
        LinkTarget::Macho(options) => {
            let architecture = match options.architecture {
                MachoArchitecture::Arm64 => "arm64",
                MachoArchitecture::Arm64e => "arm64e",
                MachoArchitecture::X86_64 => "x86_64",
                MachoArchitecture::X86_64h => "x86_64h",
                _ => return Err(invalid("unsupported Mach-O architecture")),
            };
            let version = options.platform_version;
            let platform = match version.platform {
                MachoPlatform::Macos => "macos",
                MachoPlatform::Ios => "ios",
                MachoPlatform::Tvos => "tvos",
                MachoPlatform::Watchos => "watchos",
                MachoPlatform::Bridgeos => "bridgeos",
                MachoPlatform::MacCatalyst => "mac-catalyst",
                MachoPlatform::IosSimulator => "ios-simulator",
                MachoPlatform::TvosSimulator => "tvos-simulator",
                MachoPlatform::WatchosSimulator => "watchos-simulator",
                MachoPlatform::DriverKit => "driverkit",
                MachoPlatform::Visionos => "visionos",
                MachoPlatform::VisionosSimulator => "visionos-simulator",
                _ => return Err(invalid("unsupported Mach-O platform")),
            };
            let version_text = |(major, minor, patch)| OsString::from(format!("{major}.{minor}.{patch}"));
            argv.extend([
                "-arch".into(),
                architecture.into(),
                "-platform_version".into(),
                platform.into(),
                version_text(version.minimum),
                version_text(version.sdk),
            ]);
            if options.dead_strip {
                argv.push("-dead_strip".into());
            }
            if let Some(entry) = &options.entry {
                validate(entry.as_bytes(), "entry symbol")?;
                if entry.starts_with('@') {
                    return Err(invalid("Mach-O entry symbols starting with '@' are unsupported by typed linking"));
                }
                argv.extend(["-e".into(), entry.into()]);
            }
            let kind = match options.kind {
                MachoOutput::Executable => None,
                MachoOutput::StaticExecutable => Some("-static"),
                MachoOutput::Dylib => Some("-dylib"),
                MachoOutput::Bundle => Some("-bundle"),
                MachoOutput::Relocatable => Some("-r"),
                _ => return Err(invalid("unsupported Mach-O output kind")),
            };
            (kind, None)
        }
        LinkTarget::Pe(options) => {
            if let Some(subsystem) = options.subsystem {
                argv.push(match subsystem {
                    PeSubsystem::Console => "/subsystem:console".into(),
                    PeSubsystem::Windows => "/subsystem:windows".into(),
                    _ => return Err(invalid("unsupported PE subsystem")),
                });
            }
            if options.no_default_libraries {
                argv.push("/nodefaultlib".into());
            }
            (options.dll.then_some("/dll"), options.entry.as_ref().map(|entry| ("/entry:", entry)))
        }
        LinkTarget::Wasm(options) => {
            if let Some(width) = options.address_width {
                argv.push(match width {
                    WasmAddressWidth::Wasm32 => "-mwasm32".into(),
                    WasmAddressWidth::Wasm64 => "-mwasm64".into(),
                    _ => return Err(invalid("unsupported WebAssembly address width")),
                });
            }
            for export in &options.exports {
                validate(export.as_bytes(), "export symbol")?;
                argv.push(format!("--export={export}").into());
            }
            let entry = match &options.entry {
                WasmEntry::Default => None,
                WasmEntry::Symbol(entry) => Some(("--entry=", entry)),
                WasmEntry::None => {
                    argv.push("--no-entry".into());
                    None
                }
                _ => return Err(invalid("unsupported WebAssembly entry")),
            };
            let kind = match options.kind {
                WasmOutput::Executable => None,
                WasmOutput::Pie => Some("--pie"),
                WasmOutput::Shared => Some("--shared"),
                WasmOutput::Relocatable => Some("-r"),
                _ => return Err(invalid("unsupported WebAssembly output kind")),
            };
            (kind, entry)
        }
        _ => return Err(invalid("unsupported target format")),
    };
    if let Some(kind) = kind {
        argv.push(kind.into());
    }
    if let Some((prefix, entry)) = entry {
        validate(entry.as_bytes(), "entry symbol")?;
        argv.push(format!("{prefix}{entry}").into());
    }
    Ok(())
}

fn literal_path(path: &Path) -> Result<OsString> {
    let bytes = path.as_os_str().as_encoded_bytes();
    validate(bytes, "path")?;
    if matches!(bytes[0], b'-' | b'@') {
        return Ok(Path::new(".").join(path).into_os_string());
    }
    // Even an absolute path at the filesystem root can resemble a PE switch.
    #[cfg(unix)]
    if let Some(rest) = bytes.strip_prefix(b"/").filter(|rest| !rest.starts_with(b"/"))
        && !rest.split(|&byte| byte == b':').next().is_some_and(|name| name.contains(&b'/'))
    {
        let mut literal = OsString::from("/.");
        literal.push(path);
        return Ok(literal);
    }
    Ok(path.as_os_str().to_owned())
}

fn text_path(path: &Path) -> Result<&str> {
    let text = path.to_str().ok_or_else(|| invalid("this path must be valid UTF-8"))?;
    validate(text.as_bytes(), "path")?;
    Ok(text)
}

fn validate(bytes: &[u8], label: &str) -> Result<()> {
    if bytes.is_empty() || bytes.contains(&0) {
        return Err(invalid(format!("{label} must be nonempty and contain no NUL bytes")));
    }
    Ok(())
}

fn invalid(message: impl Into<String>) -> Error {
    bald_error::message(ErrorKind::InvalidInvocation, message)
}
