//! Control data for a library call sent to a one-shot Bald process.
use crate::Var;
use std::ffi::OsString;
use std::num::NonZeroUsize;
use std::process::Command;

// Keeping the marker outside the linker arguments also makes an older child
// reject the request instead of silently ignoring its format or worker limit.
pub const HEADER: &str = "--bald-internal-link-v2";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Elf,
    Macho,
    Coff,
    Wasm,
}

impl Target {
    pub fn driver(self) -> &'static str {
        match self {
            Self::Elf => "ld.lld",
            Self::Macho => "ld64.lld",
            Self::Coff => "lld-link",
            Self::Wasm => "wasm-ld",
        }
    }
}

pub struct Request {
    pub target: Target,
    pub maximum: Option<NonZeroUsize>,
    /// Argument-based callers supply their own program and expanded argv.
    pub program: Option<OsString>,
}

impl Request {
    pub fn send(&self, command: &mut Command) {
        let target = self.target.driver();
        let maximum = self.maximum.map_or(0, NonZeroUsize::get);
        command.arg(HEADER).env(Var::InternalLinkRequest.name(), format!("{target}:{maximum}"));
        let variable = Var::InternalLinkProgram.name();
        if let Some(program) = &self.program {
            command.env(variable, program);
        } else {
            command.env_remove(variable);
        }
    }

    pub fn receive() -> Option<Self> {
        let data = crate::get(Var::InternalLinkRequest)?;
        let (target, maximum) = data.to_str()?.split_once(':')?;
        let target = match target {
            "ld.lld" => Target::Elf,
            "ld64.lld" => Target::Macho,
            "lld-link" => Target::Coff,
            "wasm-ld" => Target::Wasm,
            _ => return None,
        };
        Some(Self {
            target,
            maximum: NonZeroUsize::new(maximum.parse().ok()?),
            program: crate::get(Var::InternalLinkProgram),
        })
    }
}
