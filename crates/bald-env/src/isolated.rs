//! Control data for a library call sent to a one-shot Bald process.
use crate::Var;
use std::num::NonZeroUsize;
use std::process::Command;

// Keeping the marker outside the linker arguments also makes an older child
// reject the request instead of silently ignoring its format or worker limit.
pub const HEADER: &str = "--bald-internal-link-v1";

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

#[derive(Clone, Copy)]
pub struct Request {
    pub target: Option<Target>,
    pub maximum: Option<NonZeroUsize>,
}

impl Request {
    pub fn send(self, command: &mut Command) {
        let target = self.target.map_or("", Target::driver);
        let maximum = self.maximum.map_or(0, NonZeroUsize::get);
        command.arg(HEADER).env(Var::InternalLinkRequest.name(), format!("{target}:{maximum}"));
    }

    pub fn receive() -> Option<Self> {
        let data = crate::get(Var::InternalLinkRequest)?;
        let (target, maximum) = data.to_str()?.split_once(':')?;
        let target = match target {
            "" => None,
            "ld.lld" => Some(Target::Elf),
            "ld64.lld" => Some(Target::Macho),
            "lld-link" => Some(Target::Coff),
            "wasm-ld" => Some(Target::Wasm),
            _ => return None,
        };
        Some(Self { target, maximum: NonZeroUsize::new(maximum.parse().ok()?) })
    }
}
