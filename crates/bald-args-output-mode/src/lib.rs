//! Pending output requests. GNU selects a kind immediately. LLD can diagnose
//! conflicts only after the last option capable of clearing a request.
use bald_args_elf::OutputKind;

#[derive(Clone, Copy)]
enum Gnu {
    Executable { was_shared: bool },
    Pie { was_shared: bool },
    Shared,
    Relocatable { was_shared: bool },
}

impl Gnu {
    fn was_shared(self) -> bool {
        match self {
            Self::Executable { was_shared } | Self::Pie { was_shared } | Self::Relocatable { was_shared } => was_shared,
            Self::Shared => true,
        }
    }

    fn kind(self) -> OutputKind {
        match self {
            Self::Executable { .. } => OutputKind::Executable,
            Self::Pie { .. } => OutputKind::Pie,
            Self::Shared => OutputKind::Shared,
            Self::Relocatable { .. } => OutputKind::Relocatable,
        }
    }

    fn select(&mut self, kind: OutputKind) -> Result<(), &'static str> {
        let was_shared = self.was_shared();
        *self = match (self.kind(), kind) {
            (OutputKind::Relocatable, OutputKind::Shared) => return Err("-r and -shared may not be used together"),
            (OutputKind::Relocatable, OutputKind::Pie) => return Err("-r and -pie may not be used together"),
            (OutputKind::Shared | OutputKind::Pie, OutputKind::Relocatable) => {
                return Err("-r and -shared/-pie may not be used together");
            }
            (_, OutputKind::Executable) => Self::Executable { was_shared },
            (_, OutputKind::Relocatable) => Self::Relocatable { was_shared },
            (_, OutputKind::Pie) => Self::Pie { was_shared },
            (_, OutputKind::Shared) => Self::Shared,
        };
        Ok(())
    }
}

#[derive(Clone, Copy, Default)]
struct Requests {
    shared: bool,
    pie: bool,
    relocatable: bool,
}

#[derive(Clone, Copy)]
struct Platform {
    requests: Requests,
    // A DLL or dylib switch can set shared independently of ELF -shared.
    saw_shared: bool,
}

impl Platform {
    fn select(&mut self, kind: OutputKind, lld: bool, macho: bool) -> Result<(), &'static str> {
        match kind {
            OutputKind::Executable => {
                self.requests.pie = false;
                if !lld {
                    self.requests.shared = false;
                    self.requests.relocatable = false;
                }
            }
            OutputKind::Pie => {
                if !lld && !macho {
                    if self.requests.relocatable {
                        return Err("-r and -pie may not be used together");
                    }
                    self.requests.shared = false;
                }
                self.requests.pie = true;
            }
            OutputKind::Shared => {
                if !lld && self.requests.relocatable {
                    return Err("-r and -shared may not be used together");
                }
                self.saw_shared = true;
                self.requests.shared = true;
                if !lld {
                    self.requests.pie = false;
                }
            }
            OutputKind::Relocatable => {
                if macho {
                    self.requests.shared = false;
                } else if !lld && (self.requests.shared || self.requests.pie) {
                    return Err("-r and -shared/-pie may not be used together");
                }
                self.requests.relocatable = true;
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum State {
    Gnu(Gnu),
    GnuPlatform(Platform),
    Lld(Requests),
    LldPlatform(Platform),
}

#[derive(Clone, Copy)]
pub struct OutputMode(State);

impl Default for OutputMode {
    fn default() -> Self {
        Self::new(false)
    }
}

impl OutputMode {
    pub fn new(lld: bool) -> Self {
        Self(if lld { State::Lld(Requests::default()) } else { State::Gnu(Gnu::Executable { was_shared: false }) })
    }

    pub fn lld(&self) -> bool {
        matches!(self.0, State::Lld(_) | State::LldPlatform(_))
    }

    fn requests(self) -> Requests {
        match self.0 {
            State::Gnu(gnu) => {
                let kind = gnu.kind();
                Requests { shared: kind.is_shared(), pie: kind.is_pie(), relocatable: kind.is_relocatable() }
            }
            State::Lld(requests) => requests,
            State::GnuPlatform(p) | State::LldPlatform(p) => p.requests,
        }
    }

    pub fn shared(self) -> bool {
        self.requests().shared
    }

    pub fn pie(self) -> bool {
        self.requests().pie
    }

    pub fn relocatable(self) -> bool {
        self.requests().relocatable
    }

    pub fn saw_shared(self) -> bool {
        match self.0 {
            State::Gnu(gnu) => gnu.was_shared(),
            State::Lld(requests) => requests.shared,
            State::GnuPlatform(p) | State::LldPlatform(p) => p.saw_shared,
        }
    }

    fn platform(&mut self) -> &mut Platform {
        if !matches!(self.0, State::GnuPlatform(_) | State::LldPlatform(_)) {
            let p = Platform { requests: self.requests(), saw_shared: self.saw_shared() };
            self.0 = if self.lld() { State::LldPlatform(p) } else { State::GnuPlatform(p) };
        }
        match &mut self.0 {
            State::GnuPlatform(p) | State::LldPlatform(p) => p,
            State::Gnu(_) | State::Lld(_) => unreachable!(),
        }
    }

    pub fn set_platform_shared(&mut self, shared: bool) {
        self.platform().requests.shared = shared;
    }

    pub fn set_macho_output(&mut self, shared: bool) {
        let p = self.platform();
        p.requests.shared = shared;
        p.requests.relocatable = false;
    }

    #[inline]
    pub fn select(&mut self, kind: OutputKind, macho: bool) -> Result<(), &'static str> {
        if !macho {
            match &mut self.0 {
                State::Gnu(gnu) => return gnu.select(kind),
                State::Lld(requests) => {
                    match kind {
                        OutputKind::Shared => requests.shared = true,
                        OutputKind::Relocatable => requests.relocatable = true,
                        OutputKind::Pie | OutputKind::Executable => requests.pie = kind.is_pie(),
                    }
                    return Ok(());
                }
                State::GnuPlatform(_) | State::LldPlatform(_) => {}
            }
        }
        let lld = self.lld();
        self.platform().select(kind, lld, macho)
    }

    /// Gold's --no-pic-executable clears only the PIE request.
    pub fn clear_pie(&mut self) {
        match &mut self.0 {
            State::Gnu(gnu) => {
                if let Gnu::Pie { was_shared } = *gnu {
                    *gnu = Gnu::Executable { was_shared };
                }
            }
            State::Lld(requests) => requests.pie = false,
            State::GnuPlatform(p) | State::LldPlatform(p) => p.requests.pie = false,
        }
    }

    /// A raw GNU output suppresses dynamic output kinds, preserving -r.
    pub fn suppress_dynamic(&mut self) {
        self.clear_pie();
        match &mut self.0 {
            State::Gnu(gnu @ Gnu::Shared) => *gnu = Gnu::Executable { was_shared: true },
            State::GnuPlatform(p) | State::LldPlatform(p) => p.requests.shared = false,
            State::Lld(requests) => requests.shared = false,
            State::Gnu(_) => {}
        }
    }

    pub fn check_shared_pie(self, macho: bool) -> Result<(), &'static str> {
        if self.lld() && !macho && self.shared() && self.pie() {
            Err("-shared and -pie may not be used together")
        } else {
            Ok(())
        }
    }

    pub fn resolve(self, macho: bool) -> Result<OutputKind, &'static str> {
        if let State::Gnu(gnu) = self.0 {
            return Ok(gnu.kind());
        }
        self.check_shared_pie(macho)?;
        let r = self.requests();
        OutputKind::resolve(r.shared, r.pie, r.relocatable).ok_or("-r cannot be combined with -shared or -pie")
    }
}
