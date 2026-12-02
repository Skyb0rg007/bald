//! Claim and compile once in the same process, retaining generated files until consumed.
use anyhow::{Context, Result, bail, ensure};
use bald_lto::{GeneratedInputs, InputFdPolicy, LtoPlugin};
use bald_lto_abi::PluginSym;
use bald_lto_session_wire::{
    bytes, count, number, read_bytes, read_number, read_string, read_strings, read_wide, ready, response, strings, wide,
};
use std::{
    ffi::c_int,
    fs::File,
    io::{BufRead, BufReader, BufWriter, Write},
    os::fd::AsFd,
    rc::Rc,
    sync::MutexGuard,
};

pub const WORKER: &str = "--bald-lto-session-worker";
const CLAIM: usize = 1;
const FINISH: usize = 2;
const CLOSE: usize = 3;
const SECTION_ROOTS: usize = 4;
struct Channel {
    input: BufReader<File>,
    output: BufWriter<File>,
}
pub struct Remote {
    child: bald_lto_process::Process,
    channel: Option<Channel>,
    pub symbols: Vec<Vec<PluginSym>>,
    pub keys: Vec<Vec<(usize, Vec<u8>)>>,
    pub preserve: bool,
    pub section_policy: bool,
    offers: usize,
    _session: Rc<MutexGuard<'static, ()>>,
}
impl Remote {
    pub fn load(
        path: &str,
        options: &[String],
        output: &str,
        kind: c_int,
        wrap: &[String],
        session: Rc<MutexGuard<'static, ()>>,
    ) -> Result<Self> {
        // A private socket on stdin leaves plugin stdout/stderr untouched.
        let (child, input) = bald_lto_process::spawn(WORKER)?;
        let writer = input.try_clone()?;
        let channel = Channel { input: BufReader::new(input), output: BufWriter::new(writer) };
        let mut remote = Self {
            child,
            channel: Some(channel),
            symbols: Vec::new(),
            keys: Vec::new(),
            preserve: false,
            section_policy: false,
            offers: 0,
            _session: session,
        };
        let io = remote.channel.as_mut().unwrap();
        let sent = (|| {
            bytes(&mut io.output, path.as_bytes())?;
            strings(&mut io.output, options)?;
            bytes(&mut io.output, output.as_bytes())?;
            number(&mut io.output, usize::try_from(kind)?)?;
            strings(&mut io.output, wrap)?;
            io.output.flush()?;
            response(&mut io.input)
        })();
        match sent {
            Ok(()) => Ok(remote),
            Err(error) => Err(remote.exited(error)),
        }
    }
    /// A host that exits mid-session, as after a plugin's fatal message, has
    /// printed why. Say that it exited, not only that its pipe closed.
    #[cold]
    fn exited(&mut self, error: anyhow::Error) -> anyhow::Error {
        let closed = error.chain().any(|cause| {
            cause.downcast_ref::<std::io::Error>().is_some_and(|io| io.kind() == std::io::ErrorKind::UnexpectedEof)
        });
        if !closed {
            return error;
        }
        self.channel = None;
        // A host that closed its end but is still running would never exit.
        let _ = self.child.kill();
        match self.child.wait() {
            Ok(status) => error.context(format!("the LTO plugin host exited ({status}) before answering")),
            Err(_) => error,
        }
    }
    pub fn claim(&mut self, name: &str, data: &[u8]) -> Result<Option<usize>> {
        Ok(self.claim_many(&[(name, data)])?[0])
    }
    pub fn claim_many(&mut self, inputs: &[(&str, &[u8])]) -> Result<Vec<Option<usize>>> {
        self.claim_many_inner(inputs).map_err(|error| self.exited(error))
    }
    fn claim_many_inner(&mut self, inputs: &[(&str, &[u8])]) -> Result<Vec<Option<usize>>> {
        let io = self.channel.as_mut().context("isolated LTO session is closed")?;
        number(&mut io.output, CLAIM)?;
        number(&mut io.output, inputs.len())?;
        for (name, data) in inputs {
            bytes(&mut io.output, name.as_bytes())?;
            bytes(&mut io.output, data)?;
        }
        io.output.flush()?;
        response(&mut io.input)?;
        (0..inputs.len()).map(|_| self.read_claim()).collect()
    }
    fn read_claim(&mut self) -> Result<Option<usize>> {
        let io = self.channel.as_mut().context("isolated LTO session is closed")?;
        self.offers += 1;
        let handle = read_number(&mut io.input)?;
        if handle == 0 {
            return Ok(None);
        }
        let handle = handle - 1;
        ensure!(handle < self.offers, "invalid isolated LTO handle");
        let syms = (0..count(&mut io.input)?)
            .map(|_| {
                Ok(PluginSym {
                    name: read_bytes(&mut io.input)?,
                    kind: u8::try_from(read_number(&mut io.input)?)?,
                    visibility: u8::try_from(read_number(&mut io.input)?)?,
                    size: read_wide(&mut io.input)?,
                    has_comdat: read_number(&mut io.input)? != 0,
                })
            })
            .collect::<Result<_>>()?;
        let keys = (0..count(&mut io.input)?)
            .map(|_| Ok((read_number(&mut io.input)?, read_bytes(&mut io.input)?)))
            .collect::<Result<_>>()?;
        self.symbols.resize_with(handle + 1, Vec::new);
        self.keys.resize_with(handle + 1, Vec::new);
        self.symbols[handle] = syms;
        self.keys[handle] = keys;
        self.section_policy |= read_number(&mut io.input)? != 0;
        Ok(Some(handle))
    }
    pub fn set_section_roots(&mut self, roots: &[String]) -> Result<()> {
        self.set_section_roots_inner(roots).map_err(|error| self.exited(error))
    }
    fn set_section_roots_inner(&mut self, roots: &[String]) -> Result<()> {
        let io = self.channel.as_mut().context("isolated LTO session is closed")?;
        number(&mut io.output, SECTION_ROOTS)?;
        strings(&mut io.output, roots)?;
        io.output.flush()?;
        response(&mut io.input)
    }
    pub fn finish(&mut self, resolutions: Vec<(usize, Vec<c_int>)>) -> Result<GeneratedInputs> {
        self.finish_inner(resolutions).map_err(|error| self.exited(error))
    }
    fn finish_inner(&mut self, resolutions: Vec<(usize, Vec<c_int>)>) -> Result<GeneratedInputs> {
        let io = self.channel.as_mut().context("isolated LTO session is closed")?;
        number(&mut io.output, FINISH)?;
        number(&mut io.output, resolutions.len())?;
        for (handle, values) in resolutions {
            number(&mut io.output, handle)?;
            number(&mut io.output, values.len())?;
            for value in values {
                number(&mut io.output, usize::try_from(value)?)?;
            }
        }
        io.output.flush()?;
        response(&mut io.input)?;
        Ok(GeneratedInputs {
            objects: read_strings(&mut io.input)?
                .into_iter()
                .map(|s| bald_input_file_name::path(&s).into_owned())
                .collect(),
            libraries: read_strings(&mut io.input)?,
            library_paths: read_strings(&mut io.input)?
                .into_iter()
                .map(|s| bald_input_file_name::path(&s).into_owned())
                .collect(),
        })
    }
    pub fn close(&mut self, cleanup: bool) -> Result<()> {
        let Some(mut io) = self.channel.take() else { return Ok(()) };
        let result = (|| {
            number(&mut io.output, CLOSE)?;
            number(&mut io.output, usize::from(cleanup))?;
            io.output.flush()?;
            response(&mut io.input)
        })();
        drop(io);
        if result.is_err() {
            let _ = self.child.kill();
        }
        let status = self.child.wait()?;
        result?;
        ensure!(status.success(), "isolated LTO session failed: {status}");
        Ok(())
    }
}
impl Drop for Remote {
    fn drop(&mut self) {
        let _ = self.close(!self.preserve);
    }
}

pub fn serve() -> Result<()> {
    serve_file(File::from(std::io::stdin().as_fd().try_clone_to_owned()?))
}

pub fn serve_file(channel: File) -> Result<()> {
    let mut input = BufReader::new(channel.try_clone()?);
    let mut output = BufWriter::new(channel);
    // A prestarted worker can be unused when another route finishes the link.
    if input.fill_buf()?.is_empty() {
        return Ok(());
    }
    let result = (|| {
        let path = read_string(&mut input)?;
        let options = read_strings(&mut input)?;
        let name = read_string(&mut input)?;
        let kind = c_int::try_from(read_number(&mut input)?)?;
        let wrap = read_strings(&mut input)?;
        let mut plugin =
            LtoPlugin::load(&path, &options, &name, kind, InputFdPolicy::RetainThroughFinish, &wrap, None)?;
        ready(&mut output)?;
        loop {
            match read_number(&mut input)? {
                CLAIM => {
                    // Drain requests before replying: a full response socket
                    // must never block the peer while it is still sending IR.
                    let mut replies = Vec::new();
                    for _ in 0..count(&mut input)? {
                        let name = read_string(&mut input)?;
                        // The dedicated worker owns one link. Retain all views until
                        // process exit because the plugin can reread them at codegen.
                        let data = Box::leak(read_bytes(&mut input)?.into_boxed_slice());
                        let handle = plugin.claim(&name, data)?;
                        number(&mut replies, handle.map_or(0, |h| h + 1))?;
                        if let Some(handle) = handle {
                            let symbols = plugin.take_symbols(handle);
                            number(&mut replies, symbols.len())?;
                            for symbol in symbols {
                                bytes(&mut replies, &symbol.name)?;
                                number(&mut replies, usize::from(symbol.kind))?;
                                number(&mut replies, usize::from(symbol.visibility))?;
                                wide(&mut replies, symbol.size)?;
                                number(&mut replies, usize::from(symbol.has_comdat))?;
                            }
                            let keys = plugin.comdat_keys(handle);
                            number(&mut replies, keys.len())?;
                            for (index, key) in keys {
                                number(&mut replies, *index)?;
                                bytes(&mut replies, key)?;
                            }
                            number(&mut replies, usize::from(plugin.needs_section_policy()))?;
                        }
                    }
                    number(&mut output, 0)?;
                    output.write_all(&replies)?;
                }
                SECTION_ROOTS => {
                    plugin.set_section_roots(&read_strings(&mut input)?);
                    number(&mut output, 0)?;
                }
                FINISH => {
                    let resolutions = (0..count(&mut input)?)
                        .map(|_| {
                            let handle = read_number(&mut input)?;
                            let values = (0..count(&mut input)?)
                                .map(|_| Ok(c_int::try_from(read_number(&mut input)?)?))
                                .collect::<Result<_>>()?;
                            Ok((handle, values))
                        })
                        .collect::<Result<_>>()?;
                    let generated = plugin.finish(resolutions)?;
                    number(&mut output, 0)?;
                    strings(
                        &mut output,
                        &generated
                            .objects
                            .iter()
                            .map(|p| bald_input_file_name::of_path(p).into_owned())
                            .collect::<Vec<_>>(),
                    )?;
                    strings(&mut output, &generated.libraries)?;
                    strings(
                        &mut output,
                        &generated
                            .library_paths
                            .iter()
                            .map(|p| bald_input_file_name::of_path(p).into_owned())
                            .collect::<Vec<_>>(),
                    )?;
                }
                CLOSE => {
                    if read_number(&mut input)? != 0 {
                        plugin.cleanup()?;
                    } else {
                        plugin.preserve_temporaries_on_drop();
                    }
                    ready(&mut output)?;
                    return Ok(());
                }
                opcode => bail!("invalid isolated LTO operation {opcode}"),
            }
            output.flush()?;
        }
    })();
    if let Err(error) = result {
        let reply = if let Some(error) = error.downcast_ref::<bald_lto_abi::OnloadFailed>() {
            number(&mut output, 2)
                .and_then(|()| bytes(&mut output, error.path.as_bytes()))
                .and_then(|()| wide(&mut output, error.status as u32 as u64))
        } else {
            number(&mut output, 1).and_then(|()| bytes(&mut output, error.to_string().as_bytes()))
        };
        // The parent reports an error delivered over the socket. Printing it
        // here too can interleave with the parent's structured diagnostic.
        if reply.is_err() || output.flush().is_err() {
            return Err(error);
        }
    }
    Ok(())
}
