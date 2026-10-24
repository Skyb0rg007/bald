//! The address plan depends on geometry, options and load-command names, not
//! instruction bytes. Reuse leaves the current input-to-output parts intact.
use super::{ImageLayout, LayoutRequest};
use bald_macho_core::{Arch, OutSec, SegOut};
use bald_macho_ids::OutputSectionId;
use bald_macho_types::CPU_SUBTYPE_ARM64E;
use bald_relink_reuse::{Key, Session};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
struct Section<S = String> {
    segment: S,
    name: S,
    flags: u32,
    align: u32,
    size: u64,
    addr: u64,
    offset: u32,
    zerofill: bool,
    reserved1: u32,
    reserved2: u32,
}
impl<'a> Section<&'a str> {
    fn of(s: &'a OutSec) -> Self {
        Self {
            segment: &s.segname,
            name: &s.sectname,
            flags: s.flags,
            align: s.align_pow2,
            size: s.size,
            addr: s.addr,
            offset: s.offset,
            zerofill: s.zerofill,
            reserved1: s.reserved1,
            reserved2: s.reserved2,
        }
    }
}
impl Section {
    fn apply(self, s: &mut OutSec) {
        s.segname = self.segment;
        s.sectname = self.name;
        s.flags = self.flags;
        s.align_pow2 = self.align;
        s.size = self.size;
        s.addr = self.addr;
        s.offset = self.offset;
        s.zerofill = self.zerofill;
        s.reserved1 = self.reserved1;
        s.reserved2 = self.reserved2;
    }
}
#[derive(Serialize, Deserialize)]
struct Segment {
    name: String,
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
    maxprot: i32,
    initprot: i32,
    flags: u32,
    members: Vec<usize>,
}
impl Segment {
    fn of(s: &SegOut) -> Self {
        Self {
            name: s.name.clone(),
            vmaddr: s.vmaddr,
            vmsize: s.vmsize,
            fileoff: s.fileoff,
            filesize: s.filesize,
            maxprot: s.maxprot,
            initprot: s.initprot,
            flags: s.flags,
            members: s.members.iter().map(|id| id.index()).collect(),
        }
    }
    fn into_segment(self) -> SegOut {
        SegOut {
            name: self.name,
            vmaddr: self.vmaddr,
            vmsize: self.vmsize,
            fileoff: self.fileoff,
            filesize: self.filesize,
            maxprot: self.maxprot,
            initprot: self.initprot,
            flags: self.flags,
            members: self
                .members
                .into_iter()
                .map(OutputSectionId::from_usize_unchecked)
                .collect(),
        }
    }
}
#[derive(Serialize, Deserialize)]
struct Plan<S = String> {
    sections: Vec<Section<S>>,
    text: Vec<usize>,
    data: Vec<usize>,
    install: String,
    commands: u32,
    arm64e: bool,
    chained: bool,
    text_vm: u64,
    text_file: u64,
    data_vm: u64,
    data_size: u64,
    data_file: u64,
    segments: Vec<Segment>,
    linkedit: u64,
}
fn proof(r: &LayoutRequest<'_>) -> Option<[u8; 16]> {
    let mut k = Key::default();
    k.bytes(b"macho-layout-v2");
    k.bytes(format!("{:?}", r.options).as_bytes());
    k.bytes(r.output.to_str()?.as_bytes());
    k.word(r.arch.cputype() as u64);
    k.word(r.page);
    k.word(r.mode as u64);
    k.word(u64::from(
        r.arch == Arch::Arm64
            && r.objects
                .iter()
                .any(|object| object.cpusubtype & 0x00ff_ffff == CPU_SUBTYPE_ARM64E),
    ));
    k.word(r.dylibs.len() as u64);
    for d in r.dylibs {
        k.bytes(d.install_name.as_bytes());
    }
    k.word(r.out_secs.len() as u64);
    for s in r.out_secs.iter() {
        k.bytes(&serde_json::to_vec(&Section::of(s)).ok()?);
        // Current part associations remain in the request and are never
        // restored from this plan. Only output section geometry is consumed.
    }
    Some(k.finish())
}
impl<'a> Plan<&'a str> {
    fn of(plan: &ImageLayout, sections: &'a [OutSec]) -> Self {
        Self {
            sections: sections.iter().map(Section::of).collect(),
            text: plan.text_out.iter().map(|id| id.index()).collect(),
            data: plan.data_out.iter().map(|id| id.index()).collect(),
            install: plan.install_name.clone(),
            commands: plan.sizeofcmds,
            arm64e: plan.arm64e,
            chained: plan.chained,
            text_vm: plan.text_vmsize,
            text_file: plan.text_filesize,
            data_vm: plan.data_vmaddr,
            data_size: plan.data_vmsize,
            data_file: plan.data_fileoff,
            segments: plan.data_segs.iter().map(Segment::of).collect(),
            linkedit: plan.linkedit_fileoff,
        }
    }
}
impl Plan {
    fn apply(self, sections: &mut [OutSec]) -> Option<ImageLayout> {
        let count = sections.len();
        if self.sections.len() != count
            || self
                .text
                .iter()
                .chain(&self.data)
                .chain(self.segments.iter().flat_map(|s| &s.members))
                .any(|&id| id >= count)
        {
            return None;
        }
        for (saved, current) in self.sections.into_iter().zip(sections) {
            saved.apply(current);
        }
        Some(ImageLayout {
            text_out: self
                .text
                .into_iter()
                .map(OutputSectionId::from_usize_unchecked)
                .collect(),
            data_out: self
                .data
                .into_iter()
                .map(OutputSectionId::from_usize_unchecked)
                .collect(),
            install_name: self.install,
            sizeofcmds: self.commands,
            arm64e: self.arm64e,
            chained: self.chained,
            text_vmsize: self.text_vm,
            text_filesize: self.text_file,
            data_vmaddr: self.data_vm,
            data_vmsize: self.data_size,
            data_fileoff: self.data_file,
            data_segs: self
                .segments
                .into_iter()
                .map(Segment::into_segment)
                .collect(),
            linkedit_fileoff: self.linkedit,
        })
    }
}
pub fn layout(r: LayoutRequest<'_>, session: Option<&Session>) -> anyhow::Result<ImageLayout> {
    let key = session.and_then(|_| proof(&r));
    if let Some((session, key)) = session.zip(key)
        && let Some(bytes) = session.probe_plan("layout", key)
        && let Ok(plan) = serde_json::from_slice::<Plan>(&bytes)
        && let Some(result) = plan.apply(r.out_secs)
    {
        session.accept_plan("layout", key, bytes);
        return Ok(result);
    }
    // Keep the borrowed geometry available after layout mutates it.
    let LayoutRequest {
        output,
        options,
        objects,
        dylibs,
        out_secs,
        arch,
        page,
        mode,
    } = r;
    let result = super::layout_regions(
        LayoutRequest {
            output,
            options,
            objects,
            dylibs,
            out_secs,
            arch,
            page,
            mode,
        },
        session,
    )?;
    if let Some((session, key)) = session.zip(key)
        && let Ok(bytes) = serde_json::to_vec(&Plan::of(&result, out_secs))
    {
        session.record(key, &bytes);
    }
    Ok(result)
}
