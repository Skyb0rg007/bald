//! Original owned JSON encoding from 49aa39012; cache compatibility oracle.
use bald_macho_core::{OutSec, SegOut};
use bald_macho_layout::ImageLayout;
use serde::Serialize;
#[derive(Serialize)]
struct Section {
    segment: String,
    name: String,
    flags: u32,
    align: u32,
    size: u64,
    addr: u64,
    offset: u32,
    zerofill: bool,
    reserved1: u32,
    reserved2: u32,
}
impl Section {
    fn of(s: &OutSec) -> Self {
        Self {
            segment: s.segname.clone(),
            name: s.sectname.clone(),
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
#[derive(Serialize)]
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
}
#[derive(Serialize)]
struct Plan {
    sections: Vec<Section>,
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
impl Plan {
    fn of(plan: &ImageLayout, sections: &[OutSec]) -> Self {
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

pub(super) fn section(s: &OutSec) -> Vec<u8> {
    serde_json::to_vec(&Section::of(s)).unwrap()
}
pub(super) fn plan(p: &ImageLayout, sections: &[OutSec]) -> Vec<u8> {
    serde_json::to_vec(&Plan::of(p, sections)).unwrap()
}
