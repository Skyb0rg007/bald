//! What a Mach-O patch proof changes of a snapshot's records, saved so
//! that a refused proof can hand the general placer the snapshot as it was
//! decoded instead of its decoding it again.
use bald_macho_patch_snapshot::{FileRecord, MemberKind, MemberRecord, Snapshot};

type SavedMember = (String, u64, Vec<(u64, u64)>);

/// What the proof changes of the changed files' records: each file's index,
/// and its members' names and contents and sections' contents and windows
/// before; and whether the proof went on to change more.
#[derive(Default)]
pub struct Saved {
    files: Vec<(usize, Vec<SavedMember>)>,
    past: bool,
}

impl Saved {
    /// Mark the proof past the changed files: what it changes from here on
    /// is not saved.
    pub fn pass(&mut self) {
        self.past = true;
    }

    pub fn save(&mut self, index: usize, file: &FileRecord) {
        let sections = |member: &MemberRecord| match &member.kind {
            MemberKind::Linked(object) => {
                object.sections.iter().map(|section| (section.content, section.windows)).collect()
            }
            MemberKind::Unlinked { .. } => Vec::new(),
        };
        let members =
            file.members.iter().map(|member| (member.name.clone(), member.content, sections(member))).collect();
        self.files.push((index, members));
    }

    /// Put the saved fields back, latest first: whether the snapshot is
    /// now as decoded.
    pub fn restore(self, snapshot: &mut Snapshot) -> bool {
        for (index, members) in self.files.into_iter().rev() {
            for (member, (name, content, sections)) in snapshot.files[index].members.iter_mut().zip(members) {
                (member.name, member.content) = (name, content);
                if let MemberKind::Linked(object) = &mut member.kind {
                    for (section, (content, windows)) in object.sections.iter_mut().zip(sections) {
                        (section.content, section.windows) = (content, windows);
                    }
                }
            }
        }
        !self.past
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_refused_proof_restores_the_records_it_changed() {
        use super::Saved;
        use bald_macho_patch_snapshot::loading::Loading;
        use bald_macho_patch_snapshot::{FileRecord, MemberKind, MemberRecord, ObjectRecord, SectionRecord, Snapshot};
        let member = |name: &str, content| MemberRecord {
            name: name.into(),
            content,
            loading: Loading::UNKNOWN,
            providers: Default::default(),
            kind: MemberKind::Linked(ObjectRecord {
                structure: std::num::NonZeroU64::new(7),
                sections: vec![SectionRecord { content: 3, windows: 4, patchable: true, atoms: Vec::new() }],
            }),
        };
        let file = |path: &str| FileRecord {
            path: path.into(),
            archive: true,
            members: vec![
                member("a.o", 1),
                MemberRecord { kind: MemberKind::Unlinked { symbols: 9 }, ..member("b.o", 2) },
            ],
        };
        let mut snapshot = Snapshot { files: vec![file("x.a"), file("y.a")], ..Default::default() };
        let before = snapshot.encode();
        let change = |snapshot: &mut Snapshot, index: usize| {
            let member = &mut snapshot.files[index].members[0];
            (member.name, member.content) = ("c.o".into(), 5);
            if let MemberKind::Linked(object) = &mut member.kind {
                (object.sections[0].content, object.sections[0].windows) = (6, 8);
            }
        };
        // The same file twice, as a refusal on its second change leaves it.
        let mut saved = Saved::default();
        for index in [1, 0, 1] {
            saved.save(index, &snapshot.files[index]);
            change(&mut snapshot, index);
        }
        assert!(saved.restore(&mut snapshot));
        assert_eq!(snapshot.encode(), before);
        let mut saved = Saved::default();
        saved.save(0, &snapshot.files[0]);
        saved.pass();
        assert!(!saved.restore(&mut snapshot), "a proof past the changed files cannot be undone");
    }
}
