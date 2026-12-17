// Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
//! Parser for the `$Secure:$SDS` stream: every security descriptor on the volume.
//!
//! Each `$SDS` entry is a 20-byte header followed by a self-relative security
//! descriptor:
//!
//! | offset | size | field |
//! |---|---|---|
//! | 0x00 | 4 | hash of the descriptor |
//! | 0x04 | 4 | security id (referenced by `$STANDARD_INFORMATION` and USN records) |
//! | 0x08 | 8 | offset of this entry within the stream |
//! | 0x10 | 4 | length of the entry, header included |
//! | 0x14 | … | security descriptor |
//!
//! Entries are 16-byte aligned. The stream is split into 256 KiB blocks and, as
//! far as I know, each block is repeated 256 KiB later as a mirror, which is why
//! an entry's recorded offset can differ from its actual position by exactly one
//! block. The layout (especially the descriptor starting at 0x14 and the mirror
//! blocks) should be confirmed against a real `$SDS` before the output is relied on.
//!
//! The parser is bounds-checked everywhere and never panics on corrupt input.
//! It keeps facts only (SIDs, masks); it does not judge whether access is risky.

use std::collections::BTreeMap;

const SDS_BLOCK: u64 = 0x40000;
const ENTRY_HEADER: usize = 20;
const SD_HEADER: usize = 20;
const ALIGN: usize = 16;
const SE_DACL_PRESENT: u16 = 0x0004;
const ACE_ACCESS_ALLOWED: u8 = 0x00;
const ACE_ACCESS_DENIED: u8 = 0x01;
const ACE_ACCESS_ALLOWED_CALLBACK: u8 = 0x09;
const ACE_ACCESS_DENIED_CALLBACK: u8 = 0x0A;
/// `FILE_ALL_ACCESS`.
pub const MASK_FULL_CONTROL: u32 = 0x001F_01FF;

fn le_u16(d: &[u8], off: usize) -> Option<u16> {
    let b = d.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn le_u32(d: &[u8], off: usize) -> Option<u32> {
    let b = d.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn le_u64(d: &[u8], off: usize) -> Option<u64> {
    let b = d.get(off..off.checked_add(8)?)?;
    let mut raw = [0u8; 8];
    raw.copy_from_slice(b);
    Some(u64::from_le_bytes(raw))
}

/// Parse a binary SID at the start of `data`.
///
/// Returns the string form (`S-1-5-18`) and the number of bytes consumed.
#[must_use]
pub fn sid_to_string(data: &[u8]) -> Option<(String, usize)> {
    let revision = *data.first()?;
    let count = usize::from(*data.get(1)?);
    if revision != 1 || count > 15 {
        return None;
    }
    let len = 8 + 4 * count;
    let body = data.get(..len)?;
    let mut authority: u64 = 0;
    for &b in &body[2..8] {
        authority = (authority << 8) | u64::from(b);
    }
    let mut s = if authority < (1 << 32) {
        format!("S-1-{authority}")
    } else {
        format!("S-1-0x{authority:012x}")
    };
    for i in 0..count {
        let sub = le_u32(body, 8 + 4 * i)?;
        s.push('-');
        s.push_str(&sub.to_string());
    }
    Some((s, len))
}

/// Name of a few universally defined SIDs. `None` for anything else.
#[must_use]
pub fn well_known_name(sid: &str) -> Option<&'static str> {
    Some(match sid {
        "S-1-1-0" => "Everyone",
        "S-1-5-11" => "Authenticated Users",
        "S-1-5-18" => "SYSTEM",
        "S-1-5-19" => "LOCAL SERVICE",
        "S-1-5-20" => "NETWORK SERVICE",
        "S-1-5-32-544" => "Administrators",
        "S-1-5-32-545" => "Users",
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" => "TrustedInstaller",
        _ => return None,
    })
}

/// One access-control entry. `sid` and `mask` are `None` for ACE types this
/// parser does not decode (object ACEs and the like).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ace {
    pub ace_type: u8,
    pub flags: u8,
    pub mask: Option<u32>,
    pub sid: Option<String>,
}

/// State of the discretionary ACL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dacl {
    /// The descriptor has no DACL flag.
    Absent,
    /// A DACL is flagged present but is null (no restrictions).
    Null,
    /// A real ACL.
    Aces(Vec<Ace>),
}

/// A decoded security descriptor (owner, group and DACL; the SACL is ignored).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityDescriptor {
    pub control: u16,
    pub owner: Option<String>,
    pub group: Option<String>,
    pub dacl: Dacl,
}

impl SecurityDescriptor {
    /// Owner as `name (SID)` when the SID is well known, else the SID, else `-`.
    #[must_use]
    pub fn owner_label(&self) -> String {
        match &self.owner {
            Some(sid) => label_sid(sid),
            None => "-".to_string(),
        }
    }

    /// Facts-only DACL summary, e.g. `NULL`, `none` or `A:SYSTEM:0x1f01ff,D:Users:0x2`.
    #[must_use]
    pub fn dacl_summary(&self) -> String {
        match &self.dacl {
            Dacl::Absent => "none".to_string(),
            Dacl::Null => "NULL".to_string(),
            Dacl::Aces(aces) => {
                let parts: Vec<String> = aces
                    .iter()
                    .map(|a| {
                        let kind = match a.ace_type {
                            ACE_ACCESS_ALLOWED | ACE_ACCESS_ALLOWED_CALLBACK => "A".to_string(),
                            ACE_ACCESS_DENIED | ACE_ACCESS_DENIED_CALLBACK => "D".to_string(),
                            other => format!("T{other:02x}"),
                        };
                        let who = a.sid.as_deref().map_or_else(|| "?".to_string(), label_sid);
                        match a.mask {
                            Some(m) => format!("{kind}:{who}:{m:#x}"),
                            None => format!("{kind}:{who}"),
                        }
                    })
                    .collect();
                parts.join(",")
            }
        }
    }
}

fn label_sid(sid: &str) -> String {
    match well_known_name(sid) {
        Some(name) => format!("{name} ({sid})"),
        None => sid.to_string(),
    }
}

fn parse_acl(d: &[u8], off: usize) -> Option<Vec<Ace>> {
    let acl = d.get(off..)?;
    let acl_size = usize::from(le_u16(acl, 2)?);
    let count = usize::from(le_u16(acl, 4)?);
    let acl = acl.get(..acl_size.min(acl.len()))?;
    let mut pos = 8usize;
    let mut aces = Vec::new();
    for _ in 0..count {
        let ace_type = *acl.get(pos)?;
        let flags = *acl.get(pos + 1)?;
        let size = usize::from(le_u16(acl, pos + 2)?);
        if size < 4 {
            return None;
        }
        let body = acl.get(pos..pos.checked_add(size)?)?;
        let decoded = matches!(
            ace_type,
            ACE_ACCESS_ALLOWED
                | ACE_ACCESS_DENIED
                | ACE_ACCESS_ALLOWED_CALLBACK
                | ACE_ACCESS_DENIED_CALLBACK
        );
        let (mask, sid) = if decoded {
            (
                le_u32(body, 4),
                body.get(8..).and_then(sid_to_string).map(|(s, _)| s),
            )
        } else {
            (None, None)
        };
        aces.push(Ace {
            ace_type,
            flags,
            mask,
            sid,
        });
        pos += size;
    }
    Some(aces)
}

/// Decode a self-relative security descriptor.
#[must_use]
pub fn parse_descriptor(d: &[u8]) -> Option<SecurityDescriptor> {
    if d.len() < SD_HEADER || d[0] != 1 {
        return None;
    }
    let control = le_u16(d, 2)?;
    let owner_off = le_u32(d, 4)? as usize;
    let group_off = le_u32(d, 8)? as usize;
    let dacl_off = le_u32(d, 16)? as usize;
    let sid_at = |off: usize| {
        if off == 0 {
            None
        } else {
            d.get(off..).and_then(sid_to_string).map(|(s, _)| s)
        }
    };
    let dacl = if control & SE_DACL_PRESENT == 0 {
        Dacl::Absent
    } else if dacl_off == 0 {
        Dacl::Null
    } else {
        // An ACL that cannot be decoded is reported as an empty list, not as a
        // NULL DACL: "unreadable" must not look like "open to everyone".
        Dacl::Aces(parse_acl(d, dacl_off).unwrap_or_default())
    };
    Some(SecurityDescriptor {
        control,
        owner: sid_at(owner_off),
        group: sid_at(group_off),
        dacl,
    })
}

/// One entry of the `$SDS` stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdsEntry {
    pub id: u32,
    pub hash: u32,
    /// Offset recorded in the entry header.
    pub offset: u64,
    pub length: u32,
    /// True when only the mirror copy of this entry was readable.
    pub from_mirror: bool,
    /// `None` when the descriptor bytes could not be decoded.
    pub descriptor: Option<SecurityDescriptor>,
}

/// All entries of a `$SDS` stream, keyed by security id.
#[derive(Debug, Clone, Default)]
pub struct SecurityIndex {
    entries: BTreeMap<u32, SdsEntry>,
    /// Ids that appeared in two different primary entries (first one kept).
    pub duplicate_ids: usize,
    /// Non-empty headers that did not describe a valid entry.
    pub malformed: usize,
}

impl SecurityIndex {
    /// Parse a whole `$SDS` stream.
    #[must_use]
    pub fn parse(sds: &[u8]) -> Self {
        let mut index = Self::default();
        let mut pos = 0usize;
        while pos + ENTRY_HEADER <= sds.len() {
            let hash = le_u32(sds, pos).unwrap_or(0);
            let id = le_u32(sds, pos + 4).unwrap_or(0);
            let offset = le_u64(sds, pos + 8).unwrap_or(0);
            let length = le_u32(sds, pos + 16).unwrap_or(0);
            let len = length as usize;
            let here = pos as u64;
            let fits = len >= ENTRY_HEADER + SD_HEADER && len <= sds.len() - pos;
            let is_primary = offset == here;
            let is_mirror = offset.checked_add(SDS_BLOCK) == Some(here);
            if id != 0 && fits && (is_primary || is_mirror) {
                let descriptor = parse_descriptor(&sds[pos + ENTRY_HEADER..pos + len]);
                match index.entries.get(&id) {
                    None => {
                        index.entries.insert(
                            id,
                            SdsEntry {
                                id,
                                hash,
                                offset,
                                length,
                                from_mirror: is_mirror,
                                descriptor,
                            },
                        );
                    }
                    Some(existing) => {
                        if existing.from_mirror && is_primary {
                            index.entries.insert(
                                id,
                                SdsEntry {
                                    id,
                                    hash,
                                    offset,
                                    length,
                                    from_mirror: false,
                                    descriptor,
                                },
                            );
                        } else if is_primary && !existing.from_mirror && existing.offset != offset {
                            index.duplicate_ids += 1;
                        }
                    }
                }
                pos += len.div_ceil(ALIGN) * ALIGN;
            } else {
                if hash != 0 || id != 0 || offset != 0 || length != 0 {
                    index.malformed += 1;
                }
                pos += ALIGN;
            }
        }
        index
    }

    /// Entry for a security id.
    #[must_use]
    pub fn get(&self, id: u32) -> Option<&SdsEntry> {
        self.entries.get(&id)
    }

    /// Number of distinct security ids found.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when no entry was found.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Entries in ascending id order.
    pub fn iter(&self) -> impl Iterator<Item = &SdsEntry> {
        self.entries.values()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sid_bytes(authority: u64, subs: &[u32]) -> Vec<u8> {
        let mut v = vec![1u8, subs.len() as u8];
        v.extend_from_slice(&authority.to_be_bytes()[2..8]);
        for s in subs {
            v.extend_from_slice(&s.to_le_bytes());
        }
        v
    }

    fn ace(ace_type: u8, mask: u32, sid: &[u8]) -> Vec<u8> {
        let size = 8 + sid.len();
        let mut v = vec![ace_type, 0];
        v.extend_from_slice(&(size as u16).to_le_bytes());
        v.extend_from_slice(&mask.to_le_bytes());
        v.extend_from_slice(sid);
        v
    }

    fn acl(aces: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = aces.concat();
        let mut v = vec![2u8, 0];
        v.extend_from_slice(&((8 + body.len()) as u16).to_le_bytes());
        v.extend_from_slice(&(aces.len() as u16).to_le_bytes());
        v.extend_from_slice(&[0, 0]);
        v.extend_from_slice(&body);
        v
    }

    /// Self-relative descriptor: header, owner, group, DACL.
    fn descriptor(owner: &[u8], group: &[u8], dacl: Option<&[u8]>, dacl_flagged: bool) -> Vec<u8> {
        let mut body = Vec::new();
        let owner_off = SD_HEADER;
        body.extend_from_slice(owner);
        let group_off = owner_off + body.len();
        body.extend_from_slice(group);
        let dacl_off = if let Some(d) = dacl {
            let off = SD_HEADER + body.len();
            body.extend_from_slice(d);
            off
        } else {
            0
        };
        let control: u16 = 0x8000 | if dacl_flagged { SE_DACL_PRESENT } else { 0 };
        let mut v = vec![1u8, 0];
        v.extend_from_slice(&control.to_le_bytes());
        v.extend_from_slice(&(owner_off as u32).to_le_bytes());
        v.extend_from_slice(&(group_off as u32).to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&(dacl_off as u32).to_le_bytes());
        v.extend_from_slice(&body);
        v
    }

    fn entry(id: u32, offset: u64, sd: &[u8]) -> Vec<u8> {
        let length = (ENTRY_HEADER + sd.len()) as u32;
        let mut v = Vec::new();
        v.extend_from_slice(&0xABCD_0000u32.wrapping_add(id).to_le_bytes());
        v.extend_from_slice(&id.to_le_bytes());
        v.extend_from_slice(&offset.to_le_bytes());
        v.extend_from_slice(&length.to_le_bytes());
        v.extend_from_slice(sd);
        v.resize(v.len().next_multiple_of(ALIGN), 0);
        v
    }

    fn system_sid() -> Vec<u8> {
        sid_bytes(5, &[18])
    }
    fn everyone_sid() -> Vec<u8> {
        sid_bytes(1, &[0])
    }
    fn user_sid() -> Vec<u8> {
        sid_bytes(5, &[21, 111, 222, 333, 1001])
    }

    #[test]
    fn sid_strings() {
        assert_eq!(sid_to_string(&system_sid()).unwrap().0, "S-1-5-18");
        assert_eq!(sid_to_string(&everyone_sid()).unwrap().0, "S-1-1-0");
        let (s, used) = sid_to_string(&user_sid()).unwrap();
        assert_eq!(s, "S-1-5-21-111-222-333-1001");
        assert_eq!(used, 8 + 5 * 4);
    }

    #[test]
    fn sid_with_large_authority_is_hex() {
        let s = sid_bytes(0x0001_0000_0000, &[7]);
        assert_eq!(sid_to_string(&s).unwrap().0, "S-1-0x000100000000-7");
    }

    #[test]
    fn sid_rejects_bad_revision_count_and_truncation() {
        let mut bad = system_sid();
        bad[0] = 2;
        assert!(sid_to_string(&bad).is_none());
        let mut many = system_sid();
        many[1] = 16;
        assert!(sid_to_string(&many).is_none());
        assert!(sid_to_string(&system_sid()[..9]).is_none());
        assert!(sid_to_string(&[]).is_none());
    }

    #[test]
    fn well_known_names() {
        assert_eq!(well_known_name("S-1-5-18"), Some("SYSTEM"));
        assert_eq!(well_known_name("S-1-1-0"), Some("Everyone"));
        assert_eq!(well_known_name("S-1-5-32-544"), Some("Administrators"));
        assert_eq!(well_known_name("S-1-5-21-1-2-3-1001"), None);
    }

    #[test]
    fn descriptor_with_dacl() {
        let dacl = acl(&[
            ace(ACE_ACCESS_ALLOWED, MASK_FULL_CONTROL, &system_sid()),
            ace(ACE_ACCESS_DENIED, 0x2, &everyone_sid()),
        ]);
        let sd = descriptor(&system_sid(), &system_sid(), Some(&dacl), true);
        let d = parse_descriptor(&sd).unwrap();
        assert_eq!(d.owner.as_deref(), Some("S-1-5-18"));
        assert_eq!(d.group.as_deref(), Some("S-1-5-18"));
        assert_eq!(d.owner_label(), "SYSTEM (S-1-5-18)");
        assert_eq!(
            d.dacl_summary(),
            "A:SYSTEM (S-1-5-18):0x1f01ff,D:Everyone (S-1-1-0):0x2"
        );
    }

    #[test]
    fn null_dacl_is_distinct_from_no_dacl_and_from_unreadable() {
        let null = descriptor(&system_sid(), &system_sid(), None, true);
        assert_eq!(parse_descriptor(&null).unwrap().dacl, Dacl::Null);
        assert_eq!(parse_descriptor(&null).unwrap().dacl_summary(), "NULL");

        let absent = descriptor(&system_sid(), &system_sid(), None, false);
        assert_eq!(parse_descriptor(&absent).unwrap().dacl, Dacl::Absent);

        // DACL offset points at garbage: must read as an empty list, never as NULL.
        let mut broken = descriptor(&system_sid(), &system_sid(), Some(&[0xFF; 3]), true);
        let n = broken.len();
        broken.truncate(n);
        assert_eq!(parse_descriptor(&broken).unwrap().dacl, Dacl::Aces(vec![]));
    }

    #[test]
    fn unknown_ace_types_are_kept_without_sid_or_mask() {
        let mut odd = ace(0x05, 0, &system_sid());
        odd[0] = 0x05;
        let dacl = acl(&[odd]);
        let sd = descriptor(&system_sid(), &system_sid(), Some(&dacl), true);
        let d = parse_descriptor(&sd).unwrap();
        match d.dacl {
            Dacl::Aces(a) => {
                assert_eq!(a.len(), 1);
                assert_eq!(a[0].ace_type, 0x05);
                assert!(a[0].sid.is_none() && a[0].mask.is_none());
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn acl_with_lying_counts_does_not_panic() {
        let mut dacl = acl(&[ace(ACE_ACCESS_ALLOWED, 1, &system_sid())]);
        dacl[4..6].copy_from_slice(&5000u16.to_le_bytes()); // claims 5000 ACEs
        let sd = descriptor(&system_sid(), &system_sid(), Some(&dacl), true);
        assert_eq!(parse_descriptor(&sd).unwrap().dacl, Dacl::Aces(vec![]));
    }

    #[test]
    fn descriptor_rejects_short_or_wrong_revision() {
        assert!(parse_descriptor(&[1, 0, 0]).is_none());
        let mut sd = descriptor(&system_sid(), &system_sid(), None, false);
        sd[0] = 9;
        assert!(parse_descriptor(&sd).is_none());
    }

    fn two_entry_stream() -> Vec<u8> {
        let sd1 = descriptor(
            &system_sid(),
            &system_sid(),
            Some(&acl(&[ace(
                ACE_ACCESS_ALLOWED,
                MASK_FULL_CONTROL,
                &system_sid(),
            )])),
            true,
        );
        let sd2 = descriptor(&user_sid(), &user_sid(), None, true);
        let e1 = entry(0x100, 0, &sd1);
        let e2 = entry(0x101, e1.len() as u64, &sd2);
        let mut s = e1;
        s.extend(e2);
        s
    }

    #[test]
    fn parses_entries_by_id() {
        let idx = SecurityIndex::parse(&two_entry_stream());
        assert_eq!(idx.len(), 2);
        assert!(!idx.is_empty());
        let a = idx.get(0x100).unwrap();
        assert!(!a.from_mirror);
        assert_eq!(
            a.descriptor.as_ref().unwrap().owner_label(),
            "SYSTEM (S-1-5-18)"
        );
        let b = idx.get(0x101).unwrap();
        assert_eq!(
            b.descriptor.as_ref().unwrap().owner.as_deref(),
            Some("S-1-5-21-111-222-333-1001")
        );
        assert_eq!(b.descriptor.as_ref().unwrap().dacl, Dacl::Null);
        assert!(idx.get(0x999).is_none());
        assert_eq!(idx.iter().map(|e| e.id).collect::<Vec<_>>(), [0x100, 0x101]);
        assert_eq!((idx.duplicate_ids, idx.malformed), (0, 0));
    }

    #[test]
    fn mirror_block_adds_no_duplicates() {
        let primary = two_entry_stream();
        let mut stream = vec![0u8; 2 * SDS_BLOCK as usize];
        stream[..primary.len()].copy_from_slice(&primary);
        let m = SDS_BLOCK as usize;
        stream[m..m + primary.len()].copy_from_slice(&primary);
        let idx = SecurityIndex::parse(&stream);
        assert_eq!(idx.len(), 2);
        assert_eq!(idx.duplicate_ids, 0);
        assert!(!idx.get(0x100).unwrap().from_mirror);
    }

    #[test]
    fn mirror_is_used_when_primary_is_unreadable() {
        let primary = two_entry_stream();
        let mut stream = vec![0u8; 2 * SDS_BLOCK as usize];
        let m = SDS_BLOCK as usize;
        stream[m..m + primary.len()].copy_from_slice(&primary);
        let idx = SecurityIndex::parse(&stream);
        assert_eq!(idx.len(), 2);
        assert!(idx.get(0x100).unwrap().from_mirror);
    }

    #[test]
    fn two_primary_entries_with_one_id_are_counted_and_first_wins() {
        let sd = descriptor(&system_sid(), &system_sid(), None, false);
        let e1 = entry(0x100, 0, &sd);
        let e2 = entry(0x100, e1.len() as u64, &sd);
        let mut s = e1;
        s.extend(e2);
        let idx = SecurityIndex::parse(&s);
        assert_eq!(idx.len(), 1);
        assert_eq!(idx.duplicate_ids, 1);
        assert_eq!(idx.get(0x100).unwrap().offset, 0);
    }

    #[test]
    fn garbage_and_padding_are_skipped_and_counted() {
        let mut s = vec![0u8; 64]; // zero padding: not counted
        s.extend_from_slice(&[0xAA; 16]); // junk header: counted
        let sd = descriptor(&system_sid(), &system_sid(), None, false);
        let e = entry(0x100, s.len() as u64, &sd);
        s.extend(e);
        let idx = SecurityIndex::parse(&s);
        assert_eq!(idx.len(), 1);
        assert!(idx.malformed >= 1);
    }

    #[test]
    fn hostile_input_never_panics() {
        let mut s = two_entry_stream();
        s[16..20].copy_from_slice(&u32::MAX.to_le_bytes()); // absurd length
        let _ = SecurityIndex::parse(&s);
        let _ = SecurityIndex::parse(&[0xFF; 1000]);
        let _ = SecurityIndex::parse(&[]);
        let mut e = two_entry_stream();
        e[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
        let _ = SecurityIndex::parse(&e);
    }

    #[test]
    fn entry_with_undecodable_descriptor_is_kept_with_none() {
        let junk = vec![0x77u8; 40];
        let e = entry(0x105, 0, &junk);
        let idx = SecurityIndex::parse(&e);
        assert_eq!(idx.len(), 1);
        assert!(idx.get(0x105).unwrap().descriptor.is_none());
    }
}
