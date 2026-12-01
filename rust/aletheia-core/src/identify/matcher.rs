//! Prefix indexing and read-only verification of file-backed function bodies.

use super::catalog::{HEAD_BYTES, Relocation, Set, SetCollection, Signature, digest_key};
use crate::cancellation::{Cancellation, Cancelled};
use crate::pe::{self, PeInfo, metadata::Span};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[cfg(test)]
mod tests;

const MAX_SHORT_HEAD_MASKS: usize = 4096;
const MAX_VERIFY_PER_CANDIDATE: usize = 64;
const MAX_HASHED_BYTES: usize = 512 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    pub rva: u32,
    pub recorded_end: Option<u32>,
    pub next_range: u32,
    /// A separately verified target reference, required for short bodies.
    pub reference_confirmed: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Coverage {
    pub tested: usize,
    pub verifications: usize,
    pub hashed_bytes: usize,
    pub verify_budget_hits: usize,
    pub hash_budget_hits: usize,
}

#[derive(Debug)]
pub struct Budget {
    hash_limit: usize,
    verify_limit: usize,
    coverage: Coverage,
}

impl Default for Budget {
    fn default() -> Self {
        Self::new(MAX_HASHED_BYTES, MAX_VERIFY_PER_CANDIDATE)
    }
}

impl Budget {
    pub fn new(hashed_bytes: usize, verifications_per_candidate: usize) -> Self {
        Self {
            hash_limit: hashed_bytes.min(MAX_HASHED_BYTES),
            verify_limit: verifications_per_candidate.min(MAX_VERIFY_PER_CANDIDATE),
            coverage: Coverage::default(),
        }
    }

    pub fn coverage(&self) -> Coverage {
        self.coverage
    }

    fn charge(&mut self, bytes: usize) -> bool {
        if bytes > self.hash_limit - self.coverage.hashed_bytes {
            self.coverage.hash_budget_hits += 1;
            return false;
        }
        self.coverage.hashed_bytes += bytes;
        true
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncompleteReason {
    VerificationBudget,
    HashBudget,
    UnindexedSignatures,
}

#[derive(Debug)]
pub enum Match<'a> {
    Missing,
    Unique { hit: Hit<'a>, body_sha256: [u8; 32] },
    AliasSet(Vec<Hit<'a>>),
    ComponentAmbiguous,
    Incomplete(IncompleteReason),
}

#[derive(Debug, Clone, Copy)]
pub struct Hit<'a> {
    pub set: &'a Set,
    pub signature: &'a Signature,
    pub body: Span,
    digest: Option<[u8; 32]>,
}

impl<'a> Hit<'a> {
    pub fn names(&self) -> impl Iterator<Item = &'a str> + '_ {
        self.signature
            .names
            .iter()
            .filter_map(|&index| self.set.name(index))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Head {
    Plain(usize),
    Masked { length: usize, positions: u32 },
}

impl Head {
    fn for_signature(signature: &Signature) -> Self {
        if signature.prefix != 0 {
            return Self::Plain(signature.prefix);
        }
        let length = signature.length().min(HEAD_BYTES);
        let mut positions = 0;
        for &relocation in signature.relocations() {
            for index in relocation.bytes().take_while(|&index| index < length) {
                positions |= 1u32 << index;
            }
        }
        Self::Masked { length, positions }
    }

    fn length(self) -> usize {
        match self {
            Self::Plain(length) | Self::Masked { length, .. } => length,
        }
    }

    fn key(self, code: &[u8]) -> u64 {
        let head = &code[..self.length()];
        let Self::Masked { mut positions, .. } = self else {
            return digest_key(head);
        };
        let mut copy = [0; HEAD_BYTES];
        copy[..head.len()].copy_from_slice(head);
        while positions != 0 {
            copy[positions.trailing_zeros() as usize] = 0;
            positions &= positions - 1;
        }
        digest_key(&copy[..head.len()])
    }
}

#[derive(Clone, Copy)]
struct Entry<'a> {
    set: &'a Set,
    signature: &'a Signature,
}

type Bucket<'a> = BTreeMap<u64, Vec<Entry<'a>>>;

pub struct Matcher<'a> {
    machine: u16,
    heads: BTreeMap<Head, Bucket<'a>>,
    unindexed_signatures: usize,
}

impl<'a> Matcher<'a> {
    pub fn new(
        sets: &'a SetCollection,
        machine: u16,
        cancel: Cancellation<'_>,
    ) -> Result<Self, Cancelled> {
        cancel.check()?;
        let mut heads = BTreeMap::<Head, Bucket<'_>>::new();
        let mut short_heads = 0;
        let mut unindexed_signatures = 0;
        for set in sets.sets().iter().filter(|set| set.machine == machine) {
            for signature in set.signatures() {
                cancel.check()?;
                let head = Head::for_signature(signature);
                if matches!(head, Head::Masked { .. }) && !heads.contains_key(&head) {
                    if short_heads == MAX_SHORT_HEAD_MASKS {
                        unindexed_signatures += 1;
                        continue;
                    }
                    short_heads += 1;
                }
                heads
                    .entry(head)
                    .or_default()
                    .entry(signature.key)
                    .or_default()
                    .push(Entry { set, signature });
            }
        }
        Ok(Self {
            machine,
            heads,
            unindexed_signatures,
        })
    }

    pub fn unindexed_signatures(&self) -> usize {
        self.unindexed_signatures
    }

    pub fn check(
        &self,
        raw: &[u8],
        pe: &PeInfo,
        candidate: Candidate,
        budget: &mut Budget,
        cancel: Cancellation<'_>,
    ) -> Result<Match<'a>, Cancelled> {
        cancel.check()?;
        if self.machine != pe.machine {
            return Ok(Match::Missing);
        }
        let Some((file_offset, code)) = executable_bytes(raw, pe, candidate.rva) else {
            return Ok(Match::Missing);
        };
        if !self.heads.keys().any(|head| head.length() <= code.len()) {
            return Ok(Match::Missing);
        }
        budget.coverage.tested += 1;
        let mut found = Vec::new();
        let mut examined = 0;
        for (&head, keys) in &self.heads {
            cancel.check()?;
            if head.length() > code.len() {
                continue;
            }
            if !budget.charge(head.length()) {
                return Ok(Match::Incomplete(IncompleteReason::HashBudget));
            }
            let Some(entries) = keys.get(&head.key(code)) else {
                continue;
            };
            for entry in entries {
                cancel.check()?;
                if examined == budget.verify_limit {
                    budget.coverage.verify_budget_hits += 1;
                    return Ok(Match::Incomplete(IncompleteReason::VerificationBudget));
                }
                examined += 1;
                let length = entry.signature.length();
                let Some(end) = candidate.rva.checked_add(length as u32) else {
                    continue;
                };
                if end > candidate.next_range
                    || candidate.recorded_end.is_some_and(|bound| end != bound)
                    || length < HEAD_BYTES && !candidate.reference_confirmed
                {
                    continue;
                }
                let Some(body) = code.get(..length) else {
                    continue;
                };
                budget.coverage.verifications += 1;
                if !budget.charge(length) {
                    return Ok(Match::Incomplete(IncompleteReason::HashBudget));
                }
                let relocations = entry.signature.relocations();
                let digest = masked_digest(body, relocations);
                if digest[..16] == entry.signature.shape.digest
                    && (entry.set.schema == 1 || has_diverse_unmasked_bytes(body, relocations))
                {
                    found.push(Hit {
                        set: entry.set,
                        signature: entry.signature,
                        body: Span {
                            rva: Some(candidate.rva),
                            file_offset,
                            size: length,
                        },
                        digest: relocations.is_empty().then_some(digest),
                    });
                }
            }
        }
        if self.unindexed_signatures != 0 {
            return Ok(Match::Incomplete(IncompleteReason::UnindexedSignatures));
        }
        let Some(first) = found.first().copied() else {
            return Ok(Match::Missing);
        };
        if found
            .iter()
            .any(|hit| hit.set.component != first.set.component)
        {
            return Ok(Match::ComponentAmbiguous);
        }
        if found.len() != 1 || first.names().count() != 1 {
            return Ok(Match::AliasSet(found));
        }
        let body_sha256 = match first.digest {
            Some(digest) => digest,
            None if budget.charge(first.body.size) => {
                Sha256::digest(&code[..first.body.size]).into()
            }
            None => return Ok(Match::Incomplete(IncompleteReason::HashBudget)),
        };
        Ok(Match::Unique {
            hit: first,
            body_sha256,
        })
    }
}

fn executable_bytes<'a>(raw: &'a [u8], pe: &PeInfo, rva: u32) -> Option<(usize, &'a [u8])> {
    // Restrict verification to one consistently mapped file-backed section.
    let mut sections = pe
        .sections
        .iter()
        .filter(|section| section.contains_rva(rva));
    let section = sections.next()?;
    if sections.next().is_some()
        || !section.executable
        || section.raw_ptr == 0
        || rva < pe.size_of_headers
    {
        return None;
    }
    let delta = rva - section.vaddr;
    if delta >= section.raw_size {
        return None;
    }
    let file_offset = pe::codeview::mapped_offset(raw, pe, rva, 1)?;
    if file_offset != (section.raw_ptr as usize).checked_add(delta as usize)? {
        return None;
    }
    let mut available = (section.raw_size - delta) as usize;
    if let Some(other) = pe
        .sections
        .iter()
        .filter(|other| other.vaddr > rva && (other.vsize != 0 || other.raw_size != 0))
        .map(|other| (other.vaddr - rva) as usize)
        .min()
    {
        available = available.min(other);
    }
    let bytes = raw.get(file_offset..)?;
    Some((file_offset, &bytes[..available.min(bytes.len())]))
}

pub(crate) fn body_span(raw: &[u8], pe: &PeInfo, rva: u32, size: usize) -> Option<Span> {
    let (file_offset, bytes) = executable_bytes(raw, pe, rva)?;
    (size <= bytes.len()).then_some(Span {
        rva: Some(rva),
        file_offset,
        size,
    })
}

pub(crate) fn masked_digest(body: &[u8], relocations: &[Relocation]) -> [u8; 32] {
    let mut hash = Sha256::new();
    let mut read = 0;
    for &relocation in relocations {
        let range = relocation.bytes();
        hash.update(&body[read..range.start]);
        hash.update(&[0; 8][..range.len()]);
        read = range.end;
    }
    hash.update(&body[read..]);
    hash.finalize().into()
}

fn has_diverse_unmasked_bytes(body: &[u8], relocations: &[Relocation]) -> bool {
    let ranges = relocations
        .iter()
        .map(|relocation| relocation.bytes())
        .chain(std::iter::once(body.len()..body.len()));
    let mut seen = [false; 256];
    let mut distinct = 0;
    let mut read = 0;
    for range in ranges {
        for &byte in &body[read..range.start] {
            if !std::mem::replace(&mut seen[usize::from(byte)], true) {
                distinct += 1;
                if distinct >= 12 {
                    return true;
                }
            }
        }
        read = range.end;
    }
    false
}
