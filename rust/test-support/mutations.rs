/// A fixed-size mutation pass over a nonempty seed. Each case starts from the
/// original bytes, so the case index and generator state reproduce any failure.
pub fn byte_mutations(
    seed: &[u8],
    count: usize,
    mut state: u64,
) -> impl Iterator<Item = Vec<u8>> + '_ {
    assert!(!seed.is_empty() && state != 0);
    (0..count).map(move |case| {
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut bytes = seed.to_vec();
        let at = next() as usize % bytes.len();
        match case % 5 {
            0 => bytes[at] ^= 1 << (next() % 8),
            1 => {
                let end = (at + 1 + next() as usize % 8).min(bytes.len());
                bytes[at..end].copy_from_slice(&next().to_le_bytes()[..end - at]);
            }
            2 => bytes.truncate(at),
            3 => {
                bytes.remove(at);
            }
            _ => bytes.insert(at, next() as u8),
        }
        bytes
    })
}
