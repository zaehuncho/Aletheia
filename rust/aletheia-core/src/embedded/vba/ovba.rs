//! MS-OVBA compressed-container decoding.

use crate::cancellation::Cancellation;

const CHUNK_BYTES: usize = 4096;
const MAX_OUTPUT_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub output_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            output_bytes: MAX_OUTPUT_BYTES,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Signature,
    Truncated { at: usize },
    ChunkSignature { at: usize },
    RawChunkSize { at: usize },
    EmptyTokenGroup { at: usize },
    CopyBeforeChunk { at: usize },
    ChunkOutputLimit { at: usize },
    ShortInteriorChunk { at: usize },
    OutputLimit { at: usize },
    Cancelled,
}

pub fn decompress(container: &[u8], limits: &Limits) -> Result<Vec<u8>, Error> {
    decompress_with_cancel(container, limits, Cancellation::NEVER)
}

pub fn decompress_with_cancel(
    container: &[u8],
    limits: &Limits,
    cancel: Cancellation<'_>,
) -> Result<Vec<u8>, Error> {
    cancel.check().map_err(|_| Error::Cancelled)?;
    if container.first() != Some(&1) {
        return Err(Error::Signature);
    }
    let limit = limits.output_bytes.min(MAX_OUTPUT_BYTES);
    let mut cursor = 1;
    let mut output = Vec::new();
    while cursor < container.len() {
        cancel.check().map_err(|_| Error::Cancelled)?;
        let header = word(container, cursor).ok_or(Error::Truncated { at: cursor })?;
        if header & 0x7000 != 0x3000 {
            return Err(Error::ChunkSignature { at: cursor });
        }
        let size = usize::from(header & 0x0fff) + 3;
        let end = cursor
            .checked_add(size)
            .ok_or(Error::Truncated { at: cursor })?;
        let payload_start = cursor + 2;
        let payload = container
            .get(payload_start..end)
            .ok_or(Error::Truncated { at: cursor })?;
        if header & 0x8000 == 0 {
            if payload.len() != CHUNK_BYTES {
                return Err(Error::RawChunkSize { at: cursor });
            }
            check_room(output.len(), payload.len(), limit, cursor)?;
            output.extend_from_slice(payload);
        } else {
            let before = output.len();
            decompress_chunk(payload, payload_start, &mut output, limit, cancel)?;
            if end != container.len() && output.len() - before != CHUNK_BYTES {
                return Err(Error::ShortInteriorChunk { at: cursor });
            }
        }
        cursor = end;
    }
    Ok(output)
}

fn decompress_chunk(
    payload: &[u8],
    offset: usize,
    output: &mut Vec<u8>,
    limit: usize,
    cancel: Cancellation<'_>,
) -> Result<(), Error> {
    let start = output.len();
    let mut cursor = 0;
    let mut groups = 0usize;
    while cursor < payload.len() {
        if groups.is_multiple_of(32) {
            cancel.check().map_err(|_| Error::Cancelled)?;
        }
        groups += 1;
        let flags = payload[cursor];
        cursor += 1;
        if cursor == payload.len() {
            return Err(Error::EmptyTokenGroup {
                at: offset + cursor - 1,
            });
        }
        for bit in 0..8 {
            if cursor == payload.len() {
                break;
            }
            let at = offset + cursor;
            let produced = output.len() - start;
            if flags & (1 << bit) == 0 {
                check_chunk_room(produced, 1, output.len(), limit, at)?;
                output.push(payload[cursor]);
                cursor += 1;
            } else {
                let token = word(payload, cursor).ok_or(Error::Truncated { at })?;
                let offset_bits = (usize::BITS - produced.saturating_sub(1).leading_zeros()).max(4);
                let length_bits = 16 - offset_bits;
                let distance = usize::from(token >> length_bits) + 1;
                let length = usize::from(token & ((1u16 << length_bits) - 1)) + 3;
                if distance > produced {
                    return Err(Error::CopyBeforeChunk { at });
                }
                check_chunk_room(produced, length, output.len(), limit, at)?;
                for _ in 0..length {
                    output.push(output[output.len() - distance]);
                }
                cursor += 2;
            }
        }
    }
    Ok(())
}

fn check_chunk_room(
    produced: usize,
    additional: usize,
    total: usize,
    limit: usize,
    at: usize,
) -> Result<(), Error> {
    if additional > CHUNK_BYTES - produced {
        return Err(Error::ChunkOutputLimit { at });
    }
    check_room(total, additional, limit, at)
}

fn check_room(produced: usize, additional: usize, limit: usize, at: usize) -> Result<(), Error> {
    if additional > limit - produced {
        return Err(Error::OutputLimit { at });
    }
    Ok(())
}

fn word(bytes: &[u8], at: usize) -> Option<u16> {
    let bytes = bytes.get(at..at.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn container(chunks: &[(bool, &[u8])]) -> Vec<u8> {
        let mut output = vec![1];
        for &(compressed, payload) in chunks {
            assert!((1..=CHUNK_BYTES).contains(&payload.len()));
            let mut header = 0x3000 | (payload.len() as u16 - 1);
            if compressed {
                header |= 0x8000;
            }
            output.extend(header.to_le_bytes());
            output.extend_from_slice(payload);
        }
        output
    }

    // A small test encoder. Repeated bytes get distance-one copy tokens;
    // high-entropy full chunks use the raw representation.
    fn compress(input: &[u8]) -> Vec<u8> {
        let mut output = vec![1];
        for chunk in input.chunks(CHUNK_BYTES) {
            let mut tokens = Vec::new();
            let mut position = 0;
            while position < chunk.len() {
                let flags = tokens.len();
                tokens.push(0);
                for index in 0..8 {
                    if position == chunk.len() {
                        break;
                    }
                    let offset_bits = (4..=12).find(|bits| position <= 1usize << bits).unwrap();
                    let max_copy = (1usize << (16 - offset_bits)) + 2;
                    let mut length = 0;
                    if position != 0 {
                        let value = chunk[position - 1];
                        length = chunk[position..]
                            .iter()
                            .take(max_copy)
                            .take_while(|&&b| b == value)
                            .count();
                    }
                    if length >= 3 {
                        tokens[flags] |= 1 << index;
                        tokens.extend((length as u16 - 3).to_le_bytes());
                        position += length;
                    } else {
                        tokens.push(chunk[position]);
                        position += 1;
                    }
                }
            }
            let (compressed, stored) = if tokens.len() > CHUNK_BYTES
                || tokens.len() >= chunk.len() && chunk.len() == CHUNK_BYTES
            {
                assert_eq!(chunk.len(), CHUNK_BYTES);
                (false, chunk)
            } else {
                (true, tokens.as_slice())
            };
            output.extend_from_slice(&container(&[(compressed, stored)])[1..]);
        }
        output
    }

    #[test]
    fn literal_copy_overlap_and_chunk_boundaries() {
        let limits = Limits::default();
        let input = [1, 5, 0xb0, 8, b'A', b'B', b'C', 3, 0x20];
        assert_eq!(decompress(&input, &limits).unwrap(), b"ABCABCABC");
        assert_eq!(decompress(&[1], &limits).unwrap(), b"");
        let full = [0x02, b'A', 0xfc, 0x0f];
        let raw = [0x73; CHUNK_BYTES];
        let counter = [0, b'Z'];
        let mixed = container(&[(true, &full), (false, &raw), (true, &counter)]);
        let bytes = decompress(&mixed, &limits).unwrap();
        assert_eq!(bytes.len(), 2 * CHUNK_BYTES + 1);
        assert_eq!(&bytes[..CHUNK_BYTES], &[b'A'; CHUNK_BYTES]);
        assert_eq!(&bytes[CHUNK_BYTES..2 * CHUNK_BYTES], &raw);
        assert_eq!(bytes.last(), Some(&b'Z'));

        // Seventeen literals require five distance bits on the next token.
        let three_groups = [
            0, 1, 2, 3, 4, 5, 6, 7, 8, 0, 9, 10, 11, 12, 13, 14, 15, 16, 2, 17, 0, 0x80,
        ];
        let mut expected: Vec<_> = (1..=17).collect();
        expected.extend([1, 2, 3]);
        assert_eq!(
            decompress(&container(&[(true, &three_groups)]), &limits).unwrap(),
            expected
        );
    }

    #[test]
    fn matches_the_three_published_ms_ovba_examples() {
        let limits = Limits::default();
        // MS-OVBA §3.2.1, §3.2.2, and §3.2.3 use these compressed containers.
        let literals = b"\x01\x19\xb0\0abcdefgh\0ijklmnop\0qrstuv.";
        assert_eq!(
            decompress(literals, &limits).unwrap(),
            b"abcdefghijklmnopqrstuv."
        );
        let mixed = [
            1, 47, 176, 0, 35, 97, 97, 97, 98, 99, 100, 101, 130, 102, 0, 112, 97, 103, 104, 105,
            106, 1, 56, 8, 97, 107, 108, 0, 32, 109, 110, 111, 112, 6, 113, 2, 112, 4, 0, 114, 115,
            116, 117, 118, 16, 119, 120, 121, 122, 0, 44,
        ];
        assert_eq!(
            decompress(&mixed, &limits).unwrap(),
            b"#aaabcdefaaaaghijaaaaaklaaamnopqaaaaaaaaaaaarstuvwxyzaaa"
        );
        let run = [1, 3, 176, 2, b'a', 69, 0];
        assert_eq!(decompress(&run, &limits).unwrap(), [b'a'; 73]);
    }

    #[test]
    fn malformed_chunks_and_budgets_return_typed_errors() {
        let limits = Limits::default();
        for (input, error) in [
            (&b"\x00"[..], Error::Signature),
            (&b"\x01\x01"[..], Error::Truncated { at: 1 }),
            (&b"\x01\x00\xe0\x00"[..], Error::ChunkSignature { at: 1 }),
            (&b"\x01\x00\x30\x00"[..], Error::RawChunkSize { at: 1 }),
            (&b"\x01\x00\xb0\x00"[..], Error::EmptyTokenGroup { at: 3 }),
            (&b"\x01\x01\xb0\x01\x00"[..], Error::Truncated { at: 4 }),
            (
                &b"\x01\x02\xb0\x01\x00\x00"[..],
                Error::CopyBeforeChunk { at: 4 },
            ),
            (
                &b"\x01\x03\xb0\x02A\xfd\x0f"[..],
                Error::ChunkOutputLimit { at: 5 },
            ),
        ] {
            assert_eq!(decompress(input, &limits), Err(error));
        }
        let short = container(&[(true, &[0, 0]), (true, &[0, 0])]);
        assert_eq!(
            decompress(&short, &limits),
            Err(Error::ShortInteriorChunk { at: 1 })
        );
        let short_limit = Limits { output_bytes: 2 };
        assert_eq!(
            decompress(&[1, 5, 0xb0, 8, b'A', b'B', b'C', 3, 0x20], &short_limit),
            Err(Error::OutputLimit { at: 6 })
        );
        assert_eq!(
            decompress_with_cancel(&[1], &limits, Cancellation::new(&|| true)),
            Err(Error::Cancelled)
        );
    }

    #[test]
    fn two_thousand_seeded_buffers_round_trip() {
        let mut seed = 0x8e82_36c5_f7a4_4e11u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let limits = Limits::default();
        for index in 0..2000 {
            let full_chunks = index % 3;
            let tail = match index % 8 {
                0 => 0,
                1 => 1,
                2 => CHUNK_BYTES - 1,
                _ => (next() % 3400) as usize,
            };
            let length = full_chunks * CHUNK_BYTES + tail;
            let mut bytes = Vec::with_capacity(length);
            for _ in 0..full_chunks {
                if index % 2 == 0 {
                    bytes.extend((0..CHUNK_BYTES).map(|_| next() as u8));
                } else {
                    bytes.resize(bytes.len() + CHUNK_BYTES, next() as u8);
                }
            }
            if tail == CHUNK_BYTES - 1 || index % 4 == 0 {
                bytes.resize(length, next() as u8);
            } else {
                bytes.extend((0..tail).map(|_| next() as u8));
            }
            assert_eq!(
                decompress(&compress(&bytes), &limits).unwrap(),
                bytes,
                "seeded case {index}"
            );
        }
    }

    #[test]
    fn container_mutations_cannot_exceed_the_output_budget() {
        let seed = compress(&[b'Q'; 5000]);
        let limits = Limits { output_bytes: 6000 };
        for variant in crate::test_mutations::byte_mutations(&seed, 2048, 0x5081_6139_8eb3_a5e1) {
            if let Ok(decoded) = decompress(&variant, &limits) {
                assert!(decoded.len() <= limits.output_bytes);
            }
        }
    }
}
