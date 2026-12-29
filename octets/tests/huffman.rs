// Copyright (C) 2026, Cloudflare, Inc.
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are
// met:
//
//     * Redistributions of source code must retain the above copyright notice,
//       this list of conditions and the following disclaimer.
//
//     * Redistributions in binary form must reproduce the above copyright
//       notice, this list of conditions and the following disclaimer in the
//       documentation and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
// IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO,
// THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
// PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR
// CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
// EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
// PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
// LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
// NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
// SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

#![cfg(feature = "huffman_hpack")]

use octets::huffman_encoding_len;
use octets::BufferTooShortError;
use octets::Octets;
use octets::OctetsMut;
use octets::OctetsWriter;
use octets::Result;

#[test]
fn invalid_huffman() {
    // Extra non-zero padding byte at the end.
    let mut b =
        Octets::with_slice(b"\x00\x85\xf2\xb2\x4a\x84\xff\x84\x49\x50\x9f\xff");
    assert!(b.get_huffman_decoded().is_err());

    // Zero padded.
    let mut b =
        Octets::with_slice(b"\x00\x85\xf2\xb2\x4a\x84\xff\x83\x49\x50\x90");
    assert!(b.get_huffman_decoded().is_err());

    // Non-final EOS symbol.
    let mut b = Octets::with_slice(
        b"\x00\x85\xf2\xb2\x4a\x84\xff\x87\x49\x51\xff\xff\xff\xfa\x7f",
    );
    assert!(b.get_huffman_decoded().is_err());

    // Huffman too long.
    let mut b = Octets::with_slice(
        b"\x00\x85\xf2\xb2\x4a\x84\xff\x87\x49\x51\xff\xff\xff\xfa\x7f",
    );
    assert!(b.get_huffman_decoded_with_max_length(4).is_err());
}

#[test]
fn octets_writer_huffman_matches_rfc_vectors() {
    assert_octets_writer_huffman_matches::<false>(
        b"www.example.com",
        b"\xf1\xe3\xc2\xe5\xf2\x3a\x6b\xa0\xab\x90\xf4\xff",
    );

    assert_octets_writer_huffman_matches::<false>(
        b"no-cache",
        b"\xa8\xeb\x10\x64\x9c\xbf",
    );

    assert_octets_writer_huffman_matches::<false>(
        b"custom-key",
        b"\x25\xa8\x49\xe9\x5b\xa9\x7d\x7f",
    );

    assert_octets_writer_huffman_matches::<false>(
        b"custom-value",
        b"\x25\xa8\x49\xe9\x5b\xb8\xe8\xb4\xbf",
    );

    assert_octets_writer_huffman_matches::<true>(
        b"WWW.EXAMPLE.COM",
        b"\xf1\xe3\xc2\xe5\xf2\x3a\x6b\xa0\xab\x90\xf4\xff",
    );
}

fn assert_octets_writer_huffman_matches<const LOWER_CASE: bool>(
    input: &[u8], expected: &[u8],
) {
    assert_eq!(
        huffman_encoding_len::<LOWER_CASE>(input).unwrap(),
        expected.len()
    );

    let mut actual = [0u8; 64];
    let len = {
        let mut sink = ByteAtATimeSink::new(&mut actual);
        sink.put_huffman_encoded::<LOWER_CASE>(input).unwrap();
        sink.off
    };

    assert_eq!(len, expected.len());
    assert_eq!(&actual[..len], expected);

    let mut actual = [0u8; 64];
    let len = {
        let mut buf = OctetsMut::with_slice(&mut actual);
        buf.put_huffman_encoded::<LOWER_CASE>(input).unwrap();
        buf.off()
    };

    assert_eq!(len, expected.len());
    assert_eq!(&actual[..len], expected);
}

struct ByteAtATimeSink<'a> {
    buf: &'a mut [u8],
    off: usize,
}

impl<'a> ByteAtATimeSink<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, off: 0 }
    }
}

impl OctetsWriter for ByteAtATimeSink<'_> {
    type Error = BufferTooShortError;

    fn put_bytes(&mut self, v: &[u8]) -> Result<()> {
        for &b in v {
            if self.off == self.buf.len() {
                return Err(BufferTooShortError);
            }

            self.buf[self.off] = b;
            self.off += 1;
        }

        Ok(())
    }
}

#[test]
fn octets_writer_huffman_propagates_sink_error() {
    #[derive(Debug, PartialEq, Eq)]
    struct SinkError;

    struct FailingSink;

    impl OctetsWriter for FailingSink {
        type Error = SinkError;

        fn put_bytes(
            &mut self, _v: &[u8],
        ) -> std::result::Result<(), Self::Error> {
            Err(SinkError)
        }
    }

    let mut sink = FailingSink;
    let err = sink.put_huffman_encoded::<false>(b"abcdefghijklmnopqrstuvwxyz");

    assert_eq!(err, Err(SinkError));
}

fn encode_huffman(input: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; input.len() * 4 + 8];
    let len = {
        let mut out = OctetsMut::with_slice(&mut buf);
        out.put_huffman_encoded::<false>(input).unwrap();
        out.off()
    };
    buf.truncate(len);
    buf
}

fn decode_huffman(encoded: &[u8], max_len: usize) -> Result<Vec<u8>> {
    let mut b = Octets::with_slice(encoded);
    let out = b.get_huffman_decoded_with_max_length(max_len)?;
    assert_eq!(b.off(), encoded.len());
    assert_eq!(b.cap(), 0);
    Ok(out)
}

#[test]
fn huffman_decode_empty_and_nonzero_offset() {
    let mut empty = Octets::with_slice(b"");
    assert_eq!(empty.get_huffman_decoded(), Ok(Vec::new()));
    assert_eq!(empty.get_huffman_decoded_with_max_length(0), Ok(Vec::new()));

    // Decode starting from a non-zero offset (short and long payloads).
    for plain in [
        b"no-cache".as_slice(),
        b"www.example.com",
        b"https://static.xx.fbcdn.net/rsrc.php/v3/yT/l/0,cross/dzXGESIlGQQ.css",
    ] {
        let enc = encode_huffman(plain);
        let mut prefixed = vec![0xde, 0xad, 0xbe];
        prefixed.extend_from_slice(&enc);

        let mut b = Octets::with_slice(&prefixed);
        b.skip(3).unwrap();
        assert_eq!(b.get_huffman_decoded(), Ok(plain.to_vec()));
        assert_eq!(b.off(), prefixed.len());
        assert_eq!(b.cap(), 0);
    }
}

#[test]
fn huffman_decode_rfc_vectors_and_max_len_boundaries() {
    let vectors: &[(&[u8], &[u8])] = &[
        (
            b"www.example.com",
            b"\xf1\xe3\xc2\xe5\xf2\x3a\x6b\xa0\xab\x90\xf4\xff",
        ),
        (b"no-cache", b"\xa8\xeb\x10\x64\x9c\xbf"),
        (b"custom-key", b"\x25\xa8\x49\xe9\x5b\xa9\x7d\x7f"),
        (b"custom-value", b"\x25\xa8\x49\xe9\x5b\xb8\xe8\xb4\xbf"),
        (
            b"Mon, 21 Oct 2013 20:13:21 GMT",
            b"\xd0\x7a\xbe\x94\x10\x54\xd4\x44\xa8\x20\x05\x95\x04\x0b\x81\x66\
              \xe0\x82\xa6\x2d\x1b\xff",
        ),
        (
            b"foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
            b"\x94\xe7\x82\x1d\xd7\xf2\xe6\xc7\xb3\x35\xdf\xdf\xcd\x5b\x39\x60\
              \xd5\xaf\x27\x08\x7f\x36\x72\xc1\xab\x27\x0f\xb5\x29\x1f\x95\x87\
              \x31\x60\x65\xc0\x03\xed\x4e\xe5\xb1\x06\x3d\x50\x07",
        ),
    ];

    for &(expected, encoded) in vectors {
        assert_eq!(decode_huffman(encoded, usize::MAX), Ok(expected.to_vec()));
        assert_eq!(
            decode_huffman(encoded, expected.len()),
            Ok(expected.to_vec()),
        );
        assert_eq!(
            decode_huffman(encoded, expected.len() - 1),
            Err(BufferTooShortError),
        );
        assert_eq!(decode_huffman(encoded, 0), Err(BufferTooShortError));
        assert_eq!(decode_huffman(encoded, 1), Err(BufferTooShortError));
        assert_eq!(decode_huffman(encoded, 7), Err(BufferTooShortError));
    }
}

#[test]
fn huffman_decode_all_symbols_and_long_code_transitions() {
    // Every single byte 0..=255 (covers every RFC 7541 bit length 5..=30).
    for byte in 0u8..=255 {
        let enc = encode_huffman(&[byte]);
        assert_eq!(decode_huffman(&enc, usize::MAX), Ok(vec![byte]));
        assert_eq!(decode_huffman(&enc, 1), Ok(vec![byte]));
        assert_eq!(decode_huffman(&enc, 0), Err(BufferTooShortError));
    }

    // All 256 bytes concatenated in ascending and descending order: exercises
    // sustained runs of both short (5..=12-bit) and long (13..=30-bit) codes
    // and refill transitions between them.
    let asc: Vec<u8> = (0u8..=255).collect();
    let asc_enc = encode_huffman(&asc);
    assert_eq!(decode_huffman(&asc_enc, usize::MAX), Ok(asc.clone()));
    assert_eq!(decode_huffman(&asc_enc, asc.len()), Ok(asc.clone()));
    assert_eq!(
        decode_huffman(&asc_enc, asc.len() - 1),
        Err(BufferTooShortError)
    );

    let desc: Vec<u8> = (0u8..=255).rev().collect();
    let desc_enc = encode_huffman(&desc);
    assert_eq!(decode_huffman(&desc_enc, usize::MAX), Ok(desc.clone()));

    // Place a slow (> 12-bit) symbol after every prefix length 0..=20 to hit
    // every lookup lane (e0, e1, e2, e3) and every bit alignment 0..=7.
    let slow_syms: &[u8] = &[0x00, b'@', b'^', b'<', b'\\', 0x80, 0x0a, 0xff];
    for &slow in slow_syms {
        for prefix_len in 0..=20 {
            let mut plain = vec![b'a'; prefix_len];
            plain.push(slow);
            plain.extend_from_slice(b"example.com/path?q=1");
            let enc = encode_huffman(&plain);
            assert_eq!(decode_huffman(&enc, usize::MAX), Ok(plain.clone()));
            assert_eq!(decode_huffman(&enc, plain.len()), Ok(plain.clone()));
            assert_eq!(
                decode_huffman(&enc, plain.len() - 1),
                Err(BufferTooShortError),
            );
        }
    }

    // Pure runs of 1-symbol fast codes (7-bit + 8-bit pairs exceed 12 bits)
    // and 2-symbol fast codes across lengths 1..=64.
    for &sym in &[b'0', b' ', b'z', b';', b'#', b'@', 0x80, 0x0a] {
        for len in 1..=40 {
            let plain = vec![sym; len];
            let enc = encode_huffman(&plain);
            assert_eq!(decode_huffman(&enc, usize::MAX), Ok(plain.clone()));
            assert_eq!(decode_huffman(&enc, len), Ok(plain.clone()));
            assert_eq!(decode_huffman(&enc, len - 1), Err(BufferTooShortError));
        }
    }
}

#[test]
fn huffman_decode_invalid_padding_truncation_and_eos() {
    // 1-byte raw inputs: only valid 5..=8-bit symbols with all-1s padding
    // succeed; all-ones 0xff (8-bit padding) and zero-padded prefixes fail.
    assert_eq!(
        decode_huffman(&[0xff], usize::MAX),
        Err(BufferTooShortError)
    );
    assert_eq!(
        decode_huffman(&[0x00], usize::MAX),
        Err(BufferTooShortError)
    );
    // '0' (00000) + 111 padding = 0x07 -> valid.
    assert_eq!(decode_huffman(&[0x07], usize::MAX), Ok(b"0".to_vec()));
    // '0' (00000) + 110 padding = 0x06 -> invalid zero bit in padding.
    assert_eq!(
        decode_huffman(&[0x06], usize::MAX),
        Err(BufferTooShortError)
    );
    // '0' (00000) + 011 padding = 0x03 -> invalid zero bit in padding.
    assert_eq!(
        decode_huffman(&[0x03], usize::MAX),
        Err(BufferTooShortError)
    );

    // Short EOS codeword (30 ones + 2 padding ones = 4 bytes of 0xff) and
    // truncated long codes (< 8 bytes).
    assert_eq!(
        decode_huffman(&[0xff, 0xff, 0xff, 0xfc], usize::MAX),
        Err(BufferTooShortError),
    );
    assert_eq!(
        decode_huffman(&[0xff, 0xff, 0xff, 0xff], usize::MAX),
        Err(BufferTooShortError),
    );
    // Truncated 19-bit code (15 ones + 0 = 16 bits, incomplete).
    assert_eq!(
        decode_huffman(&[0xff, 0xfe], usize::MAX),
        Err(BufferTooShortError),
    );
    // Truncated 13-bit code (10 ones + 00 = 12 bits, incomplete).
    assert_eq!(
        decode_huffman(&[0xff, 0xc0], usize::MAX),
        Err(BufferTooShortError),
    );

    // Extra 0xff padding byte appended after valid byte-aligned long strings.
    let aligned_long = encode_huffman(b"000000000000000000000000"); // 120 bits
    assert_eq!(aligned_long.len(), 15);
    assert_eq!(
        decode_huffman(&aligned_long, usize::MAX),
        Ok(b"000000000000000000000000".to_vec()),
    );
    let mut with_extra_ff = aligned_long.clone();
    with_extra_ff.push(0xff);
    assert_eq!(
        decode_huffman(&with_extra_ff, usize::MAX),
        Err(BufferTooShortError),
    );

    // Flipping any trailing padding 1-bit to 0 on a >= 8-byte string must fail.
    // 17 * 5 = 85 bits -> 11 bytes with 3 trailing padding 1-bits (bits 0..=2).
    let padded_case = encode_huffman(b"00000000000000000");
    assert_eq!(padded_case.len(), 11);
    for bit in 0..3 {
        let mut corrupted = padded_case.clone();
        corrupted[10] ^= 1 << bit;
        assert_eq!(
            decode_huffman(&corrupted, usize::MAX),
            Err(BufferTooShortError),
        );
    }

    // Embedded 30-bit EOS codeword at every bit alignment 0..=7 inside a long
    // string (hits EOS check inside the main loop and in the tail loop).
    for align in 0..8usize {
        let mut bits = Vec::new();
        // 16 + align copies of '0' (5 zero bits; 5 is coprime to 8 so this
        // covers all 8 bit alignments).
        bits.extend(std::iter::repeat_n(0u8, (16 + align) * 5));
        // 30 ones = EOS.
        bits.extend(std::iter::repeat_n(1u8, 30));
        // Trailing valid symbols so the EOS sits inside the >= 8-byte body.
        bits.extend(std::iter::repeat_n(0u8, 16 * 5));
        while bits.len() % 8 != 0 {
            bits.push(1);
        }
        let mut encoded = Vec::with_capacity(bits.len() / 8);
        for chunk in bits.as_chunks::<8>().0 {
            let mut byte = 0u8;
            for &bit in chunk {
                byte = (byte << 1) | bit;
            }
            encoded.push(byte);
        }
        assert_eq!(
            decode_huffman(&encoded, usize::MAX),
            Err(BufferTooShortError),
        );
    }

    // Trailing truncated long code on a >= 8-byte input (hits tail LONG_TABLE
    // `len > avail` check).
    let mut long_trunc = aligned_long.clone();
    long_trunc.extend_from_slice(&[0xff, 0xfe]);
    assert_eq!(
        decode_huffman(&long_trunc, usize::MAX),
        Err(BufferTooShortError),
    );

    // Trailing EOS in tail of a >= 8-byte input.
    let mut long_tail_eos = aligned_long;
    long_tail_eos.extend_from_slice(&[0xff, 0xff, 0xff, 0xfc]);
    assert_eq!(
        decode_huffman(&long_tail_eos, usize::MAX),
        Err(BufferTooShortError),
    );

    // Exact `max_len` cut right after a long symbol inside the >= 8-byte body.
    let long_bin = vec![0x80u8; 16];
    let long_bin_enc = encode_huffman(&long_bin);
    assert_eq!(decode_huffman(&long_bin_enc, 16), Ok(long_bin));
    assert_eq!(decode_huffman(&long_bin_enc, 15), Err(BufferTooShortError),);
    assert_eq!(decode_huffman(&long_bin_enc, 8), Err(BufferTooShortError),);
}
