// RFC 7541 Appendix B Huffman code table: (num-bits, bits) for bytes
// 0..=255 followed by EOS (index 256).
const ENCODE_DATA: [(usize, u64); 257] = [
    (13, 0x1ff8),
    (23, 0x7fffd8),
    (28, 0xfffffe2),
    (28, 0xfffffe3),
    (28, 0xfffffe4),
    (28, 0xfffffe5),
    (28, 0xfffffe6),
    (28, 0xfffffe7),
    (28, 0xfffffe8),
    (24, 0xffffea),
    (30, 0x3ffffffc),
    (28, 0xfffffe9),
    (28, 0xfffffea),
    (30, 0x3ffffffd),
    (28, 0xfffffeb),
    (28, 0xfffffec),
    (28, 0xfffffed),
    (28, 0xfffffee),
    (28, 0xfffffef),
    (28, 0xffffff0),
    (28, 0xffffff1),
    (28, 0xffffff2),
    (30, 0x3ffffffe),
    (28, 0xffffff3),
    (28, 0xffffff4),
    (28, 0xffffff5),
    (28, 0xffffff6),
    (28, 0xffffff7),
    (28, 0xffffff8),
    (28, 0xffffff9),
    (28, 0xffffffa),
    (28, 0xffffffb),
    (6, 0x14),
    (10, 0x3f8),
    (10, 0x3f9),
    (12, 0xffa),
    (13, 0x1ff9),
    (6, 0x15),
    (8, 0xf8),
    (11, 0x7fa),
    (10, 0x3fa),
    (10, 0x3fb),
    (8, 0xf9),
    (11, 0x7fb),
    (8, 0xfa),
    (6, 0x16),
    (6, 0x17),
    (6, 0x18),
    (5, 0x0),
    (5, 0x1),
    (5, 0x2),
    (6, 0x19),
    (6, 0x1a),
    (6, 0x1b),
    (6, 0x1c),
    (6, 0x1d),
    (6, 0x1e),
    (6, 0x1f),
    (7, 0x5c),
    (8, 0xfb),
    (15, 0x7ffc),
    (6, 0x20),
    (12, 0xffb),
    (10, 0x3fc),
    (13, 0x1ffa),
    (6, 0x21),
    (7, 0x5d),
    (7, 0x5e),
    (7, 0x5f),
    (7, 0x60),
    (7, 0x61),
    (7, 0x62),
    (7, 0x63),
    (7, 0x64),
    (7, 0x65),
    (7, 0x66),
    (7, 0x67),
    (7, 0x68),
    (7, 0x69),
    (7, 0x6a),
    (7, 0x6b),
    (7, 0x6c),
    (7, 0x6d),
    (7, 0x6e),
    (7, 0x6f),
    (7, 0x70),
    (7, 0x71),
    (7, 0x72),
    (8, 0xfc),
    (7, 0x73),
    (8, 0xfd),
    (13, 0x1ffb),
    (19, 0x7fff0),
    (13, 0x1ffc),
    (14, 0x3ffc),
    (6, 0x22),
    (15, 0x7ffd),
    (5, 0x3),
    (6, 0x23),
    (5, 0x4),
    (6, 0x24),
    (5, 0x5),
    (6, 0x25),
    (6, 0x26),
    (6, 0x27),
    (5, 0x6),
    (7, 0x74),
    (7, 0x75),
    (6, 0x28),
    (6, 0x29),
    (6, 0x2a),
    (5, 0x7),
    (6, 0x2b),
    (7, 0x76),
    (6, 0x2c),
    (5, 0x8),
    (5, 0x9),
    (6, 0x2d),
    (7, 0x77),
    (7, 0x78),
    (7, 0x79),
    (7, 0x7a),
    (7, 0x7b),
    (15, 0x7ffe),
    (11, 0x7fc),
    (14, 0x3ffd),
    (13, 0x1ffd),
    (28, 0xffffffc),
    (20, 0xfffe6),
    (22, 0x3fffd2),
    (20, 0xfffe7),
    (20, 0xfffe8),
    (22, 0x3fffd3),
    (22, 0x3fffd4),
    (22, 0x3fffd5),
    (23, 0x7fffd9),
    (22, 0x3fffd6),
    (23, 0x7fffda),
    (23, 0x7fffdb),
    (23, 0x7fffdc),
    (23, 0x7fffdd),
    (23, 0x7fffde),
    (24, 0xffffeb),
    (23, 0x7fffdf),
    (24, 0xffffec),
    (24, 0xffffed),
    (22, 0x3fffd7),
    (23, 0x7fffe0),
    (24, 0xffffee),
    (23, 0x7fffe1),
    (23, 0x7fffe2),
    (23, 0x7fffe3),
    (23, 0x7fffe4),
    (21, 0x1fffdc),
    (22, 0x3fffd8),
    (23, 0x7fffe5),
    (22, 0x3fffd9),
    (23, 0x7fffe6),
    (23, 0x7fffe7),
    (24, 0xffffef),
    (22, 0x3fffda),
    (21, 0x1fffdd),
    (20, 0xfffe9),
    (22, 0x3fffdb),
    (22, 0x3fffdc),
    (23, 0x7fffe8),
    (23, 0x7fffe9),
    (21, 0x1fffde),
    (23, 0x7fffea),
    (22, 0x3fffdd),
    (22, 0x3fffde),
    (24, 0xfffff0),
    (21, 0x1fffdf),
    (22, 0x3fffdf),
    (23, 0x7fffeb),
    (23, 0x7fffec),
    (21, 0x1fffe0),
    (21, 0x1fffe1),
    (22, 0x3fffe0),
    (21, 0x1fffe2),
    (23, 0x7fffed),
    (22, 0x3fffe1),
    (23, 0x7fffee),
    (23, 0x7fffef),
    (20, 0xfffea),
    (22, 0x3fffe2),
    (22, 0x3fffe3),
    (22, 0x3fffe4),
    (23, 0x7ffff0),
    (22, 0x3fffe5),
    (22, 0x3fffe6),
    (23, 0x7ffff1),
    (26, 0x3ffffe0),
    (26, 0x3ffffe1),
    (20, 0xfffeb),
    (19, 0x7fff1),
    (22, 0x3fffe7),
    (23, 0x7ffff2),
    (22, 0x3fffe8),
    (25, 0x1ffffec),
    (26, 0x3ffffe2),
    (26, 0x3ffffe3),
    (26, 0x3ffffe4),
    (27, 0x7ffffde),
    (27, 0x7ffffdf),
    (26, 0x3ffffe5),
    (24, 0xfffff1),
    (25, 0x1ffffed),
    (19, 0x7fff2),
    (21, 0x1fffe3),
    (26, 0x3ffffe6),
    (27, 0x7ffffe0),
    (27, 0x7ffffe1),
    (26, 0x3ffffe7),
    (27, 0x7ffffe2),
    (24, 0xfffff2),
    (21, 0x1fffe4),
    (21, 0x1fffe5),
    (26, 0x3ffffe8),
    (26, 0x3ffffe9),
    (28, 0xffffffd),
    (27, 0x7ffffe3),
    (27, 0x7ffffe4),
    (27, 0x7ffffe5),
    (20, 0xfffec),
    (24, 0xfffff3),
    (20, 0xfffed),
    (21, 0x1fffe6),
    (22, 0x3fffe9),
    (21, 0x1fffe7),
    (21, 0x1fffe8),
    (23, 0x7ffff3),
    (22, 0x3fffea),
    (22, 0x3fffeb),
    (25, 0x1ffffee),
    (25, 0x1ffffef),
    (24, 0xfffff4),
    (24, 0xfffff5),
    (26, 0x3ffffea),
    (23, 0x7ffff4),
    (26, 0x3ffffeb),
    (27, 0x7ffffe6),
    (26, 0x3ffffec),
    (26, 0x3ffffed),
    (27, 0x7ffffe7),
    (27, 0x7ffffe8),
    (27, 0x7ffffe9),
    (27, 0x7ffffea),
    (27, 0x7ffffeb),
    (28, 0xffffffe),
    (27, 0x7ffffec),
    (27, 0x7ffffed),
    (27, 0x7ffffee),
    (27, 0x7ffffef),
    (27, 0x7fffff0),
    (26, 0x3ffffee),
    (30, 0x3fffffff),
];

pub static ENCODE_TABLE: [(usize, u64); 257] = ENCODE_DATA;

/// Number of peek bits used by the primary multi-symbol Huffman lookup table.
///
/// With 12 bits (`4096` entries, `16 KiB` in `.rodata` — one quarter the size
/// of the previous 64 KiB 4-bit DFA table), 67.3% of all 12-bit prefixes
/// (including all `(5,5)`, `(5,6)`, `(6,6)`, and `(5,7)` pairs) decode two
/// symbols in a single lookup while fitting in half of a 32 KiB L1d cache. Only
/// 4 of the 4096 prefixes (`0xffc..=0xfff`, inverted to `0x000..=0x003`) fall
/// through to [`LONG_TABLE`].
pub const FAST_BITS: u32 = 12;

/// Number of entries in [`FAST_TABLE`].
pub const FAST_TABLE_LEN: usize = 1 << FAST_BITS;

/// Bit 24 marks a valid fast-table entry (as opposed to `0`, which marks a
/// prefix requiring [`LONG_TABLE`] for codes longer than `FAST_BITS`).
pub const FAST_FLAG: u32 = 1 << 24;

/// Minimum number of leading `1` bits for codes longer than `FAST_BITS`.
///
/// For `FAST_BITS = 12`, every RFC 7541 code of length 13..=30 starts with
/// between 10 and 29 leading `1` bits followed by a `0` bit and at most 5
/// remaining bits (EOS is 30 consecutive `1` bits).
pub const LONG_MIN_ONES: u32 = 10;

/// Number of entries in [`LONG_TABLE`] (`20` leading-one counts `10..=29`
/// times `32` possible 5-bit suffixes after the first `0` bit = `640` entries,
/// `1,280` bytes in `.rodata`).
pub const LONG_TABLE_LEN: usize = 20 * 32;

/// Packed multi-symbol lookup table derived at compile time from
/// [`ENCODE_DATA`], indexed by bitwise-inverted (`!bits`) peek bits.
///
/// Storing the decoder bit-buffer bitwise-inverted means shifting left shifts
/// in `0` bits (representing real `1` / EOS-prefix bits):
/// - Valid EOF padding (`1..=7` trailing `1` bits) reduces to `inv == 0`.
/// - Trailing padding never synthesizes a spurious second `'0'` symbol at EOF.
/// - Leading `1`s for [`LONG_TABLE`] are counted directly via
///   `inv.leading_zeros()` with no bitwise-NOT instruction.
///
/// Each `u32` entry encodes:
/// - bits `0..8`: total bits consumed (`5..=FAST_BITS`), or `0` for slow path.
///   Because `bits <= 12 < 64` and bits `4..8` are zero, `u64::wrapping_shl(e)`
///   shifts by `bits` directly and summing four entries carries no overflow
///   into bit 8 (`4 * 12 = 48 < 256`).
/// - bits `8..16`: first decoded symbol (`sym0`).
/// - bits `16..24`: second decoded symbol (`sym1`, 0 when only 1 symbol).
/// - bit `24`: [`FAST_FLAG`] (`1` for fast entry, `0` for slow path).
/// - bit `31`: `1` when two symbols are emitted, `0` when one symbol is emitted
///   (so `1 + (e >> 31)` is statically bounded to `1..=2`).
pub static FAST_TABLE: [u32; FAST_TABLE_LEN] = build_fast_table();

/// Single-lookup table for all RFC 7541 codes longer than `FAST_BITS`
/// (lengths 13..=30 bits, excluding the 30-bit all-ones EOS symbol), indexed
/// by bitwise-inverted bits.
///
/// Indexed by `((leading_zeros - LONG_MIN_ONES) << 5) | inv_tail5`, where
/// `leading_zeros = inv.leading_zeros()` (`10..=29`) and `inv_tail5` is the
/// 5 inverted bits immediately following the first `1` bit in `inv`. Each
/// `u16` entry stores `((sym as u16) << 8) | (bit_len as u16)`.
pub static LONG_TABLE: [u16; LONG_TABLE_LEN] = build_long_table();

const fn build_fast_table() -> [u32; FAST_TABLE_LEN] {
    let mut table = [0u32; FAST_TABLE_LEN];
    let k = FAST_BITS as usize;
    let mask = FAST_TABLE_LEN - 1;

    // Pass 1: populate all 1-symbol entries for codes of length <= FAST_BITS.
    let mut s0 = 0usize;
    while s0 < 256 {
        let (len0, code0) = ENCODE_DATA[s0];
        if len0 <= k {
            let rem = k - len0;
            let base = (code0 as usize) << rem;
            let span = 1usize << rem;
            let entry = (len0 as u32) | ((s0 as u32) << 8) | FAST_FLAG;
            let mut i = 0usize;
            while i < span {
                table[(base + i) ^ mask] = entry;
                i += 1;
            }
        }
        s0 += 1;
    }

    // Pass 2: upgrade entries where two consecutive symbols fit in FAST_BITS.
    let mut s0 = 0usize;
    while s0 < 256 {
        let (len0, code0) = ENCODE_DATA[s0];
        if len0 + 5 <= k {
            let mut s1 = 0usize;
            while s1 < 256 {
                let (len1, code1) = ENCODE_DATA[s1];
                let total_len = len0 + len1;
                if total_len <= k {
                    let rem = k - total_len;
                    let combined = ((code0 as usize) << len1) | (code1 as usize);
                    let base = combined << rem;
                    let span = 1usize << rem;
                    let entry = (total_len as u32) |
                        ((s0 as u32) << 8) |
                        ((s1 as u32) << 16) |
                        FAST_FLAG |
                        (1u32 << 31);
                    let mut i = 0usize;
                    while i < span {
                        table[(base + i) ^ mask] = entry;
                        i += 1;
                    }
                }
                s1 += 1;
            }
        }
        s0 += 1;
    }

    table
}

const fn build_long_table() -> [u16; LONG_TABLE_LEN] {
    let mut table = [0u16; LONG_TABLE_LEN];
    let mut sym = 0usize;

    while sym < 256 {
        let (len, code) = ENCODE_DATA[sym];
        if len > FAST_BITS as usize {
            let left = (code as u32) << (32 - len);
            let lo = (!left).leading_zeros();
            assert!(lo >= LONG_MIN_ONES && lo < 30);

            // Bits remaining after the `lo` ones and the separating `0` bit.
            let rem_bits = len - (lo as usize) - 1;
            assert!(rem_bits <= 5);

            let suffix = if rem_bits == 0 {
                0usize
            } else {
                (code as usize) & ((1usize << rem_bits) - 1)
            };
            let pad = 5 - rem_bits;
            let row_base = ((lo - LONG_MIN_ONES) as usize) * 32;
            let base = suffix << pad;
            let span = 1usize << pad;
            let entry = ((sym as u16) << 8) | (len as u16);

            let mut i = 0usize;
            while i < span {
                let idx = row_base + ((base + i) ^ 31);
                assert!(table[idx] == 0);
                table[idx] = entry;
                i += 1;
            }
        }
        sym += 1;
    }

    // Verify every slot in `LONG_TABLE` was filled (Kraft completeness).
    let mut i = 0usize;
    while i < LONG_TABLE_LEN {
        assert!(table[i] != 0);
        i += 1;
    }

    table
}
