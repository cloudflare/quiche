// Copyright (C) 2018-2019, Cloudflare, Inc.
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

#![forbid(unsafe_code)]

/// Zero-copy abstraction for parsing and constructing network packets.
use std::mem;

/// Maximum value that can be encoded via varint.
pub const MAX_VAR_INT: u64 = 4_611_686_018_427_387_903;

/// A specialized [`Result`] type for [`OctetsMut`] operations.
///
/// [`Result`]: https://doc.rust-lang.org/std/result/enum.Result.html
/// [`OctetsMut`]: struct.OctetsMut.html
pub type Result<T> = std::result::Result<T, BufferTooShortError>;

/// An error indicating that the provided [`OctetsMut`] is not big enough.
///
/// [`OctetsMut`]: struct.OctetsMut.html
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BufferTooShortError;

impl std::fmt::Display for BufferTooShortError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "BufferTooShortError")
    }
}

impl std::error::Error for BufferTooShortError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        None
    }
}

/// A byte sink for encoders in this crate.
///
/// This lets callers use octets encoders with output targets other than a
/// single contiguous [`OctetsMut`] buffer.
pub trait OctetsWriter {
    /// The error returned by the output sink.
    type Error;

    /// Writes `v` to the output sink.
    fn put_bytes(&mut self, v: &[u8]) -> std::result::Result<(), Self::Error>;

    /// Writes `v` to the output sink after HPACK Huffman-encoding it.
    ///
    /// The Huffman code implemented is the one defined for HPACK (RFC7541).
    ///
    /// Encoding is not atomic. An error can be returned after writing part of
    /// the output, so callers cannot safely retry unless the sink discards the
    /// partial output. Sinks that perform irreversible writes, such as sending
    /// data over the network, must buffer the output or guarantee success.
    #[cfg(feature = "huffman_hpack")]
    fn put_huffman_encoded<const LOWER_CASE: bool>(
        &mut self, v: &[u8],
    ) -> std::result::Result<(), Self::Error>
    where
        Self: Sized,
    {
        huffman_encode_with::<LOWER_CASE, _, _>(v, |chunk| self.put_bytes(chunk))
    }
}

/// Helper macro that asserts at compile time. It requires that
/// `cond` is a const expression.
macro_rules! static_assert {
    ($cond:expr) => {{
        const _: () = assert!($cond);
    }};
}

macro_rules! peek_u {
    ($b:expr, $ty:ty, $len:expr) => {{
        let len = $len;
        let src = &$b.buf[$b.off..];

        if src.len() < len {
            return Err(BufferTooShortError);
        }

        static_assert!($len <= mem::size_of::<$ty>());
        let mut out = [0; mem::size_of::<$ty>()];
        out[mem::size_of::<$ty>() - len..].copy_from_slice(&src[..len]);

        Ok(<$ty>::from_be_bytes(out))
    }};
}

macro_rules! get_u {
    ($b:expr, $ty:ty, $len:expr) => {{
        let out = peek_u!($b, $ty, $len);

        $b.off += $len;

        out
    }};
}

macro_rules! put_u {
    ($b:expr, $ty:ty, $v:expr, $len:expr) => {{
        let len = $len;

        if $b.buf.len() < $b.off + len {
            return Err(BufferTooShortError);
        }

        let v = $v;

        let dst = &mut $b.buf[$b.off..($b.off + len)];

        static_assert!($len <= mem::size_of::<$ty>());
        let src = <$ty>::to_be_bytes(v);
        dst.copy_from_slice(&src[mem::size_of::<$ty>() - len..]);

        $b.off += $len;

        Ok(dst)
    }};
}

/// A zero-copy immutable byte buffer.
///
/// `Octets` wraps an in-memory buffer of bytes and provides utility functions
/// for manipulating it. The underlying buffer is provided by the user and is
/// not copied when creating an `Octets`. Operations are panic-free and will
/// avoid indexing the buffer past its end.
///
/// Additionally, an offset (initially set to the start of the buffer) is
/// incremented as bytes are read from / written to the buffer, to allow for
/// sequential operations.
#[derive(Debug, PartialEq, Eq)]
pub struct Octets<'a> {
    buf: &'a [u8],
    off: usize,
}

impl<'a> Octets<'a> {
    /// Creates an `Octets` from the given slice, without copying.
    ///
    /// Since the `Octets` is immutable, the input slice needs to be
    /// immutable.
    pub fn with_slice(buf: &'a [u8]) -> Self {
        Octets { buf, off: 0 }
    }

    /// Reads an unsigned 8-bit integer from the current offset and advances
    /// the buffer.
    pub fn get_u8(&mut self) -> Result<u8> {
        get_u!(self, u8, 1)
    }

    /// Reads an unsigned 8-bit integer from the current offset without
    /// advancing the buffer.
    pub fn peek_u8(&mut self) -> Result<u8> {
        peek_u!(self, u8, 1)
    }

    /// Reads an unsigned 16-bit integer in network byte-order from the current
    /// offset and advances the buffer.
    pub fn get_u16(&mut self) -> Result<u16> {
        get_u!(self, u16, 2)
    }

    /// Reads an unsigned 24-bit integer in network byte-order from the current
    /// offset and advances the buffer.
    pub fn get_u24(&mut self) -> Result<u32> {
        get_u!(self, u32, 3)
    }

    /// Reads an unsigned 32-bit integer in network byte-order from the current
    /// offset and advances the buffer.
    pub fn get_u32(&mut self) -> Result<u32> {
        get_u!(self, u32, 4)
    }

    /// Reads an unsigned 64-bit integer in network byte-order from the current
    /// offset and advances the buffer.
    pub fn get_u64(&mut self) -> Result<u64> {
        get_u!(self, u64, 8)
    }

    /// Reads an unsigned variable-length integer in network byte-order from
    /// the current offset and advances the buffer.
    pub fn get_varint(&mut self) -> Result<u64> {
        let first = self.peek_u8()?;

        let len = varint_parse_len(first);

        if len > self.cap() {
            return Err(BufferTooShortError);
        }

        let out = match len {
            1 => u64::from(self.get_u8()?),

            2 => u64::from(self.get_u16()? & 0x3fff),

            4 => u64::from(self.get_u32()? & 0x3fffffff),

            8 => self.get_u64()? & 0x3fffffffffffffff,

            _ => unreachable!(),
        };

        Ok(out)
    }

    /// Reads `len` bytes from the current offset without copying and advances
    /// the buffer.
    pub fn get_bytes(&mut self, len: usize) -> Result<Octets<'a>> {
        if self.cap() < len {
            return Err(BufferTooShortError);
        }

        let out = Octets {
            buf: &self.buf[self.off..self.off + len],
            off: 0,
        };

        self.off += len;

        Ok(out)
    }

    /// Reads `len` bytes from the current offset without copying and advances
    /// the buffer, where `len` is an unsigned 8-bit integer prefix.
    pub fn get_bytes_with_u8_length(&mut self) -> Result<Octets<'a>> {
        let len = self.get_u8()?;
        self.get_bytes(len as usize)
    }

    /// Reads `len` bytes from the current offset without copying and advances
    /// the buffer, where `len` is an unsigned 16-bit integer prefix in network
    /// byte-order.
    pub fn get_bytes_with_u16_length(&mut self) -> Result<Octets<'a>> {
        let len = self.get_u16()?;
        self.get_bytes(len as usize)
    }

    /// Reads `len` bytes from the current offset without copying and advances
    /// the buffer, where `len` is an unsigned variable-length integer prefix
    /// in network byte-order.
    pub fn get_bytes_with_varint_length(&mut self) -> Result<Octets<'a>> {
        let len = self.get_varint()?;
        self.get_bytes(len as usize)
    }

    /// Decodes a Huffman-encoded value from the current offset.
    ///
    /// The Huffman code implemented is the one defined for HPACK (RFC7541).
    #[cfg(feature = "huffman_hpack")]
    pub fn get_huffman_decoded(&mut self) -> Result<Vec<u8>> {
        self.get_huffman_decoded_with_max_length(usize::MAX)
    }

    /// Decodes a Huffman-encoded value from the current offset. The `max_len`
    /// parameter controls the maximum length of the decoded value.
    ///
    /// The Huffman code implemented is the one defined for HPACK (RFC7541).
    #[cfg(feature = "huffman_hpack")]
    pub fn get_huffman_decoded_with_max_length(
        &mut self, max_len: usize,
    ) -> Result<Vec<u8>> {
        use self::huffman_table::FAST_BITS;
        use self::huffman_table::FAST_FLAG;
        use self::huffman_table::FAST_TABLE;
        use self::huffman_table::LONG_MIN_ONES;
        use self::huffman_table::LONG_TABLE;

        let mut rem = &self.buf[self.off..];
        if rem.is_empty() {
            return Ok(Vec::new());
        }

        // Minimum HPACK Huffman code length is 5 bits, so decoded length is at
        // most floor(8 * rem.len() / 5) <= rem.len() * 2. Capping at `max_len`
        // enforces both allocation and `max_len` bounds with a single slice
        // len.
        let cap = std::cmp::min(rem.len() * 2, max_len);

        // `inv` holds the bitwise-inverted input bits MSB-first (`!bits`), with
        // all `64 - avail` unused lower bits set to `0` (representing real `1`
        // / EOS-prefix bits). Because no RFC 7541 code starting with `1`s has
        // length <= 7, trailing `0` bits in `inv` at EOF never synthesize a
        // spurious second symbol in `FAST_TABLE`.
        if rem.len() < 8 {
            let mut raw = 0u64;
            for &b in rem {
                raw = (raw << 8) | u64::from(!b);
            }
            let mut avail = (rem.len() * 8) as u32;
            let mut inv = raw << (64 - avail);
            let mut out = Vec::with_capacity(cap);

            while avail > 0 {
                // `inv == 0` means every remaining bit is `1`. Per RFC 7541
                // §5.2, trailing `1`s are valid padding iff `avail <= 7`.
                if inv == 0 {
                    if avail > 7 {
                        return Err(BufferTooShortError);
                    }
                    break;
                }

                let e = FAST_TABLE[(inv >> (64 - FAST_BITS)) as usize];
                if e & FAST_FLAG != 0 {
                    let used = e & 0xff;
                    let count = 1 + (e >> 31) as usize;
                    if used > avail || out.len() + count > max_len {
                        return Err(BufferTooShortError);
                    }
                    out.push((e >> 8) as u8);
                    if count == 2 {
                        out.push((e >> 16) as u8);
                    }
                    inv = inv.wrapping_shl(used);
                    avail -= used;
                    continue;
                }

                let lo = inv.leading_zeros();
                if lo >= 30 {
                    return Err(BufferTooShortError);
                }
                let tail5 = (inv.wrapping_shl(lo + 1) >> 59) as usize;
                let le = LONG_TABLE[((lo - LONG_MIN_ONES) as usize) * 32 + tail5];
                let len = u32::from(le & 0xff);
                if len > avail || out.len() >= max_len {
                    return Err(BufferTooShortError);
                }
                out.push((le >> 8) as u8);
                inv = inv.wrapping_shl(len);
                avail -= len;
            }

            self.off = self.buf.len();
            return Ok(out);
        }

        let mut out = vec![0u8; cap];
        let dst = out.as_mut_slice();
        let mut n = 0usize;

        let mut inv = !u64::from_be_bytes([
            rem[0], rem[1], rem[2], rem[3], rem[4], rem[5], rem[6], rem[7],
        ]);
        let mut avail = 64u32;
        rem = &rem[8..];

        // Main fast loop: each iteration begins with `avail >= 57 >= 4 *
        // FAST_BITS` valid bits and performs four consecutive `FAST_TABLE`
        // lookups (emitting 4..=8 symbols with branchless 1- vs 2-symbol
        // writes), then refills `inv` back to `57..=64` bits in one 64-bit
        // load.
        if dst.len() >= 8 {
            let limit = dst.len() - 8;
            'outer: while n <= limit && avail >= 4 * FAST_BITS {
                let e0 = FAST_TABLE[(inv >> (64 - FAST_BITS)) as usize];
                let i1 = inv.wrapping_shl(e0);
                let e1 = FAST_TABLE[(i1 >> (64 - FAST_BITS)) as usize];
                let i2 = i1.wrapping_shl(e1);
                let e2 = FAST_TABLE[(i2 >> (64 - FAST_BITS)) as usize];
                let i3 = i2.wrapping_shl(e2);
                let e3 = FAST_TABLE[(i3 >> (64 - FAST_BITS)) as usize];

                if (e0 & e1 & e2 & e3 & FAST_FLAG) != 0 {
                    inv = i3.wrapping_shl(e3);
                    avail -=
                        e0.wrapping_add(e1).wrapping_add(e2).wrapping_add(e3) &
                            0xff;

                    let slot = &mut dst[n..n + 8];
                    slot[0] = (e0 >> 8) as u8;
                    slot[1] = (e0 >> 16) as u8;
                    let mut k = 1 + (e0 >> 31) as usize;

                    slot[k] = (e1 >> 8) as u8;
                    slot[k + 1] = (e1 >> 16) as u8;
                    k += 1 + (e1 >> 31) as usize;

                    slot[k] = (e2 >> 8) as u8;
                    slot[k + 1] = (e2 >> 16) as u8;
                    k += 1 + (e2 >> 31) as usize;

                    slot[k] = (e3 >> 8) as u8;
                    slot[k + 1] = (e3 >> 16) as u8;
                    k += 1 + (e3 >> 31) as usize;

                    n += k;

                    // Four lookups consumed 20..=48 bits, so `avail <= 44 <=
                    // 56` unconditionally. Refill `inv` back to `57..=64` bits
                    // in one 64-bit load: any extra `(64 - avail) & 7` bits
                    // placed below `avail + bytes * 8` are the top bits of
                    // `rem[bytes]`, which stay aligned with the next refill and
                    // are idempotent under `|=`.
                    if rem.len() < 8 {
                        break;
                    }
                    let chunk = !u64::from_be_bytes([
                        rem[0], rem[1], rem[2], rem[3], rem[4], rem[5], rem[6],
                        rem[7],
                    ]);
                    let bytes = ((64 - avail) >> 3) as usize;
                    inv |= chunk >> avail;
                    avail += (bytes as u32) << 3;
                    rem = &rem[bytes..];
                    continue;
                }

                // At least one of `e0..=e3` is a > FAST_BITS symbol. Commit
                // any preceding fast entries already looked up, then decode
                // consecutive long symbols in O(1) via `LONG_TABLE`.
                for e in [e0, e1, e2, e3] {
                    if e & FAST_FLAG == 0 {
                        break;
                    }
                    let slot = &mut dst[n..n + 2];
                    slot[0] = (e >> 8) as u8;
                    slot[1] = (e >> 16) as u8;
                    n += 1 + (e >> 31) as usize;
                    let used = e & 0xff;
                    inv = inv.wrapping_shl(used);
                    avail -= used;
                }

                loop {
                    if avail < 30 {
                        if rem.len() < 4 {
                            break 'outer;
                        }
                        let word =
                            !u32::from_be_bytes([rem[0], rem[1], rem[2], rem[3]]);
                        inv |= u64::from(word) << (32 - avail);
                        avail += 32;
                        rem = &rem[4..];
                    }

                    let lo = inv.leading_zeros();
                    if lo < LONG_MIN_ONES {
                        break;
                    }
                    if lo >= 30 || n >= dst.len() {
                        return Err(BufferTooShortError);
                    }
                    let tail5 = (inv.wrapping_shl(lo + 1) >> 59) as usize;
                    let le =
                        LONG_TABLE[((lo - LONG_MIN_ONES) as usize) * 32 + tail5];
                    let len = u32::from(le & 0xff);
                    dst[n] = (le >> 8) as u8;
                    n += 1;
                    inv = inv.wrapping_shl(len);
                    avail -= len;
                }

                // Refill `inv` back to `57..=64` bits before the next 4-lookup
                // burst (`avail` may already be > 56 if a 32-bit refill
                // occurred just before breaking out of the long-symbol loop).
                if avail <= 56 {
                    if rem.len() < 8 {
                        break;
                    }
                    let chunk = !u64::from_be_bytes([
                        rem[0], rem[1], rem[2], rem[3], rem[4], rem[5], rem[6],
                        rem[7],
                    ]);
                    let bytes = ((64 - avail) >> 3) as usize;
                    inv |= chunk >> avail;
                    avail += (bytes as u32) << 3;
                    rem = &rem[bytes..];
                }
            }
        }

        // Tail / near-`max_len` loop: drains remaining bytes using the same
        // inverted `FAST_TABLE` and `LONG_TABLE`.
        loop {
            while avail <= 56 && !rem.is_empty() {
                inv |= u64::from(!rem[0]) << (56 - avail);
                avail += 8;
                rem = &rem[1..];
            }

            if avail == 0 {
                break;
            }

            if rem.is_empty() && inv == 0 {
                if avail > 7 {
                    return Err(BufferTooShortError);
                }
                break;
            }

            let e = FAST_TABLE[(inv >> (64 - FAST_BITS)) as usize];
            if e & FAST_FLAG != 0 {
                let used = e & 0xff;
                let count = 1 + (e >> 31) as usize;
                if used > avail || n + count > dst.len() {
                    return Err(BufferTooShortError);
                }
                dst[n] = (e >> 8) as u8;
                if count == 2 {
                    dst[n + 1] = (e >> 16) as u8;
                }
                n += count;
                inv = inv.wrapping_shl(used);
                avail -= used;
                continue;
            }

            let lo = inv.leading_zeros();
            if lo >= 30 {
                return Err(BufferTooShortError);
            }
            let tail5 = (inv.wrapping_shl(lo + 1) >> 59) as usize;
            let le = LONG_TABLE[((lo - LONG_MIN_ONES) as usize) * 32 + tail5];
            let len = u32::from(le & 0xff);
            if len > avail || n >= dst.len() {
                return Err(BufferTooShortError);
            }
            dst[n] = (le >> 8) as u8;
            n += 1;
            inv = inv.wrapping_shl(len);
            avail -= len;
        }

        out.truncate(n);
        self.off = self.buf.len();
        Ok(out)
    }

    /// Reads `len` bytes from the current offset without copying and without
    /// advancing the buffer.
    pub fn peek_bytes(&self, len: usize) -> Result<Octets<'a>> {
        if self.cap() < len {
            return Err(BufferTooShortError);
        }

        let out = Octets {
            buf: &self.buf[self.off..self.off + len],
            off: 0,
        };

        Ok(out)
    }

    /// Rewinds the buffer offset by `len` elements.
    pub fn rewind(&mut self, len: usize) -> Result<()> {
        if self.off() < len {
            return Err(BufferTooShortError);
        }

        self.off -= len;

        Ok(())
    }

    /// Returns a slice of `len` elements from the current offset.
    pub fn slice(&self, len: usize) -> Result<&'a [u8]> {
        if len > self.cap() {
            return Err(BufferTooShortError);
        }

        Ok(&self.buf[self.off..self.off + len])
    }

    /// Returns a slice of `len` elements from the end of the buffer.
    pub fn slice_last(&self, len: usize) -> Result<&'a [u8]> {
        if len > self.cap() {
            return Err(BufferTooShortError);
        }

        let end = self.buf.len();
        Ok(&self.buf[end - len..end])
    }

    /// Advances the buffer's offset.
    pub fn skip(&mut self, skip: usize) -> Result<()> {
        if skip > self.cap() {
            return Err(BufferTooShortError);
        }

        self.off += skip;

        Ok(())
    }

    /// Returns the remaining capacity in the buffer.
    pub fn cap(&self) -> usize {
        self.buf.len() - self.off
    }

    /// Returns the total length of the buffer.
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Returns `true` if the buffer is empty.
    pub fn is_empty(&self) -> bool {
        self.buf.len() == 0
    }

    /// Returns the current offset of the buffer.
    pub fn off(&self) -> usize {
        self.off
    }

    /// Returns a reference to the internal buffer.
    pub fn buf(&self) -> &'a [u8] {
        self.buf
    }

    /// Copies the buffer from the current offset into a new `Vec<u8>`.
    pub fn to_vec(&self) -> Vec<u8> {
        self.as_ref().to_vec()
    }
}

impl AsRef<[u8]> for Octets<'_> {
    fn as_ref(&self) -> &[u8] {
        &self.buf[self.off..]
    }
}

/// A zero-copy mutable byte buffer.
///
/// Like `Octets` but mutable.
#[derive(Debug, PartialEq, Eq)]
pub struct OctetsMut<'a> {
    buf: &'a mut [u8],
    off: usize,
}

impl<'a> OctetsMut<'a> {
    /// Creates an `OctetsMut` from the given slice, without copying.
    ///
    /// Since there's no copy, the input slice needs to be mutable to allow
    /// modifications.
    pub fn with_slice(buf: &'a mut [u8]) -> Self {
        OctetsMut { buf, off: 0 }
    }

    /// Reads an unsigned 8-bit integer from the current offset and advances
    /// the buffer.
    pub fn get_u8(&mut self) -> Result<u8> {
        get_u!(self, u8, 1)
    }

    /// Reads an unsigned 8-bit integer from the current offset without
    /// advancing the buffer.
    pub fn peek_u8(&mut self) -> Result<u8> {
        peek_u!(self, u8, 1)
    }

    /// Writes an unsigned 8-bit integer at the current offset and advances
    /// the buffer.
    pub fn put_u8(&mut self, v: u8) -> Result<&mut [u8]> {
        put_u!(self, u8, v, 1)
    }

    /// Reads an unsigned 16-bit integer in network byte-order from the current
    /// offset and advances the buffer.
    pub fn get_u16(&mut self) -> Result<u16> {
        get_u!(self, u16, 2)
    }

    /// Writes an unsigned 16-bit integer in network byte-order at the current
    /// offset and advances the buffer.
    pub fn put_u16(&mut self, v: u16) -> Result<&mut [u8]> {
        put_u!(self, u16, v, 2)
    }

    /// Reads an unsigned 24-bit integer in network byte-order from the current
    /// offset and advances the buffer.
    pub fn get_u24(&mut self) -> Result<u32> {
        get_u!(self, u32, 3)
    }

    /// Writes an unsigned 24-bit integer in network byte-order at the current
    /// offset and advances the buffer.
    pub fn put_u24(&mut self, v: u32) -> Result<&mut [u8]> {
        put_u!(self, u32, v, 3)
    }

    /// Reads an unsigned 32-bit integer in network byte-order from the current
    /// offset and advances the buffer.
    pub fn get_u32(&mut self) -> Result<u32> {
        get_u!(self, u32, 4)
    }

    /// Writes an unsigned 32-bit integer in network byte-order at the current
    /// offset and advances the buffer.
    pub fn put_u32(&mut self, v: u32) -> Result<&mut [u8]> {
        put_u!(self, u32, v, 4)
    }

    /// Reads an unsigned 64-bit integer in network byte-order from the current
    /// offset and advances the buffer.
    pub fn get_u64(&mut self) -> Result<u64> {
        get_u!(self, u64, 8)
    }

    /// Writes an unsigned 64-bit integer in network byte-order at the current
    /// offset and advances the buffer.
    pub fn put_u64(&mut self, v: u64) -> Result<&mut [u8]> {
        put_u!(self, u64, v, 8)
    }

    /// Reads an unsigned variable-length integer in network byte-order from
    /// the current offset and advances the buffer.
    pub fn get_varint(&mut self) -> Result<u64> {
        let first = self.peek_u8()?;

        let len = varint_parse_len(first);

        if len > self.cap() {
            return Err(BufferTooShortError);
        }

        let out = match len {
            1 => u64::from(self.get_u8()?),

            2 => u64::from(self.get_u16()? & 0x3fff),

            4 => u64::from(self.get_u32()? & 0x3fffffff),

            8 => self.get_u64()? & 0x3fffffffffffffff,

            _ => unreachable!(),
        };

        Ok(out)
    }

    /// Writes an unsigned variable-length integer in network byte-order at the
    /// current offset and advances the buffer.
    pub fn put_varint(&mut self, v: u64) -> Result<&mut [u8]> {
        self.put_varint_with_len(v, varint_len(v))
    }

    /// Writes an unsigned variable-length integer of the specified length, in
    /// network byte-order at the current offset and advances the buffer.
    pub fn put_varint_with_len(
        &mut self, v: u64, len: usize,
    ) -> Result<&mut [u8]> {
        if self.cap() < len {
            return Err(BufferTooShortError);
        }

        let buf = match len {
            1 => self.put_u8(v as u8)?,

            2 => {
                let buf = self.put_u16(v as u16)?;
                buf[0] |= 0x40;
                buf
            },

            4 => {
                let buf = self.put_u32(v as u32)?;
                buf[0] |= 0x80;
                buf
            },

            8 => {
                let buf = self.put_u64(v)?;
                buf[0] |= 0xc0;
                buf
            },

            _ => panic!("value is too large for varint"),
        };

        Ok(buf)
    }

    /// Reads `len` bytes from the current offset without copying and advances
    /// the buffer.
    pub fn get_bytes(&mut self, len: usize) -> Result<Octets<'_>> {
        if self.cap() < len {
            return Err(BufferTooShortError);
        }

        let out = Octets {
            buf: &self.buf[self.off..self.off + len],
            off: 0,
        };

        self.off += len;

        Ok(out)
    }

    /// Reads `len` bytes from the current offset without copying and advances
    /// the buffer.
    pub fn get_bytes_mut(&mut self, len: usize) -> Result<OctetsMut<'_>> {
        if self.cap() < len {
            return Err(BufferTooShortError);
        }

        let out = OctetsMut {
            buf: &mut self.buf[self.off..self.off + len],
            off: 0,
        };

        self.off += len;

        Ok(out)
    }

    /// Reads `len` bytes from the current offset without copying and advances
    /// the buffer, where `len` is an unsigned 8-bit integer prefix.
    pub fn get_bytes_with_u8_length(&mut self) -> Result<Octets<'_>> {
        let len = self.get_u8()?;
        self.get_bytes(len as usize)
    }

    /// Reads `len` bytes from the current offset without copying and advances
    /// the buffer, where `len` is an unsigned 16-bit integer prefix in network
    /// byte-order.
    pub fn get_bytes_with_u16_length(&mut self) -> Result<Octets<'_>> {
        let len = self.get_u16()?;
        self.get_bytes(len as usize)
    }

    /// Reads `len` bytes from the current offset without copying and advances
    /// the buffer, where `len` is an unsigned variable-length integer prefix
    /// in network byte-order.
    pub fn get_bytes_with_varint_length(&mut self) -> Result<Octets<'_>> {
        let len = self.get_varint()?;
        self.get_bytes(len as usize)
    }

    /// Reads `len` bytes from the current offset without copying and without
    /// advancing the buffer.
    pub fn peek_bytes(&mut self, len: usize) -> Result<Octets<'_>> {
        if self.cap() < len {
            return Err(BufferTooShortError);
        }

        let out = Octets {
            buf: &self.buf[self.off..self.off + len],
            off: 0,
        };

        Ok(out)
    }

    /// Reads `len` bytes from the current offset without copying and without
    /// advancing the buffer.
    pub fn peek_bytes_mut(&mut self, len: usize) -> Result<OctetsMut<'_>> {
        if self.cap() < len {
            return Err(BufferTooShortError);
        }

        let out = OctetsMut {
            buf: &mut self.buf[self.off..self.off + len],
            off: 0,
        };

        Ok(out)
    }

    /// Writes `v` to the current offset.
    pub fn put_bytes(&mut self, v: &[u8]) -> Result<()> {
        let len = v.len();

        if self.cap() < len {
            return Err(BufferTooShortError);
        }

        if len == 0 {
            return Ok(());
        }

        self.as_mut()[..len].copy_from_slice(v);

        self.off += len;

        Ok(())
    }

    /// Writes `v` to the current offset after Huffman-encoding it.
    ///
    /// The Huffman code implemented is the one defined for HPACK (RFC7541).
    #[cfg(feature = "huffman_hpack")]
    pub fn put_huffman_encoded<const LOWER_CASE: bool>(
        &mut self, v: &[u8],
    ) -> Result<()> {
        <Self as OctetsWriter>::put_huffman_encoded::<LOWER_CASE>(self, v)
    }

    /// Rewinds the buffer offset by `len` elements.
    pub fn rewind(&mut self, len: usize) -> Result<()> {
        if self.off() < len {
            return Err(BufferTooShortError);
        }

        self.off -= len;

        Ok(())
    }

    /// Splits the buffer in two at the given absolute offset.
    pub fn split_at(
        &mut self, off: usize,
    ) -> Result<(OctetsMut<'_>, OctetsMut<'_>)> {
        if self.len() < off {
            return Err(BufferTooShortError);
        }

        let (left, right) = self.buf.split_at_mut(off);

        let first = OctetsMut { buf: left, off: 0 };

        let last = OctetsMut { buf: right, off: 0 };

        Ok((first, last))
    }

    /// Returns a slice of `len` elements from the current offset.
    pub fn slice(&'a mut self, len: usize) -> Result<&'a mut [u8]> {
        if len > self.cap() {
            return Err(BufferTooShortError);
        }

        Ok(&mut self.buf[self.off..self.off + len])
    }

    /// Returns a slice of `len` elements from the end of the buffer.
    pub fn slice_last(&'a mut self, len: usize) -> Result<&'a mut [u8]> {
        if len > self.cap() {
            return Err(BufferTooShortError);
        }

        let end = self.buf.len();
        Ok(&mut self.buf[end - len..end])
    }

    /// Advances the buffer's offset.
    pub fn skip(&mut self, skip: usize) -> Result<()> {
        if skip > self.cap() {
            return Err(BufferTooShortError);
        }

        self.off += skip;

        Ok(())
    }

    /// Returns the remaining capacity in the buffer.
    pub fn cap(&self) -> usize {
        self.buf.len() - self.off
    }

    /// Returns the total length of the buffer.
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Returns `true` if the buffer is empty.
    pub fn is_empty(&self) -> bool {
        self.buf.len() == 0
    }

    /// Returns the current offset of the buffer.
    pub fn off(&self) -> usize {
        self.off
    }

    /// Returns a reference to the internal buffer.
    pub fn buf(&self) -> &[u8] {
        self.buf
    }

    /// Copies the buffer from the current offset into a new `Vec<u8>`.
    pub fn to_vec(&self) -> Vec<u8> {
        self.as_ref().to_vec()
    }
}

impl AsRef<[u8]> for OctetsMut<'_> {
    fn as_ref(&self) -> &[u8] {
        &self.buf[self.off..]
    }
}

impl AsMut<[u8]> for OctetsMut<'_> {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.buf[self.off..]
    }
}

impl OctetsWriter for OctetsMut<'_> {
    type Error = BufferTooShortError;

    fn put_bytes(&mut self, v: &[u8]) -> Result<()> {
        OctetsMut::put_bytes(self, v)
    }
}

/// Returns how many bytes it would take to encode `v` as a variable-length
/// integer.
pub const fn varint_len(v: u64) -> usize {
    if v <= 63 {
        1
    } else if v <= 16383 {
        2
    } else if v <= 1_073_741_823 {
        4
    } else if v <= MAX_VAR_INT {
        8
    } else {
        unreachable!()
    }
}

/// Returns how long the variable-length integer is, given its first byte.
pub const fn varint_parse_len(first: u8) -> usize {
    match first >> 6 {
        0 => 1,
        1 => 2,
        2 => 4,
        3 => 8,
        _ => unreachable!(),
    }
}

/// Returns how long the Huffman encoding of the given buffer will be.
///
/// The Huffman code implemented is the one defined for HPACK (RFC7541).
#[cfg(feature = "huffman_hpack")]
pub fn huffman_encoding_len<const LOWER_CASE: bool>(src: &[u8]) -> Result<usize> {
    use self::huffman_table::ENCODE_TABLE;

    let mut bits: usize = 0;

    for &b in src {
        let b = if LOWER_CASE {
            b.to_ascii_lowercase()
        } else {
            b
        };

        let (nbits, _) = ENCODE_TABLE[b as usize];
        bits += nbits;
    }

    let mut len = bits / 8;

    if bits & 7 != 0 {
        len += 1;
    }

    if len > src.len() {
        return Err(BufferTooShortError);
    }

    Ok(len)
}

#[cfg(feature = "huffman_hpack")]
fn huffman_encode_with<const LOWER_CASE: bool, F, E>(
    src: &[u8], mut write: F,
) -> std::result::Result<(), E>
where
    F: FnMut(&[u8]) -> std::result::Result<(), E>,
{
    use self::huffman_table::ENCODE_TABLE;

    let mut bits: u64 = 0;
    let mut pending = 0;

    for &b in src {
        let b = if LOWER_CASE {
            b.to_ascii_lowercase()
        } else {
            b
        };
        let (nbits, code) = ENCODE_TABLE[b as usize];

        pending += nbits;

        if pending < 64 {
            // Have room for the new token.
            bits |= code << (64 - pending);
            continue;
        }

        pending -= 64;
        // Take only the bits that fit.
        bits |= code >> pending;
        write(&bits.to_be_bytes())?;

        bits = if pending == 0 {
            0
        } else {
            code << (64 - pending)
        };
    }

    if pending == 0 {
        return Ok(());
    }

    bits |= u64::MAX >> pending;
    // TODO: replace with `next_multiple_of(8)` when stable.
    pending = (pending + 7) & !7; // Round up to a byte.
    bits >>= 64 - pending;

    if pending >= 32 {
        pending -= 32;
        write(&((bits >> pending) as u32).to_be_bytes())?;
    }

    while pending > 0 {
        pending -= 8;
        write(&[(bits >> pending) as u8])?;
    }

    Ok(())
}

/// The functions in this mod test the compile time assertions in the
/// `put_u` and `peek_u` macros. If you compile this crate with
/// `--cfg test_invalid_len_compilation_fail`, e.g., by using
/// `cargo rustc  -- --cfg test_invalid_len_compilation_fail`
/// You will get two compiler errors
#[cfg(test_invalid_len_compilation_fail)]
pub mod fails_to_compile {
    use super::*;
    pub fn peek_invalid_fails_to_compile(b: &mut Octets) -> Result<u8> {
        peek_u!(b, u8, 2)
    }

    pub fn put_invalid_fails_to_compile<'a>(
        b: &'a mut OctetsMut, v: u8,
    ) -> Result<&'a mut [u8]> {
        put_u!(b, u8, v, 2)
    }
}

#[cfg(feature = "huffman_hpack")]
mod huffman_table;
