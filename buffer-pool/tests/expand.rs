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

//! Kept apart from the unit tests, which check process-wide buffer metrics.

use buffer_pool::ConsumeBuffer;
use buffer_pool::Reuse;

#[test]
fn expand_does_not_expose_previous_contents() {
    let mut buf = ConsumeBuffer::from_vec(vec![0xff; 64]);
    assert!(buf.reuse(64));

    buf.extend(&[1, 2, 3]);
    buf.expand(64);

    assert_eq!(buf[..3], [1, 2, 3]);
    assert_eq!(buf[3..], [0; 61]);
}

#[test]
fn expand_sets_total_length() {
    let mut buf = ConsumeBuffer::from_vec(vec![1, 2, 3, 4]);
    buf.pop_front(2);

    buf.expand(6);
    assert_eq!(buf[..], [3, 4, 0, 0]);

    buf.expand(3);
    assert_eq!(buf[..], [3]);
}
