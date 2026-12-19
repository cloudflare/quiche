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

use std::fs;
use std::process::Command;

use serde_json::json;

#[test]
fn csv_keeps_distinct_paths_while_html_shortens_them() {
    let dir = tempfile::tempdir().unwrap();
    let prefix = format!("/{}", "a".repeat(78));
    let paths = [format!("{prefix}é-one"), format!("{prefix}é-two")];
    let header = json!({
        "file_schema": "urn:ietf:params:qlog:file:sequential",
        "serialization_format": "JSON-SEQ",
        "trace": {"vantage_point": {"type": "client"}, "event_schemas": []}
    });
    let mut trace = format!("\x1e{header}\n");
    for (i, path) in paths.iter().enumerate() {
        let event = json!({
            "time": i + 1,
            "name": "http3:frame_created",
            "data": {
                "stream_id": i * 4,
                "frame": {"frame_type": "headers", "headers": [
                    {"name": ":method", "value": "GET"},
                    {"name": ":path", "value": path}
                ]}
            }
        });
        trace.push_str(&format!("\x1e{event}\n"));
    }
    let end = json!({
        "time": 3,
        "name": "http3:frame_parsed",
        "data": {
            "stream_id": 4,
            "frame": {"frame_type": "headers", "headers": [
                {"name": ":status", "value": "204"}
            ]}
        }
    });
    trace.push_str(&format!("\x1e{end}\n"));
    fs::write(dir.path().join("paths.sqlog"), trace).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_qlog-dancer"))
        .current_dir(dir.path())
        .args([
            "--report-text",
            "--report-text-csv",
            "--report-html",
            "paths.sqlog",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");

    // The separate event list also contains the original paths.
    let stdout = String::from_utf8(output.stdout).unwrap();
    let (requests, _) = stdout.split_once("Qlog events").unwrap();
    let html =
        fs::read_to_string(dir.path().join("paths.sqlog-reports/requests.html"))
            .unwrap();
    for path in paths {
        assert!(requests.split(',').any(|field| field.trim() == path));
        assert!(!html.contains(&path));
    }
    assert_eq!(html.matches(&prefix).count(), 2);
    assert_eq!(html.matches("snip").count(), 2);
}
