//! Fixed-memory streaming UTF-8 validation and `git cat-file --batch` reader
//! (`hooks/Utf8-Encoding-Check/_streamvalidation.ps1` + `_batchreader.cs`).

use std::collections::{BTreeSet, HashMap};
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Instant;

use encoding_rs::{Decoder, DecoderResult, UTF_8};

use super::classification::{
    HEURISTIC_WINDOW_BYTES, binary_evidence_is_opaque, get_utf8_classification,
};

#[derive(Debug, Clone)]
pub struct Utf8ReadResult {
    pub class: String,
    pub failed: bool,
    pub failure: String,
}

impl Utf8ReadResult {
    fn ok(class: String) -> Self {
        Self {
            class,
            failed: false,
            failure: String::new(),
        }
    }

    fn err(reason: &str) -> Self {
        Self {
            class: String::new(),
            failed: true,
            failure: reason.to_owned(),
        }
    }
}

fn feed_utf8_decoder(decoder: &mut Decoder, bytes: &[u8], last: bool) -> bool {
    let mut dst = [0u8; 32768];
    let mut offset = 0usize;
    loop {
        let slice = &bytes[offset..];
        let (res, read, _) = decoder.decode_to_utf8_without_replacement(slice, &mut dst, last);
        offset += read;
        match res {
            DecoderResult::InputEmpty => return true,
            DecoderResult::OutputFull => continue,
            DecoderResult::Malformed(_, _) => return false,
        }
    }
}

fn classify_prefix_for_stream(prefix: &[u8], total_len: u64, max_full_bytes: u64) -> &'static str {
    let complete = total_len == prefix.len() as u64 && total_len <= max_full_bytes;
    if binary_evidence_is_opaque(prefix, complete) {
        return "binary";
    }
    let class = get_utf8_classification(
        prefix,
        total_len > prefix.len() as u64 || total_len > max_full_bytes,
    );
    if class == "oversized" || (total_len == 0 && class == "utf8") {
        if total_len > max_full_bytes {
            return "oversized";
        }
        if prefix.len() >= 3 && prefix[0] == 0xEF && prefix[1] == 0xBB && prefix[2] == 0xBF {
            return "utf8bom";
        }
        return "utf8";
    }
    class
}

/// Fixed-memory chunked UTF-8 classification for disk files (`Get-Utf8FileClassification`).
pub fn get_utf8_file_classification(
    path: &Path,
    max_full_bytes: u64,
    deadline: Instant,
) -> Utf8ReadResult {
    let Ok(mut file) = File::open(path) else {
        return Utf8ReadResult::err("open-failed");
    };
    let Ok(meta) = file.metadata() else {
        return Utf8ReadResult::err("metadata-failed");
    };
    let length = meta.len();
    let prefix_len = (HEURISTIC_WINDOW_BYTES as u64).min(length) as usize;
    let mut prefix = vec![0u8; prefix_len];
    if file.read_exact(&mut prefix).is_err() {
        return Utf8ReadResult::err("short-prefix");
    }

    let mut class = classify_prefix_for_stream(&prefix, length, max_full_bytes);
    let mut decoder: Option<Decoder> = if matches!(class, "utf8" | "utf8bom") {
        let mut dec = UTF_8.new_decoder_without_bom_handling();
        if !feed_utf8_decoder(&mut dec, &prefix, false) {
            class = "invalid";
            None
        } else {
            Some(dec)
        }
    } else {
        None
    };

    if decoder.is_none() {
        let ok_len = file.metadata().is_ok_and(|m| m.len() == length);
        if !ok_len {
            return Utf8ReadResult::err("concurrent-modification");
        }
        return Utf8ReadResult::ok(class.to_owned());
    }

    let mut remaining = length - prefix_len as u64;
    let mut buf = [0u8; 65536];
    while remaining > 0 {
        if Instant::now() >= deadline {
            return Utf8ReadResult::err("deadline");
        }
        let want = (buf.len() as u64).min(remaining) as usize;
        let Ok(n) = file.read(&mut buf[..want]) else {
            return Utf8ReadResult::err("read-failed");
        };
        if n == 0 {
            return Utf8ReadResult::err("eof");
        }
        remaining -= n as u64;
        if let Some(ref mut dec) = decoder
            && !feed_utf8_decoder(dec, &buf[..n], false)
        {
            return Utf8ReadResult::ok("invalid".to_owned());
        }
    }
    if let Some(ref mut dec) = decoder
        && !feed_utf8_decoder(dec, &[], true)
    {
        class = "invalid";
    }
    if file.metadata().is_ok_and(|m| m.len() != length) {
        return Utf8ReadResult::err("concurrent-modification");
    }
    Utf8ReadResult::ok(class.to_owned())
}

fn read_header_line<R: Read>(
    reader: &mut BufReader<R>,
    deadline: Instant,
) -> Result<String, &'static str> {
    let mut header = Vec::with_capacity(128);
    let mut byte = [0u8; 1];
    loop {
        if Instant::now() >= deadline {
            return Err("deadline");
        }
        let n = reader.read(&mut byte).map_err(|_| "short-header")?;
        if n == 0 {
            return Err("short-header");
        }
        if byte[0] == b'\n' {
            break;
        }
        if header.len() >= 128 || byte[0] > 127 {
            return Err("malformed-header");
        }
        header.push(byte[0]);
    }
    Ok(String::from_utf8_lossy(&header).into_owned())
}

fn is_valid_oid(oid: &str) -> bool {
    (oid.len() == 40 || oid.len() == 64)
        && oid
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn read_batch_frame<R: Read>(
    reader: &mut BufReader<R>,
    oid: &str,
    max_full_bytes: u64,
    deadline: Instant,
) -> Result<Utf8ReadResult, &'static str> {
    let text = read_header_line(reader, deadline)?;
    if text == format!("{oid} missing") {
        return Err("missing-object");
    }
    let start = format!("{oid} blob ");
    let Some(digits) = text.strip_prefix(&start) else {
        return Err("malformed-header");
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err("malformed-header");
    }
    let size: u64 = digits.parse().map_err(|_| "malformed-header")?;

    let prefix_len = (HEURISTIC_WINDOW_BYTES as u64).min(size) as usize;
    let mut prefix = vec![0u8; prefix_len];
    reader.read_exact(&mut prefix).map_err(|_| "short-body")?;

    let mut class = classify_prefix_for_stream(&prefix, size, max_full_bytes);
    let mut decoder: Option<Decoder> = if matches!(class, "utf8" | "utf8bom") {
        let mut dec = UTF_8.new_decoder_without_bom_handling();
        if !feed_utf8_decoder(&mut dec, &prefix, false) {
            class = "invalid";
            None
        } else {
            Some(dec)
        }
    } else {
        None
    };

    let mut left = size - prefix_len as u64;
    let mut buf = [0u8; 65536];
    while left > 0 {
        if Instant::now() >= deadline {
            return Err("deadline");
        }
        let want = (buf.len() as u64).min(left) as usize;
        let n = reader.read(&mut buf[..want]).map_err(|_| "short-body")?;
        if n == 0 {
            return Err("short-body");
        }
        left -= n as u64;
        if let Some(ref mut dec) = decoder
            && !feed_utf8_decoder(dec, &buf[..n], false)
        {
            class = "invalid";
            decoder = None;
        }
    }
    if let Some(ref mut dec) = decoder
        && !feed_utf8_decoder(dec, &[], true)
    {
        class = "invalid";
    }
    let mut delim = [0u8; 1];
    if reader.read(&mut delim).map_err(|_| "missing-delimiter")? != 1 || delim[0] != b'\n' {
        return Err("missing-delimiter");
    }
    Ok(Utf8ReadResult::ok(class.to_owned()))
}

/// Validates a batch of Git blob SHAs via `git cat-file --batch` (`Read-GitBlobsBatch`).
pub fn read_git_blobs_batch(
    cwd: &Path,
    blob_shas: &[String],
    max_full_bytes: u64,
    deadline: Instant,
) -> HashMap<String, Utf8ReadResult> {
    let mut results = HashMap::new();
    for sha in blob_shas {
        results.insert(sha.clone(), Utf8ReadResult::err("invalid-object-id"));
    }
    let valid: Vec<String> = blob_shas
        .iter()
        .filter(|s| is_valid_oid(s))
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if valid.is_empty() {
        return results;
    }
    if Instant::now() >= deadline {
        for sha in &valid {
            results.insert(sha.clone(), Utf8ReadResult::err("deadline"));
        }
        return results;
    }

    let mut child = match Command::new("git")
        .arg("-C")
        .arg(cwd)
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => {
            for sha in &valid {
                results.insert(sha.clone(), Utf8ReadResult::err("process-start"));
            }
            return results;
        }
    };

    let outcome = (|| -> Result<HashMap<String, Utf8ReadResult>, &'static str> {
        let mut stdin = child.stdin.take().ok_or("process-start")?;
        let stdout = child.stdout.take().ok_or("process-start")?;

        // Stream SHAs on a scoped writer thread so stdout pipe backpressure never deadlocks `git cat-file --batch`.
        std::thread::scope(|scope| {
            let valid_shas: &[String] = &valid;
            let writer_handle = scope.spawn(move || -> Result<(), &'static str> {
                for sha in valid_shas {
                    writeln!(stdin, "{sha}").map_err(|_| "transport")?;
                }
                stdin.flush().map_err(|_| "transport")?;
                drop(stdin);
                Ok(())
            });

            let mut reader = BufReader::with_capacity(65536, stdout);
            let mut out = HashMap::new();
            let mut read_err: Option<&'static str> = None;
            for sha in &valid {
                match read_batch_frame(&mut reader, sha, max_full_bytes, deadline) {
                    Ok(res) => {
                        out.insert(sha.clone(), res);
                    }
                    Err(err) => {
                        read_err = Some(err);
                        break;
                    }
                }
            }
            if read_err.is_none() {
                let mut trailing = [0u8; 1];
                if reader.read(&mut trailing).unwrap_or(0) != 0 {
                    read_err = Some("trailing-output");
                }
            }
            if read_err.is_some() {
                drop(reader);
                let _ = child.kill();
            }
            let write_res = writer_handle.join().map_err(|_| "transport")?;
            if let Some(err) = read_err {
                return Err(err);
            }
            write_res?;
            Ok(out)
        })
    })();

    if outcome.is_err() {
        let _ = child.kill();
    }
    let status_ok = child.wait().is_ok_and(|s| s.success());
    match outcome {
        Ok(map) if status_ok => {
            for (k, v) in map {
                results.insert(k, v);
            }
        }
        Ok(_) => {
            for sha in &valid {
                results.insert(sha.clone(), Utf8ReadResult::err("process-exit"));
            }
        }
        Err(reason) => {
            let _ = child.kill();
            let _ = child.wait();
            for sha in &valid {
                results.insert(sha.clone(), Utf8ReadResult::err(reason));
            }
        }
    }
    results
}
