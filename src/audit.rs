//! Audit log writer. Every entry is one JSON object per line with *all* control
//! characters escaped, so request data can never forge or split log records.

use std::fs::{File, OpenOptions};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

pub struct AuditWriter {
    out: File,
    errors: AtomicU64,
    last_error: Mutex<Option<String>>,
}

impl AuditWriter {
    pub fn open(path: &Path) -> std::io::Result<AuditWriter> {
        let f = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(AuditWriter {
            out: f,
            errors: AtomicU64::new(0),
            last_error: Mutex::new(None),
        })
    }

    /// Writes one line. Returns false on failure (e.g. /dev/full, disk
    /// full): the failure is counted and the last error kept, never
    /// silently swallowed -- a WAF that stops auditing must be visible.
    /// Unbuffered on purpose: every record was flushed immediately anyway,
    /// and a buffered writer would retry/duplicate after a failed flush.
    ///
    /// No lock around the write: the file is opened O_APPEND and the
    /// whole line (plus newline, one vectored write, no copy) goes out
    /// in a single write syscall in the normal case, so concurrent
    /// writers append whole lines without serializing on a mutex --
    /// the kernel's append positioning is the synchronization. Only a
    /// partial write (disk full, signal) loops for the remainder.
    pub fn write(&self, line: &str) -> bool {
        use std::io::{IoSlice, Write};
        let slices = [IoSlice::new(line.as_bytes()), IoSlice::new(b"\n")];
        let mut out = &self.out;
        match out.write_vectored(&slices) {
            Ok(n) if n == line.len() + 1 => true,
            Ok(mut n) => {
                // Partial write: finish the line, counting any error.
                loop {
                    let rest: Vec<u8> = slices.iter().flat_map(|s| s.iter().copied()).skip(n).collect();
                    match out.write(&rest) {
                        Ok(0) => {
                            self.record_error("audit write returned 0 bytes");
                            return false;
                        }
                        Ok(m) => {
                            n += m;
                            if n > line.len() {
                                return true;
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(e) => {
                            self.record_error(&e.to_string());
                            return false;
                        }
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => self.write(line),
            Err(e) => {
                self.record_error(&e.to_string());
                false
            }
        }
    }

    fn record_error(&self, msg: &str) {
        self.errors.fetch_add(1, Ordering::Relaxed);
        *self.last_error.lock().unwrap_or_else(|e| e.into_inner()) = Some(msg.to_string());
    }

    pub fn error_count(&self) -> u64 {
        self.errors.load(Ordering::Relaxed)
    }

    pub fn last_error(&self) -> Option<String> {
        self.last_error.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

/// Appends `s` as a JSON string literal (with quotes). Invalid UTF-8 is replaced
/// with U+FFFD; every C0 control, DEL, U+2028 and U+2029 are escaped.
pub fn json_str(out: &mut String, s: &[u8]) {
    out.push('"');
    for c in String::from_utf8_lossy(s).chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f || c == '\u{2028}' || c == '\u{2029}' => {
                out.push_str(&format!("\\u{:04x}", c as u32))
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Small helper to build JSON objects without a serializer dependency.
pub struct Obj {
    buf: String,
    first: bool,
}

impl Obj {
    pub fn new() -> Obj {
        Obj {
            buf: String::from("{"),
            first: true,
        }
    }
    fn key(&mut self, k: &str) {
        if !self.first {
            self.buf.push(',');
        }
        self.first = false;
        json_str(&mut self.buf, k.as_bytes());
        self.buf.push(':');
    }
    pub fn str(mut self, k: &str, v: &[u8]) -> Obj {
        self.key(k);
        json_str(&mut self.buf, v);
        self
    }
    pub fn num(mut self, k: &str, v: i64) -> Obj {
        self.key(k);
        self.buf.push_str(&v.to_string());
        self
    }
    pub fn bool(mut self, k: &str, v: bool) -> Obj {
        self.key(k);
        self.buf.push_str(if v { "true" } else { "false" });
        self
    }
    pub fn raw(mut self, k: &str, json: &str) -> Obj {
        self.key(k);
        self.buf.push_str(json);
        self
    }
    pub fn end(mut self) -> String {
        self.buf.push('}');
        self.buf
    }
}

impl Default for Obj {
    fn default() -> Self {
        Obj::new()
    }
}

pub fn json_array(items: &[String]) -> String {
    let mut s = String::from("[");
    s.push_str(&items.join(","));
    s.push(']');
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn write_errors_counted() {
        let w = AuditWriter::open(Path::new("/dev/full")).unwrap();
        assert!(!w.write("{\"x\":1}"));
        assert_eq!(w.error_count(), 1);
        assert!(w.last_error().is_some());
    }
    #[test]
    fn no_log_forging() {
        let mut s = String::new();
        json_str(&mut s, b"evil\r\n{\"forged\":1}\x00\x1b[31m\xff");
        assert!(!s.contains('\n') && !s.contains('\r') && !s.contains('\x1b'));
        assert_eq!(s, "\"evil\\r\\n{\\\"forged\\\":1}\\u0000\\u001b[31m\u{fffd}\"");
    }
}
