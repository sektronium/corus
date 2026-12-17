//! Batch harness v2: stdin lines "REQ_B64 RESP_B64" (resp may be "-").
//! Prints "status=N ids=..." per case. Raw bytes preserved exactly.
use std::io::Read;

fn b64(s: &str) -> Vec<u8> {
    let mut table = [255u8; 256];
    for (i, c) in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        .iter()
        .enumerate()
    {
        table[*c as usize] = i as u8;
    }
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0;
    for &c in s.as_bytes() {
        if c == b'=' {
            break;
        }
        let v = table[c as usize];
        if v == 255 {
            continue;
        }
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

fn split_head(bytes: &[u8]) -> Option<(Vec<String>, Vec<u8>)> {
    let pos = bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| (p, 4))
        .or_else(|| bytes.windows(2).position(|w| w == b"\n\n").map(|p| (p, 2)))?;
    let head = String::from_utf8_lossy(&bytes[..pos.0]).into_owned();
    Some((
        head.lines().map(|l| l.to_string()).collect(),
        bytes[pos.0 + pos.1..].to_vec(),
    ))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut b = corus::Waf::builder();
    for c in &args {
        b = b.file(c).expect("load conf");
    }
    let waf = b.build().expect("build waf");
    let mut data = String::new();
    std::io::stdin().read_to_string(&mut data).unwrap();
    for line in data.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let mut it = line.split_whitespace();
        let req = b64(it.next().unwrap_or(""));
        let resp_s = it.next().unwrap_or("-");
        let Some((lines, body)) = split_head(&req) else {
            println!("PARSE_ERROR");
            continue;
        };
        let first = lines.first().cloned().unwrap_or_default();
        let parts: Vec<&str> = first.splitn(3, ' ').collect();
        if parts.len() < 2 {
            println!("PARSE_ERROR");
            continue;
        }
        let mut tx = waf.new_transaction();
        tx.process_connection("127.0.0.1", 50000, "127.0.0.1", 80);
        tx.process_uri(
            parts[1].as_bytes(),
            parts[0],
            parts.get(2).copied().unwrap_or("HTTP/1.1"),
        );
        for line in &lines[1..] {
            if let Some((k, v)) = line.split_once(':') {
                tx.add_request_header(k.trim().as_bytes(), v.trim().as_bytes());
            } else if !line.is_empty() {
                tx.add_request_header(line.as_bytes(), b"");
            }
        }
        let mut intr = tx.process_request_headers();
        if intr.is_none() {
            // Chunked bodies: decode for inspection (wire form kept in head).
            let decoded = decode_chunked(&body).unwrap_or_else(|| body.clone());
            tx.write_request_body(&decoded);
            intr = tx.process_request_body();
        }
        if resp_s != "-" {
            let resp = b64(resp_s);
            if let Some((rlines, rbody)) = split_head(&resp) {
                let status: u16 = rlines
                    .first()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(200);
                for line in &rlines[1..] {
                    if let Some((k, v)) = line.split_once(':') {
                        tx.add_response_header(k.trim().as_bytes(), v.trim().as_bytes());
                    }
                }
                if intr.is_none() {
                    intr = tx.process_response_headers(status, "HTTP/1.1");
                } else {
                    tx.process_response_headers(status, "HTTP/1.1");
                }
                tx.write_response_body(&rbody);
                if let Some(i) = tx.process_response_body() {
                    intr = Some(i);
                }
            }
        } else {
            tx.process_response_headers(200, "HTTP/1.1");
            tx.process_response_body();
        }
        tx.process_logging();
        let ids: Vec<String> = tx.matched_rules().iter().map(|m| m.id.to_string()).collect();
        println!("status={} ids={}", intr.map(|i| i.status).unwrap_or(0), ids.join(","));
    }
}

fn decode_chunked(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let eol = data[pos..].windows(2).position(|w| w == b"\r\n")? + pos;
        let size =
            usize::from_str_radix(std::str::from_utf8(&data[pos..eol]).ok()?.split(';').next()?.trim(), 16).ok()?;
        pos = eol + 2;
        if size == 0 {
            return Some(out);
        }
        if data.len() < pos + size {
            return None;
        }
        out.extend_from_slice(&data[pos..pos + size]);
        pos += size + 2;
    }
}
