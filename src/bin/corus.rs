//! CORUS command line: validate rules, evaluate raw HTTP requests, benchmark.
use corus::Waf;
use std::io::Read;
use std::process::ExitCode;
use std::time::Instant;

const USAGE: &str = "CORUS - memory-safe, linear-time WAF engine (SecLang / OWASP CRS compatible)

usage:
  corus check -c <rules.conf> [-c more.conf ...]
  corus eval  -c <rules.conf> [-r request.http]     raw HTTP request from a file or stdin; prints JSON
  corus bench -c <rules.conf> [-n requests] [-t threads]
  corus proxy -c <rules.conf> --listen 127.0.0.1:8080 --upstream 127.0.0.1:80
              [--workers 512] [--max-conns-per-ip 64] [--max-buffered-mb 1024]
              [--body-min-rate 0] [--trusted-chain] [--allow-connect]
              [--allow-encoded-bodies] [--reload-check-secs 0]
  corus version";

struct Args {
    cmd: String,
    confs: Vec<String>,
    request: Option<String>,
    n: usize,
    threads: usize,
    listen: String,
    upstream: String,
    workers: usize,
    per_ip: usize,
    max_buffered_mb: usize,
    body_min_rate: usize,
    forwarded_for: bool,
    allow_connect: bool,
    allow_encoded: bool,
    reload_secs: u64,
}

fn parse_args() -> Result<Args, String> {
    let mut it = std::env::args().skip(1);
    let cmd = it.next().ok_or(USAGE)?;
    let mut a = Args {
        cmd,
        confs: Vec::new(),
        request: None,
        n: 20_000,
        threads: 1,
        listen: "127.0.0.1:8080".into(),
        upstream: "127.0.0.1:80".into(),
        workers: 512,
        per_ip: 64,
        max_buffered_mb: 1024,
        body_min_rate: 0,
        // Fail closed: the proxy is the edge by default, so client
        // identity headers are dropped and replaced with the peer seen.
        // Passing them through (--trusted-chain) is the explicit opt-in,
        // matching the library default.
        forwarded_for: true,
        allow_connect: false,
        allow_encoded: false,
        reload_secs: 0,
    };
    while let Some(x) = it.next() {
        let mut val = || it.next().ok_or(format!("missing value for {x}"));
        match x.as_str() {
            "-c" | "--config" => a.confs.push(val()?),
            "-r" | "--request" => a.request = Some(val()?),
            "-n" => a.n = val()?.parse().map_err(|_| "bad -n")?,
            "-t" => a.threads = val()?.parse().map_err(|_| "bad -t")?,
            "--listen" => a.listen = val()?,
            "--upstream" => a.upstream = val()?,
            "--workers" => a.workers = val()?.parse().map_err(|_| "bad --workers")?,
            "--max-conns-per-ip" => a.per_ip = val()?.parse().map_err(|_| "bad --max-conns-per-ip")?,
            "--max-buffered-mb" => a.max_buffered_mb = val()?.parse().map_err(|_| "bad --max-buffered-mb")?,
            "--body-min-rate" => a.body_min_rate = val()?.parse().map_err(|_| "bad --body-min-rate")?,
            // Accepted for compatibility; edge mode is already the default.
            "--forwarded-for" => a.forwarded_for = true,
            "--trusted-chain" => a.forwarded_for = false,
            "--allow-connect" => a.allow_connect = true,
            "--allow-encoded-bodies" => a.allow_encoded = true,
            "--reload-check-secs" => a.reload_secs = val()?.parse().map_err(|_| "bad --reload-check-secs")?,
            _ => return Err(format!("unknown argument {x}\n\n{USAGE}")),
        }
    }
    Ok(a)
}

fn load(confs: &[String]) -> Result<Waf, String> {
    if confs.is_empty() {
        return Err("at least one -c <rules.conf> is required".into());
    }
    let mut b = Waf::builder();
    for c in confs {
        b = b.file(c).map_err(|e| e.to_string())?;
    }
    b.build().map_err(|e| e.to_string())
}

/// Minimal raw HTTP/1.x request parser for `corus eval` (supports chunked bodies).
struct RawRequest {
    method: String,
    uri: Vec<u8>,
    proto: String,
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    body: Vec<u8>,
}

fn parse_raw(data: &[u8]) -> Result<RawRequest, String> {
    let head_end = data
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| (p, p + 4))
        .or_else(|| data.windows(2).position(|w| w == b"\n\n").map(|p| (p, p + 2)))
        .unwrap_or((data.len(), data.len()));
    let head = &data[..head_end.0];
    let mut lines = head.split(|&b| b == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let rl = lines.next().ok_or("empty request")?;
    let parts: Vec<&[u8]> = rl.splitn(3, |&b| b == b' ').collect();
    if parts.len() < 2 {
        return Err("invalid request line".into());
    }
    let mut headers = Vec::new();
    for l in lines {
        if let Some(p) = l.iter().position(|&b| b == b':') {
            headers.push((l[..p].to_vec(), corus::body::trim_ws(&l[p + 1..]).to_vec()));
        }
    }
    let mut body = data[head_end.1.min(data.len())..].to_vec();
    let chunked = headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case(b"transfer-encoding") && v.eq_ignore_ascii_case(b"chunked"));
    if chunked {
        let mut out = Vec::new();
        let mut i = 0;
        while let Some(p) = body[i..].windows(2).position(|w| w == b"\r\n") {
            let size_line = &body[i..i + p];
            let size_hex = size_line.split(|&b| b == b';').next().unwrap_or(b"");
            let size = usize::from_str_radix(std::str::from_utf8(size_hex).unwrap_or("0").trim(), 16)
                .map_err(|_| "bad chunk size")?;
            i += p + 2;
            if size == 0 {
                break;
            }
            let end = i.saturating_add(size).min(body.len());
            out.extend_from_slice(&body[i..end]);
            i = end.saturating_add(2);
            if i >= body.len() {
                break;
            }
        }
        body = out;
    }
    Ok(RawRequest {
        method: String::from_utf8_lossy(parts[0]).into_owned(),
        uri: parts[1].to_vec(),
        proto: parts
            .get(2)
            .map(|p| String::from_utf8_lossy(p).into_owned())
            .unwrap_or_else(|| "HTTP/1.1".into()),
        headers,
        body,
    })
}

fn run_request(waf: &Waf, r: &RawRequest) -> corus::Transaction {
    let mut tx = waf.new_transaction();
    tx.process_connection("127.0.0.1", 50000, "127.0.0.1", 80);
    tx.process_uri(&r.uri, &r.method, &r.proto);
    for (k, v) in &r.headers {
        tx.add_request_header(k, v);
    }
    if tx.process_request_headers().is_none() && tx.write_request_body(&r.body).is_none() {
        tx.process_request_body();
    }
    tx.process_logging();
    tx
}

fn corpus() -> Vec<RawRequest> {
    let mk = |m: &str, uri: &str, ct: Option<&str>, body: &str| RawRequest {
        method: m.into(),
        uri: uri.as_bytes().to_vec(),
        proto: "HTTP/1.1".into(),
        headers: {
            let mut h = vec![
                (b"Host".to_vec(), b"shop.example.com".to_vec()),
                (
                    b"User-Agent".to_vec(),
                    b"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36".to_vec(),
                ),
                (
                    b"Accept".to_vec(),
                    b"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8".to_vec(),
                ),
                (b"Accept-Language".to_vec(), b"pt-BR,pt;q=0.9,en;q=0.8".to_vec()),
                (
                    b"Cookie".to_vec(),
                    b"session=8f14e45fceea167a5a36dedd4bea2543; theme=dark; _ga=GA1.2.1234567890.1700000000".to_vec(),
                ),
            ];
            if let Some(c) = ct {
                h.push((b"Content-Type".to_vec(), c.as_bytes().to_vec()));
                h.push((b"Content-Length".to_vec(), body.len().to_string().into_bytes()));
            }
            h
        },
        body: body.as_bytes().to_vec(),
    };
    vec![
        mk("GET", "/", None, ""),
        mk("GET", "/products?category=books&sort=price_asc&page=3", None, ""),
        mk(
            "GET",
            "/search?q=how+to+select+the+best+laptop+for+programming&lang=pt-BR",
            None,
            "",
        ),
        mk("GET", "/static/js/app.3f9a1c.min.js", None, ""),
        mk(
            "POST",
            "/login",
            Some("application/x-www-form-urlencoded"),
            "username=maria.silva%40example.com&password=Tr0ub4dor%263&remember=on",
        ),
        mk(
            "POST",
            "/api/v1/orders",
            Some("application/json"),
            r#"{"customer":{"id":4821,"name":"Ana Example","email":"ana@example.com"},"items":[{"sku":"BK-001","qty":2,"price":39.9},{"sku":"MG-777","qty":1,"price":12.5}],"notes":"Deliver after 6pm, please."}"#,
        ),
        mk("GET", "/api/v1/users/4821/addresses?fields=street,city,zip", None, ""),
        mk(
            "POST",
            "/comments",
            Some("application/x-www-form-urlencoded"),
            "post_id=99&author=Ana&text=Great+article!+I+didn%27t+know+that+SQL+UNION+queries+were+so+powerful.",
        ),
        mk(
            "GET",
            "/?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--",
            None,
            "",
        ),
        mk(
            "GET",
            "/search?q=%3Cscript%3Ealert(document.cookie)%3C/script%3E",
            None,
            "",
        ),
    ]
}

fn bench(waf: &Waf, n: usize, threads: usize) {
    let reqs = corpus();
    for r in &reqs {
        run_request(waf, r);
    }
    let per = n / threads.max(1);
    let start = Instant::now();
    let results: Vec<(Vec<u64>, usize)> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..threads.max(1))
            .map(|t| {
                let reqs = &reqs;
                s.spawn(move || {
                    let mut lat = Vec::with_capacity(per);
                    let mut blocked = 0;
                    for i in 0..per {
                        let r = &reqs[(i + t) % reqs.len()];
                        let t0 = Instant::now();
                        let tx = run_request(waf, r);
                        lat.push(t0.elapsed().as_nanos() as u64);
                        if tx.interruption().is_some() {
                            blocked += 1;
                        }
                    }
                    (lat, blocked)
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap_or_default()).collect()
    });
    let wall = start.elapsed();
    let mut all: Vec<u64> = results.iter().flat_map(|(l, _)| l.iter().copied()).collect();
    let blocked: usize = results.iter().map(|(_, b)| b).sum();
    all.sort_unstable();
    let pct = |p: f64| {
        all.get(((all.len() as f64 * p) as usize).min(all.len().saturating_sub(1)))
            .copied()
            .unwrap_or(0) as f64
            / 1000.0
    };
    let total = all.len();
    println!("rules loaded      : {}", waf.rule_count());
    println!(
        "requests          : {total} ({} distinct, {} threads)",
        reqs.len(),
        threads
    );
    println!(
        "blocked           : {blocked} ({:.1}%)",
        blocked as f64 * 100.0 / total.max(1) as f64
    );
    println!("throughput        : {:.0} req/s", total as f64 / wall.as_secs_f64());
    println!(
        "latency p50 / p95 / p99 : {:.1} / {:.1} / {:.1} µs",
        pct(0.50),
        pct(0.95),
        pct(0.99)
    );
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    if args.cmd == "version" || args.cmd == "--version" {
        println!("corus {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if args.cmd == "help" || args.cmd == "--help" || args.cmd == "-h" {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let t0 = Instant::now();
    let waf = match load(&args.confs) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    match args.cmd.as_str() {
        "check" => {
            println!(
                "OK: {} rules compiled in {:.1} ms",
                waf.rule_count(),
                t0.elapsed().as_secs_f64() * 1000.0
            );
            ExitCode::SUCCESS
        }
        "eval" => {
            let mut data = Vec::new();
            let res = match &args.request {
                Some(f) => std::fs::read(f).map(|d| data = d),
                None => std::io::stdin().read_to_end(&mut data).map(|_| ()),
            };
            if let Err(e) = res {
                eprintln!("error: {e}");
                return ExitCode::from(1);
            }
            match parse_raw(&data) {
                Ok(r) => {
                    let tx = run_request(&waf, &r);
                    println!("{}", tx.audit_json());
                    if tx.interruption().is_some() {
                        ExitCode::from(3)
                    } else {
                        ExitCode::SUCCESS
                    }
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "bench" => {
            bench(&waf, args.n, args.threads);
            ExitCode::SUCCESS
        }
        "proxy" => {
            let cfg = corus::proxy::ProxyConfig {
                listen: args.listen.clone(),
                upstream: args.upstream.clone(),
                workers: args.workers,
                max_conns_per_ip: args.per_ip,
                max_buffered: args.max_buffered_mb.saturating_mul(1 << 20),
                body_min_rate: args.body_min_rate,
                forwarded_for: args.forwarded_for,
                allow_connect: args.allow_connect,
                reject_encoded_bodies: !args.allow_encoded,
                ..Default::default()
            };
            eprintln!("corus proxy {} -> {}", cfg.listen, cfg.upstream);
            let rw = std::sync::Arc::new(corus::ReloadableWaf::new(waf));
            if args.reload_secs > 0 {
                spawn_reloader(rw.clone(), args.confs.clone(), args.reload_secs);
            }
            match corus::proxy::serve_reloadable(rw, cfg) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

/// Polls the -c files' modification times; recompiles on change and swaps
/// the rules in only if they compile (a broken edit keeps the old rules).
fn spawn_reloader(rw: std::sync::Arc<corus::ReloadableWaf>, confs: Vec<String>, secs: u64) {
    let stamp = |c: &[String]| -> Vec<Option<std::time::SystemTime>> {
        c.iter()
            .map(|p| std::fs::metadata(p).and_then(|m| m.modified()).ok())
            .collect()
    };
    std::thread::spawn(move || {
        let mut last = stamp(&confs);
        loop {
            std::thread::sleep(std::time::Duration::from_secs(secs));
            let now = stamp(&confs);
            if now == last {
                continue;
            }
            last = now;
            let reload = rw.reload(|| {
                load(&confs).map_err(|msg| corus::Error {
                    file: String::new(),
                    line: 0,
                    msg,
                })
            });
            match reload {
                Ok(g) => eprintln!("corus: rules reloaded (generation {g})"),
                Err(e) => eprintln!("corus: reload rejected, keeping previous rules: {e}"),
            }
        }
    });
}
