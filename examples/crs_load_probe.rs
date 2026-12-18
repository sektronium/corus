//! CRS load-time probe: builds the full ruleset N times and reports
//! per-build milliseconds. Usage:
//!   cargo run --release --example crs_load_probe -- <staging-root> <pl> <iters>
//! where <staging-root>/crs holds crs-setup-pl<pl>.conf and rules/*.conf.
use std::time::Instant;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let root = args.get(1).map(String::as_str).unwrap_or(".");
    let pl = args.get(2).map(String::as_str).unwrap_or("4");
    let iters: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(9);
    let directives = format!(
        "SecRuleEngine On\n\
         SecRequestBodyAccess On\n\
         SecResponseBodyAccess On\n\
         SecResponseBodyMimeType text/plain text/html text/xml application/json\n\
         SecRequestBodyLimit 13107200\n\
         SecRequestBodyNoFilesLimit 1048576\n\
         SecRequestBodyLimitAction Reject\n\
         SecResponseBodyLimit 524288\n\
         SecResponseBodyLimitAction ProcessPartial\n\
         SecAuditEngine Off\n\
         Include {root}/crs/crs-setup-pl{pl}.conf\n\
         Include {root}/crs/rules/*.conf\n"
    );
    let mut times = Vec::new();
    for i in 0..iters {
        let t0 = Instant::now();
        let waf = corus::Waf::new(&directives).expect("CRS load");
        let dt = t0.elapsed();
        if i == 0 {
            println!("rules={} shared_scan={:?}", waf.rule_count(), waf.shared_scan_stats());
        }
        times.push(dt.as_secs_f64() * 1e3);
        std::hint::black_box(&waf);
    }
    let mut sorted = times.clone();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    println!(
        "load_ms iters={} min={:.1} median={:.1} max={:.1} all={:?}",
        iters,
        sorted[0],
        sorted[sorted.len() / 2],
        sorted[sorted.len() - 1],
        times.iter().map(|t| format!("{t:.0}")).collect::<Vec<_>>()
    );
}
