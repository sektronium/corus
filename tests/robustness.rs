//! Randomized robustness tests: arbitrary bytes through every parser and phase
//! must never panic, hang or allocate without bound.
use corus::Waf;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn bytes(&mut self, max: usize, alphabet: &[u8]) -> Vec<u8> {
        let n = self.below(max + 1);
        (0..n).map(|_| alphabet[self.below(alphabet.len())]).collect()
    }
}

const ALPHA: &[u8] = b"aZ0'\"<>/\\%&=;:,.-_ \t\r\n\x00\x01\x7f\xff\xc2\xa0{}[]()*#@!?+$^|~`uU";

fn waf() -> Waf {
    Waf::new(
        r#"SecRuleEngine On
SecRequestBodyAccess On
SecResponseBodyAccess On
CorusStrictMode Off
SecRule ARGS|ARGS_NAMES|REQUEST_COOKIES|REQUEST_HEADERS|FILES|XML:/*|REQUEST_BODY "@detectSQLi" "id:1,phase:2,pass,log,capture,t:none,t:urlDecodeUni,t:htmlEntityDecode,t:jsDecode,t:cssDecode,t:normalizePathWin,t:cmdLine,t:removeComments,t:base64DecodeExt,t:hexDecode,t:sqlHexDecode,setvar:tx.score=+5"
SecRule ARGS|REQUEST_BODY "@detectXSS" "id:2,phase:2,pass,log,setvar:tx.score=+5"
SecRule ARGS "@rx (?i)(?:union|select|<script|\.\./)" "id:3,phase:2,pass,log,capture,multiMatch,t:lowercase,t:compressWhitespace"
SecRule REQUEST_URI|REQUEST_FILENAME|QUERY_STRING "@pm ../ <script etc/passwd" "id:4,phase:1,pass,log"
SecRule TX:score "@ge 10" "id:5,phase:2,deny""#,
    )
    .unwrap()
}

#[test]
fn random_requests_never_panic() {
    let w = waf();
    let mut r = Rng(0xC0FFEE);
    let cts: [&[u8]; 6] = [
        b"application/x-www-form-urlencoded",
        b"application/json",
        b"multipart/form-data; boundary=XyZ",
        b"text/xml",
        b"text/plain",
        b"multipart/form-data; boundary=\"",
    ];
    for i in 0..4000 {
        let mut tx = w.new_transaction();
        let mut uri = b"/".to_vec();
        uri.extend(r.bytes(80, ALPHA));
        tx.process_uri(&uri, "POST", "HTTP/1.1");
        for _ in 0..r.below(6) {
            let k = r.bytes(12, b"abcXYZ-_\x00:");
            let v = r.bytes(60, ALPHA);
            tx.add_request_header(&k, &v);
        }
        tx.add_request_header(b"Cookie", &r.bytes(60, ALPHA));
        tx.add_request_header(b"Content-Type", cts[i % cts.len()]);
        let _ = tx.process_request_headers();
        let mut body = match i % 3 {
            0 => b"--XyZ\r\nContent-Disposition: form-data; name=\"a\"; filename*=UTF-8''x\r\n\r\n".to_vec(),
            1 => b"{\"a\":[".to_vec(),
            _ => Vec::new(),
        };
        body.extend(r.bytes(300, ALPHA));
        let _ = tx.write_request_body(&body);
        let _ = tx.process_request_body();
        tx.add_response_header(b"Content-Type", b"text/html");
        let _ = tx.process_response_headers(200, "HTTP/1.1");
        let _ = tx.write_response_body(&r.bytes(200, ALPHA));
        let _ = tx.process_response_body();
        tx.process_logging();
        let _ = tx.audit_json();
    }
}

#[test]
fn random_directives_never_panic() {
    let mut r = Rng(42);
    let pieces: [&str; 14] = [
        "SecRule ",
        "ARGS",
        "|!ARGS:/x/",
        " \"@rx ",
        "(a|b",
        "[",
        "\\",
        "\" \"",
        "id:",
        "9,",
        "chain",
        ",t:lowercase",
        "\"",
        "\n",
    ];
    for _ in 0..3000 {
        let mut s = String::new();
        for _ in 0..r.below(12) {
            s.push_str(pieces[r.below(pieces.len())]);
        }
        let _ = Waf::new(&s);
    }
}

#[test]
fn huge_inputs_are_bounded() {
    let w = Waf::new("SecRuleEngine On\nSecRequestBodyAccess On\nSecRequestBodyLimit 1000000\nSecRule ARGS \"@rx (?i)x(a|b)*y\" \"id:1,phase:2,deny\"").unwrap();
    let mut tx = w.new_transaction();
    tx.process_uri(b"/", "POST", "HTTP/1.1");
    tx.add_request_header(b"Content-Type", b"application/x-www-form-urlencoded");
    tx.process_request_headers();
    let big = vec![b'a'; 2_000_000];
    let it = tx.write_request_body(&big).expect("over the limit must be rejected");
    assert_eq!(it.status, 413);
}
