//! Large CRS-like alternations (SQL function names, families 932/933/942):
//! is_match and captures on benign and attack inputs, plus the nested
//! counted repetition that motivates the backtracker-first path.
//! Regression probe for the P3 backtracker-first slowdown (review 16/12).
use corus::regex::Regex;
use std::time::Instant;

const WORDS: &str = "abs acos adddate addtime aes_decrypt aes_encrypt ascii asin atan benchmark bin bit_and \
bit_count bit_length bit_or bit_xor cast ceil ceiling char char_length character_length charset coalesce \
coercibility collation compress concat concat_ws connection_id conv convert convert_tz cos cot count crc32 \
curdate current_date current_time current_timestamp current_user curtime database date date_add date_format \
date_sub datediff day dayname dayofmonth dayofweek dayofyear decode default degrees des_decrypt des_encrypt elt \
encode encrypt exp export_set extract extractvalue field find_in_set floor format found_rows from_base64 \
from_days from_unixtime get_format get_lock greatest group_concat hex hour if ifnull inet_aton inet_ntoa insert \
instr interval is_free_lock is_used_lock isnull last_day last_insert_id lcase least left length ln load_file \
localtime localtimestamp locate log log10 log2 lower lpad ltrim make_set makedate maketime master_pos_wait max \
md5 microsecond mid min minute mod month monthname name_const now nullif oct octet_length old_password ord \
password period_add period_diff pi position pow power procedure_analyse quarter quote radians rand release_lock \
repeat replace reverse right round row_count rpad rtrim schema sec_to_time second session_user sha sha1 sha2 \
sign sin sleep soundex space sqrt std stddev str_to_date strcmp subdate substr substring substring_index subtime \
sum sysdate system_user tan time time_format time_to_sec timediff timestamp timestampadd timestampdiff to_base64 \
to_days to_seconds trim truncate ucase uncompress unhex unix_timestamp updatexml upper user utc_date utc_time \
utc_timestamp uuid uuid_short values var_pop var_samp variance version week weekday weekofyear year yearweek";

fn per_call(iters: usize, mut f: impl FnMut() -> bool) -> f64 {
    std::hint::black_box(f());
    let t = Instant::now();
    let mut n = 0usize;
    for _ in 0..iters {
        n += f() as usize;
    }
    std::hint::black_box(n);
    t.elapsed().as_nanos() as f64 / iters as f64
}

fn main() {
    let alt = WORDS.split_whitespace().collect::<Vec<_>>().join("|");
    let pats = [
        ("sqlfn-\\s*(", format!("(?i)\\b(?:{alt})\\s*\\(")),
        ("sqlfn-x3", format!("(?i)(?:{alt})\\W+(?:{alt})\\W+(?:{alt})\\s*\\(")),
        ("sqlfn-cnt", format!("(?i)(?:{alt})(?:\\s|/\\*.{{0,20}}\\*/){{1,5}}\\(")),
    ];
    let line = b"select the best time (morning) to update your user data and format the date; ";
    let inputs: [(&str, Vec<u8>); 3] = [
        (
            "short",
            b"please (really) update your user profile and select the right date format (soon)".to_vec(),
        ),
        ("1k", line.repeat(13)),
        ("16k", line.repeat(210)),
    ];
    let mut attack = line.repeat(13);
    attack.extend_from_slice(b"1 and benchmark (5000000,md5(1)) and concat ( char(58), user ( ) ) ");
    println!("ns per call (lower = better)");
    for (name, p) in &pats {
        let r = Regex::new(p).unwrap();
        print!(
            "{name:12} insts={:5} bt_first={:5} | is_match",
            r.num_insts(),
            r.backtracker_first()
        );
        for (iname, inp) in &inputs {
            let it = if inp.len() > 4000 { 200 } else { 3000 };
            print!(" {iname}={:.0}", per_call(it, || r.is_match(inp)));
        }
        print!(" | captures");
        for (iname, inp) in &inputs {
            let it = if inp.len() > 4000 { 100 } else { 1000 };
            print!(" {iname}={:.0}", per_call(it, || r.captures(inp).is_some()));
        }
        println!(
            " | ataque-1k is={:.0} caps={:.0}",
            per_call(1000, || r.is_match(&attack)),
            per_call(500, || r.captures(&attack).is_some())
        );
    }
    let nested = Regex::new("(a{1,100}){1,100}$").unwrap();
    let yes = vec![b'a'; 4000];
    let mut no = yes.clone();
    no.push(b'!');
    println!(
        "nested insts={} bt_first={} | is match={:.0} no={:.0} | caps match={:.0} no={:.0}",
        nested.num_insts(),
        nested.backtracker_first(),
        per_call(30, || nested.is_match(&yes)),
        per_call(10, || nested.is_match(&no)),
        per_call(30, || nested.captures(&yes).is_some()),
        per_call(10, || nested.captures(&no).is_some())
    );
}
