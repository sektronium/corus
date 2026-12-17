//! Arm C differential: seed-generated corpus (LCG), prints
//! is_match + captures per case. Run before/after and diff.
use corus::regex::Regex;

fn main() {
    let mut seed = 0xC0FFEE_u64;
    let mut rnd = move || {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (seed >> 33) as usize
    };
    let atoms = ["a", "[a-z]", "[ab]", "[^x]", "\\d"];
    let bounds = [(0, 2), (1, 3), (2, 5), (1, 100), (3, 3), (2, 2), (1, 1), (0, 100)];
    let mut cases = 0usize;
    for i in 0..4000 {
        let atom = atoms[rnd() % atoms.len()];
        let (m, big_m) = bounds[rnd() % bounds.len()];
        let (p, q) = bounds[rnd() % bounds.len()];
        let g0 = if rnd() % 2 == 0 { "" } else { "?" };
        let g1 = if rnd() % 2 == 0 { "" } else { "?" };
        let grp = if rnd() % 2 == 0 { "(" } else { "(?:" };
        let anchor = if rnd() % 2 == 0 { "^" } else { "" };
        let suffix = ["$", "b$", "", "b"][rnd() % 4];
        let pat = format!("{anchor}{grp}{atom}{{{m},{big_m}}}{g0}){{{p},{q}}}{g1}{suffix}");
        // input: a run of one byte + a short random tail
        let byte = b"ab1x"[rnd() % 4];
        let n = rnd() % 40;
        let mut input = vec![byte; n];
        for _ in 0..rnd() % 3 {
            input.push(b"ab!1"[rnd() % 4]);
        }
        let r = Regex::new(&pat).unwrap();
        println!(
            "{i} {pat} in={:?} match={} caps={:?}",
            String::from_utf8_lossy(&input),
            r.is_match(&input),
            r.captures(&input)
        );
        cases += 1;
    }
    // Large residual cases (few: the baseline is slow on them).
    for pat in [
        "^(a{1,100}){1,100}$",
        "^(a{1,100}?){1,100}$",
        "^(a{1,100}){1,100}?$",
        "^(?:a{1,100}?){1,100}$",
        "^([a-z]{1,100}){1,100}$",
        "^(a{2,100}){1,100}b$",
    ] {
        for n in [0usize, 1, 99, 100, 101, 4000, 10000] {
            let mut input = vec![b'a'; n];
            let r = Regex::new(pat).unwrap();
            println!(
                "big {pat} n={n} match={} caps={:?}",
                r.is_match(&input),
                r.captures(&input)
            );
            input.push(b'!');
            println!(
                "big {pat} n={n}! match={} caps={:?}",
                r.is_match(&input),
                r.captures(&input)
            );
            cases += 2;
        }
    }
    eprintln!("cases={cases}");
}
