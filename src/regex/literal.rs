//! Required-literal extraction for prefiltering. For a regex R we compute a set of
//! strings L such that every match of R contains at least one string of L
//! (compared ASCII case-insensitively). If no string of L occurs in the input,
//! R cannot match and the automaton is skipped entirely.

use super::hir::Hir;

const MAX_SET: usize = 48;
const MAX_LEN: usize = 48;

#[derive(Clone)]
struct Info {
    /// The complete (finite, small) set of strings the node can match.
    exact: Option<Vec<Vec<u8>>>,
    /// A set of strings one of which must occur in any match.
    req: Option<Vec<Vec<u8>>>,
}

pub struct Extracted {
    pub lits: Vec<Vec<u8>>,
    /// Pattern uses (?i) s/k, which also match U+017F / U+212A: the prefilter must
    /// be bypassed when the input contains the lead bytes of those characters.
    pub guard: bool,
}

pub fn extract(h: &Hir) -> Option<Extracted> {
    let mut guard = false;
    let info = analyze(h, &mut guard, 0);
    let lits = as_req(&info)?;
    if lits.is_empty() || lits.len() > MAX_SET * 2 {
        return None;
    }
    let min_len = lits.iter().map(|l| l.len()).min().unwrap_or(0);
    if min_len == 0 {
        return None;
    }
    if min_len == 1 && lits.iter().any(|l| l.len() == 1 && l[0].is_ascii_alphanumeric()) {
        return None; // a single common letter is not selective enough
    }
    Some(Extracted { lits, guard })
}

fn nonempty(v: &[Vec<u8>]) -> bool {
    !v.is_empty() && v.iter().all(|s| !s.is_empty())
}

fn as_req(i: &Info) -> Option<Vec<Vec<u8>>> {
    if let Some(e) = &i.exact {
        if nonempty(e) {
            return Some(e.clone());
        }
    }
    i.req.clone()
}

fn score(v: &[Vec<u8>]) -> (usize, i64) {
    let min = v.iter().map(|s| s.len()).min().unwrap_or(0);
    (min.min(8), -(v.len() as i64))
}

fn best(cands: Vec<Vec<Vec<u8>>>) -> Option<Vec<Vec<u8>>> {
    cands.into_iter().filter(|c| nonempty(c)).max_by_key(|c| score(c))
}

fn dedup(mut v: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    v.sort();
    v.dedup();
    v
}

fn analyze(h: &Hir, guard: &mut bool, depth: usize) -> Info {
    let none = Info { exact: None, req: None };
    if depth > 400 {
        return none;
    }
    match h {
        Hir::Empty | Hir::Look(_) => Info {
            exact: Some(vec![vec![]]),
            req: None,
        },
        Hir::Class(set) => {
            let mut v: Vec<u8> = set.iter().map(|b| b.to_ascii_lowercase()).collect();
            v.sort_unstable();
            v.dedup();
            if !v.is_empty() && v.len() <= 4 {
                Info {
                    exact: Some(v.into_iter().map(|b| vec![b]).collect()),
                    req: None,
                }
            } else {
                none
            }
        }
        Hir::Fold(b) => {
            if *b == b's' || *b == b'k' {
                *guard = true;
            }
            Info {
                exact: Some(vec![vec![*b]]),
                req: None,
            }
        }
        Hir::Literal(bytes) => Info {
            exact: Some(vec![bytes.to_ascii_lowercase()]),
            req: None,
        },
        Hir::Group { hir, .. } => analyze(hir, guard, depth + 1),
        Hir::Repeat { hir, min, max, .. } => {
            if *min == 0 {
                return none;
            }
            let i = analyze(hir, guard, depth + 1);
            if *min == 1 && *max == Some(1) {
                return i;
            }
            Info {
                exact: None,
                req: as_req(&i),
            }
        }
        Hir::Alt(items) => {
            let infos: Vec<Info> = items.iter().map(|x| analyze(x, guard, depth + 1)).collect();
            if infos.iter().all(|i| i.exact.is_some()) {
                let mut all = Vec::new();
                for i in &infos {
                    all.extend(i.exact.clone().unwrap_or_default());
                }
                let all = dedup(all);
                if all.len() <= MAX_SET {
                    return Info {
                        exact: Some(all),
                        req: None,
                    };
                }
            }
            let mut req = Vec::new();
            for i in &infos {
                match as_req(i) {
                    Some(r) => req.extend(r),
                    None => return none,
                }
            }
            let req = dedup(req);
            if req.len() > MAX_SET * 2 {
                return none;
            }
            Info {
                exact: None,
                req: Some(req),
            }
        }
        Hir::Seq(items) => {
            let mut cands: Vec<Vec<Vec<u8>>> = Vec::new();
            let mut run: Vec<Vec<u8>> = vec![vec![]];
            let mut all_exact = true;
            for it in items {
                let i = analyze(it, guard, depth + 1);
                match &i.exact {
                    Some(e) if run.len() * e.len() <= MAX_SET => {
                        let mut nr = Vec::with_capacity(run.len() * e.len());
                        let mut overflow = false;
                        for a in &run {
                            for b in e {
                                let mut s = a.clone();
                                s.extend_from_slice(b);
                                if s.len() > MAX_LEN {
                                    s.truncate(MAX_LEN);
                                    overflow = true;
                                }
                                nr.push(s);
                            }
                        }
                        run = dedup(nr);
                        if overflow {
                            all_exact = false;
                            cands.push(std::mem::replace(&mut run, vec![vec![]]));
                        }
                    }
                    _ => {
                        all_exact = false;
                        cands.push(std::mem::replace(&mut run, vec![vec![]]));
                        if let Some(r) = as_req(&i) {
                            cands.push(r);
                        }
                        if let Some(e) = &i.exact {
                            if e.len() <= MAX_SET {
                                run = e.clone();
                            }
                        }
                    }
                }
            }
            if all_exact {
                return Info {
                    exact: Some(run),
                    req: None,
                };
            }
            cands.push(run);
            Info {
                exact: None,
                req: best(cands),
            }
        }
    }
}
