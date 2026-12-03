use crate::rule::{Atom, Condition, Pattern, Rule};

pub struct Hit {
    pub id: String,
    pub offsets: Vec<usize>,
    pub len: usize,
}

pub struct RuleMatch<'r> {
    pub rule: &'r Rule,
    pub hits: Vec<Hit>,
}

const MAX_OFFSETS: usize = 16;

fn anchor(p: &Pattern) -> (usize, u8) {
    p.atoms
        .iter()
        .enumerate()
        .find_map(|(i, a)| match a {
            Atom::Byte(b) => Some((i, *b)),
            Atom::Any => None,
        })
        .unwrap()
}

fn matches_at(p: &Pattern, data: &[u8], start: usize) -> bool {
    p.atoms.iter().enumerate().all(|(i, a)| match a {
        Atom::Any => true,
        Atom::Byte(b) => {
            let d = data[start + i];
            (if p.nocase { d.to_ascii_lowercase() } else { d }) == *b
        }
    })
}

pub fn find(p: &Pattern, data: &[u8]) -> Vec<usize> {
    let n = p.atoms.len();
    if data.len() < n {
        return Vec::new();
    }
    let (ai, ab) = anchor(p);
    let alt = if p.nocase { ab.to_ascii_uppercase() } else { ab };
    let mut out = Vec::new();
    let mut i = ai;
    let last = data.len() - n + ai;
    while i <= last {
        let d = data[i];
        if (d == ab || d == alt) && matches_at(p, data, i - ai) {
            out.push(i - ai);
            if out.len() == MAX_OFFSETS {
                break;
            }
        }
        i += 1;
    }
    out
}

pub fn scan<'r>(rules: &'r [Rule], data: &[u8]) -> Vec<RuleMatch<'r>> {
    let mut out = Vec::new();
    for rule in rules {
        let hits: Vec<Hit> = rule
            .patterns
            .iter()
            .filter_map(|p| {
                let offsets = find(p, data);
                (!offsets.is_empty()).then(|| Hit { id: p.id.clone(), offsets, len: p.atoms.len() })
            })
            .collect();
        let ok = match rule.condition {
            Condition::Any => !hits.is_empty(),
            Condition::All => hits.len() == rule.patterns.len(),
            Condition::AtLeast(k) => hits.len() >= k,
        };
        if ok {
            out.push(RuleMatch { rule, hits });
        }
    }
    out
}
