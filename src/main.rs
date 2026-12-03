mod rule;
mod scan;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::exit;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

const C: &str = "\x1b[36m";
const G: &str = "\x1b[1;32m";
const Y: &str = "\x1b[1;33m";
const R: &str = "\x1b[1;31m";
const M: &str = "\x1b[1;35m";
const D: &str = "\x1b[2m";
const Z: &str = "\x1b[0m";

fn usage() -> ! {
    eprintln!("usage: hexsig -r <rules.sig|rules_dir> <file|dir>... [-t threads] [-q]");
    exit(1)
}

fn collect(path: &Path, out: &mut Vec<PathBuf>, ext: Option<&str>) {
    let Ok(meta) = fs::symlink_metadata(path) else { return };
    if meta.file_type().is_symlink() {
        return;
    }
    if meta.is_dir() {
        if let Ok(rd) = fs::read_dir(path) {
            let mut entries: Vec<_> = rd.flatten().map(|e| e.path()).collect();
            entries.sort();
            for e in entries {
                collect(&e, out, ext);
            }
        }
    } else if meta.is_file() && ext.map_or(true, |x| path.extension().map_or(false, |e| e == x)) {
        out.push(path.to_path_buf());
    }
}

fn preview(data: &[u8], off: usize, len: usize) -> String {
    let end = (off + len.min(16)).min(data.len());
    let hex: Vec<String> = data[off..end].iter().map(|b| format!("{b:02x}")).collect();
    let ascii: String = data[off..end].iter().map(|&b| if (32..127).contains(&b) { b as char } else { '.' }).collect();
    format!("{:<48}{D}|{ascii}|{Z}", hex.join(" "))
}

fn sev_color(s: &str) -> &'static str {
    match s {
        "critical" | "high" => R,
        "medium" => Y,
        "low" => C,
        _ => D,
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut rules_path = None;
    let mut targets = Vec::new();
    let mut threads = thread::available_parallelism().map_or(4, |n| n.get());
    let mut quiet = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-r" | "--rules" => rules_path = it.next().cloned(),
            "-t" | "--threads" => threads = it.next().and_then(|v| v.parse().ok()).unwrap_or_else(|| usage()),
            "-q" | "--quiet" => quiet = true,
            "-h" | "--help" => usage(),
            _ => targets.push(PathBuf::from(a)),
        }
    }
    let Some(rules_path) = rules_path else { usage() };
    if targets.is_empty() {
        usage();
    }

    let mut rule_files = Vec::new();
    collect(Path::new(&rules_path), &mut rule_files, Some("sig"));
    let mut rules = Vec::new();
    for f in &rule_files {
        let src = fs::read_to_string(f).unwrap_or_else(|e| {
            eprintln!("{}: {e}", f.display());
            exit(1)
        });
        match rule::parse(&src) {
            Ok(r) => rules.extend(r),
            Err(e) => {
                eprintln!("{R}rule error{Z} {}: {e}", f.display());
                exit(1)
            }
        }
    }
    if rules.is_empty() {
        eprintln!("no rules loaded from {rules_path}");
        exit(1);
    }

    let mut files = Vec::new();
    for t in &targets {
        collect(t, &mut files, None);
    }
    let pattern_count: usize = rules.iter().map(|r| r.patterns.len()).sum();
    println!("{C}[*]{Z} {} rules · {pattern_count} patterns · {} files · {threads} threads", rules.len(), files.len());

    let start = Instant::now();
    let rules = Arc::new(rules);
    let files = Arc::new(files);
    let next = Arc::new(AtomicUsize::new(0));
    let bytes = Arc::new(AtomicUsize::new(0));
    let report = Arc::new(Mutex::new(Vec::new()));
    let mut handles = Vec::new();
    for _ in 0..threads.max(1) {
        let (rules, files, next, bytes, report) = (rules.clone(), files.clone(), next.clone(), bytes.clone(), report.clone());
        handles.push(thread::spawn(move || loop {
            let i = next.fetch_add(1, Ordering::Relaxed);
            let Some(path) = files.get(i) else { break };
            let Ok(data) = fs::read(path) else { continue };
            bytes.fetch_add(data.len(), Ordering::Relaxed);
            let found = scan::scan(&rules, &data);
            if found.is_empty() {
                continue;
            }
            let mut block = String::new();
            block.push_str(&format!("\n{M}▌{Z} {}\n", path.display()));
            for m in found {
                let sc = sev_color(&m.rule.severity);
                block.push_str(&format!("    {sc}[{}]{Z} {G}{}{Z} {D}{}{Z}\n", m.rule.severity.to_uppercase(), m.rule.name, m.rule.desc));
                if !quiet {
                    for h in &m.hits {
                        let off = h.offsets[0];
                        let more = if h.offsets.len() > 1 { format!(" (+{} more)", h.offsets.len() - 1) } else { String::new() };
                        block.push_str(&format!("        {C}{:<6}{Z} {D}{off:#010x}{Z}  {}{D}{more}{Z}\n", h.id, preview(&data, off, h.len)));
                    }
                }
            }
            report.lock().unwrap().push((i, block));
        }));
    }
    for h in handles {
        let _ = h.join();
    }

    let mut report = Arc::try_unwrap(report).ok().unwrap().into_inner().unwrap();
    report.sort_by_key(|(i, _)| *i);
    for (_, block) in &report {
        print!("{block}");
    }
    let secs = start.elapsed().as_secs_f64();
    let mb = bytes.load(Ordering::Relaxed) as f64 / 1_048_576.0;
    println!(
        "\n{C}[*]{Z} {} / {} files matched · {mb:.1} MB in {secs:.2}s ({:.0} MB/s)",
        report.len(),
        files.len(),
        if secs > 0.0 { mb / secs } else { 0.0 }
    );
    if !report.is_empty() {
        exit(2);
    }
}
