//! jarsift: a static scanner for Java .jar files.
//!
//! It reads a jar like a zip file, parses the class files inside it, and
//! reports code that does things malware usually needs to do (start programs,
//! load code downloaded at run time, read browser or wallet files, hide data),
//! with the class and method where it happens. It never runs the jar.

mod classfile;
mod rules;
mod scan;

use rules::Severity;
use scan::{scan_path, Finding, Report};
use std::process::ExitCode;

const USAGE: &str = "jarsift - static scanner for suspicious behaviour in Java .jar files

usage: jarsift [--json] [--min info|low|medium|high] <file.jar|file.class>...

Nothing is executed: files are only read and parsed.
Exit code: 0 = nothing at or above --min, 1 = findings, 2 = a file could not be read.";

fn main() -> ExitCode {
    let mut json = false;
    let mut min = Severity::Low;
    let mut files = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--json" => json = true,
            "--min" => {
                min = match args.next().as_deref() {
                    Some("info") => Severity::Info,
                    Some("low") => Severity::Low,
                    Some("medium") => Severity::Medium,
                    Some("high") => Severity::High,
                    _ => {
                        eprintln!("--min needs one of: info, low, medium, high");
                        return ExitCode::from(2);
                    }
                }
            }
            "-h" | "--help" => {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            _ => files.push(a),
        }
    }
    if files.is_empty() {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }

    let mut any_findings = false;
    let mut any_error = false;
    let mut json_items = Vec::new();
    for path in &files {
        match scan_path(path) {
            Ok(mut report) => {
                report.findings.retain(|f| f.severity >= min);
                any_findings |= !report.findings.is_empty();
                if json {
                    json_items.push(report_json(path, &report));
                } else {
                    print_text(path, &report);
                }
            }
            Err(e) => {
                any_error = true;
                eprintln!("error: {e}");
            }
        }
    }
    if json {
        println!("[{}]", json_items.join(",\n"));
    }
    if any_error {
        ExitCode::from(2)
    } else if any_findings {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn print_text(path: &str, r: &Report) {
    println!("== {path}");
    for f in &r.findings {
        println!("  {:<6}  {}  [{}]", f.severity.label(), f.title, f.id);
        let mut at = f.file.clone();
        if let Some(c) = &f.class {
            at = format!("{at}  {c}");
            if let Some(m) = &f.method {
                at = format!("{at}.{m}");
            }
        }
        println!("          at {at}");
        println!("          {}", f.evidence);
    }
    let count = |s| r.findings.iter().filter(|f| f.severity == s).count();
    println!(
        "  -- {} high, {} medium, {} low, {} info | {} classes, {} entries scanned",
        count(Severity::High),
        count(Severity::Medium),
        count(Severity::Low),
        count(Severity::Info),
        r.classes,
        r.entries
    );
    for e in &r.errors {
        println!("  !! could not read {e}");
    }
    let combos: Vec<&str> = r.findings.iter().filter(|f| f.id.starts_with("combo.")).map(|f| f.id).collect();
    if !combos.is_empty() {
        println!("  -- suspicious combination of behaviours in one class ({}). Review before running.", combos.join(", "));
    } else if r.findings.iter().all(|f| f.severity < Severity::Medium) {
        println!("  -- no medium or high indicators. This is not proof the file is safe.");
    }
    println!();
}

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn opt(s: &Option<String>) -> String {
    s.as_deref().map(esc).unwrap_or_else(|| "null".into())
}

fn finding_json(f: &Finding) -> String {
    format!(
        "{{\"severity\":{},\"id\":{},\"title\":{},\"file\":{},\"class\":{},\"method\":{},\"evidence\":{}}}",
        esc(f.severity.label()),
        esc(f.id),
        esc(&f.title),
        esc(&f.file),
        opt(&f.class),
        opt(&f.method),
        esc(&f.evidence)
    )
}

fn report_json(path: &str, r: &Report) -> String {
    let findings: Vec<String> = r.findings.iter().map(finding_json).collect();
    let errors: Vec<String> = r.errors.iter().map(|e| esc(e)).collect();
    format!(
        "{{\"path\":{},\"classes\":{},\"entries\":{},\"findings\":[{}],\"errors\":[{}]}}",
        esc(path),
        r.classes,
        r.entries,
        findings.join(","),
        errors.join(",")
    )
}
