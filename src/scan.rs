//! Walks a jar (a zip file), including jars nested inside it, and runs the
//! rules over every class and resource. Files are only read, never run.

use crate::classfile::{is_class, ClassFile};
use crate::rules::{Severity, Tag, CALLS, COMBOS, STRINGS};
use std::collections::{BTreeSet, HashSet};
use std::io::{Cursor, Read, Seek};

/// Entries bigger than this (after decompression) are skipped, as a guard
/// against zip bombs.
const MAX_ENTRY: u64 = 64 * 1024 * 1024;
const MAX_DEPTH: usize = 4;
/// JDK classes whose dangerous methods a subclass can call as its own.
const INHERITABLE: &[&str] = &["java/lang/ClassLoader", "java/security/SecureClassLoader", "java/net/URLClassLoader"];

#[derive(Debug, Clone)]
pub struct Finding {
    pub severity: Severity,
    pub id: &'static str,
    pub title: String,
    /// Path inside the archive, nested jars joined with `!/`.
    pub file: String,
    pub class: Option<String>,
    pub method: Option<String>,
    pub evidence: String,
}

#[derive(Default)]
pub struct Report {
    pub findings: Vec<Finding>,
    pub classes: usize,
    pub entries: usize,
    pub errors: Vec<String>,
}

impl Report {
    fn add(&mut self, f: Finding) {
        let dup = self.findings.iter().any(|g| {
            g.id == f.id && g.file == f.file && g.class == f.class && g.method == f.method && g.evidence == f.evidence
        });
        if !dup {
            self.findings.push(f);
        }
    }
}

pub fn scan_path(path: &str) -> Result<Report, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let mut report = Report::default();
    if is_class(&bytes) {
        report.entries = 1;
        scan_class(&bytes, path, &mut report);
    } else {
        scan_zip(Cursor::new(bytes), "", 0, &mut report)?;
    }
    report.findings.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.file.cmp(&b.file)));
    Ok(report)
}

fn scan_zip<R: Read + Seek>(reader: R, prefix: &str, depth: usize, report: &mut Report) -> Result<(), String> {
    let mut zip = zip::ZipArchive::new(reader).map_err(|e| format!("not a readable jar/zip: {e}"))?;
    for i in 0..zip.len() {
        let mut entry = match zip.by_index(i) {
            Ok(e) => e,
            Err(e) => {
                report.errors.push(format!("{prefix}entry #{i}: {e}"));
                continue;
            }
        };
        if entry.is_dir() {
            continue;
        }
        let name = entry.name().to_string();
        let file = format!("{prefix}{name}");
        report.entries += 1;
        if entry.size() > MAX_ENTRY {
            report.add(Finding {
                severity: Severity::Medium,
                id: "jar.oversize",
                title: "Very large entry, skipped (possible zip bomb)".into(),
                file,
                class: None,
                method: None,
                evidence: format!("{} bytes uncompressed", entry.size()),
            });
            continue;
        }
        let mut data = Vec::new();
        if let Err(e) = (&mut entry).take(MAX_ENTRY).read_to_end(&mut data) {
            report.errors.push(format!("{file}: {e}"));
            continue;
        }
        drop(entry);
        scan_entry(&name, &file, &data, depth, report);
    }
    Ok(())
}

fn ext(name: &str) -> String {
    name.rsplit('.').next().unwrap_or("").to_ascii_lowercase()
}

fn scan_entry(name: &str, file: &str, data: &[u8], depth: usize, report: &mut Report) {
    let e = ext(name);
    let note = |report: &mut Report, severity, id, title: &str, evidence: String| {
        report.findings.push(Finding { severity, id, title: title.into(), file: file.into(), class: None, method: None, evidence });
    };

    if e == "class" {
        if is_class(data) {
            scan_class(data, file, report);
        } else {
            note(report, Severity::High, "jar.bad-class", "File named .class is not a class file (encrypted class?)", format!("starts with {:02x?}", &data[..data.len().min(4)]));
        }
        return;
    }
    if is_class(data) {
        note(report, Severity::High, "jar.hidden-class", "Class file hidden under a non-.class name", "starts with CAFEBABE".into());
        scan_class(data, file, report);
        return;
    }
    if data.starts_with(b"PK\x03\x04") {
        if depth >= MAX_DEPTH {
            note(report, Severity::Medium, "jar.deep-nesting", "Archive nested too deep, not scanned", format!("depth {depth}"));
            return;
        }
        let sev = if matches!(e.as_str(), "jar" | "zip" | "war") { Severity::Info } else { Severity::Medium };
        note(report, sev, "jar.nested", "Contains another archive (scanned too)", format!("{} bytes", data.len()));
        if let Err(err) = scan_zip(Cursor::new(data.to_vec()), &format!("{file}!/"), depth + 1, report) {
            report.errors.push(format!("{file}: {err}"));
        }
        return;
    }
    if name.eq_ignore_ascii_case("META-INF/MANIFEST.MF") {
        let text = String::from_utf8_lossy(data);
        for line in text.lines() {
            let key = line.split(':').next().unwrap_or("").trim();
            if matches!(key, "Premain-Class" | "Agent-Class" | "Launcher-Agent-Class") {
                note(report, Severity::Medium, "agent.manifest", "Declares a Java agent (can rewrite other classes)", line.trim().into());
            }
        }
        return;
    }
    if data.starts_with(b"MZ") || matches!(e.as_str(), "exe" | "dll" | "scr") {
        note(report, Severity::Medium, "jar.windows-binary", "Bundles a Windows executable or DLL", format!("{} bytes", data.len()));
        return;
    }
    if data.starts_with(b"\x7fELF") || matches!(e.as_str(), "so" | "dylib" | "jnilib") {
        note(report, Severity::Low, "jar.native", "Bundles a native library", format!("{} bytes", data.len()));
        return;
    }
    if matches!(e.as_str(), "bat" | "cmd" | "ps1" | "vbs" | "sh" | "js" | "hta") {
        note(report, Severity::Medium, "jar.script", "Bundles a script file", format!("{} bytes", data.len()));
        return;
    }
    // Unknown binary blobs that look random are often encrypted payloads.
    const PACKED_OK: &[&str] = &["png", "jpg", "jpeg", "gif", "webp", "ogg", "mp3", "wav", "gz", "xz", "zst", "bz2", "7z", "ttf", "otf", "woff", "woff2", "ico", "bin", "dat", "nbt", "lzma", "br"];
    if data.len() >= 4096 && !PACKED_OK.contains(&e.as_str()) {
        let h = byte_entropy(data);
        if h > 7.5 {
            note(report, Severity::Medium, "jar.packed-blob", "Random-looking data file (encrypted or packed payload?)", format!("{:.2} bits/byte, {} bytes", h, data.len()));
        }
    }
}

fn scan_class(data: &[u8], file: &str, report: &mut Report) {
    report.classes += 1;
    let cf = match ClassFile::parse(data) {
        Ok(c) => c,
        Err(e) => {
            report.add(Finding {
                severity: Severity::Medium,
                id: "class.malformed",
                title: "Class file could not be parsed (corrupt or deliberately malformed)".into(),
                file: file.into(),
                class: None,
                method: None,
                evidence: e,
            });
            return;
        }
    };
    let mut tags: HashSet<Tag> = HashSet::new();
    let mut tag_evidence: Vec<(Tag, String)> = Vec::new();

    let mut check_ref = |idx: u16, method: Option<String>, report: &mut Report, tags: &mut HashSet<Tag>| {
        if let Some(m) = cf.member(idx) {
            // A class that extends a JDK class loader calls its inherited
            // defineClass on itself, so the call names this class as owner.
            let owner = if m.owner == cf.name && INHERITABLE.contains(&cf.super_name.as_str()) {
                cf.super_name.as_str()
            } else {
                m.owner
            };
            for rule in CALLS {
                if rule.owner == owner && rule.name.is_none_or(|n| n == m.name) {
                    if let Some(t) = rule.tag {
                        tags.insert(t);
                        tag_evidence.push((t, format!("{}.{}", m.owner, m.name)));
                    }
                    report.add(Finding {
                        severity: rule.severity,
                        id: rule.id,
                        title: rule.title.into(),
                        file: file.into(),
                        class: Some(cf.name.clone()),
                        method: method.clone(),
                        evidence: format!("calls {}.{}", m.owner, m.name),
                    });
                }
            }
        }
        if let Some(text) = cf.string(idx) {
            for (sev, id, title, tag) in string_hits(text) {
                if let Some(t) = tag {
                    tags.insert(t);
                    tag_evidence.push((t, format!("\"{}\"", short(text))));
                }
                report.add(Finding {
                    severity: sev,
                    id,
                    title,
                    file: file.into(),
                    class: Some(cf.name.clone()),
                    method: method.clone(),
                    evidence: format!("string \"{}\"", short(text)),
                });
            }
        }
    };

    for m in &cf.methods {
        let label = format!("{}{}", m.name, m.desc);
        for &idx in &m.refs {
            check_ref(idx, Some(label.clone()), report, &mut tags);
        }
    }
    // References that no bytecode uses directly: method references used by
    // lambdas (`Runtime::exec`) and constants stored in fields.
    let used = cf.used_indices();
    for idx in 1..cf.pool.len() as u16 {
        if !used.contains(&idx) {
            check_ref(idx, Some("<constant pool / lambda / field>".into()), report, &mut tags);
        }
    }

    for combo in COMBOS {
        if combo.all.iter().all(|t| tags.contains(t)) {
            let ev: BTreeSet<String> = tag_evidence
                .iter()
                .filter(|(t, _)| combo.all.contains(t))
                .map(|(_, e)| e.clone())
                .collect();
            report.add(Finding {
                severity: combo.severity,
                id: combo.id,
                title: combo.title.into(),
                file: file.into(),
                class: Some(cf.name.clone()),
                method: None,
                evidence: ev.into_iter().take(4).collect::<Vec<_>>().join(" + "),
            });
        }
    }
}

fn string_hits(text: &str) -> Vec<(Severity, &'static str, String, Option<Tag>)> {
    let mut out = Vec::new();
    let norm = text.to_ascii_lowercase().replace('\\', "/");
    for r in STRINGS {
        if norm.contains(r.needle) {
            out.push((r.severity, r.id, r.title.to_string(), r.tag));
        }
    }
    if let Some(host) = url_host(&norm) {
        if is_ip(host) {
            out.push((Severity::Medium, "net.ip-url", "URL with a raw IP address".into(), Some(Tag::Network)));
        } else {
            out.push((Severity::Info, "net.url", "Hard-coded URL".into(), None));
        }
    }
    if text.starts_with("yv66vg") || text.to_ascii_lowercase().starts_with("cafebabe") {
        out.push((Severity::High, "obf.embedded-class", "String holds a whole class file (Base64/hex encoded)".into(), Some(Tag::Decode)));
    }
    if looks_encoded(text) {
        out.push((Severity::Medium, "obf.blob", "Long random-looking string (encoded or encrypted data?)".into(), None));
    }
    out
}

fn url_host(s: &str) -> Option<&str> {
    let start = s.find("http://").map(|i| i + 7).or_else(|| s.find("https://").map(|i| i + 8))?;
    let rest = &s[start..];
    let end = rest.find(|c: char| c == '/' || c == ':' || c == '?' || c.is_whitespace() || c == '"').unwrap_or(rest.len());
    Some(&rest[..end])
}

fn is_ip(host: &str) -> bool {
    let parts: Vec<_> = host.split('.').collect();
    parts.len() == 4 && parts.iter().all(|p| !p.is_empty() && p.len() <= 3 && p.parse::<u8>().is_ok())
}

/// A long string made almost only of Base64 / hex characters with high
/// character entropy. Hashes and keys in normal libraries also match this,
/// which is why it is only Medium.
fn looks_encoded(s: &str) -> bool {
    if s.len() < 80 {
        return false;
    }
    let b64 = s.bytes().filter(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=' | b'-' | b'_')).count();
    if (b64 as f64) < 0.97 * s.len() as f64 || s.contains(' ') {
        return false;
    }
    byte_entropy(s.as_bytes()) > 4.8
}

fn byte_entropy(data: &[u8]) -> f64 {
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let n = data.len() as f64;
    counts.iter().filter(|&&c| c > 0).map(|&c| {
        let p = c as f64 / n;
        -p * p.log2()
    }).sum()
}

fn short(s: &str) -> String {
    let clean: String = s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    if clean.chars().count() > 90 {
        format!("{}…", clean.chars().take(90).collect::<String>())
    } else {
        clean
    }
}
