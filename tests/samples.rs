//! Runs the jarsift binary on the harmless sample jars in samples/out
//! (built by samples/build-samples.sh, sources in samples/src) and checks
//! which rules fire. The samples are only read, never run.

use std::process::Command;

fn scan(name: &str) -> (String, i32) {
    let path = format!("{}/samples/out/{name}.jar", env!("CARGO_MANIFEST_DIR"));
    let out = Command::new(env!("CARGO_BIN_EXE_jarsift"))
        .args(["--json", "--min", "info", &path])
        .output()
        .expect("run jarsift");
    (String::from_utf8_lossy(&out.stdout).into_owned(), out.status.code().unwrap_or(-1))
}

fn has(json: &str, id: &str) -> bool {
    json.contains(&format!("\"id\":\"{id}\""))
}

#[test]
fn clean_sample_has_no_findings() {
    let (json, code) = scan("clean");
    assert!(json.contains("\"findings\":[]"), "{json}");
    assert_eq!(code, 0);
}

#[test]
fn loader_is_download_and_run() {
    let (json, code) = scan("loader");
    assert!(has(&json, "code.define"), "{json}");
    assert!(has(&json, "net.http"), "{json}");
    assert!(has(&json, "combo.download-and-run"), "{json}");
    assert!(json.contains("\"method\":\"fetch()Ljava/lang/Class;\""), "finding should name the method: {json}");
    assert_eq!(code, 1);
}

#[test]
fn runner_starts_a_process() {
    let (json, _) = scan("runner");
    assert!(has(&json, "exec.process"), "{json}");
    assert!(json.contains("\"method\":\"run()V\""), "{json}");
}

#[test]
fn lookalike_is_a_stealer_pattern() {
    let (json, _) = scan("lookalike");
    assert!(has(&json, "secrets.path"), "{json}");
    assert!(has(&json, "exfil.webhook"), "{json}");
    assert!(has(&json, "combo.steal"), "{json}");
}

#[test]
fn hidden_payload_is_found() {
    let (json, _) = scan("hidden");
    assert!(has(&json, "obf.embedded-class"), "{json}");
    assert!(has(&json, "combo.hidden-class"), "{json}");
}

#[test]
fn reflection_by_name_is_flagged() {
    let (json, _) = scan("reflect");
    assert!(has(&json, "reflect.hidden"), "{json}");
}

#[test]
fn method_reference_in_constant_pool_is_found() {
    let (json, _) = scan("lambda");
    assert!(has(&json, "exec.process"), "{json}");
}

#[test]
fn packaging_tricks_are_found() {
    let (json, _) = scan("tricks");
    for id in ["jar.hidden-class", "jar.bad-class", "jar.packed-blob", "agent.manifest", "jar.nested"] {
        assert!(has(&json, id), "missing {id}: {json}");
    }
    assert!(json.contains("lib/helper.jar!/runner/Runner.class"), "nested jar should be scanned: {json}");
}
