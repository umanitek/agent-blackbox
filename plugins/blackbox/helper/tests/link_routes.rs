//! Structure guard for the helper's v1 contract (engine-sdk §14.2): every plugin route named in the
//! helper's code outside `link.rs` is an old shield route in `link::V1_ROUTES`, so a new caller can
//! not reach the engine on a route the table (and the engine's contract test reading it) does not
//! know. Scope: every `.rs` file under `src/` except `link.rs` and `link/` (the table itself and
//! its tests); a route is any string literal that starts with `/api/`.

use std::path::{Path, PathBuf};

use blackbox_helper::link::V1_ROUTES;

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("source folder readable") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// Every string literal in *text* that starts with `/api/`.
fn routes_in(text: &str) -> Vec<String> {
    text.split("\"/api/").skip(1).filter_map(|rest| rest.split('"').next()).map(|rest| format!("/api/{rest}")).collect()
}

#[test]
fn the_scanner_finds_a_route_literal() {
    assert_eq!(routes_in(r#"const P: &str = "/api/a/b"; let x = "/apix";"#), ["/api/a/b"]);
}

#[test]
fn every_route_the_callers_name_is_in_the_v1_table() {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&source, &mut files);
    let mut found = 0;
    for file in files {
        let relative = file.strip_prefix(&source).unwrap().to_string_lossy().replace('\\', "/");
        if relative == "link.rs" || relative.starts_with("link/") {
            continue;
        }
        for route in routes_in(&std::fs::read_to_string(&file).unwrap()) {
            found += 1;
            assert!(V1_ROUTES.iter().any(|(old, _)| *old == route), "{relative}: {route} is not in link::V1_ROUTES");
        }
    }
    assert!(found >= 7, "the scan found only {found} routes: the scanner is broken");
}
