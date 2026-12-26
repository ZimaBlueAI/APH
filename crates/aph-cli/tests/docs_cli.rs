use std::process::Command;

#[test]
fn offline_guides_are_available_in_each_language() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for (lang, relative) in [("zh", "docs"), ("en", "docs/en"), ("fr", "docs/fr")] {
        let out = Command::new(env!("CARGO_BIN_EXE_aph"))
            .current_dir(&root)
            .args(["docs", "--lang", lang])
            .output()
            .unwrap();
        assert!(out.status.success());
        let text = String::from_utf8(out.stdout).unwrap().replace('\\', "/");
        for page in [
            "index.html",
            "best-practices.html",
            "user-guide.html",
            "developer-guide.html",
        ] {
            let expected = format!("{relative}/{page}");
            assert!(text.contains(&expected), "{text}");
            let html = std::fs::read_to_string(root.join(expected)).unwrap();
            assert!(html.contains(&format!("<html lang=\"{lang}")));
            for target in ["zh-CN", "en", "fr"] {
                assert!(html.contains(&format!("hreflang=\"{target}\"")));
            }
        }
        assert!(!text.contains("[MISSING]"));
    }
}

#[test]
fn invalid_document_language_is_not_used_as_a_path() {
    let out = Command::new(env!("CARGO_BIN_EXE_aph"))
        .args(["docs", "--lang", "../unknown"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
}
