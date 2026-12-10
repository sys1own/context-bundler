use std::fs;
use std::process::Command;

use context_bundler_core::packer::count_tokens;
use tempfile::TempDir;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_context-bundler")
}

#[test]
fn m3_budget_invariant_external_git_hygiene_and_freshness_exit_codes() {
    let repo_dir = TempDir::new().unwrap();
    let cache_dir = TempDir::new().unwrap();
    let out_dir = TempDir::new().unwrap();

    // Initialize a real git repo in temp dir
    assert!(
        Command::new("git")
            .current_dir(repo_dir.path())
            .args(["init", "-q"])
            .status()
            .unwrap()
            .success()
    );
    let _ = Command::new("git")
        .current_dir(repo_dir.path())
        .args(["config", "user.email", "test@example.com"])
        .status();
    let _ = Command::new("git")
        .current_dir(repo_dir.path())
        .args(["config", "user.name", "Test"])
        .status();

    fs::create_dir_all(repo_dir.path().join("src")).unwrap();
    for i in 0..30 {
        let content = format!(
            "/// Module {i} handles architectural processing.\npub fn process_{i}(input: i32) -> i32 {{\n    input + {i}\n}}\n"
        );
        fs::write(repo_dir.path().join(format!("src/mod_{i:02}.rs")), content).unwrap();
    }
    assert!(
        Command::new("git")
            .current_dir(repo_dir.path())
            .args(["add", "."])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(repo_dir.path())
            .args(["commit", "-q", "-m", "init"])
            .status()
            .unwrap()
            .success()
    );

    // 1. Verify output_tokens <= budget_tokens across 4k, 16k, 32k, 64k, 128k budgets
    for budget in [4_000usize, 16_000, 32_000, 64_000, 128_000] {
        let out_file = out_dir.path().join(format!("map_{budget}.md"));
        let status = Command::new(bin_path())
            .args([
                "bundle",
                repo_dir.path().to_str().unwrap(),
                "--no-llm",
                "--budget",
                &budget.to_string(),
                "--cache-dir",
                cache_dir.path().to_str().unwrap(),
                "--out",
                out_file.to_str().unwrap(),
            ])
            .status()
            .unwrap();
        assert!(status.success(), "bundle failed for budget {budget}");
        let md = fs::read_to_string(&out_file).unwrap();
        let toks = count_tokens(&md);
        assert!(
            toks <= budget,
            "budget {budget} overrun: output_tokens={toks}"
        );
    }

    // 2. Verify git status --porcelain inside target repo is completely clean!
    let git_out = Command::new("git")
        .current_dir(repo_dir.path())
        .args(["status", "--porcelain"])
        .output()
        .unwrap();
    assert!(
        git_out.stdout.is_empty(),
        "target repo was dirtied: {}",
        String::from_utf8_lossy(&git_out.stdout)
    );

    // 3. Verify `check` exits 0 when fresh
    let manifest_file = out_dir.path().join("map_16000.md");
    let check_fresh = Command::new(bin_path())
        .args([
            "check",
            repo_dir.path().to_str().unwrap(),
            "--manifest",
            manifest_file.to_str().unwrap(),
            "--cache-dir",
            cache_dir.path().to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert_eq!(check_fresh.code(), Some(0));

    // 4. Edit a tracked file and verify `check` exits 2 (STALE)
    fs::write(
        repo_dir.path().join("src/mod_00.rs"),
        "pub fn process_0(input: i32) -> i32 {\n    input * 999\n}\n",
    )
    .unwrap();
    let check_stale = Command::new(bin_path())
        .args([
            "check",
            repo_dir.path().to_str().unwrap(),
            "--manifest",
            manifest_file.to_str().unwrap(),
            "--cache-dir",
            cache_dir.path().to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert_eq!(check_stale.code(), Some(2));
}
