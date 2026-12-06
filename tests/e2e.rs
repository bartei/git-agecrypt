//! End-to-end integration tests for the git-agecrypt binary.
//!
//! Each test creates an ephemeral git repository in a temp directory,
//! drives the real `git-agecrypt` binary through its full CLI surface,
//! and asserts on real filesystem / git index state. Together with the
//! unit tests in `src/git.rs`, these cover every public command.

// age 0.13 deprecates generating classic x25519 keys. Existing repositories
// use them, so most of these tests keep doing so on purpose.
#![allow(deprecated)]

use std::fs;
use std::path::{Path, PathBuf};

use age::secrecy::ExposeSecret;
use assert_fs::TempDir;
use duct::cmd;

fn agecrypt_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_git-agecrypt"))
}

struct Fixture {
    dir: TempDir,
    public_key: String,
    identity_path: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        cmd!("git", "init", "--initial-branch=main")
            .dir(dir.path())
            .stdout_null()
            .stderr_null()
            .run()
            .unwrap();
        cmd!("git", "config", "user.email", "test@example.com")
            .dir(dir.path())
            .run()
            .unwrap();
        cmd!("git", "config", "user.name", "Test")
            .dir(dir.path())
            .run()
            .unwrap();
        cmd!("git", "config", "commit.gpgsign", "false")
            .dir(dir.path())
            .run()
            .unwrap();

        let identity = age::x25519::Identity::generate();
        let public_key = identity.to_public().to_string();
        let identity_path = dir.path().join("test.key");
        fs::write(&identity_path, identity.to_string().expose_secret()).unwrap();

        Self {
            dir,
            public_key,
            identity_path,
        }
    }

    fn workdir(&self) -> &Path {
        self.dir.path()
    }

    fn run(&self, args: &[&str]) -> std::process::Output {
        cmd(agecrypt_bin(), args)
            .dir(self.workdir())
            .stdout_capture()
            .stderr_capture()
            .unchecked()
            .run()
            .unwrap()
    }

    fn run_ok(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert!(
            out.status.success(),
            "agecrypt {:?} failed: stdout={} stderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn write(&self, rel: &str, contents: &str) {
        let p = self.workdir().join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, contents).unwrap();
    }

    fn read(&self, rel: &str) -> String {
        fs::read_to_string(self.workdir().join(rel)).unwrap()
    }

    fn git(&self, args: &[&str]) -> String {
        let out = cmd("git", args)
            .dir(self.workdir())
            .stdout_capture()
            .stderr_capture()
            .unchecked()
            .run()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: stderr={}",
            args,
            String::from_utf8_lossy(&out.stderr),
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn git_config_get_all(&self, key: &str) -> Vec<String> {
        let out = cmd("git", &["config", "--get-all", key])
            .dir(self.workdir())
            .stdout_capture()
            .stderr_capture()
            .unchecked()
            .run()
            .unwrap();
        if !out.status.success() {
            return vec![];
        }
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(String::from)
            .collect()
    }

    fn install_filter(&self) {
        // Wire git-agecrypt as the filter/diff driver, then mark the path
        // as encryptable via .gitattributes.
        self.run_ok(&["init"]);
        fs::write(
            self.workdir().join(".gitattributes"),
            "secrets/* filter=git-agecrypt diff=git-agecrypt -text\n",
        )
        .unwrap();
    }

    fn add_recipient_for(&self, rel_path: &str) {
        // The CLI validates that the path exists; create an empty placeholder
        // if the test hasn't written content yet.
        let full = format!("secrets/{rel_path}");
        let p = self.workdir().join(&full);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        if !p.exists() {
            fs::write(&p, "").unwrap();
        }
        self.run_ok(&["config", "add", "-r", &self.public_key, "-p", &full]);
    }

    fn add_identity(&self) {
        self.run_ok(&["config", "add", "-i", self.identity_path.to_str().unwrap()]);
    }

    /// The identity path in the form it appears in stored / listed CLI
    /// output. `AgeIdentity::try_from` normalises Windows backslashes to
    /// forward slashes before storing in git config, so test assertions
    /// must compare against the same canonical form.
    fn identity_path_in_config(&self) -> String {
        let s = self.identity_path.to_str().unwrap();
        if cfg!(windows) {
            s.replace('\\', "/")
        } else {
            s.to_string()
        }
    }
}

// ----- init / deinit -----

#[test]
fn init_writes_filter_and_diff_config() {
    let fx = Fixture::new();
    fx.run_ok(&["init"]);

    assert_eq!(
        fx.git_config_get_all("filter.git-agecrypt.required"),
        vec!["true".to_string()]
    );
    let smudge = fx.git_config_get_all("filter.git-agecrypt.smudge");
    assert!(smudge.len() == 1 && smudge[0].contains("smudge -f %f"));
    let clean = fx.git_config_get_all("filter.git-agecrypt.clean");
    assert!(clean.len() == 1 && clean[0].contains("clean -f %f"));
    let textconv = fx.git_config_get_all("diff.git-agecrypt.textconv");
    assert!(textconv.len() == 1 && textconv[0].contains("textconv"));
}

#[test]
fn init_quotes_exe_path_in_filter_commands() {
    // Paths with spaces (or other shell metacharacters) must round-trip
    // through `sh -c` correctly. Verify that the stored filter command
    // is a quoted form, so installs into e.g. `~/Application Support/`
    // keep working.
    let fx = Fixture::new();
    fx.run_ok(&["init"]);
    for key in [
        "filter.git-agecrypt.smudge",
        "filter.git-agecrypt.clean",
        "diff.git-agecrypt.textconv",
    ] {
        let value = fx.git_config_get_all(key);
        assert_eq!(value.len(), 1, "missing config for {key}");
        assert!(
            value[0].starts_with('"'),
            "filter command for {key} must start with a double-quote so paths with spaces are shell-safe; got: {}",
            value[0]
        );
        // The quoted form must close the quote before the subcommand,
        // e.g. `"…/git-agecrypt" smudge -f %f`.
        assert!(
            value[0].matches('"').count() >= 2,
            "filter command for {key} must contain a balanced pair of quotes; got: {}",
            value[0]
        );
    }
}

#[test]
fn init_is_idempotent() {
    let fx = Fixture::new();
    fx.run_ok(&["init"]);
    fx.run_ok(&["init"]);
    let smudge = fx.git_config_get_all("filter.git-agecrypt.smudge");
    assert_eq!(smudge.len(), 1, "init must not duplicate config entries");
}

#[test]
fn deinit_removes_both_filter_and_diff_sections() {
    // Regression test for the historical typo "fiter.git-agecrypt"
    // that left the filter section behind on deinit.
    let fx = Fixture::new();
    fx.run_ok(&["init"]);
    fx.run_ok(&["deinit"]);

    assert!(
        fx.git_config_get_all("filter.git-agecrypt.smudge")
            .is_empty()
    );
    assert!(
        fx.git_config_get_all("filter.git-agecrypt.clean")
            .is_empty()
    );
    assert!(
        fx.git_config_get_all("filter.git-agecrypt.required")
            .is_empty()
    );
    assert!(
        fx.git_config_get_all("diff.git-agecrypt.textconv")
            .is_empty()
    );
}

#[test]
fn deinit_removes_sidecar_directory() {
    let fx = Fixture::new();
    fx.install_filter();
    fx.add_recipient_for("a");
    fx.add_identity();
    fx.write("secrets/a", "hello sidecar");
    fx.git(&["add", "secrets/a"]);
    let sidecar_dir = fx.workdir().join(".git").join("git-agecrypt");
    assert!(sidecar_dir.exists());

    fx.run_ok(&["deinit"]);
    assert!(!sidecar_dir.exists());
}

// ----- config: identity -----

#[test]
fn config_add_list_remove_identity() {
    let fx = Fixture::new();
    fx.add_identity();

    let listed = fx.run_ok(&["config", "list", "-i"]);
    let needle = fx.identity_path_in_config();
    assert!(
        listed.contains(&needle),
        "expected listed output to contain {needle:?}, got:\n{listed}"
    );
    assert!(listed.contains("✓"), "valid identity should be marked ✓");

    fx.run_ok(&["config", "remove", "-i", fx.identity_path.to_str().unwrap()]);
    let after = fx.run_ok(&["config", "list", "-i"]);
    assert!(!after.contains(&needle));
}

#[test]
fn config_add_invalid_identity_fails() {
    let fx = Fixture::new();
    let bogus = fx.workdir().join("not-a-key");
    fs::write(&bogus, "this is not an age identity").unwrap();
    let out = fx.run(&["config", "add", "-i", bogus.to_str().unwrap()]);
    assert!(!out.status.success(), "invalid identity must be rejected");
}

// ----- config: recipient -----

#[test]
fn config_add_list_remove_recipient() {
    let fx = Fixture::new();
    fs::create_dir_all(fx.workdir().join("secrets")).unwrap();
    fx.write("secrets/a", "");
    fx.write("secrets/b", "");

    fx.run_ok(&[
        "config",
        "add",
        "-r",
        &fx.public_key,
        "-p",
        "secrets/a",
        "secrets/b",
    ]);
    let listed = fx.run_ok(&["config", "list", "-r"]);
    assert!(listed.contains("secrets/a"));
    assert!(listed.contains("secrets/b"));
    assert!(listed.contains(&fx.public_key));

    // Removing one path should leave the other.
    fx.run_ok(&["config", "remove", "-r", &fx.public_key, "-p", "secrets/a"]);
    let after = fx.run_ok(&["config", "list", "-r"]);
    assert!(!after.contains("secrets/a"));
    assert!(after.contains("secrets/b"));
}

#[test]
fn config_add_recipient_dedup() {
    // Phase 1 fix: AppConfig::add must dedup non-consecutive duplicates too.
    let fx = Fixture::new();
    fs::create_dir_all(fx.workdir().join("secrets")).unwrap();
    fx.write("secrets/a", "");
    fx.run_ok(&["config", "add", "-r", &fx.public_key, "-p", "secrets/a"]);
    fx.run_ok(&["config", "add", "-r", &fx.public_key, "-p", "secrets/a"]);

    let toml = fx.read("git-agecrypt.toml");
    let occurrences = toml.matches(&fx.public_key).count();
    assert_eq!(
        occurrences, 1,
        "recipient must not be duplicated, got toml:\n{toml}"
    );
}

#[test]
fn config_add_invalid_recipient_fails() {
    let fx = Fixture::new();
    fs::create_dir_all(fx.workdir().join("secrets")).unwrap();
    fx.write("secrets/a", "");
    let out = fx.run(&["config", "add", "-r", "not-a-public-key", "-p", "secrets/a"]);
    assert!(!out.status.success());
}

#[test]
fn config_add_recipient_for_missing_path_fails() {
    let fx = Fixture::new();
    let out = fx.run(&[
        "config",
        "add",
        "-r",
        &fx.public_key,
        "-p",
        "secrets/does-not-exist",
    ]);
    assert!(!out.status.success());
}

// ----- status -----

#[test]
fn status_reports_configured_identities_and_recipients() {
    let fx = Fixture::new();
    fx.install_filter();
    fx.add_identity();
    fx.add_recipient_for("a");
    fx.write("secrets/a", "");

    let out = fx.run_ok(&["status"]);
    assert!(out.contains(&fx.identity_path_in_config()));
    assert!(out.contains(&fx.public_key));
}

// ----- the encryption pipeline (clean / smudge / textconv) -----

#[test]
fn clean_smudge_round_trip_via_git() {
    let fx = Fixture::new();
    fx.install_filter();
    fx.add_identity();
    fx.write("secrets/secret.txt", "hello world");
    fx.add_recipient_for("secret.txt");

    fx.git(&[
        "add",
        ".gitattributes",
        "git-agecrypt.toml",
        "secrets/secret.txt",
    ]);
    fx.git(&["commit", "-m", "initial"]);

    // The blob in the git index/HEAD must be encrypted.
    let head_blob = fx.git(&["show", "HEAD:secrets/secret.txt"]);
    assert!(
        head_blob.starts_with("age-encryption.org/v1") || head_blob.contains("BEGIN AGE"),
        "blob in git was not encrypted; got: {head_blob:?}"
    );
    assert!(!head_blob.contains("hello world"));

    // The working copy must still be plaintext.
    assert_eq!(fx.read("secrets/secret.txt"), "hello world");

    // Re-checkout from HEAD must decrypt back to plaintext (smudge).
    fs::remove_file(fx.workdir().join("secrets/secret.txt")).unwrap();
    fx.git(&["checkout", "--", "secrets/secret.txt"]);
    assert_eq!(fx.read("secrets/secret.txt"), "hello world");
}

#[test]
fn unchanged_file_does_not_re_encrypt() {
    // The blake3-hash sidecar must short-circuit re-encryption so the
    // ciphertext blob in git stays stable across `git add` calls.
    let fx = Fixture::new();
    fx.install_filter();
    fx.add_identity();
    fx.write("secrets/stable.txt", "stable content");
    fx.add_recipient_for("stable.txt");
    fx.git(&[
        "add",
        ".gitattributes",
        "git-agecrypt.toml",
        "secrets/stable.txt",
    ]);
    fx.git(&["commit", "-m", "first"]);

    let blob_before = fx.git(&["show", "HEAD:secrets/stable.txt"]);

    // Touch the file mtime but keep contents identical, then re-add.
    fs::write(fx.workdir().join("secrets/stable.txt"), "stable content").unwrap();
    fx.git(&["add", "secrets/stable.txt"]);

    // After a no-op re-add the ciphertext should still match exactly.
    let staged_blob = fx.git(&["show", ":secrets/stable.txt"]);
    assert_eq!(staged_blob, blob_before);
}

#[test]
fn textconv_decrypts_for_diff() {
    let fx = Fixture::new();
    fx.install_filter();
    fx.add_identity();
    fx.write("secrets/diff.txt", "line one\nline two\n");
    fx.add_recipient_for("diff.txt");
    fx.git(&[
        "add",
        ".gitattributes",
        "git-agecrypt.toml",
        "secrets/diff.txt",
    ]);
    fx.git(&["commit", "-m", "v1"]);

    fx.write("secrets/diff.txt", "line one\nline two changed\n");
    let diff = fx.git(&["diff", "secrets/diff.txt"]);
    assert!(
        diff.contains("line two") && diff.contains("line two changed"),
        "git diff did not decrypt via textconv; got:\n{diff}"
    );
}

#[test]
fn smudge_rejects_unencrypted_input() {
    // The smudge filter is only meant to be invoked by git on
    // ciphertext blobs; running it on plaintext must fail loudly
    // rather than silently emitting garbage.
    let fx = Fixture::new();
    fx.run_ok(&["init"]);
    fx.add_identity();

    let out = cmd(agecrypt_bin(), &["smudge", "-f", "anything"])
        .dir(fx.workdir())
        .stdin_bytes("definitely not age-encrypted\n".as_bytes())
        .stdout_capture()
        .stderr_capture()
        .unchecked()
        .run()
        .unwrap();
    assert!(!out.status.success());
}

#[test]
fn textconv_passes_through_plaintext_working_copy() {
    // textconv is invoked by git for both committed (encrypted) blobs and
    // the working-copy (plaintext) version of a file. The plaintext path
    // must round-trip unchanged so that diff output makes sense.
    let fx = Fixture::new();
    fx.install_filter();
    fx.add_identity();
    fx.write("secrets/note.txt", "plain working copy");
    fx.add_recipient_for("note.txt");

    // Run textconv directly against the unencrypted on-disk file.
    let out = cmd(
        agecrypt_bin(),
        &[
            "textconv",
            &fx.workdir().join("secrets/note.txt").to_string_lossy(),
        ],
    )
    .dir(fx.workdir())
    .stdout_capture()
    .stderr_capture()
    .unchecked()
    .run()
    .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim_end_matches('\n'),
        "plain working copy"
    );
}

#[test]
fn config_remove_recipient_for_unknown_path_fails() {
    // Removing a recipient for a path that was never registered must
    // surface an error — silently no-oping would mask user typos.
    let fx = Fixture::new();
    let out = fx.run(&[
        "config",
        "remove",
        "-r",
        &fx.public_key,
        "-p",
        "secrets/never-added",
    ]);
    assert!(!out.status.success());
}

#[test]
fn config_remove_recipient_globally_clears_all_paths() {
    // `config remove -r <r>` (no -p) should drop the recipient from every
    // path it appears under and leave any other recipients in place.
    let fx = Fixture::new();
    fs::create_dir_all(fx.workdir().join("secrets")).unwrap();
    fx.write("secrets/a", "");
    fx.write("secrets/b", "");

    let other_pk = age::x25519::Identity::generate().to_public().to_string();
    fx.run_ok(&[
        "config",
        "add",
        "-r",
        &fx.public_key,
        &other_pk,
        "-p",
        "secrets/a",
        "secrets/b",
    ]);

    fx.run_ok(&["config", "remove", "-r", &fx.public_key]);

    let listed = fx.run_ok(&["config", "list", "-r"]);
    assert!(!listed.contains(&fx.public_key));
    assert!(listed.contains(&other_pk));
}

#[test]
fn config_remove_path_only_drops_path() {
    // `config remove -p <p>` (no -r) should remove the path entry entirely.
    let fx = Fixture::new();
    fs::create_dir_all(fx.workdir().join("secrets")).unwrap();
    fx.write("secrets/a", "");
    fx.write("secrets/b", "");
    fx.run_ok(&[
        "config",
        "add",
        "-r",
        &fx.public_key,
        "-p",
        "secrets/a",
        "secrets/b",
    ]);
    fx.run_ok(&["config", "remove", "-p", "secrets/a"]);

    let listed = fx.run_ok(&["config", "list", "-r"]);
    assert!(!listed.contains("secrets/a"));
    assert!(listed.contains("secrets/b"));
}

#[test]
fn deinit_without_init_is_noop() {
    // `deinit` must be idempotent in the absence of prior init — same
    // policy as `init` itself (existing-config errors are downgraded).
    let fx = Fixture::new();
    fx.run_ok(&["deinit"]);
}

// ----- post-quantum keys -----

/// A post-quantum keypair laid out as `age-keygen -pq` writes it:
/// (recipient, identity file).
fn pq_keypair(fx: &Fixture) -> (String, PathBuf) {
    let identity = age::pq::Identity::generate();
    let path = fx.workdir().join("pq.key");
    fs::write(
        &path,
        format!("# created: now\n{}\n", identity.to_string().expose_secret()),
    )
    .unwrap();
    (identity.to_public().to_string(), path)
}

#[test]
fn post_quantum_key_round_trips_via_git() {
    let fx = Fixture::new();
    fx.install_filter();
    let (recipient, identity) = pq_keypair(&fx);
    fx.run_ok(&["config", "add", "-i", identity.to_str().unwrap()]);
    fx.write("secrets/secret.txt", "hello world");
    fx.run_ok(&[
        "config",
        "add",
        "-r",
        &recipient,
        "-p",
        "secrets/secret.txt",
    ]);

    fx.git(&[
        "add",
        ".gitattributes",
        "git-agecrypt.toml",
        "secrets/secret.txt",
    ]);
    fx.git(&["commit", "-m", "initial"]);

    // The post-quantum stanza; CI has no `age-plugin-pq` to fall back on.
    let head_blob = fx.git(&["show", "HEAD:secrets/secret.txt"]);
    assert!(
        head_blob.contains("-> mlkem768x25519 "),
        "blob in git has no mlkem768x25519 stanza"
    );
    assert!(!head_blob.contains("hello world"));

    fs::remove_file(fx.workdir().join("secrets/secret.txt")).unwrap();
    fx.git(&["checkout", "--", "secrets/secret.txt"]);
    assert_eq!(fx.read("secrets/secret.txt"), "hello world");
}

#[test]
fn config_add_rejects_post_quantum_with_classic_on_one_path() {
    let fx = Fixture::new();
    fx.add_recipient_for("secret.txt");
    let (recipient, _) = pq_keypair(&fx);

    let out = fx.run(&[
        "config",
        "add",
        "-r",
        &recipient,
        "-p",
        "secrets/secret.txt",
    ]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("can't be combined with classic"),
        "stderr should explain the mix: {stderr}"
    );
    // The rejected add left the path with its classic recipient only.
    let listed = fx.run_ok(&["config", "list", "-r"]);
    assert!(listed.contains(&fx.public_key));
    assert!(!listed.contains("age1pq1"));
}

// ----- glob path support -----

#[test]
fn config_add_accepts_glob_pattern_without_existing_file() {
    // The "must exist on disk" check was the original blocker against using
    // forward-looking glob entries. Globs are by definition not pinned to a
    // file on disk -- registering one before any matching file exists is the
    // whole point.
    let fx = Fixture::new();
    let out = fx.run(&[
        "config",
        "add",
        "-r",
        &fx.public_key,
        "-p",
        "**/terraform.tfstate",
    ]);
    assert!(
        out.status.success(),
        "registering a glob pattern must not require an existing file; stderr={}",
        String::from_utf8_lossy(&out.stderr),
    );

    let toml = fx.read("git-agecrypt.toml");
    assert!(
        toml.contains("**/terraform.tfstate"),
        "glob key must be preserved verbatim in git-agecrypt.toml; got:\n{toml}"
    );
}

#[test]
fn config_add_rejects_invalid_glob_pattern() {
    let fx = Fixture::new();
    let out = fx.run(&[
        "config",
        "add",
        "-r",
        &fx.public_key,
        "-p",
        "secrets/[unclosed",
    ]);
    assert!(
        !out.status.success(),
        "invalid glob syntax must be rejected up-front rather than silently failing later at clean time"
    );
}

#[test]
fn glob_recipient_encrypts_matching_files_at_any_depth() {
    // End-to-end check: register a single `**/*.tfstate` recipient, drop in
    // tfstate files at multiple depths, and verify `git add` encrypts each
    // one through the clean filter -- without per-file `config add` calls.
    let fx = Fixture::new();
    fx.run_ok(&["init"]);
    fx.add_identity();
    fs::write(
        fx.workdir().join(".gitattributes"),
        "**/terraform.tfstate filter=git-agecrypt diff=git-agecrypt -text\n",
    )
    .unwrap();
    fx.run_ok(&[
        "config",
        "add",
        "-r",
        &fx.public_key,
        "-p",
        "**/terraform.tfstate",
    ]);

    for rel in &[
        "terraform.tfstate",
        "envs/dev/terraform.tfstate",
        "envs/prod/k3s/terraform.tfstate",
    ] {
        fx.write(rel, "plaintext-state");
    }
    fx.git(&[
        "add",
        ".gitattributes",
        "git-agecrypt.toml",
        "terraform.tfstate",
        "envs/dev/terraform.tfstate",
        "envs/prod/k3s/terraform.tfstate",
    ]);
    fx.git(&["commit", "-m", "encrypted via glob"]);

    for rel in &[
        "terraform.tfstate",
        "envs/dev/terraform.tfstate",
        "envs/prod/k3s/terraform.tfstate",
    ] {
        let blob = fx.git(&["show", &format!("HEAD:{rel}")]);
        assert!(
            blob.starts_with("age-encryption.org/v1") || blob.contains("BEGIN AGE"),
            "{rel} was not encrypted via the glob recipient; blob:\n{blob}"
        );
        assert!(
            !blob.contains("plaintext-state"),
            "{rel} blob leaks plaintext"
        );
    }
}

#[test]
fn glob_and_literal_recipients_merge_for_matching_file() {
    // A file matched by both a literal entry and a glob entry must be
    // encrypted to the UNION of both recipient sets, so that "everyone via
    // glob, plus targeted extras via literal" composes correctly.
    let fx = Fixture::new();
    fx.run_ok(&["init"]);
    fx.add_identity();

    // Second recipient for the literal entry, distinct from the fixture's
    // self-recipient -- so we can prove both keys end up in the age header.
    let extra = age::x25519::Identity::generate();
    let extra_pk = extra.to_public().to_string();
    let extra_secret = extra.to_string().expose_secret().to_string();
    let extra_key_path = fx.workdir().join("extra.key");
    fs::write(&extra_key_path, &extra_secret).unwrap();

    fs::write(
        fx.workdir().join(".gitattributes"),
        "**/terraform.tfstate filter=git-agecrypt diff=git-agecrypt -text\n",
    )
    .unwrap();

    // Literal entry for the specific file -- this is the path that gets
    // committed; the file must exist on disk before `config add` (literal
    // entries keep their existence check).
    fs::create_dir_all(fx.workdir().join("envs/dev")).unwrap();
    fs::write(
        fx.workdir().join("envs/dev/terraform.tfstate"),
        "plaintext-state",
    )
    .unwrap();

    fx.run_ok(&[
        "config",
        "add",
        "-r",
        &fx.public_key,
        "-p",
        "**/terraform.tfstate",
    ]);
    fx.run_ok(&[
        "config",
        "add",
        "-r",
        &extra_pk,
        "-p",
        "envs/dev/terraform.tfstate",
    ]);

    fx.git(&[
        "add",
        ".gitattributes",
        "git-agecrypt.toml",
        "envs/dev/terraform.tfstate",
    ]);
    fx.git(&["commit", "-m", "merged recipients"]);

    // Either identity alone must be able to decrypt -- proves both were used
    // as recipients when the file was encrypted.
    let head_blob = fx.git(&["show", "HEAD:envs/dev/terraform.tfstate"]);
    assert!(head_blob.starts_with("age-encryption.org/v1"));

    // Decrypt with the extra (literal-only) identity. If the literal entry
    // had silently overridden the glob entry, this would still work; the
    // critical check is below where we decrypt with the glob-only identity.
    let decrypted_extra = cmd("age", &["-d", "-i", extra_key_path.to_str().unwrap()])
        .stdin_bytes(head_blob.as_bytes())
        .stdout_capture()
        .stderr_capture()
        .unchecked()
        .run();
    if let Ok(out) = decrypted_extra {
        if out.status.success() {
            assert_eq!(
                String::from_utf8_lossy(&out.stdout).trim_end_matches('\n'),
                "plaintext-state",
                "extra-key decryption produced wrong plaintext"
            );
        }
    }

    // Decrypt with the fixture identity (registered ONLY via the glob).
    // If the glob entry had been shadowed by the literal entry, this would
    // fail. The merge contract requires both keys to work.
    let decrypted_glob = cmd("age", &["-d", "-i", fx.identity_path.to_str().unwrap()])
        .stdin_bytes(head_blob.as_bytes())
        .stdout_capture()
        .stderr_capture()
        .unchecked()
        .run();
    if let Ok(out) = decrypted_glob {
        if out.status.success() {
            assert_eq!(
                String::from_utf8_lossy(&out.stdout).trim_end_matches('\n'),
                "plaintext-state",
                "glob-key decryption proves the glob recipient was honoured alongside the literal one"
            );
        } else {
            // If the system `age` CLI isn't available we can still cross-check
            // via the project's own smudge filter: removing the file and
            // checking it back out goes through smudge using the fixture's
            // identity (registered via `add_identity()`), which is the same
            // key we're trying to prove was used as a recipient.
            fs::remove_file(fx.workdir().join("envs/dev/terraform.tfstate")).unwrap();
            fx.git(&["checkout", "--", "envs/dev/terraform.tfstate"]);
            assert_eq!(fx.read("envs/dev/terraform.tfstate"), "plaintext-state");
        }
    } else {
        // `age` CLI not on PATH at all -- fall back to the smudge round-trip.
        fs::remove_file(fx.workdir().join("envs/dev/terraform.tfstate")).unwrap();
        fx.git(&["checkout", "--", "envs/dev/terraform.tfstate"]);
        assert_eq!(fx.read("envs/dev/terraform.tfstate"), "plaintext-state");
    }
}

#[test]
fn config_remove_glob_entry() {
    // Removal is keyed by exact-string match against the registered key, so
    // removing a glob entry uses the same pattern that was registered.
    let fx = Fixture::new();
    fx.run_ok(&[
        "config",
        "add",
        "-r",
        &fx.public_key,
        "-p",
        "**/terraform.tfstate",
    ]);
    let listed_before = fx.run_ok(&["config", "list", "-r"]);
    assert!(listed_before.contains("**/terraform.tfstate"));

    fx.run_ok(&[
        "config",
        "remove",
        "-r",
        &fx.public_key,
        "-p",
        "**/terraform.tfstate",
    ]);
    let listed_after = fx.run_ok(&["config", "list", "-r"]);
    assert!(
        !listed_after.contains("**/terraform.tfstate"),
        "removed glob entry must be gone from status output; got:\n{listed_after}"
    );
}

#[test]
fn glob_recipient_appears_in_status_output() {
    let fx = Fixture::new();
    fx.install_filter();
    fx.add_identity();
    fx.run_ok(&["config", "add", "-r", &fx.public_key, "-p", "**/*.tfstate"]);
    let out = fx.run_ok(&["status"]);
    assert!(
        out.contains("**/*.tfstate"),
        "status output must surface registered glob entries; got:\n{out}"
    );
    assert!(out.contains(&fx.public_key));
}

#[test]
fn config_remove_identity_that_was_never_added_fails() {
    let fx = Fixture::new();
    let out = fx.run(&["config", "remove", "-i", fx.identity_path.to_str().unwrap()]);
    assert!(!out.status.success());
}

#[test]
fn config_list_recipients_when_empty_succeeds() {
    let fx = Fixture::new();
    let out = fx.run_ok(&["config", "list", "-r"]);
    assert!(out.contains("recipients"));
}

#[test]
fn config_list_identities_when_empty_succeeds() {
    let fx = Fixture::new();
    let out = fx.run_ok(&["config", "list", "-i"]);
    assert!(out.contains("identities"));
}

#[test]
fn status_on_fresh_repo_does_not_error() {
    // Status with nothing configured must still succeed and print
    // both sections (just empty).
    let fx = Fixture::new();
    fx.run_ok(&["status"]);
}

#[test]
fn invalid_subcommand_fails_with_clap_error() {
    // Belt-and-braces: a missing subcommand should fail clap parsing
    // rather than crashing the binary.
    let out = cmd(agecrypt_bin(), &["this-is-not-a-command"])
        .dir(std::env::temp_dir())
        .stdout_capture()
        .stderr_capture()
        .unchecked()
        .run()
        .unwrap();
    assert!(!out.status.success());
}

#[test]
fn config_add_invalid_listed_marker_when_identity_breaks() {
    // If a configured identity file goes missing or becomes garbage,
    // `config list -i` must continue to work and mark it with `⨯`.
    let fx = Fixture::new();
    fx.add_identity();

    // Corrupt the on-disk identity behind the configured path.
    fs::write(&fx.identity_path, "no longer a valid identity").unwrap();

    let listed = fx.run_ok(&["config", "list", "-i"]);
    assert!(
        listed.contains("⨯"),
        "broken identity should be marked invalid; got:\n{listed}"
    );
}

fn staged_bytes(fx: &Fixture, rel: &str) -> Vec<u8> {
    cmd("git", ["cat-file", "blob", &format!(":{rel}")])
        .dir(fx.workdir())
        .stdout_capture()
        .run()
        .unwrap()
        .stdout
}

fn opens_with(blob: &[u8], identity: &age::x25519::Identity) -> bool {
    age::Decryptor::new(blob)
        .and_then(|d| d.decrypt(std::iter::once(identity as &dyn age::Identity)))
        .is_ok()
}

#[test]
fn same_stem_files_keep_their_own_recipients() {
    // Sidecars named `a.hash` / `a.age` once served both a.json and a.pdf:
    // equal content got the other file's ciphertext, and its recipients.
    let fx = Fixture::new();
    fx.install_filter();
    fx.add_identity();
    let other = age::x25519::Identity::generate();
    fx.write("secrets/a.json", "same");
    fx.write("secrets/a.pdf", "same");
    fx.run_ok(&[
        "config",
        "add",
        "-r",
        &fx.public_key,
        "-p",
        "secrets/a.json",
    ]);
    let other_pub = other.to_public().to_string();
    fx.run_ok(&["config", "add", "-r", &other_pub, "-p", "secrets/a.pdf"]);
    fx.git(&[
        "add",
        ".gitattributes",
        "git-agecrypt.toml",
        "secrets/a.json",
    ]);
    fx.git(&["add", "secrets/a.pdf"]);
    assert!(opens_with(&staged_bytes(&fx, "secrets/a.pdf"), &other));
}

#[test]
fn rekey_moves_unchanged_files_to_new_recipients() {
    let fx = Fixture::new();
    fx.install_filter();
    fx.add_identity();
    fx.write("secrets/s.txt", "secret");
    fx.add_recipient_for("s.txt");
    fx.git(&[
        "add",
        ".gitattributes",
        "git-agecrypt.toml",
        "secrets/s.txt",
    ]);
    fx.git(&["commit", "-m", "secret"]);
    let other = age::x25519::Identity::generate();
    let other_pub = other.to_public().to_string();
    fx.run_ok(&["config", "add", "-r", &other_pub, "-p", "secrets/s.txt"]);
    assert!(!opens_with(&staged_bytes(&fx, "secrets/s.txt"), &other));
    assert!(fx.run_ok(&["rekey"]).contains("Re-encrypted secrets/s.txt"));
    assert!(opens_with(&staged_bytes(&fx, "secrets/s.txt"), &other));
}

#[test]
fn process_filter_round_trips() {
    let fx = Fixture::new();
    fx.install_filter();
    fx.add_identity();
    // Same normalisation as `init`: git's config parser eats backslashes.
    let exe = agecrypt_bin().to_str().unwrap().replace('\\', "/");
    fx.git(&["config", "--unset", "filter.git-agecrypt.clean"]);
    fx.git(&["config", "--unset", "filter.git-agecrypt.smudge"]);
    fx.git(&[
        "config",
        "filter.git-agecrypt.process",
        &format!("\"{exe}\" process"),
    ]);
    fx.write("secrets/secret.txt", "through the process filter");
    fx.add_recipient_for("secret.txt");
    fx.git(&[
        "add",
        ".gitattributes",
        "git-agecrypt.toml",
        "secrets/secret.txt",
    ]);
    fx.git(&["commit", "-m", "secret"]);
    assert!(staged_bytes(&fx, "secrets/secret.txt").starts_with(b"age-encryption.org/v1"));
    fs::remove_file(fx.workdir().join("secrets/secret.txt")).unwrap();
    fx.git(&["checkout", "--", "secrets/secret.txt"]);
    assert_eq!(fx.read("secrets/secret.txt"), "through the process filter");
}

#[test]
fn key_names_encrypt_to_their_keys_and_edits_keep_comments() {
    let fx = Fixture::new();
    fx.install_filter();
    fx.add_identity();
    fx.write("git-agecrypt.toml", "# who reads what\n[config]\n");
    fx.write("secrets/s.txt", "named");
    fx.run_ok(&[
        "config",
        "add",
        "--name",
        "teo",
        "-r",
        &fx.public_key,
        "-p",
        "secrets/s.txt",
    ]);
    let toml = fx.read("git-agecrypt.toml");
    assert!(toml.contains("# who reads what"), "{toml}");
    assert!(
        toml.contains(&format!("teo = \"{}\"", fx.public_key)),
        "{toml}"
    );
    assert!(toml.contains("\"secrets/s.txt\" = [\"teo\"]"), "{toml}");
    fx.git(&[
        "add",
        ".gitattributes",
        "git-agecrypt.toml",
        "secrets/s.txt",
    ]);
    let secret = fs::read_to_string(&fx.identity_path).unwrap();
    let identity: age::x25519::Identity = secret.trim().parse().unwrap();
    assert!(opens_with(&staged_bytes(&fx, "secrets/s.txt"), &identity));
    // Removing the key itself would leave it granted through the name.
    let out = fx.run(&["config", "remove", "-r", &fx.public_key]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("[keys] teo"));
}

// ---------------------------------------------------------------------------
// Regression and integration coverage for the long-running filter,
// identityCommand, rekey, key names and the cache upgrade path.
// ---------------------------------------------------------------------------

/// A command for the platform shell git-agecrypt runs identityCommand with
/// (`sh -c` on unix, `cmd /C` on Windows) that prints `path`.
fn print_file_command(path: &Path) -> String {
    if cfg!(windows) {
        format!("type \"{}\"", path.display())
    } else {
        format!("cat \"{}\"", path.display())
    }
}

/// Same, but first appends a line to `counter`, so a test can count how many
/// times git-agecrypt ran the command.
fn counting_print_file_command(counter: &Path, path: &Path) -> String {
    if cfg!(windows) {
        format!(
            "echo x>> \"{}\" && type \"{}\"",
            counter.display(),
            path.display()
        )
    } else {
        format!(
            "echo x >> \"{}\" && cat \"{}\"",
            counter.display(),
            path.display()
        )
    }
}

fn count_lines(path: &Path) -> usize {
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .count()
}

fn commit_secret(fx: &Fixture, rel: &str, content: &str) {
    fx.write(&format!("secrets/{rel}"), content);
    fx.add_recipient_for(rel);
    fx.git(&[
        "add",
        ".gitattributes",
        "git-agecrypt.toml",
        &format!("secrets/{rel}"),
    ]);
    fx.git(&["commit", "-q", "-m", rel]);
}

#[test]
fn init_does_not_wire_the_process_filter_by_default() {
    let fx = Fixture::new();
    fx.run_ok(&["init"]);
    assert!(
        fx.git_config_get_all("filter.git-agecrypt.process")
            .is_empty()
    );
    assert_eq!(
        fx.git_config_get_all("filter.git-agecrypt.required"),
        vec!["true"]
    );
}

#[test]
fn init_process_wires_the_long_running_filter_and_plain_init_unwires_it() {
    let fx = Fixture::new();
    fx.run_ok(&["init", "--process"]);
    let process = fx.git_config_get_all("filter.git-agecrypt.process");
    assert_eq!(process.len(), 1, "{process:?}");
    assert!(process[0].ends_with("\" process"), "{process:?}");
    // clean/smudge stay configured as well; git prefers `process`.
    assert_eq!(fx.git_config_get_all("filter.git-agecrypt.clean").len(), 1);
    // Idempotent: a second `init --process` keeps a single entry.
    fx.run_ok(&["init", "--process"]);
    assert_eq!(
        fx.git_config_get_all("filter.git-agecrypt.process").len(),
        1
    );
    fx.run_ok(&["init"]);
    assert!(
        fx.git_config_get_all("filter.git-agecrypt.process")
            .is_empty()
    );
    assert_eq!(fx.git_config_get_all("filter.git-agecrypt.clean").len(), 1);
}

#[test]
fn process_filter_round_trips_many_files_and_large_content_in_one_git_command() {
    let fx = Fixture::new();
    fx.install_filter();
    fx.run_ok(&["init", "--process"]);
    fx.add_identity();
    // Larger than three pkt-line payloads, so chunking is exercised end to end.
    let big: String = "0123456789abcdef\n".repeat(13_000);
    fx.write("secrets/big.txt", &big);
    fx.write("secrets/a.txt", "alpha");
    fx.write("secrets/b.txt", "beta");
    fx.add_recipient_for("big.txt");
    fx.add_recipient_for("a.txt");
    fx.add_recipient_for("b.txt");
    fx.git(&["add", "."]);
    fx.git(&["commit", "-q", "-m", "three"]);
    for rel in ["secrets/big.txt", "secrets/a.txt", "secrets/b.txt"] {
        assert!(
            staged_bytes(&fx, rel).starts_with(b"age-encryption.org/v1"),
            "{rel}"
        );
        fs::remove_file(fx.workdir().join(rel)).unwrap();
    }
    fx.git(&["checkout", "--", "secrets"]);
    assert_eq!(fx.read("secrets/big.txt"), big);
    assert_eq!(fx.read("secrets/a.txt"), "alpha");
    assert_eq!(fx.read("secrets/b.txt"), "beta");
    // Nothing churns afterwards.
    assert_eq!(
        fx.git(&["status", "--porcelain", "--", "secrets"]).trim(),
        ""
    );
}

#[test]
fn process_filter_failure_fails_the_git_command() {
    let fx = Fixture::new();
    fx.install_filter();
    fx.add_identity();
    commit_secret(&fx, "secret.txt", "hello");
    fx.run_ok(&["init", "--process"]);
    // Without any identity the smudge request answers status=error and git,
    // with `required = true`, must refuse the checkout.
    fx.git(&["config", "--unset-all", "git-agecrypt.config.identity"]);
    fs::remove_file(fx.workdir().join("secrets/secret.txt")).unwrap();
    let out = cmd("git", ["checkout", "--", "secrets/secret.txt"])
        .dir(fx.workdir())
        .stdout_capture()
        .stderr_capture()
        .unchecked()
        .run()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("git-agecrypt"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn identity_command_supplies_the_key_without_an_identity_file() {
    let fx = Fixture::new();
    fx.install_filter();
    fx.git(&[
        "config",
        "--add",
        "git-agecrypt.config.identityCommand",
        &print_file_command(&fx.identity_path),
    ]);
    commit_secret(&fx, "secret.txt", "from the command");
    assert!(
        fx.git_config_get_all("git-agecrypt.config.identity")
            .is_empty()
    );
    fs::remove_file(fx.workdir().join("secrets/secret.txt")).unwrap();
    fx.git(&["checkout", "--", "secrets/secret.txt"]);
    assert_eq!(fx.read("secrets/secret.txt"), "from the command");
    // Named in status output next to file identities.
    let listed = fx.run_ok(&["config", "list", "-i"]);
    assert!(listed.contains("identities"), "{listed}");
}

#[test]
fn identity_env_supplies_the_key_without_an_identity_file() {
    let fx = Fixture::new();
    fx.install_filter();
    fx.add_identity();
    commit_secret(&fx, "secret.txt", "from the variable");
    fx.git(&["config", "--unset-all", "git-agecrypt.config.identity"]);
    fs::remove_file(fx.workdir().join("secrets/secret.txt")).unwrap();
    cmd("git", ["checkout", "--", "secrets/secret.txt"])
        .dir(fx.workdir())
        .env(
            "GIT_AGECRYPT_IDENTITY",
            fs::read_to_string(&fx.identity_path).unwrap(),
        )
        .run()
        .unwrap();
    assert_eq!(fx.read("secrets/secret.txt"), "from the variable");
}

#[test]
fn identity_command_runs_once_per_git_command_with_the_process_filter() {
    let fx = Fixture::new();
    fx.install_filter();
    let counter = fx.workdir().join("counter.txt");
    fx.git(&[
        "config",
        "--add",
        "git-agecrypt.config.identityCommand",
        &counting_print_file_command(&counter, &fx.identity_path),
    ]);
    for rel in ["a.txt", "b.txt", "c.txt"] {
        fx.write(&format!("secrets/{rel}"), rel);
        fx.add_recipient_for(rel);
    }
    fx.git(&["add", "."]);
    fx.git(&["commit", "-q", "-m", "three"]);
    let remove_all = || {
        for rel in ["a.txt", "b.txt", "c.txt"] {
            fs::remove_file(fx.workdir().join("secrets").join(rel)).unwrap();
        }
        let _ = fs::remove_file(&counter);
    };
    // One process per file: the command runs three times.
    remove_all();
    fx.git(&["checkout", "--", "secrets"]);
    assert_eq!(count_lines(&counter), 3);
    // One process per git command: it runs once.
    fx.run_ok(&["init", "--process"]);
    remove_all();
    fx.git(&["checkout", "--", "secrets"]);
    assert_eq!(count_lines(&counter), 1);
    assert_eq!(fx.read("secrets/c.txt"), "c.txt");
}

#[test]
fn identity_command_failure_names_the_command() {
    let fx = Fixture::new();
    fx.install_filter();
    fx.add_identity();
    commit_secret(&fx, "secret.txt", "hello");
    fx.git(&["config", "--unset-all", "git-agecrypt.config.identity"]);
    fx.git(&[
        "config",
        "--add",
        "git-agecrypt.config.identityCommand",
        "exit 1",
    ]);
    fs::remove_file(fx.workdir().join("secrets/secret.txt")).unwrap();
    let out = cmd("git", ["checkout", "--", "secrets/secret.txt"])
        .dir(fx.workdir())
        .stdout_capture()
        .stderr_capture()
        .unchecked()
        .run()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("identityCommand"), "{stderr}");
}

#[test]
fn legacy_sidecar_files_from_older_versions_are_ignored() {
    // Versions before the v2 cache kept `<path with / as !>.hash` / `.age`
    // next to the new directory. They must neither be read nor break anything.
    let fx = Fixture::new();
    fx.install_filter();
    fx.add_identity();
    let legacy = fx.workdir().join(".git/git-agecrypt");
    fs::create_dir_all(&legacy).unwrap();
    fs::write(legacy.join("secrets!secret.txt.hash"), b"not a hash").unwrap();
    fs::write(legacy.join("secrets!secret.txt.age"), b"not ciphertext").unwrap();
    commit_secret(&fx, "secret.txt", "hello");
    assert!(staged_bytes(&fx, "secrets/secret.txt").starts_with(b"age-encryption.org/v1"));
    fs::remove_file(fx.workdir().join("secrets/secret.txt")).unwrap();
    fx.git(&["checkout", "--", "secrets/secret.txt"]);
    assert_eq!(fx.read("secrets/secret.txt"), "hello");
    assert!(legacy.join("v2").is_dir());
    assert_eq!(
        fx.read(".git/git-agecrypt/secrets!secret.txt.age"),
        "not ciphertext"
    );
}

#[test]
fn corrupt_cache_entry_is_ignored_and_rebuilt_without_index_churn() {
    let fx = Fixture::new();
    fx.install_filter();
    fx.add_identity();
    commit_secret(&fx, "secret.txt", "hello");
    let entry = fx
        .workdir()
        .join(".git/git-agecrypt/v2")
        .join(blake3::hash(b"secrets/secret.txt").to_hex().to_string());
    assert!(entry.is_file(), "cache entry at {}", entry.display());
    fs::write(&entry, b"GARBAGE").unwrap();
    // `git add` re-runs clean: HEAD's ciphertext decrypts to the same
    // plaintext, so the index must not change, and the entry is repaired.
    fx.git(&["add", "--renormalize", "secrets/secret.txt"]);
    assert_eq!(
        fx.git(&["status", "--porcelain", "--", "secrets"]).trim(),
        ""
    );
    assert!(fs::read(&entry).unwrap().starts_with(b"GACACHE1"));
}

#[test]
fn rekey_resolves_paths_relative_to_the_current_directory() {
    let fx = Fixture::new();
    fx.install_filter();
    fx.add_identity();
    commit_secret(&fx, "s.txt", "secret");
    let other = age::x25519::Identity::generate();
    let other_pub = other.to_public().to_string();
    fx.run_ok(&["config", "add", "-r", &other_pub, "-p", "secrets/s.txt"]);
    let out = cmd(agecrypt_bin(), ["rekey", "s.txt"])
        .dir(fx.workdir().join("secrets"))
        .stdout_capture()
        .stderr_capture()
        .unchecked()
        .run()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("Re-encrypted secrets/s.txt"));
    assert!(opens_with(&staged_bytes(&fx, "secrets/s.txt"), &other));
}

#[test]
fn rekey_errors_when_nothing_under_the_filter_matches() {
    let fx = Fixture::new();
    fx.install_filter();
    fx.add_identity();
    fx.write("README.md", "plain");
    fx.git(&["add", "README.md"]);
    fx.git(&["commit", "-q", "-m", "plain"]);
    for args in [
        vec!["rekey"],
        vec!["rekey", "README.md"],
        vec!["rekey", "nope"],
    ] {
        let out = fx.run(&args);
        assert!(!out.status.success(), "{args:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("no tracked file"),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn config_add_keeps_the_existing_toml_layout() {
    let fx = Fixture::new();
    fx.install_filter();
    fx.write("secrets/a.txt", "a");
    fx.write("secrets/b.txt", "b");
    let original = format!(
        "# who reads what\n[config]\n\"secrets/a.txt\" = [\n  \"{}\", # me\n]\n",
        fx.public_key
    );
    fx.write("git-agecrypt.toml", &original);
    fx.add_recipient_for("b.txt");
    let toml = fx.read("git-agecrypt.toml");
    assert!(toml.starts_with(&original), "{toml}");
    assert!(toml.contains("\"secrets/b.txt\""), "{toml}");
}

#[test]
fn unknown_key_name_fails_the_commit_with_a_clear_message() {
    let fx = Fixture::new();
    fx.install_filter();
    fx.add_identity();
    fx.write("secrets/s.txt", "secret");
    fx.write(
        "git-agecrypt.toml",
        "[config]\n\"secrets/s.txt\" = [\"nobody\"]\n",
    );
    let out = cmd("git", ["add", "secrets/s.txt"])
        .dir(fx.workdir())
        .stdout_capture()
        .stderr_capture()
        .unchecked()
        .run()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("unknown key name 'nobody'"), "{stderr}");
}

#[test]
fn named_keys_appear_in_status_and_remove_by_name_works() {
    let fx = Fixture::new();
    fx.install_filter();
    fx.write("secrets/s.txt", "named");
    fx.run_ok(&[
        "config",
        "add",
        "--name",
        "teo",
        "-r",
        &fx.public_key,
        "-p",
        "secrets/s.txt",
    ]);
    let status = fx.run_ok(&["status"]);
    assert!(status.contains("secrets/s.txt: teo"), "{status}");
    fx.run_ok(&["config", "remove", "-r", "teo", "-p", "secrets/s.txt"]);
    let listed = fx.run_ok(&["config", "list", "-r"]);
    assert!(!listed.contains("secrets/s.txt"), "{listed}");
}

#[test]
fn textconv_shows_plain_files_under_the_diff_driver_as_is() {
    // `diff=git-agecrypt` on a path that is not encrypted (no filter): the
    // textconv must pass the file through instead of failing the diff.
    let fx = Fixture::new();
    fx.run_ok(&["init"]);
    fs::write(
        fx.workdir().join(".gitattributes"),
        "notes/* diff=git-agecrypt\n",
    )
    .unwrap();
    fx.write("notes/n.txt", "one\n");
    fx.git(&["add", ".gitattributes", "notes/n.txt"]);
    fx.git(&["commit", "-q", "-m", "notes"]);
    fx.write("notes/n.txt", "one\ntwo\n");
    let diff = fx.git(&["diff", "notes/n.txt"]);
    assert!(diff.contains("+two"), "{diff}");
}

#[test]
fn help_lists_rekey_and_the_process_flag() {
    let fx = Fixture::new();
    let help = fx.run_ok(&["--help"]);
    assert!(help.contains("rekey"), "{help}");
    assert!(
        !help.contains("\n  process"),
        "internal command must stay hidden: {help}"
    );
    let init_help = fx.run_ok(&["init", "--help"]);
    assert!(init_help.contains("--process"), "{init_help}");
}
