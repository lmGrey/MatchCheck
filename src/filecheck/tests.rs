use super::*;
use crate::model::Signature;
use std::{fs, io::Write, path::PathBuf, time::Duration};

fn budget() -> Budget {
    Budget::new(Duration::from_secs(15))
}

/// Test-only data. Windows trust calls see only the newly staged test file.
struct Fixture(PathBuf);

impl Fixture {
    fn new(case: &str) -> Self {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        fs::create_dir_all(&target).unwrap();
        let dir = target.join(format!("filecheck-test-{}-{case}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let fixture = Self(dir);
        File::create_new(fixture.path())
            .unwrap()
            .write_all(b"abc")
            .unwrap();
        fixture
    }
    fn path(&self) -> PathBuf {
        self.0.join("selected.exe")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.path());
        let _ = fs::remove_dir(&self.0);
    }
}

#[test]
fn cng_matches_sha256_test_vector() {
    let fixture = Fixture::new("abc");
    let mut file = File::open(fixture.path()).unwrap();
    assert_eq!(
        digest(&mut file, 3, &budget()).unwrap(),
        [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ]
    );
}

#[test]
fn short_reads_and_over_budget_inputs_never_produce_a_hash() {
    let fixture = Fixture::new("short");
    let mut file = File::open(fixture.path()).unwrap();
    assert_eq!(
        digest(&mut file, MAX_BYTES + 1, &budget()),
        Err(Issue::TooLarge)
    );
    assert_eq!(digest(&mut file, 4, &budget()), Err(Issue::Changed));
}

#[test]
#[ignore = "Needs Windows drive-name resolution on a local non-virtualized target folder"]
fn synthetic_file_is_hashed_without_execution() {
    let fixture = Fixture::new("inspect");
    let evidence = inspect(&fixture.path(), &budget()).unwrap();
    assert_eq!(evidence.bytes, 3);
    let mut file = File::open(fixture.path()).unwrap();
    assert_eq!(evidence.sha256, digest(&mut file, 3, &budget()).unwrap());
    assert!(!matches!(
        evidence.signature,
        Signature::Catalog | Signature::Embedded
    ));
    assert_eq!(fs::read(fixture.path()).unwrap(), b"abc");
}

#[test]
#[ignore = "Needs Windows drive-name resolution and permission to create a fixture hard link"]
fn multiple_links_are_rejected() {
    let fixture = Fixture::new("links");
    let alias = fixture.0.join("another.dll");
    fs::hard_link(fixture.path(), &alias).unwrap();
    let result = inspect(&fixture.path(), &budget());
    fs::remove_file(alias).unwrap();
    assert_eq!(result, Err(Issue::UnsafePath));
}

#[test]
#[ignore = "Needs Windows drive-name resolution on a local non-virtualized target folder"]
fn open_file_excludes_writers() {
    let fixture = Fixture::new("exclusive");
    let selected = local::Selected::open(&fixture.path(), &budget()).unwrap();
    assert!(File::options().write(true).open(fixture.path()).is_err());
    selected.recheck(&budget()).unwrap();
}

#[test]
fn cancellation_and_timeout_precede_path_resolution() {
    let cancelled = budget();
    cancelled.cancel();
    assert_eq!(inspect(Path::new(""), &cancelled), Err(Issue::Cancelled));
    assert_eq!(
        inspect(Path::new(""), &Budget::new(Duration::ZERO)),
        Err(Issue::TimedOut)
    );
}

#[test]
#[ignore = "Needs Windows drive-name resolution on a local non-virtualized target folder"]
fn inert_program_names_and_renames_do_not_create_evidence() {
    use crate::{checks::Observation, receipt};
    let fixture = Fixture::new("neutral-name");
    let original = inspect(&fixture.path(), &budget()).unwrap();
    let compare = Observation::binary(original);
    let expected = receipt::encode(&compare);
    assert_eq!(compare.reference(), None);
    for name in [
        "RUT.exe",
        "AIO.exe",
        "Overlay control.dll",
        "Streaming test — プレイヤー.exe",
    ] {
        let path = fixture.0.join(name);
        fs::rename(fixture.path(), &path).unwrap();
        let probed = inspect(&path, &budget());
        fs::rename(&path, fixture.path()).unwrap();
        let info = probed.unwrap();
        assert_eq!(info.sha256, original.sha256);
        let actual = Observation::binary(info);
        assert_eq!(actual.reference(), None);
        assert_eq!(receipt::encode(&actual), expected);
        assert!(!actual.context().contains(name));
    }
    // New content behind the same basename produces a different identifier.
    fs::write(fixture.path(), b"abc1").unwrap();
    assert_ne!(
        inspect(&fixture.path(), &budget()).unwrap().sha256,
        original.sha256
    );
}

#[test]
#[ignore = "Needs Windows drive-name resolution and the already-used SDK build input"]
fn copied_sdk_build_input_is_passive_and_redacted() {
    use crate::{checks::Observation, receipt};
    // Only an already-used public build dependency. No system inventory,
    // certificate installation or access to the user's other executables.
    let src = Path::new(env!("MATCHCHECK_SDK_COMPILER"));
    assert!(src.file_name().unwrap().eq_ignore_ascii_case("rc.exe"));
    let data = fs::read(src).unwrap();
    assert_eq!(data.get(..2), Some(&b"MZ"[..]));
    let fixture = Fixture::new("sdk");
    fs::write(fixture.path(), &data).unwrap();
    let info = inspect(&fixture.path(), &budget()).unwrap();
    let hash = receipt::digest(&data).unwrap();
    assert_eq!(crate::indicators::decode_sha256(&hash), Some(info.sha256));
    assert_eq!(fs::read(fixture.path()).unwrap(), data);
    let observed = Observation::binary(info);
    assert_eq!(observed.reference(), None);
    assert!(!receipt::encode(&observed).contains(&hash));
    assert!(!observed.context().contains("rc.exe"));
    assert!(!matches!(info.signature, Signature::Invalid));
    eprintln!("Offline trust on copied SDK input: {:?}", info.signature);
}
