//! Synthetic timing only. Scope is this UI process and its own inert workers.
//! No inventory calls. No hardware, log, game, account or binary is inspected.
use super::*;
use matchcheck::model::{Batch, Event, Source, Subject};
use windows_sys::Win32::System::{ProcessStatus::*, Threading::*};

struct Counters {
    cpu: u64,
    read: u64,
    written: u64,
    peak: usize,
}
fn counters() -> Counters {
    let ticks = |f: FILETIME| u64::from(f.dwLowDateTime) + (u64::from(f.dwHighDateTime) << 32);
    let mut memory = PROCESS_MEMORY_COUNTERS::default();
    let mut io = IO_COUNTERS::default();
    let [mut born, mut died, mut kernel, mut user] = [FILETIME::default(); 4];
    // SAFETY: only the test process itself and its local, fixed-size buffers.
    unsafe {
        let own = GetCurrentProcess();
        assert_ne!(
            GetProcessTimes(own, &mut born, &mut died, &mut kernel, &mut user),
            0
        );
        assert_ne!(GetProcessIoCounters(own, &mut io), 0);
        assert_ne!(
            K32GetProcessMemoryInfo(own, &mut memory, size_of_val(&memory) as u32),
            0
        );
    }
    Counters {
        cpu: (ticks(kernel) + ticks(user)) / 10,
        read: io.ReadTransferCount,
        written: io.WriteTransferCount,
        peak: memory.PeakWorkingSetSize,
    }
}
const COUNT: usize = 24;
fn distribution(label: &str, mut times: Vec<u128>, out: &mut String) {
    times.sort_unstable();
    assert_eq!(times.len(), COUNT);
    writeln!(
        out,
        "{label}, n={COUNT}, p50={} us, p95={} us",
        times[COUNT / 2 - 1],
        times[(COUNT * 95).div_ceil(100) - 1]
    )
    .unwrap();
}
fn full_batch() -> (Batch, Window) {
    let window = Window {
        start: 1_800_000_000,
        end: 1_800_010_000,
    };
    let mut batch = Batch::empty(Source::Sysmon);
    batch.examined = 10_000;
    batch.starts_seen = 1;
    batch.comparable = 1;
    for i in 0..10_000 {
        let (id, version) = if i == 0 { (1, 5) } else { (10, 3) };
        batch.events.push(Event {
            id,
            version,
            at: window.start + i,
            record: i as u64 + 1,
            subject: Subject::Game,
            process: Some(1),
            actor: Some(2),
            activity: None,
            sha256: None,
        });
    }
    (batch, window)
}
pub fn measure() {
    let mut log =
        String::from("Synthetic, release, hidden Win32 controls. Times in microseconds.\n");
    let timer = Instant::now();
    let hwnd = native::create();
    assert!(!hwnd.is_null());
    let mut a = App::new();
    assert!(native::mount(hwnd, &a, 96, None));
    writeln!(
        log,
        "Initial create and mount {} us",
        timer.elapsed().as_micros()
    )
    .unwrap();
    let (mut setup, mut all, mut cancel, mut events, mut mounts) =
        (vec![], vec![], vec![], vec![], vec![]);
    let (batch, window) = full_batch();
    let mut ignored = String::new();
    let begin = counters();
    for _ in 0..COUNT {
        let now = Instant::now();
        assert!(native::mount(hwnd, &a, 96, None));
        mounts.push(now.elapsed().as_micros());
        let now = Instant::now();
        run(hwnd, &mut a, Outcome::Green, &mut ignored);
        setup.push(now.elapsed().as_micros());
        step(hwnd, &mut a, NEW);
        step(hwnd, &mut a, MODE_MATCH);
        for id in [SYSMON, INTEGRITY, DEFENDER] {
            check(hwnd, id);
        }
        a.file = Some(PathBuf::from("fixture-green.exe"));
        let now = Instant::now();
        run(hwnd, &mut a, Outcome::Review, &mut ignored);
        all.push(now.elapsed().as_micros());
        step(hwnd, &mut a, NEW);
        check(hwnd, PERMIT);
        check(hwnd, SHARE);
        step(hwnd, &mut a, RUN);
        std::thread::sleep(Duration::from_millis(5));
        let now = Instant::now();
        assert!(a.action(hwnd, STOP));
        native::refresh_progress(hwnd, &a);
        while a.cancelling {
            assert!(now.elapsed() < Duration::from_secs(1));
            a.tick();
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(a.report.is_none() && a.screen == Screen::Setup);
        assert!(native::mount(hwnd, &a, 96, None));
        cancel.push(now.elapsed().as_micros());
        let now = Instant::now();
        let activity = Observation::journal(std::hint::black_box(&batch), window);
        assert!(matches!(
            activity.value,
            Value::Activity(Activity { opens: 9999, .. })
        ));
        events.push(now.elapsed().as_micros());
    }
    let end = counters();
    for (name, times) in [
        ("Mount setup", mounts),
        ("Setup through UI", setup),
        ("Seven checks through UI", all),
        ("Cancellation through reset", cancel),
        ("10k projected rows", events),
    ] {
        distribution(name, times, &mut log);
    }
    writeln!(
        log,
        "Parent only, entire loop: peak WS={} bytes, CPU={} us, read={} bytes, written={} bytes.",
        end.peak,
        end.cpu - begin.cpu,
        end.read - begin.read,
        end.written - begin.written
    )
    .unwrap();
    unsafe {
        DestroyWindow(hwnd);
    }
    FRAME.replace(None);
    fs::write(format!("{OUT}/benchmark.txt"), log).unwrap();
}
