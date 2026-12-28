//! Test only. Never imports any collector, game information or hardware APIs.
use matchcheck::{isolate, model::Issue};
use std::time::{Duration, Instant};
fn main() {
    if let Some(code) = isolate::worker_entry(|s| {
        if s == "hold" {
            std::thread::sleep(Duration::from_secs(5));
        }
        Ok(s.to_uppercase())
    }) {
        std::process::exit(code);
    }
    let start = Instant::now();
    let result = isolate::call("synthetic packet", Duration::from_secs(3), || Ok(()));
    assert_eq!(result, Ok("SYNTHETIC PACKET".into()));
    println!("Private round trip: {} ms", start.elapsed().as_millis());
    let start = Instant::now();
    assert_eq!(
        isolate::call("hold", Duration::from_millis(250), || Ok(())),
        Err(Issue::TimedOut)
    );
    println!(
        "Blocked worker released: {} ms",
        start.elapsed().as_millis()
    );
    assert_eq!(
        isolate::call("hold", Duration::from_secs(2), || Err(Issue::Cancelled)),
        Err(Issue::Cancelled)
    );
    let stop = std::sync::Arc::new(isolate::Interrupt::default());
    let signal = stop.clone();
    let thread = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(120));
        signal.cancel();
    });
    let start = Instant::now();
    let r = isolate::call_guarded("hold", Duration::from_secs(4), &stop, || Ok(()));
    thread.join().unwrap();
    assert_eq!(r, Err(Issue::Cancelled));
    assert!(start.elapsed() < Duration::from_secs(1));
    assert_eq!(
        isolate::call_guarded("no worker", Duration::from_secs(1), &stop, || Ok(())),
        Err(Issue::Cancelled)
    );
    assert_eq!(
        isolate::call("no worker", Duration::ZERO, || Ok(())),
        Err(Issue::TimedOut)
    );
    assert_eq!(
        isolate::call(&"x".repeat(3073), Duration::from_secs(1), || Ok(())),
        Err(Issue::TooLarge)
    );
    let packet = "q".repeat(3072);
    assert_eq!(
        isolate::call(&packet, Duration::from_secs(2), || Ok(())),
        Ok(packet.to_uppercase())
    );
    println!("In-flight cancellation, pre-cancel, deadline and packet bounds passed");
}
