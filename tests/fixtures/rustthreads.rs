// Rust threads, channels, HashMap's random keys, a panic, files, and clocks
// under recording (#282). Built by rustc alone: no crates.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use std::{fs, thread};

fn main() {
    let (tx, rx) = mpsc::channel::<u64>();
    let total = Arc::new(Mutex::new(0u64));
    let handles: Vec<_> = (0..4u64)
        .map(|w| {
            let (tx, total) = (tx.clone(), Arc::clone(&total));
            thread::spawn(move || {
                for i in 0..500 {
                    *total.lock().unwrap() += i;
                    if i % 50 == 0 {
                        tx.send(w * 1000 + i).unwrap();
                    }
                }
            })
        })
        .collect();
    drop(tx);
    let order: Vec<u64> = rx.iter().collect();
    handles.into_iter().for_each(|h| h.join().unwrap());

    let mut map = HashMap::new();
    for i in 0..3000u64 {
        *map.entry(i % 701).or_insert(0u64) += i;
    }
    let first = map.keys().take(4).map(|k| k.to_string()).collect::<Vec<_>>().join(",");

    let pair = Arc::new((Mutex::new(false), Condvar::new()));
    let other = Arc::clone(&pair);
    let t0 = Instant::now();
    let waker = thread::spawn(move || {
        thread::sleep(Duration::from_millis(3));
        *other.0.lock().unwrap() = true;
        other.1.notify_all();
    });
    let mut ready = pair.0.lock().unwrap();
    while !*ready {
        ready = pair.1.wait(ready).unwrap();
    }
    drop(ready);
    waker.join().unwrap();
    let waited = t0.elapsed() >= Duration::from_millis(3);

    std::panic::set_hook(Box::new(|_| {}));
    let panicked = thread::spawn(|| panic!("on purpose")).join().is_err();

    let mut f = fs::File::create("/tmp/rust.txt").unwrap();
    f.write_all(first.as_bytes()).unwrap();
    f.sync_all().unwrap();
    let mut back = String::new();
    fs::File::open("/tmp/rust.txt").unwrap().read_to_string(&mut back).unwrap();
    println!(
        "rust: total {}, {} messages, waited {}, panicked {}, file {}, keys {}",
        total.lock().unwrap(), order.len(), waited, panicked, back == first, first
    );
}
