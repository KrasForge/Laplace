//! laplace-libafl: a LibAFL fuzzer for targets inside Laplace (#270).
//!
//! A custom LibAFL `Executor` runs each input on one Laplace machine over the
//! fuzzing transport (#268): the input is a structured fuzz-case.v1 (payload
//! bytes, preemption countdowns, clock deltas, entropy overrides, system call
//! faults), written into the shared region; the machine runs it from the state
//! pinned in RAM (#267) and answers with an exit reason and a 64 KiB coverage
//! map, which the executor copies into a map in a `StdShMemProvider` segment
//! that a `HitcountsMapObserver` watches. `MaxMapFeedback` keeps inputs that
//! reach new coverage, `CrashFeedback` makes crashes objectives, and a custom
//! mutator changes the payload, the schedule, and the injected faults of a
//! case together.
//!
//! Fail closed: a crash's disk image is saved to OUT/raw_crashes/ as the
//! machine reports it (flush_disk_flag), and is promoted to
//! OUT/verified_crashes/ only after a cold boot of that image (`inspect
//! verify`) replays every epoch byte-exact; otherwise it is quarantined
//! (non_reproducible_fuzz_case). LibAFL's own notion of a solution never
//! bypasses that gate.
//!
//! Usage: laplace-libafl --run LIST --out DIR (--iters N | --time S)
//!        [--kernel ELF] [--initrd CPIO] [--seed N] [--stop-on-crash]

use std::borrow::Cow;
use std::cell::RefCell;
use std::rc::Rc;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::FileExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use libafl::corpus::{Corpus, InMemoryCorpus, Testcase};
use libafl::events::SimpleEventManager;
use libafl::executors::{Executor, ExitKind, WithObservers};
use libafl::feedbacks::{CrashFeedback, MaxMapFeedback};
use libafl::fuzzer::{Fuzzer, StdFuzzer};
use libafl::inputs::Input;
use libafl::monitors::SimpleMonitor;
use libafl::mutators::{MutationResult, Mutator};
use libafl::observers::{HitcountsMapObserver, StdMapObserver};
use libafl::schedulers::QueueScheduler;
use libafl::stages::StdMutationalStage;
use libafl::state::{HasCorpus, HasRand, HasSolutions, StdState};
use libafl::Error;
use libafl_bolts::rands::{Rand, StdRand};
use libafl_bolts::shmem::{ShMemProvider, StdShMemProvider};
use libafl_bolts::tuples::tuple_list;
use libafl_bolts::Named;
use serde::{Deserialize, Serialize};

// ---- include/fuzz_proto.h ----
const FZ_MAGIC: u32 = 0x5A46_504C;
const FZ_VERSION: u32 = 1;
const FZ_SHM_SIZE: usize = 2 << 20;
const FZ_INPUT_OFF: usize = 0x1000;
const FZ_INPUT_MAX: usize = 0x20000;
const FZ_COV_OFF: usize = 0x21000;
const FZ_COV_SIZE: usize = 0x10000;
const FZ_CRASH_OFF: usize = 0x31000;
const OFF_MAGIC: usize = 0;
const OFF_VERSION: usize = 4;
const OFF_GUEST_MAGIC: usize = 8;
const OFF_RUN_SEQ: usize = 16;
const OFF_DONE_SEQ: usize = 24;
const OFF_INPUT_LEN: usize = 32;
const OFF_HOST_CMD: usize = 36;
const OFF_EXIT: usize = 40;
const OFF_FLUSH: usize = 44;
const EXIT_CRASH: u32 = 1;
const EXIT_ASSERT: u32 = 2;
const EXIT_TIMEOUT: u32 = 3;
const EXIT_DIVERGENCE: u32 = 4;
const CASE_MAGIC: u32 = 0x3130_4346;
const MAX_OVERRIDES: usize = 256;

/// A fuzz-case.v1, structured.
#[derive(Clone, Debug, Default, Hash, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuzzCase {
    pub payload: Vec<u8>,
    pub preempt: Vec<u32>,
    pub clock: Vec<i64>,
    pub entropy: Vec<u64>,
    pub faults: Vec<(u32, u32, i32)>,
}

impl Input for FuzzCase {}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

fn pad8(v: &mut Vec<u8>) {
    while v.len() % 8 != 0 {
        v.push(0);
    }
}

impl FuzzCase {
    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&self.payload);
        pad8(&mut body);
        for p in &self.preempt {
            body.extend_from_slice(&p.to_le_bytes());
        }
        pad8(&mut body);
        for c in &self.clock {
            body.extend_from_slice(&c.to_le_bytes());
        }
        for e in &self.entropy {
            body.extend_from_slice(&e.to_le_bytes());
        }
        for (nr, nth, err) in &self.faults {
            body.extend_from_slice(&nr.to_le_bytes());
            body.extend_from_slice(&nth.to_le_bytes());
            body.extend_from_slice(&err.to_le_bytes());
            body.extend_from_slice(&0u32.to_le_bytes());
        }
        let total = 32 + body.len();
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&CASE_MAGIC.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&(total as u32).to_le_bytes());
        out.extend_from_slice(&(self.payload.len() as u32).to_le_bytes());
        for n in [self.preempt.len(), self.clock.len(), self.entropy.len(), self.faults.len()] {
            out.extend_from_slice(&(n as u16).to_le_bytes());
        }
        out.extend_from_slice(&0u32.to_le_bytes()); // crc
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&body);
        let crc = crc32(&out);
        out[24..28].copy_from_slice(&crc.to_le_bytes());
        out
    }
}

// ---- The machine ----

struct Machine {
    child: Child,
    map: *mut u8,
    dir: PathBuf,
    disk: PathBuf,
}

impl Machine {
    fn boot(run: &str, kernel: &str, initrd: Option<&str>) -> Result<Self, Error> {
        let dir = std::env::temp_dir().join(format!("laplace-libafl-{}", std::process::id()));
        fs::create_dir_all(&dir)?;
        let disk = dir.join("disk.img");
        let shm = dir.join("fuzz.shm");
        File::create(&disk)?.set_len(1 << 30)?;
        let f = OpenOptions::new().read(true).write(true).create(true).truncate(true).open(&shm)?;
        f.set_len(FZ_SHM_SIZE as u64)?;
        let map = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                FZ_SHM_SIZE,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                std::os::unix::io::AsRawFd::as_raw_fd(&f),
                0,
            )
        };
        if map == libc::MAP_FAILED {
            return Err(Error::unknown("mmap of the shared region failed"));
        }
        let map = map as *mut u8;
        unsafe {
            (map.add(OFF_MAGIC) as *mut u32).write_volatile(FZ_MAGIC);
            (map.add(OFF_VERSION) as *mut u32).write_volatile(FZ_VERSION);
        }
        let qemu = std::env::var("QEMU").unwrap_or_else(|_| "qemu-system-x86_64".into());
        let mut cmd = Command::new(&qemu);
        if std::env::var("QEMU_ACCEL").as_deref() == Ok("kvm") {
            cmd.args(["-enable-kvm", "-cpu", "host"]);
        }
        cmd.args(["-m", "256M", "-display", "none", "-no-reboot", "-nic", "none", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"])
            .args(["-kernel", kernel, "-append", &format!("run={run} exit")])
            .args(["-drive", &format!("file={},format=raw,if=ide,index=0", disk.display())])
            .args([
                "-object",
                &format!("memory-backend-file,id=ivshmem,share=on,mem-path={},size=2M", shm.display()),
                "-device",
                "ivshmem-plain,memdev=ivshmem",
            ])
            .args(["-serial", &format!("file:{}", dir.join("console.log").display()), "-serial", "null", "-serial", "null"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0);
        if let Some(i) = initrd {
            cmd.args(["-initrd", i]);
        }
        let child = cmd.spawn()?;
        let mut m = Machine { child, map, dir, disk };
        let t0 = Instant::now();
        while m.get32(OFF_GUEST_MAGIC) != FZ_MAGIC {
            if t0.elapsed() > Duration::from_secs(300) || m.child.try_wait()?.is_some() {
                return Err(Error::unknown("the guest's fuzz transport did not come up"));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(m)
    }

    fn get32(&self, off: usize) -> u32 {
        unsafe { (self.map.add(off) as *const u32).read_volatile() }
    }
    fn get64(&self, off: usize) -> u64 {
        unsafe { (self.map.add(off) as *const u64).read_volatile() }
    }
    fn set32(&self, off: usize, v: u32) {
        unsafe { (self.map.add(off) as *mut u32).write_volatile(v) }
    }
    fn set64(&self, off: usize, v: u64) {
        unsafe { (self.map.add(off) as *mut u64).write_volatile(v) }
    }

    /// Run one encoded case: (exit reason, flushed).
    fn run(&mut self, case: &[u8]) -> Result<(u32, bool), Error> {
        let n = case.len().min(FZ_INPUT_MAX);
        unsafe { std::ptr::copy_nonoverlapping(case.as_ptr(), self.map.add(FZ_INPUT_OFF), n) };
        self.set32(OFF_INPUT_LEN, n as u32);
        let seq = self.get64(OFF_DONE_SEQ) + 1;
        std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
        self.set64(OFF_RUN_SEQ, seq);
        let mut spins: u64 = 0;
        while self.get64(OFF_DONE_SEQ) != seq {
            spins += 1;
            if spins % 65536 == 0 && self.child.try_wait()?.is_some() {
                return Err(Error::unknown("the machine stopped"));
            }
            std::hint::spin_loop();
        }
        std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
        Ok((self.get32(OFF_EXIT), self.get32(OFF_FLUSH) != 0))
    }

    fn coverage(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.map.add(FZ_COV_OFF), FZ_COV_SIZE) }
    }

    fn crash_meta(&self) -> [u64; 4] {
        // run_seq, pid|signal, rip, addr
        let p = unsafe { self.map.add(FZ_CRASH_OFF) as *const u64 };
        unsafe { [p.read_volatile(), p.add(1).read_volatile(), p.add(2).read_volatile(), p.add(3).read_volatile()] }
    }

    fn stop(&mut self) {
        self.set32(OFF_HOST_CMD, 1);
        let t0 = Instant::now();
        while t0.elapsed() < Duration::from_secs(30) {
            if let Ok(Some(_)) = self.child.try_wait() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        unsafe { libc::kill(-(self.child.id() as i32), libc::SIGKILL) };
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// A sparse copy of the 1 GiB disk image.
fn copy_sparse(from: &Path, to: &Path) -> std::io::Result<()> {
    let mut input = File::open(from)?;
    let out = File::create(to)?;
    let len = input.metadata()?.len();
    let fd = std::os::unix::io::AsRawFd::as_raw_fd(&input);
    let mut off: i64 = 0;
    let mut buf = vec![0u8; 1 << 16];
    while (off as u64) < len {
        let data = unsafe { libc::lseek(fd, off, libc::SEEK_DATA) };
        if data < 0 {
            break;
        }
        let hole = unsafe { libc::lseek(fd, data, libc::SEEK_HOLE) };
        let mut p = data;
        while p < hole {
            let want = ((hole - p) as usize).min(buf.len());
            input.seek(SeekFrom::Start(p as u64))?;
            let k = input.read(&mut buf[..want])?;
            if k == 0 {
                break;
            }
            out.write_at(&buf[..k], p as u64)?;
            p += k as i64;
        }
        off = hole;
    }
    out.set_len(len)?;
    Ok(())
}

// ---- The executor ----

struct Shared {
    machine: Machine,
    execs: u64,
    saved: u64,
}

struct LaplaceExecutor {
    shared: Rc<RefCell<Shared>>,
    cov: *mut u8, // the observer's map, in a StdShMemProvider segment
    out: PathBuf,
}

impl<EM, S, Z> Executor<EM, FuzzCase, S, Z> for LaplaceExecutor {
    fn run_target(&mut self, _f: &mut Z, _s: &mut S, _m: &mut EM, input: &FuzzCase) -> Result<ExitKind, Error> {
        let bytes = input.encode();
        let (exit, flushed, saved) = {
            let mut sh = self.shared.borrow_mut();
            let (exit, flushed) = sh.machine.run(&bytes)?;
            sh.execs += 1;
            unsafe { std::ptr::copy_nonoverlapping(sh.machine.coverage().as_ptr(), self.cov, FZ_COV_SIZE) };
            (exit, flushed, sh.saved)
        };
        match exit {
            EXIT_DIVERGENCE => Err(Error::illegal_state("the machine failed its reset check (snapshot_reset_divergence)")),
            EXIT_CRASH | EXIT_ASSERT => {
                if flushed && saved < 8 {
                    self.save_raw(input, &bytes, exit)?;
                }
                Ok(ExitKind::Crash)
            }
            EXIT_TIMEOUT => Ok(ExitKind::Timeout),
            _ => Ok(ExitKind::Ok),
        }
    }
}

impl LaplaceExecutor {
    fn save_raw(&mut self, input: &FuzzCase, bytes: &[u8], exit: u32) -> Result<(), Error> {
        let mut sh = self.shared.borrow_mut();
        let m = sh.machine.crash_meta();
        let name = format!(
            "libafl-{}-{}-{:x}",
            sh.execs,
            if exit == EXIT_ASSERT { "assert" } else { "crash" },
            m[2]
        );
        let dir = self.out.join("raw_crashes").join(&name);
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("case.fc1"), bytes)?;
        copy_sparse(&sh.machine.disk, &dir.join("disk.img"))?;
        let meta = format!(
            "{{\"source\": \"libafl\", \"exec\": {}, \"exit_reason\": {}, \"pid\": {}, \"signal\": {}, \"rip\": {}, \
             \"addr\": {}, \"case\": \"{:?}\"}}\n",
            sh.execs,
            exit,
            m[1] & 0xFFFF_FFFF,
            m[1] >> 32,
            m[2],
            m[3],
            input
        );
        fs::write(dir.join("meta.json"), meta.replace('\\', "\\\\"))?;
        sh.saved += 1;
        eprintln!("laplace-libafl: raw crash saved: {}", dir.display());
        Ok(())
    }
}

// ---- The structured mutator ----

struct FuzzCaseMutator;

impl Named for FuzzCaseMutator {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("FuzzCaseMutator");
        &NAME
    }
}

fn pick<R: Rand>(r: &mut R, n: usize) -> usize {
    if n == 0 {
        0
    } else {
        (r.next() % n as u64) as usize
    }
}

impl<S: HasRand> Mutator<FuzzCase, S> for FuzzCaseMutator {
    fn mutate(&mut self, state: &mut S, input: &mut FuzzCase) -> Result<MutationResult, Error> {
        let r = state.rand_mut();
        // Payload, schedule, and faults are mutated jointly: one to three of
        // them each time.
        let parts = 1 + pick(r, 3);
        for _ in 0..parts {
            match pick(r, 6) {
                0 | 1 => {
                    let p = &mut input.payload;
                    for _ in 0..(1 << pick(r, 4)) {
                        match pick(r, 6) {
                            0 if !p.is_empty() => {
                                let i = pick(r, p.len());
                                p[i] ^= 1 << pick(r, 8);
                            }
                            1 if !p.is_empty() => {
                                let i = pick(r, p.len());
                                p[i] = r.next() as u8;
                            }
                            2 if p.len() > 1 => {
                                let i = pick(r, p.len());
                                p.remove(i);
                            }
                            3 if !p.is_empty() => {
                                let i = pick(r, p.len());
                                p[i] = [0u8, 1, 0x7f, 0x80, 0xff][pick(r, 5)];
                            }
                            _ if p.len() < 4096 => {
                                let i = pick(r, p.len() + 1);
                                p.insert(i, r.next() as u8);
                            }
                            _ => {}
                        }
                    }
                }
                2 | 3 => {
                    let pre = &mut input.preempt;
                    match pick(r, 3) {
                        0 if pre.len() < MAX_OVERRIDES => {
                            let i = pick(r, pre.len() + 1);
                            pre.insert(i, 1 + pick(r, 64) as u32);
                        }
                        1 if !pre.is_empty() => {
                            let i = pick(r, pre.len());
                            pre.remove(i);
                        }
                        _ if !pre.is_empty() => {
                            let i = pick(r, pre.len());
                            pre[i] = (pre[i] as i64 + pick(r, 9) as i64 - 4).max(0) as u32;
                        }
                        _ => pre.push(1 + pick(r, 16) as u32),
                    }
                }
                4 => {
                    let e = &mut input.entropy;
                    if e.len() < MAX_OVERRIDES && (e.is_empty() || pick(r, 2) == 0) {
                        e.push(r.next());
                    } else if !e.is_empty() {
                        let i = pick(r, e.len());
                        e[i] ^= 1 << pick(r, 64);
                    }
                }
                _ => {
                    // Injected system call faults (Linux: read 0, write 1, open 2, mmap 9, brk 12).
                    let f = &mut input.faults;
                    if f.is_empty() || (f.len() < 8 && pick(r, 3) == 0) {
                        let nr = [0u32, 1, 2, 9, 12][pick(r, 5)];
                        f.push((nr, 1 + pick(r, 4) as u32, [4i32, 12, 13, 28][pick(r, 4)]));
                    } else {
                        let i = pick(r, f.len());
                        f.remove(i);
                    }
                }
            }
        }
        Ok(MutationResult::Mutated)
    }

    fn post_exec(&mut self, _state: &mut S, _id: Option<libafl::corpus::CorpusId>) -> Result<(), Error> {
        Ok(())
    }
}

// ---- verify_replay, offline promotion ----

fn verify_replay(kernel: &str, initrd: Option<&str>, disk: &Path) -> (bool, String) {
    let dir = std::env::temp_dir().join(format!("laplace-libafl-verify-{}", std::process::id()));
    let _ = fs::create_dir_all(&dir);
    let img = dir.join("disk.img");
    if copy_sparse(disk, &img).is_err() {
        return (false, "could not copy the image".into());
    }
    let qemu = std::env::var("QEMU").unwrap_or_else(|_| "qemu-system-x86_64".into());
    let mut cmd = Command::new(qemu);
    if std::env::var("QEMU_ACCEL").as_deref() == Ok("kvm") {
        cmd.args(["-enable-kvm", "-cpu", "host"]);
    }
    cmd.args(["-m", "256M", "-display", "none", "-no-reboot", "-nic", "none", "-device", "e1000", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"])
        .args(["-kernel", kernel, "-append", "inspect verify exit"])
        .args(["-drive", &format!("file={},format=raw,if=ide,index=0", img.display())])
        .args(["-serial", "stdio", "-serial", "null", "-serial", "null"])
        .stdin(Stdio::null());
    if let Some(i) = initrd {
        cmd.args(["-initrd", i]);
    }
    let out = cmd.output().map(|o| String::from_utf8_lossy(&o.stdout).replace('\r', "")).unwrap_or_default();
    let _ = fs::remove_dir_all(&dir);
    let line = out.lines().find(|l| l.starts_with("inspect: verify rc=")).unwrap_or("").to_string();
    // inspect: verify rc=0: N epochs replayed, D diverged
    let ok = line.starts_with("inspect: verify rc=0: ") && line.ends_with(" 0 diverged") && !line.contains(": 0 epochs");
    (ok, line)
}

fn promote(out: &Path, kernel: &str, initrd: Option<&str>) -> std::io::Result<usize> {
    let raw = out.join("raw_crashes");
    let mut verified = 0;
    let Ok(entries) = fs::read_dir(&raw) else { return Ok(0) };
    for e in entries.flatten() {
        let name = e.file_name();
        let (ok, line) = verify_replay(kernel, initrd, &e.path().join("disk.img"));
        let status = if ok { "verified" } else { "non_reproducible_fuzz_case" };
        let mut f = File::create(e.path().join("replay_receipt.json"))?;
        writeln!(f, "{{\"name\": {:?}, \"status\": \"{status}\", \"verify_replay\": {:?}}}", name, line)?;
        let dest = out.join(if ok { "verified_crashes" } else { "quarantine" });
        fs::create_dir_all(&dest)?;
        fs::rename(e.path(), dest.join(&name))?;
        println!("laplace-libafl: {} -> {status} ({line})", name.to_string_lossy());
        verified += ok as usize;
    }
    Ok(verified)
}

// ---- main ----

fn main() -> Result<(), Error> {
    let args: Vec<String> = std::env::args().collect();
    let get = |k: &str| args.iter().position(|a| a == k).and_then(|i| args.get(i + 1)).cloned();
    let run = get("--run").unwrap_or_else(|| "musl_fuzzrace".into());
    let out = PathBuf::from(get("--out").unwrap_or_else(|| "laplace-libafl-out".into()));
    let kernel = get("--kernel").unwrap_or_else(|| "build/laplace.elf".into());
    let initrd = get("--initrd").or_else(|| Path::new("build/rootfs.cpio").exists().then(|| "build/rootfs.cpio".into()));
    let iters: u64 = get("--iters").and_then(|v| v.parse().ok()).unwrap_or(0);
    let time: u64 = get("--time").and_then(|v| v.parse().ok()).unwrap_or(0);
    let seed: u64 = get("--seed").and_then(|v| v.parse().ok()).unwrap_or(270);
    let stop_on_crash = args.iter().any(|a| a == "--stop-on-crash");
    if iters == 0 && time == 0 {
        eprintln!("laplace-libafl: unbounded_fuzz_spec: give --iters or --time");
        std::process::exit(2);
    }
    fs::create_dir_all(out.join("raw_crashes"))?;

    let mut shmem_provider = StdShMemProvider::new()?;
    let mut shmem = shmem_provider.new_shmem(FZ_COV_SIZE)?;
    let cov_ptr = shmem.as_mut_ptr();
    let observer = HitcountsMapObserver::new(unsafe { StdMapObserver::from_mut_ptr("laplace_cov", cov_ptr, FZ_COV_SIZE) });
    let mut feedback = MaxMapFeedback::new(&observer);
    let mut objective = CrashFeedback::new();
    let mut state = StdState::new(
        StdRand::with_seed(seed),
        InMemoryCorpus::<FuzzCase>::new(),
        InMemoryCorpus::<FuzzCase>::new(),
        &mut feedback,
        &mut objective,
    )?;
    state.corpus_mut().add(Testcase::new(FuzzCase::default()))?;
    let mut mgr = SimpleEventManager::new(SimpleMonitor::new(|s| eprintln!("{s}")));
    let mut fuzzer = StdFuzzer::new(QueueScheduler::new(), feedback, objective);

    let machine = Machine::boot(&run, &kernel, initrd.as_deref())?;
    eprintln!("laplace-libafl: machine up (run={run}), seed {seed}");
    let shared = Rc::new(RefCell::new(Shared { machine, execs: 0, saved: 0 }));
    let inner = LaplaceExecutor { shared: shared.clone(), cov: cov_ptr, out: out.clone() };
    let mut executor = WithObservers::new(inner, tuple_list!(observer));
    let mut stages = tuple_list!(StdMutationalStage::new(FuzzCaseMutator));

    let t0 = Instant::now();
    let mut loops: u64 = 0;
    let result = loop {
        if iters != 0 && loops >= iters {
            break Ok(());
        }
        if time != 0 && t0.elapsed() >= Duration::from_secs(time) {
            break Ok(());
        }
        if let Err(e) = fuzzer.fuzz_one(&mut stages, &mut executor, &mut state, &mut mgr) {
            break Err(e);
        }
        loops += 1;
        if stop_on_crash && state.solutions().count() > 0 {
            break Ok(());
        }
    };
    let execs = shared.borrow().execs;
    let solutions = state.solutions().count();
    shared.borrow_mut().machine.stop();
    eprintln!(
        "laplace-libafl: {loops} rounds, {execs} execs in {:.1} s, corpus {}, {solutions} solutions",
        t0.elapsed().as_secs_f64(),
        state.corpus().count()
    );
    result?;
    let verified = promote(&out, &kernel, initrd.as_deref())?;
    println!("laplace-libafl: {verified} verified crash bundle(s) in {}", out.join("verified_crashes").display());
    std::process::exit(if verified > 0 || (!stop_on_crash && solutions == 0) { 0 } else { 1 });
}

