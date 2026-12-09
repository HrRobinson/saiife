//! `saiife-fake-ch`: a stand-in for cloud-hypervisor in tests. Accepts the
//! flags `launch::argv` produces, serves canned v54.0 responses on the API
//! socket and keeps a Running/Paused state machine.
//! Env knobs: FAKE_CH_IGNORE_POWER=1, FAKE_CH_HANG=1, FAKE_CH_EXIT_AT_START=<code>,
//! FAKE_CH_SAYS_SHUTDOWN=1 (alive, but vm.info answers Shutdown and neither
//! the power button nor vmm.shutdown ends it: a lying VMM).
//!
//! Calculator VMs (plan 53): FAKE_CH_CALC_GUEST=<exe> binds the `--vsock`
//! socket, answers `CONNECT 1100\n` with `OK 1\n` and runs
//! `<exe> __calc-guest --stdio --data <the readonly --disk path>` on that
//! connection; any other port is refused (closed, nothing written). Knobs
//! on top (each serves `PING` only, through the guest): FAKE_CH_CALC_PONG_BUMP=1
//! (`PING` answers the guest's Pong with `calc_job_version + 1`: a stale
//! image; a `JOB` is closed unanswered); FAKE_CH_CALC_HANG_JOB=1 (from the
//! first `JOB` on, the guest answers nothing at all: a wedged VM). A
//! calculator VM exits when the process that launched it is gone (tests
//! never leave one behind). FAKE_CH_STDERR=<text> prints the text to stderr
//! (ch.log) at start.

#[cfg(unix)]
mod imp {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    fn fixture(raw: &str) -> &str {
        let mut rest = raw;
        while rest.starts_with('#') {
            rest = rest.split_once('\n').map_or("", |x| x.1);
        }
        rest
    }

    macro_rules! fx {
        ($n:literal) => {
            fixture(include_str!(concat!("../../tests/fixtures/ch-v54.0/", $n)))
        };
    }

    /// What the argv says, for the API socket and the snapshot's VmConfig.
    #[derive(Default)]
    struct Parsed {
        sock: Option<PathBuf>,
        restore: Option<PathBuf>,
        vals: Vec<(String, Vec<String>)>,
        landlock: bool,
    }

    impl Parsed {
        fn one(&self, flag: &str) -> Option<&str> {
            self.vals
                .iter()
                .find(|(f, _)| f == flag)
                .and_then(|(_, v)| v.first())
                .map(String::as_str)
        }
        fn many(&self, flag: &str) -> Vec<String> {
            self.vals
                .iter()
                .filter(|(f, _)| f == flag)
                .flat_map(|(_, v)| v.clone())
                .collect()
        }
    }

    /// `k=v,k=v` option lists.
    fn opt<'a>(v: &'a str, key: &str) -> Option<&'a str> {
        v.split(',')
            .find_map(|kv| kv.strip_prefix(key)?.strip_prefix('='))
    }

    /// A CH v54-shaped `VmConfig` built from the launch argv.
    fn vm_config(p: &Parsed) -> serde_json::Value {
        use serde_json::{json, Value};
        let disks: Vec<Value> = p
        .many("--disk")
        .iter()
        .enumerate()
        .map(|(i, d)| {
            json!({
                "path": opt(d, "path"), "readonly": opt(d, "readonly") == Some("on"), "direct": false, "iommu": false,
                "num_queues": 1, "queue_size": 128, "vhost_user": false, "vhost_socket": null,
                "rate_limit_group": null, "rate_limiter_config": null, "id": format!("_disk{i}"),
                "disable_io_uring": false, "disable_aio": false, "pci_segment": 0,
                "serial": null, "queue_affinity": null,
                "backing_files": opt(d, "backing_files") == Some("on"),
                "image_type": if opt(d, "image_type") == Some("qcow2") { "Qcow2" } else { "Raw" }
            })
        })
        .collect();
        let boot: u64 = p
            .one("--cpus")
            .and_then(|c| opt(c, "boot")?.parse().ok())
            .unwrap_or(1);
        let mem: u64 = p
            .one("--memory")
            .and_then(|m| opt(m, "size")?.strip_suffix('M')?.parse().ok())
            .unwrap_or(512);
        let rules: Vec<Value> = p
            .many("--landlock-rules")
            .iter()
            .map(|r| json!({"path": opt(r, "path"), "access": opt(r, "access")}))
            .collect();
        json!({
            "cpus": {"boot_vcpus": boot, "max_vcpus": boot, "topology": null, "kvm_hyperv": false,
                     "max_phys_bits": 46, "affinity": null, "features": {}},
            "memory": {"size": mem << 20, "mergeable": false, "hotplug_method": "Acpi",
                       "hotplug_size": null, "hotplugged_size": null, "shared": false,
                       "hugepages": false, "hugepage_size": null, "prefault": false,
                       "zones": null, "thp": true},
            "payload": {"firmware": p.one("--firmware"), "kernel": p.one("--kernel"),
                        "cmdline": p.one("--cmdline"), "initramfs": null},
            "rate_limit_groups": null,
            "disks": disks,
            "net": null,
            "rng": {"src": "/dev/urandom", "iommu": false},
            "balloon": {"size": 0, "deflate_on_oom": true, "free_page_reporting": true},
            "fs": null,
            "pmem": null,
            "serial": {"file": p.one("--serial").and_then(|s| s.strip_prefix("file=")),
                       "mode": "File", "iommu": false, "socket": null},
            "console": {"file": null, "mode": "Off", "iommu": false, "socket": null},
            "debug_console": {"file": null, "mode": "Off", "iobase": 233},
            "devices": null,
            "user_devices": null,
            "vdpa": null,
            "vsock": {"cid": 3, "socket": p.one("--vsock").and_then(|v| opt(v, "socket")),
                      "iommu": false, "id": "_vsock0", "pci_segment": 0},
            "pvpanic": false,
            "iommu": false,
            "sgx_epc": null,
            "numa": null,
            "watchdog": false,
            "platform": null,
            "tpm": null,
            "preserved_fds": null,
            "landlock_enable": p.landlock,
            "landlock_rules": if rules.is_empty() { Value::Null } else { Value::Array(rules) }
        })
    }

    /// Flags and whether they take exactly one value (false: one or more).
    /// `--landlock` takes none.
    fn parse(args: &[String]) -> Result<Parsed, String> {
        let mut p = Parsed::default();
        let mut i = 0;
        while i < args.len() {
            let flag = args[i].as_str();
            i += 1;
            match flag {
                "--landlock" => p.landlock = true,
                "--firmware" | "--kernel" | "--cmdline" | "--cpus" | "--memory" | "--vsock"
                | "--balloon" | "--serial" | "--console" | "--api-socket" | "--restore" => {
                    let v = args.get(i).ok_or_else(|| format!("{flag} needs a value"))?;
                    i += 1;
                    match flag {
                        "--api-socket" => {
                            p.sock = Some(PathBuf::from(
                                v.strip_prefix("path=").ok_or("api-socket needs path=")?,
                            ));
                        }
                        "--restore" => {
                            let src = v
                                .strip_prefix("source_url=file://")
                                .ok_or("restore needs source_url=file://")?;
                            p.restore = Some(PathBuf::from(src));
                        }
                        _ => {}
                    }
                    p.vals.push((flag.to_string(), vec![v.clone()]));
                }
                "--disk" | "--landlock-rules" => {
                    let start = i;
                    while i < args.len() && !args[i].starts_with("--") {
                        i += 1;
                    }
                    if i == start {
                        return Err(format!("{flag} needs a value"));
                    }
                    p.vals.push((flag.to_string(), args[start..i].to_vec()));
                }
                other => return Err(format!("unknown flag {other}")),
            }
        }
        if p.sock.is_none() {
            return Err("no --api-socket".into());
        }
        Ok(p)
    }

    fn json_str(s: &str) -> String {
        let mut o = String::from("\"");
        for c in s.chars() {
            match c {
                '"' => o.push_str("\\\""),
                '\\' => o.push_str("\\\\"),
                '\n' => o.push_str("\\n"),
                c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
                c => o.push(c),
            }
        }
        o.push('"');
        o
    }

    struct Shared {
        paused: Mutex<bool>,
        ignore_power: bool,
        says_shutdown: bool,
        /// The VmConfig a snapshot writes (from the argv, or the restored one).
        config: String,
    }

    fn read_request(s: &mut UnixStream) -> Option<(String, String, String)> {
        let mut r = BufReader::new(s.try_clone().ok()?);
        let mut line = String::new();
        r.read_line(&mut line).ok()?;
        let mut it = line.split_whitespace();
        let method = it.next()?.to_string();
        let path = it.next()?.to_string();
        let mut len = 0usize;
        loop {
            let mut h = String::new();
            if r.read_line(&mut h).ok()? == 0 {
                return None;
            }
            let h = h.trim_end();
            if h.is_empty() {
                break;
            }
            if let Some((k, v)) = h.split_once(':') {
                if k.eq_ignore_ascii_case("content-length") {
                    len = v.trim().parse().ok()?;
                }
            }
        }
        let mut body = vec![0u8; len.min(1 << 20)];
        r.read_exact(&mut body).ok()?;
        Some((method, path, String::from_utf8_lossy(&body).into_owned()))
    }

    /// A CH v54-shaped `state.json` for the vCPUs and memory of `config`
    /// (the VM's `VmConfig`): one vCPU state per vCPU and one RAM mapping
    /// of the whole memory, its state JSON-encoded as CH writes it.
    fn vm_state(config: &str) -> serde_json::Value {
        use serde_json::{json, Value};
        let c: Value = serde_json::from_str(config).unwrap_or(Value::Null);
        let vcpus = c
            .pointer("/cpus/boot_vcpus")
            .and_then(Value::as_u64)
            .unwrap_or(1);
        let mem = c
            .pointer("/memory/size")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let slot =
            json!({"base": 0, "length": 0, "active": false, "inserting": false, "removing": false});
        let mm = json!({
            "memory_ranges": {"data": [{"gpa": 0, "length": mem}]},
            "guest_ram_mappings": [{"slot": 0, "gpa": 0, "size": mem, "zone_id": "mem0",
                                    "virtio_mem": false, "file_offset": 0}],
            "start_of_device_area": 1u64 << 40,
            "boot_ram": mem, "current_ram": mem, "arch_mem_regions": [],
            "hotplug_slots": vec![slot; 8],
            "next_memory_slot": 1, "selected_slot": 0, "next_hotplug_slot": 0
        });
        let cpus: serde_json::Map<String, Value> = (0..vcpus)
            .map(|i| {
                (
                    i.to_string(),
                    json!({"snapshots": {}, "snapshot_data": {"state": "{}"}}),
                )
            })
            .collect();
        json!({
            "snapshots": {
                "cpu-manager": {"snapshots": cpus, "snapshot_data": null},
                "memory-manager": {"snapshots": {}, "snapshot_data": {"state": mm.to_string()}},
                "device-manager": {"snapshots": {}, "snapshot_data": null}
            },
            "snapshot_data": {"state": "{}"}
        })
    }

    /// The snapshot files; FAKE_CH_SNAP_EVIL plays a hostile VMM:
    /// `dirlink:<dir>` (the snapshot dir is a symlink to `<dir>`),
    /// `link:<file>` / `hardlink:<file>` (memory-ranges links to `<file>`),
    /// `fifo` (memory-ranges is a FIFO), `extra` (an unexpected file),
    /// `huge:<MiB>` (a sparse memory-ranges of that size).
    fn write_snapshot(d: &std::path::Path, config: &str) -> bool {
        let evil = std::env::var("FAKE_CH_SNAP_EVIL").unwrap_or_default();
        let dir = match evil.strip_prefix("dirlink:") {
            Some(target) => {
                let t = PathBuf::from(target);
                // the launcher made the dir: a hostile VMM replaces it
                let _ = std::fs::remove_dir(d);
                if std::os::unix::fs::symlink(&t, d).is_err() {
                    return false;
                }
                t
            }
            None => {
                if std::fs::create_dir_all(d).is_err() {
                    return false;
                }
                d.to_path_buf()
            }
        };
        let _ = std::fs::write(dir.join("config.json"), config.as_bytes());
        let _ = std::fs::write(dir.join("state.json"), vm_state(config).to_string());
        let mem = dir.join("memory-ranges");
        if let Some(t) = evil.strip_prefix("link:") {
            let _ = std::os::unix::fs::symlink(t, &mem);
        } else if let Some(t) = evil.strip_prefix("hardlink:") {
            let _ = std::fs::hard_link(t, &mem);
        } else if let Some(mib) = evil.strip_prefix("huge:") {
            // sparse: no disk is used until someone copies it
            let n: u64 = mib.parse().unwrap_or(0);
            let _ = std::fs::File::create(&mem).and_then(|f| f.set_len(n << 20));
        } else if evil == "fifo" {
            let _ = rustix::fs::mknodat(
                rustix::fs::CWD,
                &mem,
                rustix::fs::FileType::Fifo,
                rustix::fs::Mode::from_raw_mode(0o600),
                0,
            );
        } else {
            let _ = std::fs::write(&mem, b"guest memory");
        }
        if evil == "extra" {
            let _ = std::fs::write(dir.join("extra"), b"x");
        }
        true
    }

    fn exit_after(ms: u64) {
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(ms));
            std::process::exit(0);
        });
    }

    fn serve(mut s: UnixStream, sh: Arc<Shared>) {
        let Some((method, path, body)) = read_request(&mut s) else {
            return;
        };
        let paused = *sh.paused.lock().unwrap();
        let mut then_exit = false;
        let resp: &str = match (method.as_str(), path.as_str()) {
            ("GET", "/api/v1/vmm.ping") => fx!("vmm.ping.200.http"),
            ("GET", "/api/v1/vm.info") => {
                if sh.says_shutdown {
                    fx!("vm.info.shutdown.200.http")
                } else if paused {
                    fx!("vm.info.paused.200.http")
                } else {
                    fx!("vm.info.running.200.http")
                }
            }
            ("PUT", "/api/v1/vm.pause") | ("PUT", "/api/v1/vm.resume") => {
                let pause = path.ends_with("pause");
                let mut g = sh.paused.lock().unwrap();
                if *g == pause {
                    fx!("vm.pause.500.http")
                } else {
                    *g = pause;
                    fx!("vm.pause.204.http")
                }
            }
            ("PUT", "/api/v1/vm.power-button") => {
                if !sh.ignore_power && !sh.says_shutdown {
                    exit_after(200);
                }
                fx!("vm.pause.204.http")
            }
            ("PUT", "/api/v1/vm.snapshot") => {
                if !paused {
                    let _ = s.write_all(fx!("vm.pause.500.http").as_bytes());
                    return;
                }
                let dest = serde_json::from_str::<serde_json::Value>(&body)
                    .ok()
                    .and_then(|v| {
                        v.get("destination_url")?
                            .as_str()?
                            .strip_prefix("file://")
                            .map(PathBuf::from)
                    });
                match dest {
                    Some(d) if write_snapshot(&d, &sh.config) => fx!("vm.snapshot.204.http"),
                    _ => fx!("vm.pause.500.http"),
                }
            }
            ("PUT", "/api/v1/vmm.shutdown") => {
                then_exit = !sh.says_shutdown;
                fx!("vm.pause.204.http")
            }
            _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        };
        let _ = s.write_all(resp.as_bytes());
        let _ = s.flush();
        if then_exit {
            std::process::exit(0);
        }
    }

    /// The calculator guest a FAKE_CH_CALC_GUEST VM runs per connection.
    struct CalcGuest {
        exe: PathBuf,
        data: PathBuf,
        bump: bool,
        hang: bool,
        hung: std::sync::atomic::AtomicBool,
    }

    /// The vsock multiplexer of a calculator VM: `CONNECT <port>\n`, then
    /// the guest on port 1100 only.
    fn serve_vsock(listener: UnixListener, g: Arc<CalcGuest>) {
        for conn in listener.incoming().flatten() {
            let g = Arc::clone(&g);
            std::thread::spawn(move || vsock_conn(conn, &g));
        }
    }

    /// One line of at most `max` bytes before the newline, read a byte at
    /// a time (nothing after it is consumed).
    fn read_line_raw(s: &mut UnixStream, max: usize) -> Option<String> {
        let mut line = Vec::new();
        loop {
            let mut b = [0u8; 1];
            if s.read(&mut b).ok()? == 0 {
                return None;
            }
            if b[0] == b'\n' {
                return String::from_utf8(line).ok();
            }
            if line.len() == max {
                return None;
            }
            line.push(b[0]);
        }
    }

    /// Holds the connection open, answering nothing, until the host goes.
    fn hold(mut s: UnixStream) {
        let mut buf = [0u8; 4096];
        while matches!(s.read(&mut buf), Ok(n) if n > 0) {}
    }

    fn guest_cmd(g: &CalcGuest) -> std::process::Command {
        let mut c = std::process::Command::new(&g.exe);
        c.arg("__calc-guest")
            .arg("--stdio")
            .arg("--data")
            .arg(&g.data);
        c
    }

    fn vsock_conn(mut s: UnixStream, g: &CalcGuest) {
        use std::process::Stdio;
        use std::sync::atomic::Ordering;
        let Some(line) = read_line_raw(&mut s, 32) else {
            return;
        };
        if line != "CONNECT 1100" {
            return;
        }
        if g.hung.load(Ordering::SeqCst) {
            return hold(s);
        }
        if s.write_all(b"OK 1\n").is_err() {
            return;
        }
        if !g.bump && !g.hang {
            // The guest gets the connection itself, as stdin and stdout.
            let (Ok(r), Ok(w)) = (s.try_clone(), s.try_clone()) else {
                return;
            };
            drop(s);
            let r: std::os::fd::OwnedFd = r.into();
            let w: std::os::fd::OwnedFd = w.into();
            if let Ok(mut c) = guest_cmd(g)
                .stdin(Stdio::from(r))
                .stdout(Stdio::from(w))
                .spawn()
            {
                let _ = c.wait();
            }
            return;
        }
        let Some(req) = read_line_raw(&mut s, 8) else {
            return;
        };
        if req == "JOB" && g.hang {
            g.hung.store(true, Ordering::SeqCst);
            return hold(s);
        }
        if req != "PING" {
            // A stale guest never gets a job (the host stops it at PING).
            return;
        }
        let Ok(mut c) = guest_cmd(g)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
        else {
            return;
        };
        let (Some(mut cin), Some(mut cout)) = (c.stdin.take(), c.stdout.take()) else {
            return;
        };
        let _ = cin.write_all(b"PING\n");
        drop(cin);
        let mut out = Vec::new();
        let _ = cout.read_to_end(&mut out);
        let _ = c.wait();
        if g.bump && out.len() >= 4 {
            let Ok(mut v) = serde_json::from_slice::<serde_json::Value>(&out[4..]) else {
                return;
            };
            let n = v["calc_job_version"].as_u64().unwrap_or(0);
            v["calc_job_version"] = (n + 1).into();
            let body = v.to_string().into_bytes();
            out = (body.len() as u32).to_be_bytes().to_vec();
            out.extend(body);
        }
        let _ = s.write_all(&out);
    }

    /// The `--vsock` socket and the read-only data disk of a calculator VM.
    fn calc_paths(p: &Parsed) -> Option<(PathBuf, PathBuf)> {
        let sock = p.one("--vsock").and_then(|v| opt(v, "socket"))?;
        let data = p
            .many("--disk")
            .into_iter()
            .find(|d| opt(d, "readonly") == Some("on"))
            .and_then(|d| opt(&d, "path").map(PathBuf::from))?;
        Some((PathBuf::from(sock), data))
    }

    pub fn main() {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let parsed = match parse(&args) {
            Ok(x) => x,
            Err(e) => {
                eprintln!("saiife-fake-ch: {e}");
                std::process::exit(2);
            }
        };
        let sock = parsed.sock.clone().unwrap_or_default();
        let restore = parsed.restore.is_some();
        // A restored VM keeps the snapshotted config (as CH does).
        let config = match &parsed.restore {
            Some(src) => std::fs::read_to_string(src.join("config.json")).unwrap_or_default(),
            None => vm_config(&parsed).to_string(),
        };
        if let Some(dir) = sock.parent() {
            let lines: String = args.iter().map(|a| json_str(a) + "\n").collect();
            let _ = std::fs::write(dir.join("fake-ch.argv"), lines);
        }
        if let Some(t) = std::env::var_os("FAKE_CH_STDERR") {
            eprintln!("{}", t.to_string_lossy());
        }
        if let Some(code) = std::env::var("FAKE_CH_EXIT_AT_START")
            .ok()
            .and_then(|c| c.parse::<i32>().ok())
        {
            std::process::exit(code);
        }
        let _ = std::fs::remove_file(&sock);
        let listener = match UnixListener::bind(&sock) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("saiife-fake-ch: bind {}: {e}", sock.display());
                std::process::exit(1);
            }
        };
        if let Some(exe) = std::env::var_os("FAKE_CH_CALC_GUEST").filter(|e| !e.is_empty()) {
            if let Some((vsock, data)) = calc_paths(&parsed) {
                let _ = std::fs::remove_file(&vsock);
                match UnixListener::bind(&vsock) {
                    Ok(l) => {
                        let on = |k: &str| std::env::var(k).is_ok_and(|v| v == "1");
                        let g = Arc::new(CalcGuest {
                            exe: PathBuf::from(exe),
                            data,
                            bump: on("FAKE_CH_CALC_PONG_BUMP"),
                            hang: on("FAKE_CH_CALC_HANG_JOB"),
                            hung: std::sync::atomic::AtomicBool::new(false),
                        });
                        std::thread::spawn(move || serve_vsock(l, g));
                        let parent = std::os::unix::process::parent_id();
                        std::thread::spawn(move || loop {
                            std::thread::sleep(Duration::from_millis(500));
                            if std::os::unix::process::parent_id() != parent {
                                std::process::exit(0);
                            }
                        });
                    }
                    Err(e) => eprintln!("saiife-fake-ch: bind {}: {e}", vsock.display()),
                }
            }
        }
        let hang = std::env::var("FAKE_CH_HANG").is_ok_and(|v| v == "1");
        let sh = Arc::new(Shared {
            paused: Mutex::new(restore),
            ignore_power: std::env::var("FAKE_CH_IGNORE_POWER").is_ok_and(|v| v == "1"),
            says_shutdown: std::env::var("FAKE_CH_SAYS_SHUTDOWN").is_ok_and(|v| v == "1"),
            config,
        });
        let held: Arc<Mutex<Vec<UnixStream>>> = Arc::new(Mutex::new(Vec::new()));
        for conn in listener.incoming().flatten() {
            if hang {
                held.lock().unwrap().push(conn);
                continue;
            }
            let sh = Arc::clone(&sh);
            std::thread::spawn(move || serve(conn, sh));
        }
    }
}

#[cfg(unix)]
fn main() {
    imp::main();
}

#[cfg(not(unix))]
fn main() {}
