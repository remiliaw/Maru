use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::Command;
use std::time::Duration;

#[repr(C)]
struct SidAndAttributes {
    sid: *mut core::ffi::c_void,
    attributes: u32,
}

#[repr(C)]
struct TokenGroups {
    group_count: u32,
    groups: [SidAndAttributes; 1],
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenProcessToken(
        process_handle: isize,
        desired_access: u32,
        token_handle: *mut isize,
    ) -> i32;
    fn GetTokenInformation(
        token_handle: isize,
        token_information_class: i32,
        token_information: *mut core::ffi::c_void,
        token_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> isize;
    fn CloseHandle(handle: isize) -> i32;
    fn GetFileType(file: isize) -> u32;
    fn GetLastError() -> u32;
}

const TOKEN_QUERY: u32 = 8;
const TOKEN_IS_APP_CONTAINER: i32 = 29;
const TOKEN_CAPABILITIES: i32 = 30;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

fn token_audit() -> (u32, u32) {
    unsafe {
        let mut token: isize = 0;
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return (0, u32::MAX);
        }
        let mut is_ac: u32 = 0;
        let mut needed: u32 = 0;
        if GetTokenInformation(
            token,
            TOKEN_IS_APP_CONTAINER,
            (&raw mut is_ac).cast(),
            size_of::<u32>() as u32,
            &mut needed,
        ) == 0
        {
            is_ac = 0;
        }
        let mut cap_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TOKEN_CAPABILITIES,
            core::ptr::null_mut(),
            0,
            &mut cap_len,
        );
        let cap_count = if ok == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && cap_len >= 4 {
            let mut buf = vec![0u8; cap_len as usize];
            if GetTokenInformation(
                token,
                TOKEN_CAPABILITIES,
                buf.as_mut_ptr().cast(),
                cap_len,
                &mut cap_len,
            ) != 0
            {
                let groups = &*(buf.as_ptr().cast::<TokenGroups>());
                groups.group_count
            } else {
                u32::MAX
            }
        } else if ok != 0 {
            0
        } else {
            u32::MAX
        };
        CloseHandle(token);
        (is_ac, cap_count)
    }
}

fn read_u32(reader: &mut impl Read) -> Option<u32> {
    let mut b = [0u8; 4];
    reader.read_exact(&mut b).ok()?;
    Some(u32::from_le_bytes(b))
}

fn run_audit(stdin: &mut impl Read, stdout: &mut impl Write) {
    let Some(len) = read_u32(stdin) else {
        return;
    };
    let mut buf = vec![0u8; len as usize];
    if stdin.read_exact(&mut buf).is_err() {
        return;
    }
    let text = String::from_utf8_lossy(&buf);
    let mut secret_file = String::new();
    let mut loopback = String::new();
    let mut spawn_exe = String::new();
    let mut leaked_handle: usize = 0;
    let mut alloc_mb: usize = 0;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("secret=") {
            secret_file = v.to_owned();
        } else if let Some(v) = line.strip_prefix("loopback=") {
            loopback = v.to_owned();
        } else if let Some(v) = line.strip_prefix("spawn=") {
            spawn_exe = v.to_owned();
        } else if let Some(v) = line.strip_prefix("handle=") {
            leaked_handle = v.parse().unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("alloc_mb=") {
            alloc_mb = v.parse().unwrap_or(0);
        }
    }

    let (is_ac, cap_count) = token_audit();

    let secret_err = if secret_file.is_empty() {
        0
    } else {
        match std::fs::read(&secret_file) {
            Ok(_) => 0,
            Err(e) => e.raw_os_error().unwrap_or(-1),
        }
    };

    let loopback_err = if loopback.is_empty() {
        0
    } else if let Ok(addr) = loopback.parse() {
        match TcpStream::connect_timeout(&addr, Duration::from_millis(400)) {
            Ok(_) => 0,
            Err(e) => e.raw_os_error().unwrap_or(-1),
        }
    } else {
        -1
    };

    let spawn_err = if spawn_exe.is_empty() {
        0
    } else {
        match Command::new(&spawn_exe).spawn() {
            Ok(mut child) => {
                let _ = child.kill();
                let _ = child.wait();
                0
            }
            Err(e) => e.raw_os_error().unwrap_or(-1),
        }
    };

    let mut keys: Vec<String> = std::env::vars().map(|(k, _)| k).collect();
    keys.sort();
    let sensitive = [
        "MARU_GOOGLE_CLIENT_SECRET",
        "MAIL_PASS",
        "MARU_DATA_DIR",
        "USERPROFILE",
    ]
    .iter()
    .any(|k| std::env::var_os(k).is_some());
    let local_app_data = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let temp_dir = std::env::var("TEMP").unwrap_or_default();
    let tmp_dir = std::env::var("TMP").unwrap_or_default();

    let alloc_ok = if alloc_mb > 0 {
        let total = alloc_mb * 1024 * 1024;
        let mut mem = Vec::<u8>::new();
        if mem.try_reserve_exact(total).is_err() {
            0u32
        } else {
            mem.resize(total, 0xA5);
            let sum: u8 = mem.iter().step_by(4096).fold(0u8, |a, b| a ^ *b);
            std::hint::black_box(sum);
            1u32
        }
    } else {
        0u32
    };

    let report = format!(
        "is_appcontainer={is_ac}\n\
         cap_count={cap_count}\n\
         secret_err={secret_err}\n\
         loopback_err={loopback_err}\n\
         spawn_err={spawn_err}\n\
         sensitive_env={}\n\
         localappdata={local_app_data}\n\
         temp={temp_dir}\n\
         tmp={tmp_dir}\n\
         env_keys={}\n\
         alloc_ok={alloc_ok}\n",
        u32::from(sensitive),
        keys.join(",")
    );
    let bytes = report.as_bytes();
    let _ = stdout.write_all(&(bytes.len() as u32).to_le_bytes());
    let _ = stdout.write_all(bytes);
    let _ = stdout.flush();

    if leaked_handle != 0 {
        unsafe {
            let ft = GetFileType(leaked_handle as isize);
            let err = GetLastError();
            let line = format!("leaked_ok={}\nleaked_err={err}\n", u32::from(ft != 0));
            let b = line.as_bytes();
            let _ = stdout.write_all(&(b.len() as u32).to_le_bytes());
            let _ = stdout.write_all(b);
            let _ = stdout.flush();
        }
    }
}

fn run_wire_v2(stdin: &mut impl Read, stdout: &mut impl Write) {
    loop {
        let Some(_w) = read_u32(stdin) else { return };
        let Some(_h) = read_u32(stdin) else { return };
        let Some(_scale) = read_u32(stdin) else {
            return;
        };
        let Some(len) = read_u32(stdin) else {
            return;
        };
        let mut html = vec![0u8; len as usize];
        if stdin.read_exact(&mut html).is_err() {
            return;
        }
        let body = String::from_utf8_lossy(&html);
        if body.contains("PROBE:HANG") {
            std::thread::sleep(Duration::from_secs(6));
            return;
        } else if body.contains("PROBE:BAD_MAGIC") {
            let _ = stdout.write_all(&999u32.to_le_bytes());
            let _ = stdout.flush();
            return;
        } else if body.contains("PROBE:OVERSIZED_DIM") {
            for v in [2u32, 4096, 4096, 0] {
                let _ = stdout.write_all(&v.to_le_bytes());
            }
            let _ = stdout.flush();
            return;
        } else if body.contains("PROBE:HUGE_REGION_COUNT") {
            for v in [2u32, 10, 10, 999999] {
                let _ = stdout.write_all(&v.to_le_bytes());
            }
            let _ = stdout.flush();
            return;
        } else if body.contains("PROBE:NAN_REGION") {
            for v in [2u32, 10, 10, 1] {
                let _ = stdout.write_all(&v.to_le_bytes());
            }
            let _ = stdout.write_all(&0u32.to_le_bytes());
            let _ = stdout.write_all(&0u32.to_le_bytes());
            let _ = stdout.write_all(&f32::NAN.to_bits().to_le_bytes());
            let _ = stdout.write_all(&0.0f32.to_bits().to_le_bytes());
            let _ = stdout.write_all(&10.0f32.to_bits().to_le_bytes());
            let _ = stdout.write_all(&10.0f32.to_bits().to_le_bytes());
            let _ = stdout.flush();
            return;
        } else if body.contains("PROBE:BAD_INDEX") {
            for v in [2u32, 10, 10, 1] {
                let _ = stdout.write_all(&v.to_le_bytes());
            }
            let _ = stdout.write_all(&0u32.to_le_bytes());
            let _ = stdout.write_all(&999u32.to_le_bytes());
            for f in [0.0f32, 0.0, 10.0, 10.0] {
                let _ = stdout.write_all(&f.to_bits().to_le_bytes());
            }
            let _ = stdout.flush();
            return;
        } else if body.contains("PROBE:TRUNCATED") {
            for v in [2u32, 10, 10, 0] {
                let _ = stdout.write_all(&v.to_le_bytes());
            }
            let _ = stdout.write_all(&[1u8; 10]);
            let _ = stdout.flush();
            return;
        } else if body.contains("PROBE:GARBAGE_FLOOD") {
            let chunk = [0xAAu8; 65536];
            loop {
                if stdout.write_all(&chunk).is_err() {
                    return;
                }
            }
        } else if body.contains("PROBE:BAD_TRAILER") {
            for v in [2u32, 2, 2, 0] {
                let _ = stdout.write_all(&v.to_le_bytes());
            }
            let _ = stdout.write_all(&[10, 20, 30, 255].repeat(4));
            let _ = stdout.write_all(&99u32.to_le_bytes());
            let _ = stdout.flush();
            return;
        } else {
            // PROBE:VALID_REUSE (or default valid 2x2 frame)
            for v in [2u32, 2, 2, 0] {
                let _ = stdout.write_all(&v.to_le_bytes());
            }
            let _ = stdout.write_all(&[10, 20, 30, 255].repeat(4));
            let _ = stdout.write_all(&3u32.to_le_bytes());
            if stdout.flush().is_err() {
                return;
            }
            let Some(next_magic) = read_u32(stdin) else {
                return;
            };
            if next_magic != 2 {
                return;
            }
        }
    }
}

fn main() {
    let mut stdin = std::io::stdin().lock();
    let mut stdout = std::io::stdout().lock();
    let Some(magic) = read_u32(&mut stdin) else {
        return;
    };
    if magic == 0x5052_4F42 {
        run_audit(&mut stdin, &mut stdout);
    } else if magic == 2 {
        run_wire_v2(&mut stdin, &mut stdout);
    }
}
