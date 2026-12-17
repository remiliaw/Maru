use anyhow::{Context, Result, bail, ensure};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const TIMEOUT: Duration = Duration::from_secs(4);
const NONCE_LEN: usize = 32;

pub enum Startup {
    Primary(Primary),
    Forwarded,
}

pub struct Primary {
    _lock: File,
    rendezvous: PathBuf,
    listener: TcpListener,
    nonce: [u8; NONCE_LEN],
}

impl Drop for Primary {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.rendezvous);
    }
}

pub struct Listener {
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<Primary>>,
}

impl Listener {
    pub fn stop(&mut self) -> Option<Primary> {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.take().and_then(|thread| thread.join().ok())
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        drop(self.stop());
    }
}

pub fn start(directory: &Path, uri: Option<&str>) -> Result<Startup> {
    mail_core::storage::ensure_private_directory(directory)?;
    let lock_path = directory.join("instance.lock");
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)?;
    let rendezvous = directory.join("instance.endpoint");
    let deadline = Instant::now() + TIMEOUT;
    loop {
        match lock.try_lock() {
            Ok(()) => {
                mail_core::storage::harden_private_file(&lock_path)?;
                let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
                let mut nonce = [0; NONCE_LEN];
                getrandom::fill(&mut nonce).map_err(|_| anyhow::anyhow!("生成实例密钥失败"))?;
                let primary = Primary {
                    _lock: lock,
                    rendezvous,
                    listener,
                    nonce,
                };
                let mut options = OpenOptions::new();
                options.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    options.mode(0o600);
                }
                match fs::remove_file(&primary.rendezvous) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.into()),
                }
                let mut file = options.open(&primary.rendezvous)?;
                file.write_all(&primary.listener.local_addr()?.port().to_le_bytes())?;
                file.write_all(&nonce)?;
                drop(file);
                mail_core::storage::harden_private_file(&primary.rendezvous)?;
                return Ok(Startup::Primary(primary));
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                if let Ok(()) = forward(&rendezvous, uri) {
                    return Ok(Startup::Forwarded);
                }
                if Instant::now() >= deadline {
                    bail!("现有 Maru 实例未接收启动请求");
                }
                thread::sleep(Duration::from_millis(40));
            }
            Err(std::fs::TryLockError::Error(error)) => return Err(error.into()),
        }
    }
}

fn forward(path: &Path, uri: Option<&str>) -> Result<()> {
    let mut endpoint = [0; NONCE_LEN + 2];
    File::open(path)?.read_exact(&mut endpoint)?;
    let port = u16::from_le_bytes([endpoint[0], endpoint[1]]);
    let target = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    let mut stream = TcpStream::connect_timeout(&target.into(), Duration::from_millis(250))?;
    stream.set_read_timeout(Some(Duration::from_millis(650)))?;
    stream.set_write_timeout(Some(Duration::from_millis(650)))?;
    let uri = uri.unwrap_or_default().as_bytes();
    ensure!(uri.len() <= crate::mailto::MAX_URI, "邮件链接过长");
    stream.write_all(&endpoint[2..])?;
    stream.write_all(&(uri.len() as u32).to_le_bytes())?;
    stream.write_all(uri)?;
    let mut ack = [0];
    stream.read_exact(&mut ack)?;
    ensure!(ack[0] == 1, "现有实例未接收启动请求");
    Ok(())
}

impl Primary {
    pub fn listen(
        self,
        deliver: impl Fn(Option<crate::mailto::Activation>) -> bool + Send + 'static,
    ) -> Result<Listener> {
        self.listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let thread = thread::Builder::new()
            .name("maru-activation".into())
            .spawn(move || {
                while !stopped.load(Ordering::Relaxed) {
                    match self.listener.accept() {
                        Ok((mut socket, _)) => {
                            let accepted = receive(&mut socket, &self.nonce).is_ok_and(&deliver);
                            let _ = socket.write_all(&[u8::from(accepted)]);
                        }
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(25))
                        }
                        Err(_) => break,
                    }
                }
                self
            })
            .context("启动单实例监听失败")?;
        Ok(Listener {
            stop,
            thread: Some(thread),
        })
    }
}

fn receive(
    socket: &mut TcpStream,
    nonce: &[u8; NONCE_LEN],
) -> Result<Option<crate::mailto::Activation>> {
    socket.set_nonblocking(false)?;
    let deadline = Instant::now() + Duration::from_millis(450);
    socket.set_write_timeout(Some(Duration::from_millis(100)))?;
    let mut header = [0; NONCE_LEN + 4];
    read_until(socket, &mut header, deadline)?;
    ensure!(header[..NONCE_LEN] == nonce[..], "实例密钥无效");
    let length = u32::from_le_bytes(header[NONCE_LEN..].try_into()?) as usize;
    ensure!(length <= crate::mailto::MAX_URI, "邮件链接过长");
    if length == 0 {
        return Ok(None);
    }
    let mut data = vec![0; length];
    read_until(socket, &mut data, deadline)?;
    Ok(Some(crate::mailto::parse(std::str::from_utf8(&data)?)?))
}

fn read_until(stream: &mut TcpStream, mut out: &mut [u8], deadline: Instant) -> Result<()> {
    while !out.is_empty() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        ensure!(!remaining.is_zero(), "启动请求超时");
        stream.set_read_timeout(Some(remaining))?;
        let count = stream.read(out)?;
        ensure!(count > 0, "启动请求已关闭");
        out = &mut out[count..];
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn forwards_one_request_then_allows_restart() {
    let path = tempfile::tempdir().unwrap();
    let Startup::Primary(primary) = start(path.path(), None).unwrap() else {
        panic!("primary expected")
    };
    let (tx, rx) = std::sync::mpsc::channel();
    let listener = primary
        .listen(move |message| tx.send(message).is_ok())
        .unwrap();
    assert!(matches!(
        start(path.path(), Some("mailto:a@example.test?subject=x%2By")).unwrap(),
        Startup::Forwarded
    ));
    assert_eq!(rx.recv_timeout(TIMEOUT).unwrap().unwrap().subject, "x+y");
    assert!(matches!(
        start(path.path(), None).unwrap(),
        Startup::Forwarded
    ));
    assert!(rx.recv_timeout(TIMEOUT).unwrap().is_none());
    drop(listener);
    assert!(matches!(
        start(path.path(), None).unwrap(),
        Startup::Primary(_)
    ));
}
