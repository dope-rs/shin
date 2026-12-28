mod serve;

use std::{
    io::{Read as _, Write as _},
    os::unix,
    process, thread,
};

static DATA: [u8; 20_000_000] = {
    let mut data = [b'.'; 20_000_000];
    let mut n = 0;
    while n < data.len() {
        data[n] = (n ^ (n >> 8) ^ (n >> 16)) as u8;
        n += 251;
    }
    data
};

const GET: &str = "GET /7 HTTP/1.1\r\n\r\n";
const LAST: &str = "GET /9 HTTP/1.1\r\nConnection: close\r\n\r\n";

/// a server over shin, on a thread of its own
struct Site {
    at: std::net::SocketAddr,
    dir: dope_test::Dir,
    stop: unix::net::UnixStream,
    worker: Option<thread::JoinHandle<()>>,
}

impl Site {
    fn start() -> Self {
        use dope::socket::{Backlog, Door, option::Set};
        use std::{net::TcpListener, thread::spawn};
        let door = Door {
            depth: Backlog::MAX,
            options: &Set::serve(None),
        };
        let door = door.open(([127, 0, 0, 1], 0).into()).expect("listen").0;
        let door = TcpListener::from(door);
        let at = door.local_addr().expect("address");
        let dir = dope_test::Dir::new(env!("CARGO_TARGET_TMPDIR"), "native");
        dope_test::Cert::new(&dir).expect("certificate");
        let (stop, end) = unix::net::UnixStream::pair().expect("control");
        let worker = spawn(move || {
            use crate::serve::Start;
            Start {
                door,
                end,
                config: config(),
            }
            .run();
        });
        Self {
            at,
            dir,
            stop,
            worker: Some(worker),
        }
    }

    fn curl(&self) -> process::Command {
        let mut curl = process::Command::new("curl");
        curl.args(["-q", "-fsS", "--max-time", "20", "--noproxy", "*", "-4"]);
        curl.arg("--cacert").arg(self.dir.join("cert"));
        curl
    }

    fn openssl(&self, args: &[&str]) -> process::Child {
        process::Command::new("timeout")
            .args(["20", "openssl", "s_client", "-connect"])
            .arg(self.at.to_string())
            .args(["-servername", "localhost", "-verify_return_error"])
            .arg("-CAfile")
            .arg(self.dir.join("cert"))
            .args(args)
            .stdin(process::Stdio::piped())
            .stdout(process::Stdio::piped())
            .stderr(process::Stdio::piped())
            .spawn()
            .expect("openssl")
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        use std::net::Shutdown;
        self.stop.shutdown(Shutdown::Write).expect("stop");
        let result = self.worker.take().expect("worker").join();
        result.expect("worker");
    }
}

fn config() -> rustls::ServerConfig {
    use dope_tls::Server;
    use rustls::{
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _},
        version::TLS13,
    };
    let cert =
        CertificateDer::from_pem_slice(dope_test::Cert::TEXT.as_bytes()).expect("certificate");
    let key = PrivateKeyDer::from_pem_slice(dope_test::Cert::KEY.as_bytes()).expect("key");
    let provider = Server::provider();
    rustls::ServerConfig::builder_with_provider(provider.into())
        .with_protocol_versions(&[&TLS13])
        .expect("version")
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("identity")
}

/// bodies of every size to curl, and a large one from it and back
#[test]
fn curls() {
    let site = Site::start();
    let url = format!("https://localhost:{}", site.at.port());
    for size in [0, 1, 1_000, 16_384, 100_000, 20_000_000] {
        let out = site.curl().arg(format!("{url}/{size}")).output();
        let out = out.expect("curl");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout == DATA[..size], "{size}");
    }
    let mut post = site
        .curl()
        .args(["-H", "Expect:", "--data-binary", "@-"])
        .arg(format!("{url}/echo"))
        .stdin(process::Stdio::piped())
        .stdout(process::Stdio::piped())
        .spawn()
        .expect("curl");
    let body = &DATA[..3_000_000];
    let mut input = post.stdin.take().expect("stdin");
    input.write_all(body).expect("body");
    drop(input);
    assert!(post.wait_with_output().expect("curl").stdout == body);
}

/// each cipher, by the library that most of the others use
#[test]
fn suites() {
    let site = Site::start();
    for suite in [
        "TLS_AES_128_GCM_SHA256",
        "TLS_AES_256_GCM_SHA384",
        "TLS_CHACHA20_POLY1305_SHA256",
    ] {
        let mut child = site.openssl(&["-ign_eof", "-ciphersuites", suite]);
        let mut input = child.stdin.take().expect("stdin");
        input.write_all(LAST.as_bytes()).expect("ask");
        let out = child.wait_with_output().expect("openssl");
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{text}");
        assert!(
            text.contains(suite) && text.contains("content-length: 9"),
            "{text}"
        );
    }
    let mut child = site.openssl(&["-tls1_2"]);
    drop(child.stdin.take());
    let out = child.wait_with_output().expect("openssl");
    assert!(!out.status.success(), "shin has no records of TLS 1.2");
}

/// it takes new keys, with and without asking for ours, and goes on
#[test]
fn renews() {
    let site = Site::start();
    for (word, count) in [("k", 1), ("K", 2)] {
        use std::time::Duration;
        const PAUSE: Duration = Duration::from_millis(100);
        let mut child = site.openssl(&["-msg"]);
        let mut input = child.stdin.take().expect("stdin");
        for _ in 0..5 {
            for line in [GET, word] {
                input.write_all(line.as_bytes()).expect("ask");
                if line == word {
                    input.write_all(b"\n").expect("ask");
                }
                // it reads a command only at the front of what it gets at once
                use std::thread::sleep;
                sleep(PAUSE);
            }
        }
        input.write_all(LAST.as_bytes()).expect("ask");
        let mut text = String::new();
        let mut output = child.stdout.take().expect("stdout");
        output.read_to_string(&mut text).expect("answers");
        assert!(child.wait().expect("openssl").success(), "{text}");
        assert_eq!(text.matches("content-length: 7").count(), 5, "{text}");
        assert_eq!(text.matches("content-length: 9").count(), 1, "{text}");
        assert_eq!(text.matches("KeyUpdate").count(), 5 * count, "{text}");
    }
}
