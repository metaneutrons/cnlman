//! DLC containers end to end: the binary and the listener against a local
//! stand-in for the key service. Containers are synthetic, built with
//! `dlc::encrypt`; nothing here touches the real service.

use std::io::Write as _;
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use cnlman::dlc::{self, Service};
use cnlman::package::Origin;
use cnlman::server::Listener;
use tiny_http::{Response, Server};

const SESSION: [u8; 16] = *b"0123456789abcdef";
/// A stand-in for the container key: 88 base64 characters.
const KEY: &str =
    "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAxMjM0NTY3ODkrLz09";

fn container() -> (String, String) {
    dlc::encrypt(
        &[
            (
                "First.Package",
                &["https://example.org/a", "https://example.org/b"],
            ),
            ("Second", &["https://example.org/c"]),
        ],
        SESSION,
        KEY,
    )
}

/// How the stand-in answers.
#[derive(Clone)]
enum Reply {
    Rc(String),
    Status(u16),
    Body(&'static str),
}

/// Serves `requests` requests on a loopback port and reports what it saw.
fn mock_service(reply: Reply, requests: usize) -> (String, thread::JoinHandle<Vec<String>>) {
    let server = Server::http("127.0.0.1:0").unwrap();
    let addr = server.server_addr().to_ip().unwrap();
    let url = format!("http://{addr}/dlcrypt/service.php");
    let handle = thread::spawn(move || {
        let mut seen = Vec::new();
        for _ in 0..requests {
            let Ok(Some(request)) = server.recv_timeout(Duration::from_secs(15)) else {
                break;
            };
            seen.push(request.url().to_owned());
            let response = match &reply {
                Reply::Rc(rc) => Response::from_string(rc.clone()).with_status_code(200),
                Reply::Status(code) => Response::from_string("").with_status_code(*code),
                Reply::Body(text) => Response::from_string(*text).with_status_code(200),
            };
            request.respond(response).unwrap();
        }
        seen
    });
    (url, handle)
}

fn cnlman(args: &[&str], stdin: &str, service: Option<&str>) -> (i32, String, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_cnlman"));
    command
        .args(args)
        .env_remove("PYLOAD_URL")
        .env_remove("PYLOAD_API_KEY")
        .env_remove("CNLMAN_DLC_SERVICE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(url) = service {
        command.env("CNLMAN_DLC_SERVICE", url);
    }
    let mut child = command.spawn().unwrap();
    let mut pipe = child.stdin.take().unwrap();
    // A command that refuses its arguments exits before it reads stdin, so
    // the write can meet a closed pipe. That is the case under test there,
    // not a failure of the helper.
    match pipe.write_all(stdin.as_bytes()) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
        Err(e) => panic!("cannot write to stdin: {e}"),
    }
    drop(pipe);
    let out = child.wait_with_output().unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

#[test]
fn dlc_command_prints_one_json_line_per_package() {
    let (container, answer) = container();
    let (url, service) = mock_service(Reply::Rc(answer), 1);
    let (code, stdout, stderr) = cnlman(&["dlc", "-"], &container, Some(&url));
    let seen = service.join().unwrap();

    assert_eq!(code, 0, "{stderr}");
    let lines: Vec<serde_json::Value> = stdout
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["origin"], "dlc");
    assert_eq!(lines[0]["name"], "First.Package");
    assert_eq!(lines[0]["links"][1], "https://example.org/b");
    assert_eq!(lines[1]["links"][0], "https://example.org/c");
    // The key and nothing else went to the service, and it was announced.
    assert_eq!(seen.len(), 1);
    assert!(seen[0].contains(&format!("data={KEY}")), "{}", seen[0]);
    assert!(!seen[0].contains("example.org"), "links must not be sent");
    assert!(stderr.contains("asking 127.0.0.1 to unlock the container key"));
}

#[test]
fn dlc_command_links_format() {
    let (container, answer) = container();
    let (url, service) = mock_service(Reply::Rc(answer), 1);
    let (code, stdout, _) = cnlman(&["dlc", "--format", "links"], &container, Some(&url));
    service.join().unwrap();
    assert_eq!(code, 0);
    assert_eq!(
        stdout,
        "https://example.org/a\nhttps://example.org/b\nhttps://example.org/c\n"
    );
}

#[test]
fn a_failing_service_exits_1_with_nothing_on_stdout() {
    let (container, _) = container();
    let (url, service) = mock_service(Reply::Status(500), 1);
    let (code, stdout, stderr) = cnlman(&["dlc", "-"], &container, Some(&url));
    service.join().unwrap();
    assert_eq!(code, 1);
    assert_eq!(stdout, "");
    assert!(stderr.contains("DLC service request failed"), "{stderr}");
}

#[test]
fn an_answer_without_a_session_key_exits_1() {
    let (container, _) = container();
    let (url, service) = mock_service(Reply::Body("<html>no</html>"), 1);
    let (code, stdout, stderr) = cnlman(&["dlc", "-"], &container, Some(&url));
    service.join().unwrap();
    assert_eq!(code, 1);
    assert_eq!(stdout, "");
    assert!(stderr.contains("without a session key"), "{stderr}");
}

#[test]
fn a_truncated_container_exits_1_without_asking_the_service() {
    let (url, service) = mock_service(Reply::Status(500), 0);
    let (code, stdout, stderr) = cnlman(&["dlc", "-"], "QUJD", Some(&url));
    assert_eq!(service.join().unwrap().len(), 0);
    assert_eq!(code, 1);
    assert_eq!(stdout, "");
    assert!(stderr.contains("not a DLC container"), "{stderr}");
}

#[test]
fn plain_http_to_a_public_service_is_refused_before_any_request() {
    let (container, _) = container();
    let (code, stdout, stderr) = cnlman(
        &[
            "dlc",
            "--dlc-service",
            "http://service.example.org/dlcrypt",
            "-",
        ],
        &container,
        None,
    );
    assert_eq!(code, 1);
    assert_eq!(stdout, "");
    assert!(
        stderr.contains("refusing to send the container key over plain HTTP"),
        "{stderr}"
    );
}

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into()
}

#[test]
fn addcrypted_post_yields_every_package_of_the_container() {
    let (container, answer) = container();
    let (url, service) = mock_service(Reply::Rc(answer), 1);
    let listener = Listener::bind(loopback(), false)
        .unwrap()
        .with_dlc(Service::new(&url, false).unwrap());
    let base = format!("http://{}", listener.local_addr());

    let client = thread::spawn(move || {
        let mut response = agent()
            .post(format!("{base}/flash/addcrypted"))
            .header("Referer", "https://example.org/page")
            .send_form([
                ("crypted", container.as_str()),
                ("passwords", "secret"),
                ("source", ""),
            ])
            .unwrap();
        (
            response.status().as_u16(),
            response.body_mut().read_to_string().unwrap(),
        )
    });

    let mut packages = Vec::new();
    listener
        .run(Some(2), Some(Duration::from_secs(15)), |p| {
            packages.push(p);
            Ok(())
        })
        .unwrap();
    let (status, body) = client.join().unwrap();
    service.join().unwrap();

    assert_eq!(status, 200);
    assert!(body.starts_with("success"));
    assert_eq!(packages.len(), 2);
    assert_eq!(packages[0].origin, Origin::Addcrypted);
    assert_eq!(packages[0].name.as_deref(), Some("First.Package"));
    assert_eq!(packages[0].passwords.as_deref(), Some("secret"));
    assert_eq!(
        packages[0].source.as_deref(),
        Some("https://example.org/page")
    );
    assert_eq!(packages[1].links, ["https://example.org/c"]);
}

#[test]
fn addcrypted_without_a_dlc_service_is_answered_501() {
    let listener = Listener::bind(loopback(), false).unwrap();
    let base = format!("http://{}", listener.local_addr());
    let client = thread::spawn(move || {
        let response = agent()
            .post(format!("{base}/flash/addcrypted"))
            .send_form([("crypted", "x")])
            .unwrap();
        response.status().as_u16()
    });
    let stop = listener
        .run(None, Some(Duration::from_millis(1500)), |_| Ok(()))
        .unwrap();
    assert_eq!(client.join().unwrap(), 501);
    assert_eq!(stop, cnlman::server::Stop::Timeout);
}

#[test]
fn addcrypted_with_a_broken_container_is_answered_400_and_yields_nothing() {
    let (_, answer) = container();
    let (url, service) = mock_service(Reply::Rc(answer), 1);
    let listener = Listener::bind(loopback(), false)
        .unwrap()
        .with_dlc(Service::new(&url, false).unwrap());
    let base = format!("http://{}", listener.local_addr());
    // Valid base64 and key block, but the payload is not a DLC document.
    let broken = format!("{}{KEY}", "QUJDREVGR0hJSktMTU5PUA==");
    let client = thread::spawn(move || {
        let mut response = agent()
            .post(format!("{base}/flash/addcrypted"))
            .send_form([("crypted", broken.as_str())])
            .unwrap();
        (
            response.status().as_u16(),
            response.body_mut().read_to_string().unwrap(),
        )
    });
    let mut received = 0usize;
    listener
        .run(None, Some(Duration::from_millis(2500)), |_| {
            received += 1;
            Ok(())
        })
        .unwrap();
    let (status, body) = client.join().unwrap();
    let _ = service.join();
    assert_eq!(status, 400);
    assert!(body.starts_with("failed"), "{body}");
    assert_eq!(received, 0);
}
