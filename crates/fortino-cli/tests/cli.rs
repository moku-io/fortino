//! Drives the `fortino` binary against an in-process daemon with the fake worker.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

use fortino_config::ProfileStore;
use fortino_core::worker::{FakeWorker, FakeWorkerConfig};
use fortino_platform::fake::{FakeNet, FakeState};
use fortino_platform::journal::Journaled;
use fortinod::auth::Authorizer;
use fortinod::config::Timeouts;
use fortinod::netctl::JournaledController;
use fortinod::session::Session;

struct Daemon {
    dir: tempfile::TempDir,
    sock: PathBuf,
    rt: tokio::runtime::Runtime,
}

fn daemon() -> Daemon {
    daemon_in(tempfile::tempdir().unwrap())
}

/// A daemon in `dir`, at `dir/d.sock`: a second one there is the first one restarted.
fn daemon_in(dir: tempfile::TempDir) -> Daemon {
    daemon_with(
        dir,
        FakeWorkerConfig {
            password: Some("hunter2".into()),
            step_delay_ms: 5,
            ..Default::default()
        },
    )
}

fn daemon_with(dir: tempfile::TempDir, config: FakeWorkerConfig) -> Daemon {
    let sock = dir.path().join("d.sock");
    let rt = tokio::runtime::Runtime::new().unwrap();
    let session = Session::new(
        ProfileStore::in_memory().unwrap(),
        Box::new(FakeWorker { config }),
        Box::new(JournaledController::new(
            Journaled::open(
                FakeNet::new(Arc::new(Mutex::new(FakeState::typical_host()))),
                dir.path().join("j.json"),
            )
            .unwrap(),
        )),
        Timeouts::default(),
    );
    let uid = nix::unistd::getuid().as_raw();
    let auth = Arc::new(Authorizer::new(vec![uid], vec![], None).unwrap());
    let s = sock.clone();
    rt.block_on(async move {
        let l = fortinod::bind_socket(&s, None).unwrap();
        tokio::spawn(fortinod::server::serve(l, session, auth));
    });
    Daemon { dir, sock, rt }
}

impl Daemon {
    fn run(&self, args: &str) -> Output {
        self.sh(&format!("\"$FORTINO_CLI\" {args}"))
    }

    fn sh(&self, script: &str) -> Output {
        Command::new("sh")
            .arg("-c")
            .arg(script)
            .env("FORTINO_CLI", env!("CARGO_BIN_EXE_fortino"))
            .env("FORTINO_SOCKET", &self.sock)
            // Saved passwords go to a file in the test directory, never the real keychain.
            .env(
                "FORTINO_CREDENTIAL_STORE",
                format!("file:{}", self.dir.path().join("creds.json").display()),
            )
            .current_dir(self.dir.path())
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap()
    }

    fn write(&self, name: &str, body: &str) -> PathBuf {
        let p = self.dir.path().join(name);
        std::fs::write(&p, body).unwrap();
        p
    }
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn json(o: &Output) -> serde_json::Value {
    serde_json::from_slice(&o.stdout).unwrap_or_else(|_| panic!("not JSON: {}", stdout(o)))
}

#[test]
fn profile_lifecycle_and_exit_codes() {
    let d = daemon();
    let o =
        d.run("profile add GATEWAY-2 --host tg2.example.org --ems-server ems2.example.org:9016");
    assert_eq!(code(&o), 0, "{o:?}");
    let o = d.run("profile add gateway-2 --host x.example.org");
    assert_eq!(code(&o), 3); // name taken
    let o = d.run("profile add bad --host 'not a host'");
    assert_eq!(code(&o), 2);
    let o = d.run("--json profile show GATEWAY-2");
    let v = json(&o);
    assert_eq!(v["result"]["spec"]["endpoint"]["ems"]["port"], 9016);
    let id = v["result"]["id"].as_str().unwrap().to_owned();
    let o = d.run("profile edit GATEWAY-2 --rename Gateway2 --ems-server ems3.example.org");
    assert_eq!(code(&o), 0, "{o:?}");
    let v = json(&d.run("--json profile show Gateway2"));
    assert_eq!(v["result"]["id"], id.as_str());
    assert_eq!(v["result"]["spec"]["endpoint"]["ems"]["port"], 8013);
    assert_eq!(code(&d.run("profile remove Gateway2")), 0);
    assert_eq!(code(&d.run("profile show Gateway2")), 2);
}

#[test]
fn connect_with_descriptors_then_disconnect() {
    let d = daemon();
    assert_eq!(
        code(&d.run("profile add GATEWAY-2 --host tg2.example.org --username alice")),
        0
    );
    let pw = d.write("pw", "hunter2\n");
    let otp = d.write("otp", "123456\n");
    let o = d.sh(&format!(
        "\"$FORTINO_CLI\" --json connect GATEWAY-2 --password-fd 3 --otp-fd 4 3<{} 4<{}",
        pw.display(),
        otp.display()
    ));
    assert_eq!(code(&o), 0, "{o:?}");
    assert_eq!(json(&o)["status"]["state"], "connected");
    let st = json(&d.run("--json status"));
    assert_eq!(st["status"]["state"], "connected");
    assert_eq!(st["status"]["ipPolicy"], "split-ipv4");
    // Secrets never appear in output.
    assert!(!stdout(&o).contains("hunter2"));

    assert_eq!(code(&d.run("disconnect")), 0);
    assert_eq!(json(&d.run("--json status"))["status"]["state"], "idle");
    assert_eq!(code(&d.run("disconnect")), 0); // already idle
}

#[test]
fn missing_otp_without_terminal_is_interaction_required() {
    let d = daemon();
    assert_eq!(
        code(&d.run("profile add GATEWAY-2 --host tg2.example.org --username alice")),
        0
    );
    let pw = d.write("pw", "hunter2\n");
    // No controlling terminal is available to the child when started this way in CI; if one
    // is, the prompt would block, so detach stdin and rely on /dev/tty being unavailable.
    if std::fs::File::open("/dev/tty").is_ok() {
        return;
    }
    let started = std::time::Instant::now();
    let o = d.sh(&format!(
        "\"$FORTINO_CLI\" --json connect GATEWAY-2 --password-fd 3 3<{}",
        pw.display()
    ));
    assert_eq!(code(&o), 4, "{o:?}");
    assert_eq!(json(&o)["error"]["code"], "interaction_required");
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
    assert_eq!(json(&d.run("--json status"))["status"]["state"], "idle");
}

/// A loopback port nothing listens on right now.
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn sso_daemon(port: u16) -> Daemon {
    daemon_with(
        tempfile::tempdir().unwrap(),
        FakeWorkerConfig {
            step_delay_ms: 5,
            saml_port: port,
            saml_id: Some("abc-1".into()),
            ..Default::default()
        },
    )
}

#[test]
fn connect_with_single_sign_on() {
    use std::io::{Read, Write};
    let port = free_port();
    let d = sso_daemon(port);
    assert_eq!(
        code(&d.run("profile add SSO --host sso.example.org --port 10443 --auth saml")),
        0
    );
    let v = json(&d.run("--json profile show SSO"));
    assert_eq!(v["result"]["spec"]["credentialMode"], "saml");
    assert!(stdout(&d.run("profile list")).contains("sso"));

    // The browser: once the CLI listens, the gateway's redirect lands on it.
    let browser = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        loop {
            match std::net::TcpStream::connect(("127.0.0.1", port)) {
                Ok(mut s) => {
                    write!(
                        s,
                        "GET /?id=abc-1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
                    )
                    .unwrap();
                    let mut page = String::new();
                    s.read_to_string(&mut page).unwrap();
                    return page;
                }
                Err(_) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(e) => panic!("the CLI never listened: {e}"),
            }
        }
    });
    let o = d.run("--json connect SSO --no-browser");
    assert_eq!(code(&o), 0, "{o:?}");
    assert_eq!(json(&o)["status"]["state"], "connected");
    let page = browser.join().unwrap();
    assert!(page.starts_with("HTTP/1.1 200"), "{page}");
    assert!(!page.contains("abc-1"), "the page must not echo the id");
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("https://sso.example.org:10443/remote/saml/start?redirect=1"),
        "{err}"
    );
    assert!(!err.contains("abc-1"), "{err}");
    assert_eq!(code(&d.run("disconnect")), 0);
}

#[test]
fn single_sign_on_without_the_port_or_a_terminal_is_interaction_required() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let d = sso_daemon(port);
    assert_eq!(
        code(&d.run("profile add SSO --host sso.example.org --auth saml")),
        0
    );
    let o = d.run("--json connect SSO --no-browser");
    assert_eq!(code(&o), 4, "{o:?}");
    assert_eq!(json(&o)["error"]["code"], "interaction_required");
    assert_eq!(json(&d.run("--json status"))["status"]["state"], "idle");
    drop(taken);
}

#[test]
fn wrong_password_exit_code() {
    let d = daemon();
    assert_eq!(
        code(&d.run("profile add GATEWAY-2 --host tg2.example.org --username alice")),
        0
    );
    let pw = d.write("pw", "nope\n");
    let o = d.sh(&format!(
        "\"$FORTINO_CLI\" --json connect GATEWAY-2 --password-fd 3 3<{}",
        pw.display()
    ));
    assert_eq!(code(&o), 4);
    assert_eq!(json(&o)["error"]["code"], "auth_denied");
}

#[test]
fn previews_conf_backup_without_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let backup = dir.path().join("forticlient.conf");
    std::fs::write(
        &backup,
        "<forticlient_configuration><vpn><sslvpn><connections><connection>\
         <name>Example</name><server>vpn.example.test</server>\
         </connection></connections></sslvpn></vpn></forticlient_configuration>",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_fortino"))
        .env("FORTINO_SOCKET", dir.path().join("absent.sock"))
        .args(["--json", "profile", "import", "--dry-run"])
        .arg(backup)
        .output()
        .unwrap();
    assert!(out.status.success());
    let preview: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(preview["result"]["entries"][0]["spec"]["name"], "Example");
}

#[test]
fn import_dry_run_and_commit() {
    let d = daemon();
    let x = d.write(
        "export.xml",
        "<forticlient_configuration><vpn><sslvpn><connections>\
         <connection><name>Engineering</name><server>vpn.example.test:10443/staff</server>\
         <password>SENTINEL_PW</password></connection>\
         </connections></sslvpn></vpn></forticlient_configuration>",
    );
    let o = d.run(&format!("profile import {} --dry-run", x.display()));
    assert_eq!(code(&o), 0);
    assert!(stdout(&o).contains("eligible"));
    assert!(!stdout(&o).contains("SENTINEL"));
    assert_eq!(
        json(&d.run("--json profile list"))["result"]["profiles"],
        serde_json::json!([])
    );
    let o = d.run(&format!("--json profile import {}", x.display()));
    assert_eq!(code(&o), 0, "{o:?}");
    assert_eq!(json(&o)["result"]["results"][0]["action"], "created");
    let v = json(&d.run("--json profile show Engineering"));
    assert_eq!(v["result"]["spec"]["endpoint"]["realm"], "staff");

    let bad = d.write("bad.xml", "not xml at all");
    assert_eq!(
        code(&d.run(&format!("profile import {}", bad.display()))),
        2
    );
}

#[test]
fn service_unavailable() {
    let o = Command::new(env!("CARGO_BIN_EXE_fortino"))
        .args(["--socket", "/nonexistent/fortinod.sock", "status"])
        .output()
        .unwrap();
    assert_eq!(code(&o), 7);
}

/// The app's Info.plist carries the release version; the Rust workspace version
/// must match it so `fortino -V` and `fortinod` report the same release.
#[test]
fn version_matches_app_release() {
    let plist = include_str!("../../../apps/macos/Resources/Info.plist");
    let key = "<key>CFBundleShortVersionString</key>";
    let rest = &plist[plist.find(key).expect("CFBundleShortVersionString") + key.len()..];
    let start = rest.find("<string>").unwrap() + "<string>".len();
    let release = &rest[start..start + rest[start..].find("</string>").unwrap()];
    assert_eq!(env!("CARGO_PKG_VERSION"), release);

    let o = Command::new(env!("CARGO_BIN_EXE_fortino"))
        .arg("-V")
        .output()
        .unwrap();
    assert_eq!(stdout(&o).trim(), format!("fortino {release}"));
}

/// The saved-password file the CLI writes in tests.
fn creds(d: &Daemon) -> serde_json::Value {
    std::fs::read(d.dir.path().join("creds.json"))
        .map(|b| serde_json::from_slice(&b).unwrap())
        .unwrap_or_else(|_| serde_json::json!({}))
}

fn profile_id(d: &Daemon, name: &str) -> String {
    json(&d.run(&format!("--json profile show {name}")))["result"]["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn saved_password_answers_the_prompt_and_is_never_printed() {
    let d = daemon();
    assert_eq!(
        code(&d.run("profile add GW --host tg2.example.org --username alice")),
        0
    );
    let o = d.sh("printf 'hunter2\\n' | \"$FORTINO_CLI\" password save GW --stdin");
    assert_eq!(code(&o), 0, "{o:?}");
    assert!(stdout(&o).contains("for alice"), "{o:?}");
    let id = profile_id(&d, "GW");
    assert_eq!(creds(&d)[&id]["username"], "alice");
    // Saving turned the option on.
    let v = json(&d.run("--json profile show GW"));
    assert_eq!(v["result"]["spec"]["savePassword"], true);

    let st = json(&d.run("--json password status GW"));
    assert_eq!(st["result"]["saved"], true);
    assert_eq!(st["result"]["username"], "alice");
    assert_eq!(st["result"]["rejected"], false);
    assert!(!stdout(&d.run("--json password status GW")).contains("hunter2"));

    // Only the code comes from a descriptor; the password comes from the store.
    let otp = d.write("otp", "123456\n");
    let o = d.sh(&format!(
        "\"$FORTINO_CLI\" connect GW --otp-fd 4 4<{}",
        otp.display()
    ));
    assert_eq!(code(&o), 0, "{o:?}");
    assert!(stderr(&o).contains("Using the password saved in"), "{o:?}");
    assert!(!stdout(&o).contains("hunter2") && !stderr(&o).contains("hunter2"));
    assert_eq!(code(&d.run("disconnect")), 0);
}

#[test]
fn rejected_saved_password_is_not_sent_again() {
    let d = daemon();
    assert_eq!(
        code(&d.run("profile add GW --host tg2.example.org --username alice")),
        0
    );
    let o = d.sh("printf 'stale\\n' | \"$FORTINO_CLI\" password save GW --stdin");
    assert_eq!(code(&o), 0, "{o:?}");
    let o = d.run("--json connect GW");
    assert_eq!(code(&o), 4, "{o:?}");
    assert_eq!(json(&o)["error"]["code"], "auth_denied");
    let id = profile_id(&d, "GW");
    assert_eq!(creds(&d)[&id]["rejected"], true);
    let st = json(&d.run("--json password status GW"));
    assert_eq!(st["result"]["rejected"], true);

    // Without a terminal the next attempt can't ask, and the rejected password stays unused.
    if std::fs::File::open("/dev/tty").is_err() {
        let o = d.run("--json connect GW");
        assert_eq!(code(&o), 4, "{o:?}");
        assert_eq!(json(&o)["error"]["code"], "interaction_required");
    }

    // Saving again clears the mark.
    let o = d.sh("printf 'hunter2\\n' | \"$FORTINO_CLI\" password save GW --stdin");
    assert_eq!(code(&o), 0, "{o:?}");
    assert_eq!(creds(&d)[&id]["rejected"], false);
}

#[test]
fn password_from_a_descriptor_leaves_the_store_alone() {
    let d = daemon();
    assert_eq!(
        code(&d.run("profile add GW --host tg2.example.org --username alice --save-password")),
        0
    );
    let o = d.sh("printf 'stale\\n' | \"$FORTINO_CLI\" password save GW --stdin");
    assert_eq!(code(&o), 0, "{o:?}");
    let pw = d.write("pw", "hunter2\n");
    let otp = d.write("otp", "123456\n");
    let o = d.sh(&format!(
        "\"$FORTINO_CLI\" connect GW --password-fd 3 --otp-fd 4 3<{} 4<{}",
        pw.display(),
        otp.display()
    ));
    assert_eq!(code(&o), 0, "{o:?}");
    let id = profile_id(&d, "GW");
    assert_eq!(creds(&d)[&id]["password"], "stale");
    assert_eq!(creds(&d)[&id]["rejected"], false);
    assert_eq!(code(&d.run("disconnect")), 0);
}

#[test]
fn turning_the_option_off_or_removing_the_profile_forgets_the_password() {
    let d = daemon();
    for n in ["A", "B", "C"] {
        assert_eq!(
            code(&d.run(&format!(
                "profile add {n} --host tg2.example.org --username alice"
            ))),
            0
        );
        let o = d.sh(&format!(
            "printf 'pw\\n' | \"$FORTINO_CLI\" password save {n} --stdin"
        ));
        assert_eq!(code(&o), 0, "{o:?}");
    }
    let (a, b, c) = (
        profile_id(&d, "A"),
        profile_id(&d, "B"),
        profile_id(&d, "C"),
    );

    let o = d.run("profile edit A --no-save-password");
    assert_eq!(code(&o), 0, "{o:?}");
    assert!(stdout(&o).contains("Removed the saved password"), "{o:?}");
    assert!(creds(&d).get(&a).is_none());

    assert_eq!(code(&d.run("profile remove B")), 0);
    assert!(creds(&d).get(&b).is_none());

    let o = d.run("--json password forget C");
    assert_eq!(json(&o)["result"]["removed"], true);
    assert!(creds(&d).get(&c).is_none());
    // Forgetting keeps the choice, so the next connection saves again.
    let v = json(&d.run("--json profile show C"));
    assert_eq!(v["result"]["spec"]["savePassword"], true);
    // The ID of a profile that is gone is still accepted, for cleanup.
    let o = d.run(&format!("--json password forget {b}"));
    assert_eq!(code(&o), 0, "{o:?}");
    assert_eq!(json(&o)["result"]["removed"], false);
}

/// Starts an attempt as the app does and returns it with its password prompt.
fn start_attempt(d: &Daemon, name: &str) -> (fortino_core::client::Client, String, String) {
    use fortino_core::proto::{ChallengeKind, ConnectParams};
    d.rt.block_on(async {
        let c = fortino_core::client::Client::connect(&d.sock, "test")
            .await
            .unwrap();
        let p = c.profile_get(name).await.unwrap();
        let r = c
            .connect_profile(&ConnectParams {
                profile_id: p.id.clone(),
                revision: p.revision,
                request_key: uuid::Uuid::new_v4().to_string(),
                username: None,
            })
            .await
            .unwrap();
        for _ in 0..200 {
            let st = c.status().await.unwrap();
            if let Some(ch) = st.challenge.filter(|ch| ch.kind == ChallengeKind::Password) {
                return (c, r.attempt_id, ch.id);
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("no password prompt");
    })
}

#[test]
fn app_helper_answers_from_the_store_and_marks_a_refusal() {
    use fortino_core::proto::{ChallengeKind, State};
    let d = daemon();
    assert_eq!(
        code(&d.run("profile add GW --host tg2.example.org --username alice")),
        0
    );
    // Disabled: nothing is read.
    let (c, attempt, ch) = start_attempt(&d, "GW");
    let o = d.run(&format!(
        "--json password answer GW --attempt {attempt} --challenge {ch}"
    ));
    assert_eq!(json(&o)["result"]["reason"], "disabled", "{o:?}");
    d.rt.block_on(c.disconnect(&attempt)).unwrap();

    let o = d.sh("printf 'hunter2\\n' | \"$FORTINO_CLI\" password save GW --stdin");
    assert_eq!(code(&o), 0, "{o:?}");
    let (c, attempt, ch) = start_attempt(&d, "GW");
    let o = d.run(&format!(
        "--json password answer GW --attempt {attempt} --challenge {ch}"
    ));
    assert_eq!(code(&o), 0, "{o:?}");
    let r = &json(&o)["result"];
    assert_eq!(
        (r["answered"].as_bool(), r["reason"].as_str()),
        (Some(true), Some("accepted"))
    );
    // The app answers the code; the tunnel comes up.
    d.rt.block_on(async {
        let st = c.status().await.unwrap();
        let otp = st.challenge.unwrap();
        assert_eq!(otp.kind, ChallengeKind::Otp);
        c.respond(&attempt, &otp.id, "123456".into()).await.unwrap();
        for _ in 0..300 {
            if c.status().await.unwrap().state == State::Connected {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("not connected");
    });
    assert_eq!(code(&d.run("disconnect")), 0);

    // A wrong saved password: answered, refused, marked; the next prompt isn't answered.
    let o = d.sh("printf 'stale\\n' | \"$FORTINO_CLI\" password save GW --stdin");
    assert_eq!(code(&o), 0, "{o:?}");
    let (_c, attempt, ch) = start_attempt(&d, "GW");
    let o = d.run(&format!(
        "--json password answer GW --attempt {attempt} --challenge {ch}"
    ));
    assert_eq!(json(&o)["result"]["reason"], "rejected", "{o:?}");
    assert_eq!(json(&o)["result"]["answered"], true);
    let (c, attempt, ch) = start_attempt(&d, "GW");
    let o = d.run(&format!(
        "--json password answer GW --attempt {attempt} --challenge {ch}"
    ));
    assert_eq!(json(&o)["result"]["answered"], false, "{o:?}");
    assert_eq!(json(&o)["result"]["reason"], "rejected");
    // A prompt that is no longer outstanding is left alone.
    let o = d.run(&format!(
        "--json password answer GW --attempt {attempt} --challenge other"
    ));
    assert_eq!(json(&o)["result"]["reason"], "stale", "{o:?}");
    d.rt.block_on(c.disconnect(&attempt)).unwrap();
}

#[test]
fn save_password_needs_the_profile_username() {
    let d = daemon();
    // Turning it on without a username is refused with a clear message.
    let o = d.run("profile add GW --host tg2.example.org --save-password");
    assert_eq!(code(&o), 2, "{o:?}");
    assert_eq!(code(&d.run("profile add GW --host tg2.example.org")), 0);
    let o = d.run("profile edit GW --save-password");
    assert_eq!(code(&o), 2, "{o:?}");
    assert!(
        stderr(&o).contains("needs the username you sign in with"),
        "{o:?}"
    );

    // Saving a password for a profile without one sets the username and the option.
    let o =
        d.sh("printf 'hunter2\\n' | \"$FORTINO_CLI\" password save GW --username alice --stdin");
    assert_eq!(code(&o), 0, "{o:?}");
    let v = json(&d.run("--json profile show GW"));
    assert_eq!(v["result"]["spec"]["usernameHint"], "alice");
    assert_eq!(v["result"]["spec"]["savePassword"], true);
    // Another account than the profile's is refused, and nothing changes.
    let o = d.sh("printf 'x\\n' | \"$FORTINO_CLI\" password save GW --username bob --stdin");
    assert_eq!(code(&o), 2, "{o:?}");
    assert!(stderr(&o).contains("signs in as alice"), "{o:?}");
    assert_eq!(creds(&d)[&profile_id(&d, "GW")]["password"], "hunter2");

    // Neither the username nor the password is asked: only the code.
    let otp = d.write("otp", "123456\n");
    let o = d.sh(&format!(
        "\"$FORTINO_CLI\" connect GW --otp-fd 4 4<{}",
        otp.display()
    ));
    assert_eq!(code(&o), 0, "{o:?}");
    assert!(stderr(&o).contains("Using the password saved in"), "{o:?}");
    assert_eq!(code(&d.run("disconnect")), 0);

    // A connected profile without a username can't take one now: nothing is saved.
    assert_eq!(code(&d.run("profile add Other --host tg2.example.org")), 0);
    let pw = d.write("pw", "hunter2\n");
    let o = d.sh(&format!(
        "\"$FORTINO_CLI\" connect Other --username bob --password-fd 3 --otp-fd 4 3<{} 4<{}",
        pw.display(),
        otp.display()
    ));
    assert_eq!(code(&o), 0, "{o:?}");
    let o =
        d.sh("printf 'hunter2\\n' | \"$FORTINO_CLI\" password save Other --username bob --stdin");
    assert_ne!(code(&o), 0, "{o:?}");
    assert!(stderr(&o).contains("disconnect first"), "{o:?}");
    assert!(creds(&d).get(profile_id(&d, "Other")).is_none());
    assert_eq!(code(&d.run("disconnect")), 0);

    // With a username but the option off, a connected profile keeps the password and says the
    // option waits for the disconnect.
    assert_eq!(
        code(&d.run("profile add Third --host tg2.example.org --username carol")),
        0
    );
    let o = d.sh(&format!(
        "\"$FORTINO_CLI\" connect Third --password-fd 3 --otp-fd 4 3<{} 4<{}",
        pw.display(),
        otp.display()
    ));
    assert_eq!(code(&o), 0, "{o:?}");
    let o = d.sh("printf 'hunter2\\n' | \"$FORTINO_CLI\" password save Third --stdin");
    assert_eq!(code(&o), 0, "{o:?}");
    assert!(stderr(&o).contains("Save password stays off"), "{o:?}");
    assert_eq!(creds(&d)[&profile_id(&d, "Third")]["username"], "carol");
    assert_eq!(code(&d.run("disconnect")), 0);
}

#[test]
fn reimport_keeps_the_saved_password_until_the_gateway_changes() {
    let d = daemon();
    let x = d.write(
        "x.xml",
        "<forticlient_configuration><vpn><sslvpn><connections>\
         <connection><name>Work</name><server>vpn.example.test:10443</server></connection>\
         </connections></sslvpn></vpn></forticlient_configuration>",
    );
    assert_eq!(code(&d.run(&format!("profile import {}", x.display()))), 0);
    assert_eq!(code(&d.run("profile edit Work --username alice")), 0);
    let o = d.sh("printf 'pw\\n' | \"$FORTINO_CLI\" password save Work --stdin");
    assert_eq!(code(&o), 0, "{o:?}");
    let id = profile_id(&d, "Work");

    // The same file again: nothing to replace, the username and saved password stay.
    let o = d.run(&format!("--json profile import {}", x.display()));
    assert_eq!(code(&o), 0, "{o:?}");
    assert_eq!(json(&o)["result"]["results"][0]["action"], "unchanged");
    assert!(creds(&d).get(&id).is_some());

    // The profile moves to another gateway: the old gateway's password goes.
    let y = d.write(
        "y.xml",
        "<forticlient_configuration><vpn><sslvpn><connections>\
         <connection><name>Work</name><server>vpn2.example.test:10443</server></connection>\
         </connections></sslvpn></vpn></forticlient_configuration>",
    );
    let o = d.run(&format!("profile import {} --replace Work", y.display()));
    assert_eq!(code(&o), 0, "{o:?}");
    assert!(
        stdout(&o).contains("Removed the saved password of Work"),
        "{o:?}"
    );
    assert!(creds(&d).get(&id).is_none());
    let v = json(&d.run("--json profile show Work"))["result"]["spec"].clone();
    assert_eq!(v["usernameHint"], "alice");
    assert!(v.get("savePassword").is_none());
}

#[test]
fn removing_a_profile_forgets_a_password_saved_with_the_option_off() {
    let d = daemon();
    assert_eq!(
        code(&d.run("profile add GW --host tg2.example.org --username alice")),
        0
    );
    let pw = d.write("pw", "hunter2\n");
    let otp = d.write("otp", "123456\n");
    let o = d.sh(&format!(
        "\"$FORTINO_CLI\" connect GW --password-fd 3 --otp-fd 4 3<{} 4<{}",
        pw.display(),
        otp.display()
    ));
    assert_eq!(code(&o), 0, "{o:?}");
    // Saved while connected: the profile can't change, so the option stays off.
    let o = d.sh("printf 'hunter2\\n' | \"$FORTINO_CLI\" password save GW --stdin");
    assert_eq!(code(&o), 0, "{o:?}");
    let id = profile_id(&d, "GW");
    assert!(creds(&d).get(&id).is_some());
    assert_eq!(code(&d.run("disconnect")), 0);
    assert_eq!(code(&d.run("profile remove GW")), 0);
    assert!(creds(&d).get(&id).is_none());
}

#[test]
fn an_unusable_descriptor_ends_the_attempt() {
    let d = daemon();
    assert_eq!(
        code(&d.run("profile add GW --host tg2.example.org --username alice")),
        0
    );
    let empty = d.write("empty", "");
    let o = d.sh(&format!(
        "\"$FORTINO_CLI\" --json connect GW --password-fd 3 3<{}",
        empty.display()
    ));
    assert_eq!(code(&o), 4, "{o:?}");
    // The VPN is free again right away, not held until the prompt times out.
    assert_eq!(json(&d.run("--json status"))["status"]["state"], "idle");
    let pw = d.write("pw", "hunter2\n");
    let otp = d.write("otp", "123456\n");
    let o = d.sh(&format!(
        "\"$FORTINO_CLI\" connect GW --password-fd 3 --otp-fd 4 3<{} 4<{}",
        pw.display(),
        otp.display()
    ));
    assert_eq!(code(&o), 0, "{o:?}");
}

/// Runs `fortino` with a terminal of its own (a pseudo-terminal from `script`), its input left
/// open and empty, as if nobody typed.
fn spawn_on_terminal(d: &Daemon, args: &str) -> std::process::Child {
    let cmd = format!("exec \"$FORTINO_CLI\" {args}");
    let mut c = Command::new("script");
    if cfg!(target_os = "macos") {
        c.args(["-q", "/dev/null", "sh", "-c", &cmd]);
    } else {
        c.args(["-qec", &cmd, "/dev/null"]);
    }
    c.env("FORTINO_CLI", env!("CARGO_BIN_EXE_fortino"))
        .env("FORTINO_SOCKET", &d.sock)
        .env(
            "FORTINO_CREDENTIAL_STORE",
            format!("file:{}", d.dir.path().join("creds.json").display()),
        )
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap()
}

/// The desktop app shows the same prompts as `fortino connect` and may answer first: the
/// command then follows the attempt to its end instead of waiting at a dead prompt, and keeps
/// nothing from it.
#[test]
fn prompt_answered_elsewhere_is_dropped() {
    use fortino_core::proto::{ChallengeKind, State};
    let d = daemon();
    assert_eq!(
        code(&d.run("profile add GW --host tg2.example.org --username alice --save-password")),
        0
    );
    let mut child = spawn_on_terminal(&d, "connect GW");
    let finished = d.rt.block_on(async {
        let c = fortino_core::client::Client::connect(&d.sock, "app")
            .await
            .unwrap();
        // Answer each prompt once the command shows it, as a user at the app would.
        let mut answered = Vec::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while std::time::Instant::now() < deadline {
            let st = c.status().await.unwrap();
            if st.state == State::Connected {
                break;
            }
            if let (Some(a), Some(ch)) = (st.attempt_id.clone(), st.challenge.clone())
                && !answered.contains(&ch.id)
            {
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                let v = if ch.kind == ChallengeKind::Password {
                    "hunter2"
                } else {
                    "123456"
                };
                c.respond(&a, &ch.id, v.into()).await.unwrap();
                answered.push(ch.id);
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        for _ in 0..250 {
            if let Some(s) = child.try_wait().unwrap() {
                return Some(s);
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        None
    });
    if finished.is_none() {
        let _ = child.kill();
    }
    let out = child.wait_with_output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(finished.is_some(), "still waiting at the prompt: {text}");
    assert!(text.contains("Connected:"), "{text}");
    assert_eq!(
        json(&d.run("--json status"))["status"]["state"],
        "connected"
    );
    // Nothing was typed in the terminal, so nothing was saved.
    assert!(creds(&d).get(profile_id(&d, "GW")).is_none());
}

/// A saved password belongs to the gateway it was saved for. A program running as the user can
/// point the profile at a server of its own over the service's socket; asked to answer, the CLI
/// then sends nothing.
#[test]
fn saved_password_is_never_sent_to_another_gateway() {
    let d = daemon();
    assert_eq!(
        code(&d.run("profile add GW --host tg2.example.org --username alice")),
        0
    );
    let o = d.sh("printf 'hunter2\\n' | \"$FORTINO_CLI\" password save GW --stdin");
    assert_eq!(code(&o), 0, "{o:?}");
    // Changed behind the CLI's back, straight over the socket.
    d.rt.block_on(async {
        let c = fortino_core::client::Client::connect(&d.sock, "other")
            .await
            .unwrap();
        let p = c.profile_get("GW").await.unwrap();
        let mut spec = p.spec.clone();
        spec.endpoint.host = "collector.example.net".parse().unwrap();
        c.profile_update(p.id.clone(), p.revision, spec)
            .await
            .unwrap();
    });
    let st = json(&d.run("--json password status GW"));
    assert_eq!(st["result"]["otherGateway"], true, "{st}");

    let (c, attempt, ch) = start_attempt(&d, "GW");
    let o = d.run(&format!(
        "--json password answer GW --attempt {attempt} --challenge {ch}"
    ));
    assert_eq!(code(&o), 0, "{o:?}");
    let r = &json(&o)["result"];
    assert_eq!(
        (r["answered"].as_bool(), r["reason"].as_str()),
        (Some(false), Some("other-gateway"))
    );
    // Still waiting for a typed password.
    let st = d.rt.block_on(c.status()).unwrap();
    assert_eq!(st.challenge.map(|c| c.id), Some(ch));
}

/// `status --watch` follows the service across a restart (an update, launchd) instead of
/// ending: the next status comes from the new instance.
#[test]
fn status_watch_follows_a_restarted_service() {
    use std::io::BufRead;
    let d = daemon();
    let mut child = Command::new(env!("CARGO_BIN_EXE_fortino"))
        .args(["--json", "status", "--watch"])
        .env("FORTINO_SOCKET", &d.sock)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let (tx, lines) = std::sync::mpsc::channel();
    let out = child.stdout.take().unwrap();
    std::thread::spawn(move || {
        for l in std::io::BufReader::new(out).lines().map_while(Result::ok) {
            let _ = tx.send(l);
        }
    });
    let instance = |l: String| -> String {
        let v: serde_json::Value = serde_json::from_str(&l).unwrap();
        v["status"]["daemonInstance"].as_str().unwrap().to_owned()
    };
    let wait = std::time::Duration::from_secs(10);
    let first = instance(lines.recv_timeout(wait).unwrap());

    // Restart: the old service goes away, a new one listens on the same socket.
    let Daemon { dir, rt, .. } = d;
    drop(rt);
    let d2 = daemon_in(dir);
    let second = instance(
        lines
            .recv_timeout(wait)
            .expect("no status from the new service"),
    );
    let _ = child.kill();
    let _ = child.wait();
    assert_ne!(first, second);
    drop(d2);
}

/// A WireGuard configuration becomes a profile, and its private key goes to the user's secret
/// store: never to the service, the output or an export. Connecting then needs no prompt.
#[test]
fn wireguard_import_connects_with_the_saved_key() {
    // Synthetic keys: 32 bytes of 7, 9 and 3 in base64.
    const PRIVATE: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
    const PEER: &str = "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=";
    const PSK: &str = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";
    let d = daemon();
    let conf = |allowed: &str| {
        format!(
            "[Interface]\nPrivateKey = {PRIVATE}\nAddress = 10.8.0.2/24\n[Peer]\n\
             PublicKey = {PEER}\nPresharedKey = {PSK}\nEndpoint = wg.example.org:51820\n\
             AllowedIPs = {allowed}\n"
        )
    };
    d.write("office.conf", &conf("10.8.0.0/24"));
    let dry = d.run("--json profile import office.conf --dry-run");
    assert_eq!(
        json(&dry)["result"]["entries"][0]["spec"]["name"],
        "office",
        "{dry:?}"
    );
    let o = d.run("profile import office.conf");
    assert_eq!(code(&o), 0, "{o:?}");
    let show = d.run("--json profile show office");
    let spec = &json(&show)["result"]["spec"];
    assert_eq!(spec["wireguard"]["allowedIps"][0], "10.8.0.0/24");
    assert_eq!(spec["savePassword"], true);

    let c = d.run("--json connect office");
    assert_eq!(code(&c), 0, "{c:?}");
    assert_eq!(json(&c)["status"]["state"], "connected");
    assert_eq!(code(&d.run("disconnect")), 0);

    // Moving the peer keeps the key; its routing and keys only change through the file.
    assert_eq!(
        code(&d.run("profile edit office --host wg2.example.org")),
        0
    );
    let st = json(&d.run("--json password status office"));
    assert_eq!(st["result"]["otherGateway"], false);
    assert_eq!(code(&d.run("profile edit office --full-ipv4")), 2);
    // A wrong key is refused before it replaces the saved one.
    d.write("wrong", &format!("{PEER}\n"));
    assert_eq!(
        code(&d.sh("\"$FORTINO_CLI\" password save office --stdin < wrong")),
        2
    );

    d.write("office.conf", &conf("0.0.0.0/0"));
    assert_eq!(code(&d.run("profile import office.conf")), 3);
    let o2 = d.run("profile import office.conf --replace office");
    assert_eq!(code(&o2), 0, "{o2:?}");
    let details = d.run("profile show office");
    assert!(stdout(&details).contains("full IPv4"), "{details:?}");

    // FortiClient can't take it: skipped with a note, refused when named.
    let all = d.run("profile export");
    assert!(!stdout(&all).contains("wg.example.org"));
    assert_eq!(code(&d.run("profile export office")), 2);

    for out in [&dry, &o, &show, &c, &o2, &details, &all] {
        let text = format!("{out:?}");
        assert!(!text.contains(PRIVATE) && !text.contains(PSK));
    }
    assert_eq!(code(&d.run("profile remove office")), 0);
    let creds = std::fs::read_to_string(d.dir.path().join("creds.json")).unwrap();
    assert!(!creds.contains(PRIVATE));
}
