//! The update agent end to end on the host: real signed repositories from
//! `keelson-repo`, served over real HTTP by a thread in the test, a state
//! directory on disk, and a fake service manager that records restarts.

// Tests may use unchecked arithmetic and panics (RULEBOOK R2).
#![allow(
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use std::{fs, io, thread};

use keelson_repo::manifest::{check_vehicle_manifest, EcuReport, ManifestError};
use keelson_repo::{director_target, hex, image_target, Key, Repository, RoleKeys};
use serde_json::json;
use updater::{Config, Event, Services, Slot, Updater};
use uptane_core::{Attack, UtcTime};

const ECU: &str = "dash-01";
const HW: &str = "qnx-x86_64-dashboard";
const V1: &[u8] = b"#!/bin/sh\necho dashboard v1\n";
const V2: &[u8] = b"#!/bin/sh\necho dashboard v2\n";
const V3: &[u8] = b"#!/bin/sh\necho dashboard v3\n";
const EXPIRES: &str = "2027-06-01T00:00:00Z";
const ECU_KEY_SEED: [u8; 32] = [30; 32];

fn now() -> i64 {
    UtcTime::parse("2026-12-14T19:00:00Z")
        .unwrap()
        .unix_seconds()
}

type Files = Arc<Mutex<BTreeMap<String, Vec<u8>>>>;
/// The path and body of every PUT the server received.
type Received = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

/// Serves `files` over HTTP/1.0 until the test process ends, and keeps
/// whatever is sent to it with PUT.
fn serve(files: Files, received: Received) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request = String::new();
            reader.read_line(&mut request).unwrap();
            let mut length = 0;
            let mut line = String::new();
            while line != "\r\n" {
                line.clear();
                reader.read_line(&mut line).unwrap();
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
            }
            let mut parts = request.split(' ');
            let method = parts.next().unwrap();
            let path = parts.next().unwrap().trim_start_matches('/');
            if method == "PUT" {
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                received.lock().unwrap().push((path.to_owned(), body));
                let _ = stream.write_all(b"HTTP/1.0 204 No Content\r\n\r\n");
                continue;
            }
            let body = files.lock().unwrap().get(path).cloned();
            // The client may hang up early on purpose (endless data).
            let _ = match body {
                Some(body) => stream
                    .write_all(
                        format!("HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n", body.len())
                            .as_bytes(),
                    )
                    .and_then(|()| stream.write_all(&body)),
                None => stream.write_all(b"HTTP/1.0 404 Not Found\r\n\r\n"),
            };
        }
    });
    url
}

#[derive(Clone, Default)]
struct Restarts(Arc<Mutex<Vec<String>>>);

impl Services for Restarts {
    fn restart(&mut self) -> io::Result<()> {
        self.0.lock().unwrap().push("restart".to_owned());
        Ok(())
    }
}

struct Car {
    state_dir: PathBuf,
    files: Files,
    director: Repository,
    image: Repository,
    restarts: Restarts,
    config: Config,
    received: Received,
}

fn keys(first: u8) -> RoleKeys {
    RoleKeys {
        root: Key::from_seed([first; 32]),
        timestamp: Key::from_seed([first + 1; 32]),
        snapshot: Key::from_seed([first + 2; 32]),
        targets: Key::from_seed([first + 3; 32]),
    }
}

impl Car {
    /// A car provisioned with dashboard v1 in slot A, and repositories where
    /// the Image repository holds v1 to v3 and the Director assigns v1.
    fn new(label: &str) -> Self {
        let state_dir =
            std::env::temp_dir().join(format!("keelson-agent-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&state_dir);
        fs::create_dir_all(&state_dir).unwrap();

        let mut image = Repository::new(keys(10), EXPIRES).unwrap();
        image
            .publish(json!({
                "dashboard-v1.img": image_target(V1, HW, 1),
                "dashboard-v2.img": image_target(V2, HW, 2),
                "dashboard-v3.img": image_target(V3, HW, 3),
            }))
            .unwrap();
        for (name, content) in [
            ("dashboard-v1.img", V1),
            ("dashboard-v2.img", V2),
            ("dashboard-v3.img", V3),
        ] {
            image.put(&format!("targets/{name}"), content.to_vec());
        }
        let mut director = Repository::new(keys(20), EXPIRES).unwrap();
        director
            .publish(json!({"dashboard-v1.img": director_target(V1, ECU, HW, 1)}))
            .unwrap();

        fs::write(state_dir.join("director-root.json"), director.root()).unwrap();
        fs::write(state_dir.join("image-root.json"), image.root()).unwrap();
        fs::write(state_dir.join("slot-a"), V1).unwrap();
        std::os::unix::fs::symlink("slot-a", state_dir.join("current")).unwrap();
        let state = json!({
            "active": "a",
            "installed": {"filename": "dashboard-v1.img", "length": V1.len(),
                          "hashes": keelson_repo::hashes(V1), "release_counter": 1},
            "trial": null, "trial_windows": 0, "failed": [], "trusted_time": 0, "report_counter": 0,
            "last_event": "factory",
        });
        fs::write(state_dir.join("state.json"), state.to_string()).unwrap();
        fs::write(state_dir.join("ecu-key"), hex(&ECU_KEY_SEED)).unwrap();

        let files = Files::default();
        let received = Received::default();
        let url = serve(Arc::clone(&files), Arc::clone(&received));
        let config = Config::parse(
            json!({
                "vehicle": "VIN1", "ecu": ECU, "hardware_id": HW,
                "image_patterns": ["dashboard-*.img"],
                "director_url": format!("{url}/director"),
                "image_url": format!("{url}/image"),
                "director_root": state_dir.join("director-root.json"),
                "image_root": state_dir.join("image-root.json"),
                "state_dir": state_dir,
                "timeout_seconds": 5, "trial_seconds": 20,
                "launcher_pid_file": state_dir.join("launcher.pid"),
                "ecu_key": state_dir.join("ecu-key"),
            })
            .to_string()
            .as_bytes(),
        )
        .unwrap();
        let car = Self {
            state_dir,
            files,
            director,
            image,
            restarts: Restarts::default(),
            config,
            received,
        };
        car.publish();
        car
    }

    /// Serves the repositories as they are now.
    fn publish(&self) {
        let mut files = self.files.lock().unwrap();
        files.clear();
        for (prefix, repository) in [("director", &self.director), ("image", &self.image)] {
            for (name, bytes) in repository.files() {
                files.insert(format!("{prefix}/{name}"), bytes.clone());
            }
        }
    }

    fn serve_file(&self, path: &str, bytes: Vec<u8>) {
        self.files.lock().unwrap().insert(path.to_owned(), bytes);
    }

    fn assign(&mut self, name: &str, content: &[u8], counter: u64) {
        self.director
            .publish(json!({name: director_target(content, ECU, HW, counter)}))
            .unwrap();
        self.publish();
    }

    fn updater(&self) -> Updater<Restarts> {
        Updater::open(self.config.clone(), self.restarts.clone()).unwrap()
    }

    fn running(&self) -> Vec<u8> {
        fs::read(self.state_dir.join("current")).unwrap()
    }

    fn restarts(&self) -> usize {
        self.restarts.0.lock().unwrap().len()
    }

    /// The version manifests the Director received, in order.
    fn manifests(&self) -> Vec<Vec<u8>> {
        self.received
            .lock()
            .unwrap()
            .iter()
            .filter(|(path, _)| path == "director/manifest")
            .map(|(_, body)| body.clone())
            .collect()
    }
}

impl Drop for Car {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.state_dir);
    }
}

fn refused_as(event: Event, attack: Attack) {
    match event {
        Event::Refused(error) => assert_eq!(error.attack(), Some(attack), "{error}"),
        other => panic!("expected a refusal ({attack}), got {other}"),
    }
}

fn installed_name(path: &Path) -> String {
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(path.join("state.json")).unwrap()).unwrap();
    state["installed"]["filename"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

#[test]
fn reports_up_to_date_when_the_car_runs_what_the_director_assigns() {
    let car = Car::new("current");
    let event = car.updater().check(now()).unwrap();
    assert!(matches!(event, Event::UpToDate), "{event}");
    assert_eq!(car.restarts(), 0);
}

/// The first tick after a switch starts the trial window, as keelsond's
/// timer does; returns when it started.
fn start_trial(updater: &mut Updater<Restarts>) -> Instant {
    let started = Instant::now();
    assert!(updater.tick(started).unwrap().is_none());
    started
}

#[test]
fn installs_an_approved_image_and_keeps_it_once_healthy() {
    let mut car = Car::new("install");
    car.assign("dashboard-v2.img", V2, 2);
    let mut updater = car.updater();

    let event = updater.check(now()).unwrap();
    assert!(
        matches!(event, Event::Installed(ref name) if name == "dashboard-v2.img"),
        "{event}"
    );
    assert_eq!(car.running(), V2);
    assert_eq!(updater.state().active, Slot::B);
    assert_eq!(car.restarts(), 1);

    // The previous image, still reporting from its own slot, confirms nothing.
    let event = updater.healthy("slot-a").unwrap();
    assert!(matches!(event, Event::HealthIgnored(_)), "{event}");
    let event = updater.healthy("slot-b").unwrap();
    assert!(matches!(event, Event::Confirmed(_)), "{event}");
    assert_eq!(installed_name(&car.state_dir), "dashboard-v2.img");
    assert!(matches!(updater.check(now()).unwrap(), Event::UpToDate));
}

#[test]
fn rolls_back_an_image_that_never_reports_healthy_and_never_retries_it() {
    let mut car = Car::new("rollback");
    car.assign("dashboard-v3.img", V3, 3);
    let mut updater = car.updater();
    assert!(matches!(updater.check(now()).unwrap(), Event::Installed(_)));

    let started = start_trial(&mut updater);
    assert!(updater
        .tick(started + Duration::from_secs(19))
        .unwrap()
        .is_none());
    let event = updater.tick(started + Duration::from_secs(20)).unwrap();
    assert!(matches!(event, Some(Event::RolledBack(ref name)) if name == "dashboard-v3.img"));
    assert_eq!(car.running(), V1);
    assert_eq!(updater.state().active, Slot::A);
    assert_eq!(installed_name(&car.state_dir), "dashboard-v1.img");
    assert_eq!(car.restarts(), 2);

    let event = updater.check(now() + 30).unwrap();
    assert!(matches!(event, Event::AlreadyFailed(_)), "{event}");
    assert_eq!(car.running(), V1);
}

#[test]
fn time_before_the_first_tick_does_not_count_against_the_trial() {
    // However long the download and the queued ticks took, the window
    // starts at the first tick after the switch.
    let mut car = Car::new("window");
    car.assign("dashboard-v2.img", V2, 2);
    let mut updater = car.updater();
    updater.check(now()).unwrap();
    let late = Instant::now() + Duration::from_secs(3600);
    assert!(updater.tick(late).unwrap().is_none());
    assert!(updater
        .tick(late + Duration::from_secs(19))
        .unwrap()
        .is_none());
}

#[test]
fn keeps_a_trial_across_a_restart_of_the_updater() {
    let mut car = Car::new("restart");
    car.assign("dashboard-v2.img", V2, 2);
    assert!(matches!(
        car.updater().check(now()).unwrap(),
        Event::Installed(_)
    ));

    let mut reopened = car.updater();
    assert!(matches!(
        reopened.check(now() + 1).unwrap(),
        Event::TrialRunning(_)
    ));
    assert!(matches!(
        reopened.healthy("slot-b").unwrap(),
        Event::Confirmed(_)
    ));
    assert!(matches!(
        reopened.check(now() + 2).unwrap(),
        Event::UpToDate
    ));
}

#[test]
fn a_rollback_after_a_power_loss_cannot_lower_the_release() {
    let mut car = Car::new("power-loss");
    let factory = car.director.clone();
    car.assign("dashboard-v2.img", V2, 2);
    let mut updater = car.updater();
    updater.check(now()).unwrap();
    updater.healthy("slot-b").unwrap();
    car.assign("dashboard-v3.img", V3, 3);
    assert!(matches!(updater.check(now()).unwrap(), Event::Installed(_)));
    drop(updater);

    // Power returns; v3 never reports healthy and is rolled back.
    let mut updater = car.updater();
    let started = start_trial(&mut updater);
    let event = updater.tick(started + Duration::from_secs(20)).unwrap();
    assert!(matches!(event, Some(Event::RolledBack(_))));
    assert_eq!(car.running(), V2);

    // Someone on the network replays the factory metadata, which assigns v1.
    car.director = factory;
    car.publish();
    refused_as(updater.check(now() + 60).unwrap(), Attack::Rollback);
    assert_eq!(car.running(), V2);
    assert_eq!(installed_name(&car.state_dir), "dashboard-v2.img");
}

#[test]
fn a_switch_cut_short_by_a_power_loss_is_completed_at_the_next_start() {
    let mut car = Car::new("cut-short");
    car.assign("dashboard-v2.img", V2, 2);
    car.updater().check(now()).unwrap();
    // The state was saved but the link never switched.
    let current = car.state_dir.join("current");
    fs::remove_file(&current).unwrap();
    std::os::unix::fs::symlink("slot-a", &current).unwrap();

    let mut updater = car.updater();
    assert_eq!(car.running(), V2);
    assert!(matches!(
        updater.healthy("slot-b").unwrap(),
        Event::Confirmed(_)
    ));
}

#[test]
fn a_switch_back_that_fails_is_retried_by_the_next_tick() {
    let mut car = Car::new("retry");
    car.assign("dashboard-v3.img", V3, 3);
    let mut updater = car.updater();
    updater.check(now()).unwrap();
    let started = start_trial(&mut updater);
    // Something in the way of the new link makes the switch fail once.
    let blocker = car.state_dir.join("current.new");
    fs::create_dir(&blocker).unwrap();
    assert!(updater.tick(started + Duration::from_secs(20)).is_err());
    assert!(updater.tick(started + Duration::from_secs(21)).is_err());
    fs::remove_dir(&blocker).unwrap();

    assert!(updater
        .tick(started + Duration::from_secs(22))
        .unwrap()
        .is_none());
    assert_eq!(car.running(), V1);
    assert!(matches!(
        updater.check(now()).unwrap(),
        Event::AlreadyFailed(_)
    ));
}

#[test]
fn refuses_replayed_older_metadata_over_http() {
    let mut car = Car::new("replay");
    let factory = car.director.clone();
    car.assign("dashboard-v2.img", V2, 2);
    let mut updater = car.updater();
    updater.check(now()).unwrap();
    updater.healthy("slot-b").unwrap();

    car.director = factory;
    car.publish();
    refused_as(updater.check(now()).unwrap(), Attack::Rollback);
    // A restart does not reopen the door (DECISIONS D26).
    refused_as(car.updater().check(now()).unwrap(), Attack::Rollback);
    assert_eq!(car.running(), V2);
}

#[test]
fn refuses_an_endless_timestamp_without_reading_it_all() {
    let car = Car::new("endless");
    car.serve_file("director/timestamp.json", vec![b' '; 4 * 1024 * 1024]);
    refused_as(car.updater().check(now()).unwrap(), Attack::EndlessData);
}

#[test]
fn refuses_a_swapped_image_and_keeps_the_running_one() {
    let mut car = Car::new("swapped");
    car.assign("dashboard-v2.img", V2, 2);
    let mut evil = b"#!/bin/sh\necho attacker\n".to_vec();
    evil.resize(V2.len(), b'\n');
    car.serve_file("image/targets/dashboard-v2.img", evil);

    refused_as(
        car.updater().check(now()).unwrap(),
        Attack::ArbitrarySoftware,
    );
    assert_eq!(car.running(), V1);
    assert!(!car.state_dir.join("slot-b").exists());
    assert!(!car.state_dir.join("slot-b.download").exists());
    assert_eq!(car.restarts(), 0);
}

#[test]
fn a_download_cut_short_is_not_called_an_attack() {
    let mut car = Car::new("short");
    car.assign("dashboard-v2.img", V2, 2);
    car.serve_file("image/targets/dashboard-v2.img", V2[..10].to_vec());
    let event = car.updater().check(now()).unwrap();
    assert!(matches!(event, Event::Unreachable(_)), "{event}");
    assert!(!car.state_dir.join("slot-b.download").exists());
}

#[test]
fn a_clock_set_back_cannot_revive_expired_metadata() {
    let mut car = Car::new("clock");
    car.director
        .publish_expiring(
            json!({"dashboard-v2.img": director_target(V2, ECU, HW, 2)}),
            "2026-12-15T00:00:00Z",
        )
        .unwrap();
    car.publish();
    let after_expiry = UtcTime::parse("2026-12-16T00:00:00Z")
        .unwrap()
        .unix_seconds();
    refused_as(car.updater().check(after_expiry).unwrap(), Attack::Freeze);
    // After a restart, someone sets the clock back a week: the trusted time
    // was saved and does not follow.
    refused_as(
        car.updater().check(now() - 7 * 86_400).unwrap(),
        Attack::Freeze,
    );
}

#[test]
fn an_unreachable_server_is_not_called_an_attack() {
    let car = Car::new("offline");
    let mut config = car.config.clone();
    config.director_url = "http://127.0.0.1:9/director".to_owned();
    let mut updater = Updater::open(config, car.restarts.clone()).unwrap();
    let event = updater.check(now()).unwrap();
    assert!(matches!(event, Event::Unreachable(_)), "{event}");
    assert!(updater.status().contains("could not reach"));
}

#[test]
fn saved_state_cannot_bring_in_keys_the_provisioned_roots_never_signed() {
    // Whoever can write the agent's state directory plants a trusted.json
    // whose Director Root 2 comes from keys of their own.
    let car = Car::new("planted");
    car.updater().check(now()).unwrap();
    let mut planted = Repository::new(keys(90), EXPIRES).unwrap();
    planted.publish(json!({})).unwrap();
    let mut trusted: serde_json::Value =
        serde_json::from_slice(&fs::read(car.state_dir.join("trusted.json")).unwrap()).unwrap();
    trusted["director"]["2.root.json"] = json!(hex(planted.root()));
    fs::write(car.state_dir.join("trusted.json"), trusted.to_string()).unwrap();

    let refused = Updater::open(car.config.clone(), car.restarts.clone());
    assert!(refused.is_err(), "the planted Root was accepted");
}

#[test]
fn a_service_started_before_the_link_was_fixed_is_restarted() {
    let mut car = Car::new("stale-start");
    car.assign("dashboard-v2.img", V2, 2);
    car.updater().check(now()).unwrap();
    let current = car.state_dir.join("current");
    fs::remove_file(&current).unwrap();
    std::os::unix::fs::symlink("slot-a", &current).unwrap();
    let restarts_before = car.restarts();

    // Opening fixes the link; the service may already run the old image, so
    // the first tick restarts it.
    let mut updater = car.updater();
    assert_eq!(car.restarts(), restarts_before);
    updater.tick(Instant::now()).unwrap();
    assert_eq!(car.restarts(), restarts_before + 1);
}

#[test]
fn restarts_during_a_trial_cannot_postpone_its_end_forever() {
    let mut car = Car::new("restart-loop");
    car.assign("dashboard-v3.img", V3, 3);
    car.updater().check(now()).unwrap();
    // The agent restarts 19 seconds into every window.
    for _ in 0..3 {
        let mut updater = car.updater();
        let started = start_trial(&mut updater);
        assert!(updater
            .tick(started + Duration::from_secs(19))
            .unwrap()
            .is_none());
    }
    let mut updater = car.updater();
    let event = updater.tick(Instant::now()).unwrap();
    assert!(matches!(event, Some(Event::RolledBack(_))), "{event:?}");
    assert_eq!(car.running(), V1);
}

/// What the Director reads from the manifest received at `index`, having
/// last accepted report `last` from the ECU.
fn director_reads(car: &Car, index: usize, last: Option<u64>) -> Result<EcuReport, ManifestError> {
    let keys = BTreeMap::from([(ECU.to_owned(), Key::from_seed(ECU_KEY_SEED).id())]);
    let last: BTreeMap<String, u64> = last.map(|n| (ECU.to_owned(), n)).into_iter().collect();
    check_vehicle_manifest(&car.manifests()[index], "VIN1", &keys, &last)
        .map(|mut reports| reports.remove(0))
}

#[test]
fn each_check_sends_a_signed_manifest_that_names_a_refused_attack() {
    let car = Car::new("manifest");
    let mut updater = car.updater();
    assert!(matches!(updater.check(now()).unwrap(), Event::UpToDate));
    car.serve_file("director/timestamp.json", vec![b' '; 4 * 1024 * 1024]);
    refused_as(updater.check(now()).unwrap(), Attack::EndlessData);

    assert_eq!(car.manifests().len(), 2);
    let first = director_reads(&car, 0, None).unwrap();
    assert_eq!(
        (
            first.installed.as_str(),
            first.counter,
            first.attacks_detected.as_str()
        ),
        ("dashboard-v1.img", 1, "")
    );
    let second = director_reads(&car, 1, Some(1)).unwrap();
    assert_eq!(second.counter, 2);
    assert!(
        second.attacks_detected.contains("endless data attack"),
        "{}",
        second.attacks_detected
    );
    // The first report sent again is refused as a replay.
    assert!(matches!(
        director_reads(&car, 0, Some(2)),
        Err(ManifestError::Replayed {
            counter: 1,
            last: 2,
            ..
        })
    ));
    assert!(
        updater
            .status()
            .contains("manifest: report 2 sent to the Director"),
        "{}",
        updater.status()
    );
}

#[test]
fn the_report_counter_survives_a_restart_of_the_agent() {
    let car = Car::new("manifest-restart");
    car.updater().check(now()).unwrap();
    car.updater().check(now()).unwrap();
    assert_eq!(director_reads(&car, 1, Some(1)).unwrap().counter, 2);
}

#[test]
fn a_huge_name_from_a_compromised_director_does_not_bloat_the_report() {
    let mut car = Car::new("manifest-huge");
    let name = format!("dashboard-{}.img", "x".repeat(70 * 1024));
    car.assign(&name, V2, 2);
    let mut updater = car.updater();
    refused_as(updater.check(now()).unwrap(), Attack::ArbitrarySoftware);
    let manifest = &car.manifests()[0];
    assert!(manifest.len() < 4096, "{} bytes", manifest.len());
    let report = director_reads(&car, 0, None).unwrap();
    assert!(
        report.attacks_detected.ends_with("..."),
        "{}",
        report.attacks_detected
    );
    assert!(updater.status().len() < 2048, "{}", updater.status().len());
}
