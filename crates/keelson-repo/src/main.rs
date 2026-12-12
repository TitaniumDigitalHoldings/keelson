//! Generates Keelson's demo: the vehicle's factory provisioning, and one
//! directory per step of the demo, each holding the Director and Image
//! repositories exactly as a server would publish them at that step. A
//! static web server serves the step chosen by the `live` link, so switching
//! steps is switching a link (see `demo/run-step.sh`).
//!
//! It also plays the Director receiving the vehicle's signed version
//! manifest (DECISIONS D30): `check-manifest` checks one manifest against the
//! ECU keys the factory registered and prints what each ECU reports.
//!
//! Usage:
//!   keelson-repo demo --out DIR --images DIR --server URL
//!   keelson-repo check-manifest --keys FILE --vin VIN --manifest FILE [--after N]
//!
//! The steps must be played in order: the vehicle remembers the newest
//! metadata it has trusted, and later steps are signed with that in mind.

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use keelson_repo::manifest::check_vehicle_manifest;
use keelson_repo::{
    director_target, image_target, load_or_generate_key, Key, Repository, RoleKeys,
};
use serde_json::{json, Value};
use uptane_core::UtcTime;

const VEHICLE: &str = "KEELSON-DEMO-0001";
const ECU: &str = "dash-01";
const HARDWARE: &str = "qnx-x86_64-dashboard";
const DAY: i64 = 24 * 60 * 60;
const USAGE: &str = "usage:
  keelson-repo demo --out DIR --images DIR --server URL
  keelson-repo check-manifest --keys FILE --vin VIN --manifest FILE [--after N]";

/// The demo's update payloads, read from `--images`.
struct Images {
    v1: Vec<u8>,
    v2: Vec<u8>,
    v3: Vec<u8>,
    v4: Vec<u8>,
    evil: Vec<u8>,
}

/// Runs the command and prints any failure as a sentence, not as debug output.
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("keelson-repo: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let given = |name: &str| -> Option<String> {
        args.iter()
            .position(|arg| arg == name)
            .and_then(|i| args.get(i.checked_add(1)?))
            .cloned()
    };
    let option = |name: &str| -> Result<String, Box<dyn Error>> {
        given(name).ok_or_else(|| format!("missing {name}\n{USAGE}").into())
    };
    match args.first().map(String::as_str) {
        Some("demo") => {}
        Some("check-manifest") => {
            let after = given("--after").map(|n| n.parse()).transpose()?;
            return check_manifest(
                Path::new(&option("--keys")?),
                &option("--vin")?,
                Path::new(&option("--manifest")?),
                after,
            );
        }
        _ => return Err(USAGE.into()),
    }
    let out = PathBuf::from(option("--out")?);
    let images = PathBuf::from(option("--images")?);
    let server = option("--server")?;
    let read = |name: &str| fs::read(images.join(name));
    let images = Images {
        v1: read("dashboard-v1.sh")?,
        v2: read("dashboard-v2.sh")?,
        v3: read("dashboard-v3.sh")?,
        v4: read("dashboard-v4.sh")?,
        evil: read("dashboard-evil.sh")?,
    };
    let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;
    generate(&out, &images, &server, now)
}

/// Checks one vehicle version manifest as the Director would, against the
/// ECU keys in `keys` (a JSON object from ECU serial to public key in hex),
/// and prints what each ECU reports. `after` is the last report counter the
/// Director accepted from each ECU, if any.
fn check_manifest(
    keys: &Path,
    vin: &str,
    manifest: &Path,
    after: Option<u64>,
) -> Result<(), Box<dyn Error>> {
    let keys: BTreeMap<String, String> = serde_json::from_slice(&fs::read(keys)?)?;
    let last: BTreeMap<String, u64> = keys
        .keys()
        .filter_map(|ecu| Some((ecu.clone(), after?)))
        .collect();
    let reports = check_vehicle_manifest(&fs::read(manifest)?, vin, &keys, &last)?;
    for report in reports {
        let attacks = if report.attacks_detected.is_empty() {
            "none"
        } else {
            &report.attacks_detected
        };
        println!(
            "signature verified: ECU {} report {} runs {}; attacks detected: {attacks}",
            report.ecu, report.counter, report.installed
        );
    }
    Ok(())
}

fn generate(out: &Path, images: &Images, server: &str, now: i64) -> Result<(), Box<dyn Error>> {
    let expires = UtcTime::from_unix_seconds(now.saturating_add(60 * DAY)).to_string();
    let expired = UtcTime::from_unix_seconds(now.saturating_sub(DAY)).to_string();
    let mut director = Repository::new(
        RoleKeys::load_or_generate(&out.join("keys/director"))?,
        &expires,
    )?;
    let mut image = Repository::new(
        RoleKeys::load_or_generate(&out.join("keys/image"))?,
        &expires,
    )?;
    // The dashboard ECU's own key, which signs its version manifests. The
    // Director registers the public half at provisioning (DECISIONS D30).
    let ecu_key = load_or_generate_key(&out.join("keys/ecu.seed"))?;
    fs::write(
        out.join("director-ecu-keys.json"),
        pretty(&json!({ECU: ecu_key.id()}))?,
    )?;
    let assign = |content: &[u8], counter| director_target(content, ECU, HARDWARE, counter);
    let catalogue = |with_v4: bool| {
        let mut targets = serde_json::Map::new();
        let releases = [
            (1, &images.v1),
            (2, &images.v2),
            (3, &images.v3),
            (4, &images.v4),
        ];
        for (counter, content) in releases {
            if counter < 4 || with_v4 {
                let name = format!("dashboard-v{counter}.img");
                targets.insert(name, image_target(content, HARDWARE, counter));
            }
        }
        Value::Object(targets)
    };
    let www = out.join("www");
    if www.exists() {
        fs::remove_dir_all(&www)?;
    }

    image.publish(catalogue(false))?;
    for (name, content) in [
        ("dashboard-v1.img", &images.v1),
        ("dashboard-v2.img", &images.v2),
        ("dashboard-v3.img", &images.v3),
    ] {
        image.put(&format!("targets/{name}"), content.clone());
    }
    director.publish(json!({"dashboard-v1.img": assign(&images.v1, 1)}))?;
    let factory = director.clone();
    step(
        &www,
        "00-factory",
        "The car runs dashboard v1, as the Director assigns. Nothing to do.",
        &director,
        &image,
    )?;
    provision(
        &out.join("vehicle"),
        &director,
        &image,
        &ecu_key,
        &images.v1,
        server,
        now,
    )?;

    director.publish(json!({"dashboard-v2.img": assign(&images.v2, 2)}))?;
    step(
        &www,
        "01-update-v2",
        "A genuine update: dashboard v2, signed by both repositories.",
        &director,
        &image,
    )?;

    step(
        &www,
        "02-attack-rollback",
        "ROLLBACK: the server replays the factory metadata to push the car back to v1.",
        &factory,
        &image,
    )?;

    let mut frozen = director.clone();
    frozen.publish_expiring(json!({"dashboard-v2.img": assign(&images.v2, 2)}), &expired)?;
    step(
        &www,
        "03-attack-freeze",
        "FREEZE: the server serves metadata whose expiry date has passed.",
        &frozen,
        &image,
    )?;

    let old_targets = file(&director, "targets.json")?;
    director.publish(json!({"dashboard-v2.img": assign(&images.v2, 2)}))?;
    let mut mixed = director.clone();
    mixed.put("targets.json", old_targets);
    step(
        &www,
        "04-attack-mix-and-match",
        "MIX-AND-MATCH: today's Snapshot served with an older Targets file.",
        &mixed,
        &image,
    )?;

    let mut endless = director.clone();
    let mut huge = b"{\"signed\": ".to_vec();
    huge.resize(4 * 1024 * 1024, b' ');
    endless.put("timestamp.json", huge);
    step(
        &www,
        "05-attack-endless-data",
        "ENDLESS DATA: a 4 MiB timestamp.json to exhaust the car's memory.",
        &endless,
        &image,
    )?;

    director.publish(json!({"dashboard-evil.img": assign(&images.evil, 9)}))?;
    step(&www, "06-attack-compromised-director", "COMPROMISED DIRECTOR: stolen Director keys assign software the Image repository never signed.", &director, &image)?;

    director.publish(json!({"dashboard-v3.img": assign(&images.v3, 3)}))?;
    // Same length as v3, so the car can only tell the files apart by hash.
    if images.evil.len() > images.v3.len() {
        return Err("dashboard-evil.sh must not be longer than dashboard-v3.sh".into());
    }
    let mut swapped = images.evil.clone();
    swapped.resize(images.v3.len(), b'\n');
    let mut tampered = image.clone();
    tampered.put("targets/dashboard-v3.img", swapped);
    step(
        &www,
        "07-attack-tampered-image",
        "ARBITRARY SOFTWARE: v3 is approved, but the mirror swaps the file for malware.",
        &director,
        &tampered,
    )?;

    step(&www, "08-broken-update", "A genuine but broken update: v3 exits with an error on start, never reports healthy, and the car rolls back on its own.", &director, &image)?;

    image.publish(catalogue(true))?;
    image.put("targets/dashboard-v4.img", images.v4.clone());
    director.publish(json!({"dashboard-v4.img": assign(&images.v4, 4)}))?;
    step(
        &www,
        "09-fixed-update",
        "The fix: dashboard v4 installs and reports healthy.",
        &director,
        &image,
    )?;
    Ok(())
}

/// Writes one step: `<www>/<name>/director`, `<www>/<name>/image`, and a
/// one-line description in `<www>/<name>/ABOUT`.
fn step(
    www: &Path,
    name: &str,
    about: &str,
    director: &Repository,
    image: &Repository,
) -> std::io::Result<()> {
    let dir = www.join(name);
    director.write_to(&dir.join("director"))?;
    image.write_to(&dir.join("image"))?;
    fs::write(dir.join("ABOUT"), format!("{about}\n"))
}

/// Writes what the factory puts in the car: the configuration, both Root
/// files and the ECU's key (read-only, in /system/etc/keelson), and the state
/// and dashboard v1 in slot A (in the agent's state directory).
fn provision(
    dir: &Path,
    director: &Repository,
    image: &Repository,
    ecu_key: &Key,
    v1: &[u8],
    server: &str,
    now: i64,
) -> Result<(), Box<dyn Error>> {
    fs::create_dir_all(dir)?;
    let state_dir = "/data/keelson";
    let anchors = "/system/etc/keelson";
    let config = json!({
        "vehicle": VEHICLE,
        "ecu": ECU,
        "hardware_id": HARDWARE,
        "image_patterns": ["dashboard-*.img"],
        "director_url": format!("{server}/director"),
        "image_url": format!("{server}/image"),
        "director_root": format!("{anchors}/director-root.json"),
        "image_root": format!("{anchors}/image-root.json"),
        "state_dir": state_dir,
        "timeout_seconds": 10,
        "trial_seconds": 20,
        "launcher_pid_file": "/data/dashboard/launcher.pid",
        "ecu_key": format!("{anchors}/ecu-key"),
    });
    let installed = json!({
        "filename": "dashboard-v1.img",
        "length": v1.len(),
        "hashes": keelson_repo::hashes(v1),
        "release_counter": 1,
    });
    let state = json!({
        "active": "a",
        "installed": installed,
        "trial": null,
        "trial_windows": 0,
        "failed": [],
        "trusted_time": now,
        "report_counter": 0,
        "last_event": "factory install: dashboard-v1.img",
    });
    fs::write(dir.join("config.json"), pretty(&config)?)?;
    // A private key: only its owner may read it, here and in the image.
    let key_file = dir.join("ecu-key");
    fs::write(&key_file, keelson_repo::hex(&ecu_key.seed()))?;
    fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600))?;
    fs::write(dir.join("state.json"), pretty(&state)?)?;
    fs::write(dir.join("director-root.json"), director.root())?;
    fs::write(dir.join("image-root.json"), image.root())?;
    fs::write(dir.join("slot-a"), v1)?;
    Ok(())
}

fn file(repository: &Repository, name: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    repository
        .files()
        .get(name)
        .cloned()
        .ok_or_else(|| format!("{name} not published").into())
}

fn pretty(value: &Value) -> serde_json::Result<String> {
    serde_json::to_string_pretty(value)
}
