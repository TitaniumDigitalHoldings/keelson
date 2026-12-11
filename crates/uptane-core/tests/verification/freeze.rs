//! Freeze attacks (Uptane 4.3.2): stale metadata replayed so the vehicle
//! never learns of new updates. Refused by expiry checks against the
//! caller's trusted time, and by the vehicle identifier on empty metadata.

use serde_json::json;
use uptane_core::{Attack, Error, UtcTime};

use crate::kit::{after_expiry, now, refused, scenario, sign, VIN};

const PAST: &str = "2026-12-01T00:00:00Z";

fn expired_file(error: &Error) -> &str {
    match error {
        Error::Expired { file, .. } => file,
        other => panic!("expected an expiry refusal, got {other}"),
    }
}

#[test]
fn refuses_an_expired_director_timestamp() {
    let (mut server, mut client) = scenario();
    let key = server.director.timestamp_key.clone();
    server
        .director
        .resign("timestamp.json", &key, |t| t["expires"] = json!(PAST));
    let error = refused(client.update(&mut server, now()));
    assert_eq!(expired_file(&error), "Director timestamp.json");
    assert_eq!(error.attack(), Some(Attack::Freeze));
    assert_eq!(
        error.to_string(),
        "Director timestamp.json expired at 2026-12-01T00:00:00Z (freeze attack refused)"
    );
}

#[test]
fn refuses_an_expired_image_snapshot() {
    let (mut server, mut client) = scenario();
    let key = server.image.snapshot_key.clone();
    server
        .image
        .resign("snapshot.json", &key, |s| s["expires"] = json!(PAST));
    let snapshot = server.image.file("snapshot.json");
    server.image.publish_timestamp(1, &snapshot, 1);
    let error = refused(client.update(&mut server, now()));
    assert_eq!(expired_file(&error), "Image snapshot.json");
}

#[test]
fn refuses_expired_director_targets() {
    let (mut server, mut client) = scenario();
    let key = server.director.targets_key.clone();
    server
        .director
        .resign("targets.json", &key, |t| t["expires"] = json!(PAST));
    let error = refused(client.update(&mut server, now()));
    assert_eq!(expired_file(&error), "Director targets.json");
}

#[test]
fn refuses_an_expired_root_with_no_successor() {
    let (mut server, mut client) = scenario();
    let error = refused(client.update(&mut server, after_expiry()));
    assert_eq!(expired_file(&error), "Director 1.root.json");
}

#[test]
fn stored_metadata_expires_too() {
    // Targets trusted on one day are re-checked on the next, not trusted
    // forever just because the repository keeps listing the same version.
    let (mut server, mut client) = scenario();
    let key = server.director.targets_key.clone();
    server.director.resign("targets.json", &key, |t| {
        t["expires"] = json!("2026-12-20T00:00:00Z")
    });
    client.update(&mut server, now()).unwrap();
    let later = UtcTime::parse("2026-12-21T00:00:00Z").unwrap();
    let error = refused(client.update(&mut server, later));
    assert_eq!(expired_file(&error), "Director targets.json");
    assert_eq!(error.attack(), Some(Attack::Freeze));
}

#[test]
fn refuses_empty_director_metadata_for_another_vehicle() {
    let (mut server, mut client) = scenario();
    server.director.publish_with(json!({}), |t| {
        t["custom"] = json!({"vehicleIdentifier": "OTHERVIN000000000"});
    });
    let error = refused(client.update(&mut server, now()));
    assert_eq!(
        error,
        Error::VehicleMismatch {
            expected: VIN.to_owned()
        }
    );
    assert_eq!(error.attack(), Some(Attack::Freeze));
}

#[test]
fn refuses_empty_director_metadata_that_names_no_vehicle() {
    let (mut server, mut client) = scenario();
    server.director.publish(json!({}));
    let error = refused(client.update(&mut server, now()));
    assert!(matches!(error, Error::VehicleMismatch { .. }));
}

#[test]
fn refuses_an_expired_image_root() {
    let (mut server, mut client) = scenario();
    let root_key = server.image.root_keys[0].clone();
    let mut signed = server.image.root_signed(2);
    signed["expires"] = json!(PAST);
    server.image.put("2.root.json", sign(&signed, &[&root_key]));
    let error = refused(client.update(&mut server, now()));
    assert_eq!(expired_file(&error), "Image 2.root.json");
}
