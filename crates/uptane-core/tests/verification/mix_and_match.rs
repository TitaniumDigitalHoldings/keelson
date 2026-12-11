//! Mix-and-match attacks (Uptane 4.3.3): files combined in a way no
//! repository published together. Refused because each file must match
//! what the file listing it says.

use serde_json::json;
use uptane_core::{Attack, Error};

use crate::kit::{
    director_target, hashes, now, refused, scenario, sign, Key, DASH_ECU, DASH_HW, DASH_V2, EXPIRES,
};

fn inconsistency(error: &Error) -> (&str, &str) {
    match error {
        Error::Inconsistent { file, reason } => (file, reason),
        other => panic!("expected an inconsistency refusal, got {other}"),
    }
}

#[test]
fn refuses_a_snapshot_the_timestamp_does_not_describe() {
    // A validly signed Snapshot from a different moment, served with the
    // current Timestamp.
    let (mut server, mut client) = scenario();
    let current = server.director.clone();
    server
        .director
        .publish(json!({"dashboard-v2.img": director_target(DASH_V2, DASH_ECU, DASH_HW, 2)}));
    server
        .director
        .put("timestamp.json", current.file("timestamp.json"));
    let error = refused(client.update(&mut server, now()));
    assert_eq!(
        inconsistency(&error),
        (
            "Director snapshot.json",
            "does not match the length or hashes listed in timestamp.json"
        )
    );
    assert_eq!(error.attack(), Some(Attack::MixAndMatch));
}

#[test]
fn refuses_targets_of_a_version_the_snapshot_does_not_list() {
    let (mut server, mut client) = scenario();
    let version = server.director.version;
    server
        .director
        .publish_snapshot_and_timestamp(version + 1, version + 1);
    let error = refused(client.update(&mut server, now()));
    assert_eq!(
        inconsistency(&error),
        (
            "Director targets.json",
            "is version 1, but snapshot.json lists version 2"
        )
    );
}

#[test]
fn refuses_a_file_of_one_role_served_as_another() {
    // The Director's online keys may sign several roles; the `_type` field
    // stops a Snapshot from being accepted as Targets.
    let (mut server, mut client) = scenario();
    let snapshot = server.director.signed_part("snapshot.json");
    let mut confused = snapshot.clone();
    confused["version"] = json!(1);
    let key = server.director.targets_key.clone();
    server
        .director
        .put("targets.json", sign(&confused, &[&key]));
    let error = refused(client.update(&mut server, now()));
    assert!(
        matches!(&error, Error::Malformed { reason, .. } if reason == "is snapshot metadata, expected targets")
    );
}

#[test]
fn refuses_two_images_for_one_ecu() {
    let (mut server, mut client) = scenario();
    server.director.publish(json!({
        "dashboard-v2.img": director_target(DASH_V2, DASH_ECU, DASH_HW, 2),
        "dashboard-alt.img": director_target(b"another build", DASH_ECU, DASH_HW, 2),
    }));
    let error = refused(client.update(&mut server, now()));
    assert!(matches!(error, Error::DuplicateEcu { .. }));
    assert_eq!(error.attack(), Some(Attack::MixAndMatch));
}

#[test]
fn refuses_a_delegated_role_the_snapshot_does_not_list() {
    let (mut server, mut client) = scenario();
    let supplier = Key::new(40);
    server.image.publish_with(json!({}), |t| {
        t["delegations"] = json!({
            "keys": {supplier.id.clone(): supplier.public_json()},
            "roles": [{"name": "unlisted", "keyids": [supplier.id.clone()], "threshold": 1,
                       "paths": ["*"], "terminating": false}]
        });
    });
    let error = refused(client.update(&mut server, now()));
    assert_eq!(
        inconsistency(&error),
        ("Image unlisted.json", "is not listed in snapshot.json")
    );
}

#[test]
fn refuses_targets_the_snapshot_hashes_do_not_describe() {
    // The Snapshot binds Targets by hash as well as version: a different
    // Targets file of the same version, even validly signed, is refused.
    let (mut server, mut client) = scenario();
    let targets = server.director.file("targets.json");
    let snapshot = json!({
        "_type": "snapshot", "version": 2, "expires": EXPIRES,
        "meta": {"targets.json": {"version": 1, "length": targets.len(), "hashes": hashes(&targets)}}
    });
    let snapshot_key = server.director.snapshot_key.clone();
    let snapshot_bytes = sign(&snapshot, &[&snapshot_key]);
    server.director.publish_timestamp(2, &snapshot_bytes, 2);
    server.director.put("snapshot.json", snapshot_bytes);
    let targets_key = server.director.targets_key.clone();
    server.director.resign("targets.json", &targets_key, |t| {
        t["targets"] = json!({});
    });
    let error = refused(client.update(&mut server, now()));
    assert_eq!(
        inconsistency(&error),
        (
            "Director targets.json",
            "does not match the length or hashes listed in snapshot.json"
        )
    );
}
