//! Endless data attacks (Uptane 4.3.3): more data than any valid file can
//! hold. Refused by byte limits on metadata and images, and count limits
//! on loops.
//! The test server ignores the byte limit it is given, as a hostile mirror
//! would, so these tests show the client enforcing it on its own.

use serde_json::json;
use uptane_core::{Attack, Error, Limits, Outcome};

use crate::kit::{now, refused, scenario, sign, Key, DASH_V2, EXPIRES};

#[test]
fn refuses_an_oversized_timestamp() {
    let (mut server, mut client) = scenario();
    let key = server.director.timestamp_key.clone();
    server.director.resign("timestamp.json", &key, |t| {
        t["padding"] = json!("x".repeat(20 * 1024));
    });
    let error = refused(client.update(&mut server, now()));
    assert_eq!(
        error,
        Error::TooLarge {
            file: "Director timestamp.json".to_owned(),
            limit: Limits::default().timestamp_bytes,
        }
    );
    assert_eq!(error.attack(), Some(Attack::EndlessData));
}

#[test]
fn refuses_a_snapshot_longer_than_the_timestamp_says() {
    let (mut server, mut client) = scenario();
    let mut snapshot = server.director.file("snapshot.json");
    let listed_length = snapshot.len();
    snapshot.extend_from_slice(&[b' '; 4096]);
    server.director.put("snapshot.json", snapshot);
    let error = refused(client.update(&mut server, now()));
    assert_eq!(
        error,
        Error::TooLarge {
            file: "Director snapshot.json".to_owned(),
            limit: listed_length,
        }
    );
}

#[test]
fn caps_root_rotations_per_cycle() {
    let (mut server, client) = scenario();
    let mut client = client.with_limits(Limits {
        root_rotations: 2,
        ..Limits::default()
    });
    let root_key = server.director.root_keys[0].clone();
    for _ in 0..3 {
        server.director.publish_root(&[&root_key]);
    }
    let error = refused(client.update(&mut server, now()));
    assert_eq!(error, Error::TooManyRootRotations { limit: 2 });
    assert_eq!(error.attack(), Some(Attack::EndlessData));
    // The two Roots it did verify are kept, so the next cycle finishes the
    // chain instead of starting over and failing forever.
    assert!(client.update(&mut server, now()).is_ok());
}

#[test]
fn stops_a_delegation_loop() {
    // Two supplier roles that delegate to each other forever.
    let (mut server, mut client) = scenario();
    let key = Key::new(40);
    let delegate_to = |name: &str| {
        json!({
            "keys": {key.id.clone(): key.public_json()},
            "roles": [{"name": name, "keyids": [key.id.clone()], "threshold": 1,
                       "paths": ["*"], "terminating": false}]
        })
    };
    for (name, other) in [("ping", "pong"), ("pong", "ping")] {
        let signed = json!({
            "_type": "targets", "version": 1, "expires": EXPIRES,
            "targets": {}, "delegations": delegate_to(other)
        });
        server
            .image
            .put(&format!("{name}.json"), sign(&signed, &[&key]));
        server.image.delegated.insert(name.to_owned(), 1);
    }
    let ping = delegate_to("ping");
    server
        .image
        .publish_with(json!({}), |t| t["delegations"] = ping);
    let error = refused(client.update(&mut server, now()));
    assert_eq!(
        error,
        Error::TooManyDelegations {
            limit: Limits::default().delegations
        }
    );
}

#[test]
fn cuts_off_an_image_longer_than_its_metadata() {
    let (mut server, mut client) = scenario();
    let Outcome::Install(images) = client.update(&mut server, now()).unwrap() else {
        panic!("expected an image to install");
    };
    let mut check = images[0].verifier();
    check.update(DASH_V2).unwrap();
    let error = check.update(b"...and the rest of the disk").unwrap_err();
    assert_eq!(error.attack(), Some(Attack::EndlessData));
}

#[test]
fn refuses_an_oversized_root() {
    let (mut server, mut client) = scenario();
    let root_key = server.director.root_keys[0].clone();
    let mut signed = server.director.root_signed(2);
    signed["padding"] = json!("x".repeat(Limits::default().root_bytes));
    server
        .director
        .put("2.root.json", sign(&signed, &[&root_key]));
    let error = refused(client.update(&mut server, now()));
    assert!(matches!(&error, Error::TooLarge { file, .. } if file == "Director 2.root.json"));
}

#[test]
fn refuses_targets_over_the_limit_when_the_snapshot_lists_no_length() {
    let (mut server, client) = scenario();
    let mut client = client.with_limits(Limits {
        targets_bytes: 256,
        ..Limits::default()
    });
    let error = refused(client.update(&mut server, now()));
    assert_eq!(
        error,
        Error::TooLarge {
            file: "Director targets.json".to_owned(),
            limit: 256,
        }
    );
}
