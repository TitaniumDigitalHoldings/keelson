//! Arbitrary software attacks (Uptane 4.3.4) through signatures: metadata
//! not signed by enough of the keys the role trusts is refused.

use serde_json::{json, Value};
use uptane_core::{Attack, Client, Error, Outcome};

use crate::kit::{
    director_target, image_target, now, refused, scenario, sign, vehicle, Key, Repo, Server,
    DASH_ECU, DASH_HW, DASH_V2, DASH_V3,
};

fn threshold_counts(error: &Error) -> (usize, u64) {
    match error {
        Error::Threshold {
            valid, threshold, ..
        } => (*valid, *threshold),
        other => panic!("expected a signature threshold refusal, got {other}"),
    }
}

#[test]
fn refuses_director_targets_signed_by_an_attacker() {
    let (mut server, mut client) = scenario();
    let attacker = Key::new(99);
    server.director.resign("targets.json", &attacker, |t| {
        t["targets"] = json!({"evil.img": director_target(DASH_V3, DASH_ECU, DASH_HW, 9)});
    });
    let error = refused(client.update(&mut server, now()));
    assert_eq!(threshold_counts(&error), (0, 1));
    assert_eq!(error.attack(), Some(Attack::ArbitrarySoftware));
    assert_eq!(
        error.to_string(),
        "Director targets.json is signed by 0 trusted key(s) but needs 1 (arbitrary software attack refused)"
    );
}

#[test]
fn refuses_metadata_changed_after_signing() {
    let (mut server, mut client) = scenario();
    let mut file: Value = serde_json::from_slice(&server.director.file("targets.json")).unwrap();
    file["signed"]["targets"]["dashboard-v2.img"]["custom"]["releaseCounter"] = json!(99);
    server
        .director
        .put("targets.json", serde_json::to_vec(&file).unwrap());
    let error = refused(client.update(&mut server, now()));
    assert_eq!(threshold_counts(&error), (0, 1));
}

#[test]
fn refuses_unsigned_image_targets() {
    let (mut server, mut client) = scenario();
    let signed = server.image.signed_part("targets.json");
    server.image.put("targets.json", sign(&signed, &[]));
    let error = refused(client.update(&mut server, now()));
    assert!(matches!(&error, Error::Threshold { file, .. } if file == "Image targets.json"));
}

#[test]
fn refuses_a_root_signed_only_by_an_attacker() {
    // The attacker makes a Root 2 that trusts only their own keys.
    let (mut server, mut client) = scenario();
    let attacker = Key::new(99);
    let mut fake = server.director.clone();
    fake.root_keys = vec![attacker.clone()];
    let signed = fake.root_signed(2);
    server
        .director
        .put("2.root.json", sign(&signed, &[&attacker]));
    let error = refused(client.update(&mut server, now()));
    assert!(matches!(&error, Error::Threshold { file, .. } if file == "Director 2.root.json"));
}

#[test]
fn refuses_a_root_its_own_new_keys_did_not_sign() {
    let (mut server, mut client) = scenario();
    let old = server.director.root_keys[0].clone();
    server.director.root_keys = vec![Key::new(60)];
    server.director.publish_root(&[&old]);
    let error = refused(client.update(&mut server, now()));
    assert_eq!(threshold_counts(&error), (0, 1));
}

/// A repository whose Root needs two of its two root keys.
fn two_key_root() -> (Server, Client, Key, Key) {
    let (server, _) = scenario();
    let mut director = Repo::new(20);
    let first = Key::new(70);
    let second = Key::new(71);
    director.root_keys = vec![first.clone(), second.clone()];
    director.root_threshold = 2;
    director.root_version = 0;
    director.files.clear();
    director.publish_root(&[&first, &second]);
    director.publish(json!({"dashboard-v2.img": director_target(DASH_V2, DASH_ECU, DASH_HW, 2)}));
    let client = Client::new(
        &director.initial_root(),
        &server.image.initial_root(),
        vehicle(),
    )
    .unwrap();
    (Server { director, ..server }, client, first, second)
}

#[test]
fn two_of_two_root_keys_are_needed_to_rotate() {
    let (mut server, mut client, first, second) = two_key_root();
    assert!(matches!(
        client.update(&mut server, now()),
        Ok(Outcome::Install(_))
    ));

    server.director.publish_root(&[&first]);
    let error = refused(client.update(&mut server, now()));
    assert_eq!(threshold_counts(&error), (1, 2));

    server.director.root_version -= 1;
    server.director.publish_root(&[&first, &second]);
    assert!(client.update(&mut server, now()).is_ok());
}

#[test]
fn one_key_signing_twice_is_one_signature() {
    let (mut server, mut client, first, _) = two_key_root();
    let signed = server.director.root_signed(2);
    server
        .director
        .put("2.root.json", sign(&signed, &[&first, &first]));
    let error = refused(client.update(&mut server, now()));
    assert_eq!(threshold_counts(&error), (1, 2));
}

#[test]
fn refuses_delegated_metadata_signed_by_the_wrong_key() {
    let (mut server, mut client) = scenario();
    let supplier = Key::new(40);
    let impostor = Key::new(41);
    server.image.publish_delegated(
        "dash-supplier",
        1,
        json!({"dashboard-v3.img": image_target(DASH_V3, DASH_HW, 3)}),
        &[&impostor],
    );
    server.image.publish_with(json!({}), |t| {
        t["delegations"] = json!({
            "keys": {supplier.id.clone(): supplier.public_json()},
            "roles": [{"name": "dash-supplier", "keyids": [supplier.id.clone()], "threshold": 1,
                       "paths": ["*"], "terminating": false}]
        });
    });
    server
        .director
        .publish(json!({"dashboard-v3.img": director_target(DASH_V3, DASH_ECU, DASH_HW, 3)}));
    let error = refused(client.update(&mut server, now()));
    assert!(matches!(&error, Error::Threshold { file, .. } if file == "Image dash-supplier.json"));
}

#[test]
fn refuses_image_bytes_the_metadata_does_not_describe() {
    let (mut server, mut client) = scenario();
    let Outcome::Install(images) = client.update(&mut server, now()).unwrap() else {
        panic!("expected an image to install");
    };
    let mut check = images[0].verifier();
    check.update(b"dashboard service, version X").unwrap();
    let error = check.finish().unwrap_err();
    assert!(matches!(error, Error::ImageHash { .. }));
    assert_eq!(error.attack(), Some(Attack::ArbitrarySoftware));
}
