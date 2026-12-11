//! Updates that full verification must accept.

use serde_json::json;
use uptane_core::{Client, Error, Outcome};

use crate::kit::{
    director_target, ecu, image_target, now, scenario, sign, vehicle, Key, Repo, BRAKE_ECU,
    BRAKE_HW, BRAKE_V5, DASH_ECU, DASH_HW, DASH_V2, DASH_V3, VIN,
};

fn approved(outcome: Outcome) -> Vec<uptane_core::ApprovedImage> {
    match outcome {
        Outcome::Install(images) => images,
        Outcome::UpToDate => panic!("expected images to install"),
    }
}

#[test]
fn approves_an_image_both_repositories_signed() {
    let (mut server, mut client) = scenario();
    let images = approved(client.update(&mut server, now()).unwrap());
    assert_eq!(images.len(), 1);
    let image = &images[0];
    assert_eq!(image.ecu(), &ecu(DASH_ECU));
    assert_eq!(image.filename(), "dashboard-v2.img");
    assert_eq!(image.length(), u64::try_from(DASH_V2.len()).unwrap());
    assert_eq!(image.release_counter(), 2);

    let mut check = image.verifier();
    check.update(DASH_V2).unwrap();
    assert_eq!(check.finish(), Ok(()));
}

#[test]
fn fetches_files_in_the_order_the_standard_gives() {
    let (mut server, mut client) = scenario();
    client.update(&mut server, now()).unwrap();
    assert_eq!(
        server.requests,
        [
            "Director 2.root.json",
            "Director timestamp.json",
            "Director snapshot.json",
            "Director targets.json",
            "Image 2.root.json",
            "Image timestamp.json",
            "Image snapshot.json",
            "Image targets.json",
        ]
    );
}

#[test]
fn reports_up_to_date_once_installed() {
    let (mut server, mut client) = scenario();
    let images = approved(client.update(&mut server, now()).unwrap());
    client.record_installed(&images[0]).unwrap();
    server.requests.clear();

    assert_eq!(client.update(&mut server, now()), Ok(Outcome::UpToDate));
    // Step 6: nothing new, so the Image repository is not consulted.
    assert!(server.requests.iter().all(|r| r.starts_with("Director")));
}

#[test]
fn offers_an_approved_image_again_until_it_is_installed() {
    let (mut server, mut client) = scenario();
    approved(client.update(&mut server, now()).unwrap());
    // Same metadata, image never installed: still offered (DECISIONS D9).
    let again = approved(client.update(&mut server, now()).unwrap());
    assert_eq!(again[0].filename(), "dashboard-v2.img");
}

#[test]
fn approves_one_image_per_ecu() {
    let (mut server, mut client) = scenario();
    server.image.publish(json!({
        "dashboard-v2.img": image_target(DASH_V2, DASH_HW, 2),
        "brake-v5.img": image_target(BRAKE_V5, BRAKE_HW, 5),
    }));
    server.director.publish(json!({
        "dashboard-v2.img": director_target(DASH_V2, DASH_ECU, DASH_HW, 2),
        "brake-v5.img": director_target(BRAKE_V5, BRAKE_ECU, BRAKE_HW, 5),
    }));
    let images = approved(client.update(&mut server, now()).unwrap());
    let ecus: Vec<_> = images.iter().map(|i| i.ecu().as_str().to_owned()).collect();
    assert_eq!(ecus, [BRAKE_ECU, DASH_ECU]);
}

#[test]
fn moves_to_a_newer_release() {
    let (mut server, mut client) = scenario();
    let first = approved(client.update(&mut server, now()).unwrap());
    client.record_installed(&first[0]).unwrap();

    server.image.publish(json!({
        "dashboard-v2.img": image_target(DASH_V2, DASH_HW, 2),
        "dashboard-v3.img": image_target(DASH_V3, DASH_HW, 3),
    }));
    server
        .director
        .publish(json!({"dashboard-v3.img": director_target(DASH_V3, DASH_ECU, DASH_HW, 3)}));
    let next = approved(client.update(&mut server, now()).unwrap());
    assert_eq!(next[0].filename(), "dashboard-v3.img");
    assert_eq!(next[0].release_counter(), 3);
}

#[test]
fn follows_a_delegation_to_a_supplier() {
    let (mut server, mut client) = scenario();
    let supplier = Key::new(40);
    server.image.publish_delegated(
        "dash-supplier",
        1,
        json!({"dashboard-v3.img": image_target(DASH_V3, DASH_HW, 3)}),
        &[&supplier],
    );
    server.image.publish_with(json!({}), |signed| {
        signed["delegations"] = json!({
            "keys": {supplier.id.clone(): supplier.public_json()},
            "roles": [{"name": "dash-supplier", "keyids": [supplier.id.clone()], "threshold": 1,
                       "paths": ["dashboard-*.img"], "hardwareIds": [DASH_HW], "terminating": false}]
        });
    });
    server
        .director
        .publish(json!({"dashboard-v3.img": director_target(DASH_V3, DASH_ECU, DASH_HW, 3)}));
    let images = approved(client.update(&mut server, now()).unwrap());
    assert_eq!(images[0].filename(), "dashboard-v3.img");
    assert!(server
        .requests
        .contains(&"Image dash-supplier.json".to_owned()));
}

#[test]
fn rotates_root_keys_one_version_at_a_time() {
    let (mut server, mut client) = scenario();
    client.update(&mut server, now()).unwrap();

    // Root 2 replaces the Director's timestamp key; signed by old and new root keys.
    let old_root = server.director.root_keys[0].clone();
    server.director.timestamp_key = Key::new(50);
    server.director.publish_root(&[&old_root]);
    server
        .director
        .publish(json!({"dashboard-v3.img": director_target(DASH_V3, DASH_ECU, DASH_HW, 3)}));
    server
        .image
        .publish(json!({"dashboard-v3.img": image_target(DASH_V3, DASH_HW, 3)}));

    let images = approved(client.update(&mut server, now()).unwrap());
    assert_eq!(images[0].filename(), "dashboard-v3.img");
}

#[test]
fn forgets_old_timestamp_after_its_key_rotates() {
    // 5.4.4.3 step 4: recovery from a fast-forward attack. An attacker who
    // held the old timestamp key pushed the trusted version to 1000. After
    // the carmaker rotates that key, a normal version is accepted again.
    let (mut server, mut client) = scenario();
    let snapshot = server.director.file("snapshot.json");
    server.director.publish_timestamp(1000, &snapshot, 1);
    client.update(&mut server, now()).unwrap();

    let old_root = server.director.root_keys[0].clone();
    server.director.timestamp_key = Key::new(51);
    server.director.publish_root(&[&old_root]);
    server.director.publish_timestamp(2, &snapshot, 1);
    assert!(client.update(&mut server, now()).is_ok());
}

#[test]
fn accepts_aktualizr_style_metadata() {
    // aktualizr writes "Targets" and "ED25519" and base64 signatures (DECISIONS D8).
    let (mut server, mut client) = scenario();
    let key = server.director.targets_key.clone();
    let mut signed = server.director.signed_part("targets.json");
    signed["_type"] = json!("Targets");
    let canonical = uptane_core::canonical_json(&signed).unwrap();
    let sig = base64(&key.sign_raw(&canonical));
    let file = json!({"signatures": [{"keyid": key.id, "method": "ed25519", "sig": sig}], "signed": signed});
    server
        .director
        .put("targets.json", serde_json::to_vec(&file).unwrap());
    let version = server.director.version;
    server
        .director
        .publish_snapshot_and_timestamp(version, version);
    approved(client.update(&mut server, now()).unwrap());
}

#[test]
fn director_with_no_images_must_name_this_vehicle() {
    let (mut server, mut client) = scenario();
    server.director.publish_with(json!({}), |signed| {
        signed["custom"] = json!({"vehicleIdentifier": VIN});
    });
    assert_eq!(client.update(&mut server, now()), Ok(Outcome::UpToDate));
}

#[test]
fn provisioned_root_must_sign_itself() {
    let image = Repo::new(10);
    let director = Repo::new(20);
    let mut signed = director.root_signed(1);
    signed["expires"] = json!("2030-01-01T00:00:00Z");
    let unsigned = sign(&signed, &[]);
    let result = Client::new(&unsigned, &image.initial_root(), vehicle());
    assert!(matches!(result, Err(Error::Threshold { .. })));
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let word = chunk
            .iter()
            .chain(std::iter::repeat(&0))
            .take(3)
            .fold(0u32, |acc, &b| (acc << 8) | u32::from(b));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((word >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[test]
fn forgets_old_snapshot_after_its_key_rotates() {
    // As for the timestamp key: an attacker holding the old Snapshot and
    // Timestamp keys pushed both to version 1000; after rotation the
    // repository's normal versions are accepted again.
    let (mut server, mut client) = scenario();
    server.director.publish_snapshot_and_timestamp(1000, 1);
    client.update(&mut server, now()).unwrap();

    let old_root = server.director.root_keys[0].clone();
    server.director.snapshot_key = Key::new(52);
    server.director.publish_root(&[&old_root]);
    server.director.publish_snapshot_and_timestamp(2, 1);
    assert!(client.update(&mut server, now()).is_ok());
}

#[test]
fn follows_an_image_repository_root_rotation() {
    let (mut server, mut client) = scenario();
    let old_root = server.image.root_keys[0].clone();
    let new_root = Key::new(53);
    server.image.root_keys = vec![new_root.clone()];
    server.image.timestamp_key = Key::new(54);
    server.image.publish_root(&[&old_root, &new_root]);
    server
        .image
        .publish(json!({"dashboard-v2.img": image_target(DASH_V2, DASH_HW, 2)}));
    approved(client.update(&mut server, now()).unwrap());
    assert!(server.requests.contains(&"Image 3.root.json".to_owned()));
}

#[test]
fn a_missing_release_counter_counts_as_zero() {
    // aktualizr writes no release counter (DECISIONS D8).
    let (mut server, mut client) = scenario();
    let mut image = image_target(DASH_V2, DASH_HW, 0);
    image["custom"]
        .as_object_mut()
        .unwrap()
        .remove("releaseCounter");
    let mut director = director_target(DASH_V2, DASH_ECU, DASH_HW, 0);
    director["custom"]
        .as_object_mut()
        .unwrap()
        .remove("releaseCounter");
    server.image.publish(json!({"dashboard-v2.img": image}));
    server
        .director
        .publish(json!({"dashboard-v2.img": director}));
    let images = approved(client.update(&mut server, now()).unwrap());
    assert_eq!(images[0].release_counter(), 0);
}
