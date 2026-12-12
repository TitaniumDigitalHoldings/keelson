//! A vehicle restarts: what the client verified before must still hold
//! (DECISIONS D26). Each test restores a client from `saved_state` and shows
//! a protection that would be lost if the client started again from the
//! factory Root.

use serde_json::{json, Value};
use uptane_core::{Attack, Client, Error, SavedState};

use crate::kit::{
    client_for, director_target, image_target, now, refused, scenario, sign, vehicle, Key, Repo,
    Server, DASH_ECU, DASH_HW, DASH_V2, DASH_V3,
};

/// Restores `saved` against the Root files the vehicle was provisioned with.
fn restore(server: &Server, saved: &SavedState) -> Result<Client, Error> {
    Client::restore(
        &server.director.initial_root(),
        &server.image.initial_root(),
        saved,
        vehicle(),
    )
}

fn restarted(server: &Server, client: &Client) -> Client {
    restore(server, &client.saved_state()).unwrap()
}

#[test]
fn keys_rotated_out_stay_out_after_a_restart() {
    let (mut server, mut client) = scenario();
    client.update(&mut server, now()).unwrap();
    // Root 2 replaces the Director's timestamp key.
    let old_timestamp_key = server.director.timestamp_key.clone();
    let root_key = server.director.root_keys[0].clone();
    server.director.timestamp_key = Key::new(50);
    server.director.publish_root(&[&root_key]);
    server
        .director
        .publish(json!({"dashboard-v2.img": director_target(DASH_V2, DASH_ECU, DASH_HW, 2)}));
    client.update(&mut server, now()).unwrap();
    let mut client = restarted(&server, &client);

    // Whoever kept the old timestamp key signs a Timestamp with it and hides Root 2.
    server.director.files.remove("2.root.json");
    server.director.timestamp_key = old_timestamp_key;
    server
        .director
        .publish(json!({"dashboard-v2.img": director_target(DASH_V2, DASH_ECU, DASH_HW, 2)}));
    // A client that started over from the factory Root would accept it...
    assert!(client_for(&server).update(&mut server, now()).is_ok());
    // ...the restored client still trusts Root 2 and does not.
    let error = refused(client.update(&mut server, now()));
    assert!(matches!(error, Error::Threshold { .. }), "{error}");
}

#[test]
fn older_metadata_is_still_refused_after_a_restart() {
    let (mut server, mut client) = scenario();
    let factory = server.director.clone();
    server
        .director
        .publish(json!({"dashboard-v2.img": director_target(DASH_V2, DASH_ECU, DASH_HW, 2)}));
    client.update(&mut server, now()).unwrap();
    let mut client = restarted(&server, &client);

    server.director = factory;
    let error = refused(client.update(&mut server, now()));
    assert_eq!(error.attack(), Some(Attack::Rollback));
}

#[test]
fn the_release_floor_survives_a_restart() {
    let (mut server, mut client) = scenario();
    server.image.publish(json!({
        "dashboard-v2.img": image_target(DASH_V2, DASH_HW, 2),
        "dashboard-v3.img": image_target(DASH_V3, DASH_HW, 3),
    }));
    server
        .director
        .publish(json!({"dashboard-v3.img": director_target(DASH_V3, DASH_ECU, DASH_HW, 3)}));
    client.update(&mut server, now()).unwrap();
    let mut client = restarted(&server, &client);

    server
        .director
        .publish(json!({"dashboard-v2.img": director_target(DASH_V2, DASH_ECU, DASH_HW, 2)}));
    let error = refused(client.update(&mut server, now()));
    assert!(
        matches!(error, Error::ReleaseCounterRollback { .. }),
        "{error}"
    );
}

#[test]
fn a_saved_file_signed_by_another_key_is_refused() {
    let (mut server, mut client) = scenario();
    client.update(&mut server, now()).unwrap();
    let mut saved = client.saved_state();
    let file: Value = serde_json::from_slice(&saved.director["timestamp.json"]).unwrap();
    let forged = sign(&file["signed"], &[&Key::new(99)]);
    saved.director.insert("timestamp.json".to_owned(), forged);
    let error = restore(&server, &saved).unwrap_err();
    assert!(matches!(error, Error::Threshold { .. }), "{error}");
}

#[test]
fn a_saved_root_that_does_not_chain_to_the_provisioned_one_is_refused() {
    // Whoever can write the saved state, but holds no Root key, plants a Root
    // of their own as version 2.
    let (mut server, mut client) = scenario();
    client.update(&mut server, now()).unwrap();
    let mut saved = client.saved_state();
    let mut planted = Repo::new(90);
    let key = planted.root_keys[0].clone();
    planted.publish_root(&[&key]);
    saved
        .director
        .insert("2.root.json".to_owned(), planted.file("2.root.json"));
    let error = restore(&server, &saved).unwrap_err();
    assert!(matches!(error, Error::Threshold { .. }), "{error}");
}

#[test]
fn nothing_saved_means_the_provisioned_roots() {
    let (mut server, _) = scenario();
    let mut client = restore(&server, &SavedState::default()).unwrap();
    assert!(client.update(&mut server, now()).is_ok());
}
