//! The Director and the Image repository must agree on every image
//! (Uptane 5.4.4.2 steps 10 to 12), and the Director must follow its own
//! rules (5.4.4.6). One compromised repository is not enough to install
//! anything.

use serde_json::json;
use uptane_core::{Attack, Client, Error, Outcome};

use crate::kit::{
    client_for, director_target, ecu, hardware, image_target, now, refused, scenario, sign,
    vehicle, Key, Server, BRAKE_ECU, BRAKE_HW, BRAKE_V5, DASH_ECU, DASH_HW, DASH_V2, DASH_V3,
    EXPIRES,
};

fn mismatch_reason(error: &Error) -> &str {
    match error {
        Error::RepositoryMismatch { reason, .. } => reason,
        other => panic!("expected a repository mismatch, got {other}"),
    }
}

#[test]
fn refuses_when_the_director_names_other_bytes() {
    // A compromised Director points the ECU at different bytes under the
    // name of an approved image.
    let (mut server, mut client) = scenario();
    let mut target = director_target(DASH_V3, DASH_ECU, DASH_HW, 2);
    target["length"] = json!(DASH_V2.len());
    server.director.publish(json!({"dashboard-v2.img": target}));
    let error = refused(client.update(&mut server, now()));
    assert_eq!(mismatch_reason(&error), "the hashes differ");
    assert_eq!(error.attack(), Some(Attack::ArbitrarySoftware));
}

#[test]
fn refuses_when_lengths_differ() {
    let (mut server, mut client) = scenario();
    let mut target = director_target(DASH_V2, DASH_ECU, DASH_HW, 2);
    target["length"] = json!(DASH_V2.len() + 1);
    server.director.publish(json!({"dashboard-v2.img": target}));
    let error = refused(client.update(&mut server, now()));
    assert!(mismatch_reason(&error).starts_with("length"));
}

#[test]
fn refuses_when_release_counters_differ() {
    let (mut server, mut client) = scenario();
    server
        .director
        .publish(json!({"dashboard-v2.img": director_target(DASH_V2, DASH_ECU, DASH_HW, 7)}));
    let error = refused(client.update(&mut server, now()));
    assert!(mismatch_reason(&error).starts_with("release counter 7"));
}

#[test]
fn refuses_when_the_image_repository_approves_other_hardware() {
    let (mut server, mut client) = scenario();
    server
        .image
        .publish(json!({"dashboard-v2.img": image_target(DASH_V2, BRAKE_HW, 2)}));
    let error = refused(client.update(&mut server, now()));
    assert_eq!(
        mismatch_reason(&error),
        "the Image repository does not approve it for hardware dash-hw"
    );
}

#[test]
fn refuses_an_image_the_image_repository_never_signed() {
    let (mut server, mut client) = scenario();
    server
        .director
        .publish(json!({"backdoor.img": director_target(DASH_V3, DASH_ECU, DASH_HW, 3)}));
    let error = refused(client.update(&mut server, now()));
    assert_eq!(
        error,
        Error::ImageNotFound {
            filename: "backdoor.img".to_owned()
        }
    );
    assert_eq!(error.attack(), Some(Attack::ArbitrarySoftware));
}

#[test]
fn refuses_an_ecu_that_is_not_in_this_vehicle() {
    let (mut server, mut client) = scenario();
    server.director.publish(
        json!({"dashboard-v2.img": director_target(DASH_V2, "other-car-ecu", DASH_HW, 2)}),
    );
    let error = refused(client.update(&mut server, now()));
    assert_eq!(
        error,
        Error::UnknownEcu {
            ecu: ecu("other-car-ecu")
        }
    );
}

#[test]
fn refuses_an_image_for_the_wrong_hardware() {
    let (mut server, mut client) = scenario();
    server
        .director
        .publish(json!({"dashboard-v2.img": director_target(DASH_V2, DASH_ECU, BRAKE_HW, 2)}));
    let error = refused(client.update(&mut server, now()));
    assert_eq!(
        error,
        Error::HardwareMismatch {
            ecu: ecu(DASH_ECU),
            expected: hardware(DASH_HW),
            received: hardware(BRAKE_HW),
        }
    );
}

#[test]
fn refuses_a_director_that_delegates() {
    let (mut server, mut client) = scenario();
    let other = Key::new(80);
    server.director.publish_with(
        json!({"dashboard-v2.img": director_target(DASH_V2, DASH_ECU, DASH_HW, 2)}),
        |t| {
            t["delegations"] = json!({
                "keys": {other.id.clone(): other.public_json()},
                "roles": [{"name": "helper", "keyids": [other.id.clone()], "threshold": 1,
                           "paths": ["*"], "terminating": false}]
            });
        },
    );
    assert_eq!(
        refused(client.update(&mut server, now())),
        Error::DirectorDelegates
    );
}

#[test]
fn refuses_a_director_target_that_names_no_ecu() {
    let (mut server, mut client) = scenario();
    let mut target = director_target(DASH_V2, DASH_ECU, DASH_HW, 2);
    target["custom"] = json!({"releaseCounter": 2});
    server.director.publish(json!({"dashboard-v2.img": target}));
    let error = refused(client.update(&mut server, now()));
    assert!(matches!(error, Error::Malformed { reason, .. } if reason.contains("names no ECU")));
}

/// Image repository with two supplier delegations covering dashboard
/// images: `first` is listed first, `second` holds dashboard v3.
fn two_suppliers(first_terminating: bool, first_hardware: &str) -> Server {
    let (mut server, _) = scenario();
    let first = Key::new(40);
    let second = Key::new(41);
    server
        .image
        .publish_delegated("first-supplier", 1, json!({}), &[&first]);
    server.image.publish_delegated(
        "second-supplier",
        1,
        json!({"dashboard-v3.img": image_target(DASH_V3, DASH_HW, 3)}),
        &[&second],
    );
    server.image.publish_with(json!({}), |t| {
        t["delegations"] = json!({
            "keys": {first.id.clone(): first.public_json(), second.id.clone(): second.public_json()},
            "roles": [
                {"name": "first-supplier", "keyids": [first.id.clone()], "threshold": 1,
                 "paths": ["dashboard-*"], "hardwareIds": [first_hardware],
                 "terminating": first_terminating},
                {"name": "second-supplier", "keyids": [second.id.clone()], "threshold": 1,
                 "paths": ["dashboard-*"], "terminating": false}
            ]
        });
    });
    server
        .director
        .publish(json!({"dashboard-v3.img": director_target(DASH_V3, DASH_ECU, DASH_HW, 3)}));
    server
}

#[test]
fn a_terminating_delegation_ends_the_search() {
    // 5.4.4.7 step 3: the first supplier is terminating for dashboard
    // images and does not list v3, so the second supplier is never asked.
    let mut server = two_suppliers(true, DASH_HW);
    let mut client = client_for(&server);
    let error = refused(client.update(&mut server, now()));
    assert!(matches!(error, Error::ImageNotFound { .. }));
    assert!(!server
        .requests
        .contains(&"Image second-supplier.json".to_owned()));
}

#[test]
fn a_non_terminating_delegation_lets_the_search_continue() {
    let mut server = two_suppliers(false, DASH_HW);
    let mut client = client_for(&server);
    assert!(client.update(&mut server, now()).is_ok());
}

#[test]
fn a_delegation_for_other_hardware_does_not_apply() {
    // The terminating first supplier only covers brake hardware, so it is
    // skipped for a dashboard image and the second supplier is used.
    let mut server = two_suppliers(true, BRAKE_HW);
    let mut client = client_for(&server);
    assert!(client.update(&mut server, now()).is_ok());
    assert!(!server
        .requests
        .contains(&"Image first-supplier.json".to_owned()));
}

#[test]
fn every_listed_image_is_cross_checked_not_only_new_ones() {
    // Step 10: the installed dashboard image is still listed by the
    // Director, but the Image repository no longer signs it.
    let (mut server, mut client) = scenario();
    let Outcome::Install(images) = client.update(&mut server, now()).unwrap() else {
        panic!("expected dashboard v2 to install");
    };
    client.record_installed(&images[0]).unwrap();
    server
        .image
        .publish(json!({"brake-v5.img": image_target(BRAKE_V5, BRAKE_HW, 5)}));
    server.director.publish(json!({
        "dashboard-v2.img": director_target(DASH_V2, DASH_ECU, DASH_HW, 2),
        "brake-v5.img": director_target(BRAKE_V5, BRAKE_ECU, BRAKE_HW, 5),
    }));
    let error = refused(client.update(&mut server, now()));
    assert_eq!(
        error,
        Error::ImageNotFound {
            filename: "dashboard-v2.img".to_owned()
        }
    );
}

#[test]
fn a_terminating_role_does_not_pass_the_search_to_its_own_delegations() {
    // Uptane 5.4.4.7 checks "reached through a terminating delegation"
    // (step 3) before following that file's delegations (step 4), so an
    // image held only by the terminating role's sub-delegate is not found.
    let (mut server, mut client) = scenario();
    let supplier = Key::new(40);
    let sub = Key::new(42);
    server.image.publish_delegated(
        "sub-supplier",
        1,
        json!({"dashboard-v3.img": image_target(DASH_V3, DASH_HW, 3)}),
        &[&sub],
    );
    let supplier_targets = json!({
        "_type": "targets", "version": 1, "expires": EXPIRES, "targets": {},
        "delegations": {
            "keys": {sub.id.clone(): sub.public_json()},
            "roles": [{"name": "sub-supplier", "keyids": [sub.id.clone()], "threshold": 1,
                       "paths": ["*"], "terminating": false}]
        }
    });
    server
        .image
        .put("supplier.json", sign(&supplier_targets, &[&supplier]));
    server.image.delegated.insert("supplier".to_owned(), 1);
    server.image.publish_with(json!({}), |t| {
        t["delegations"] = json!({
            "keys": {supplier.id.clone(): supplier.public_json()},
            "roles": [{"name": "supplier", "keyids": [supplier.id.clone()], "threshold": 1,
                       "paths": ["*"], "terminating": true}]
        });
    });
    server
        .director
        .publish(json!({"dashboard-v3.img": director_target(DASH_V3, DASH_ECU, DASH_HW, 3)}));
    let error = refused(client.update(&mut server, now()));
    assert!(matches!(error, Error::ImageNotFound { .. }));
    assert!(!server
        .requests
        .contains(&"Image sub-supplier.json".to_owned()));
}

#[test]
fn refuses_an_image_name_the_ecu_does_not_accept() {
    // Both repositories sign a dashboard-hardware image, but this ECU is
    // configured to take only dashboard service images (5.4.3.4 step 4).
    let (mut server, _) = scenario();
    let mut vehicle = vehicle();
    assert!(vehicle.allow_images(&ecu(DASH_ECU), &["dashboard-*.img"]));
    let mut client = Client::new(
        &server.director.initial_root(),
        &server.image.initial_root(),
        vehicle,
    )
    .unwrap();
    assert!(matches!(
        client.update(&mut server, now()),
        Ok(Outcome::Install(_))
    ));
    server
        .image
        .publish(json!({"diagnostics.img": image_target(DASH_V3, DASH_HW, 3)}));
    server
        .director
        .publish(json!({"diagnostics.img": director_target(DASH_V3, DASH_ECU, DASH_HW, 3)}));
    let error = refused(client.update(&mut server, now()));
    assert_eq!(
        error,
        Error::ImageNotAllowed {
            ecu: ecu(DASH_ECU),
            filename: "diagnostics.img".to_owned(),
        }
    );
    assert_eq!(error.attack(), Some(Attack::ArbitrarySoftware));
}

#[test]
fn refuses_a_director_with_even_an_empty_delegations_section() {
    let (mut server, mut client) = scenario();
    server.director.publish_with(
        json!({"dashboard-v2.img": director_target(DASH_V2, DASH_ECU, DASH_HW, 2)}),
        |t| t["delegations"] = json!({"keys": {}, "roles": []}),
    );
    assert_eq!(
        refused(client.update(&mut server, now())),
        Error::DirectorDelegates
    );
}

#[test]
fn refuses_an_image_repository_entry_that_names_no_hardware() {
    let (mut server, mut client) = scenario();
    let mut target = image_target(DASH_V2, DASH_HW, 2);
    target["custom"]
        .as_object_mut()
        .unwrap()
        .remove("hardwareIds");
    server.image.publish(json!({"dashboard-v2.img": target}));
    let error = refused(client.update(&mut server, now()));
    assert_eq!(
        mismatch_reason(&error),
        "the Image repository does not approve it for hardware dash-hw"
    );
}
