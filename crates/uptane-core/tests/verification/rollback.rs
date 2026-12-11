//! Rollback attacks (Uptane 4.3.3): older metadata or an older image
//! presented as current. Refused by version checks against trusted
//! metadata and by release counters that never go down.

use serde_json::json;
use uptane_core::{Attack, Client, Error, InstalledImage, Outcome};

use crate::kit::{
    director_target, ecu, hashes_of, image_target, now, refused, scenario, sign, Key, Repo, Server,
    DASH_ECU, DASH_HW, DASH_V2, DASH_V3, VIN,
};

/// The scenario with Director and Image metadata at version 2 trusted.
fn trusted_at_version_two() -> (Server, Client, Repo) {
    let (mut server, mut client) = scenario();
    let version_one = server.director.clone();
    server.director.publish(json!({
        "dashboard-v2.img": director_target(DASH_V2, DASH_ECU, DASH_HW, 2)
    }));
    client.update(&mut server, now()).unwrap();
    (server, client, version_one)
}

#[test]
fn refuses_a_replayed_older_timestamp() {
    let (mut server, mut client, version_one) = trusted_at_version_two();
    server.director = version_one;
    let error = refused(client.update(&mut server, now()));
    assert_eq!(
        error,
        Error::VersionRollback {
            file: "Director timestamp.json".to_owned(),
            trusted: 2,
            received: 1,
        }
    );
    assert_eq!(error.attack(), Some(Attack::Rollback));
}

#[test]
fn refuses_a_new_timestamp_that_points_to_an_older_snapshot() {
    let (mut server, mut client, version_one) = trusted_at_version_two();
    let old_snapshot = version_one.file("snapshot.json");
    server.director.publish_timestamp(3, &old_snapshot, 1);
    server.director.put("snapshot.json", old_snapshot);
    let error = refused(client.update(&mut server, now()));
    assert_eq!(
        error,
        Error::VersionRollback {
            file: "Director timestamp.json entry for snapshot.json".to_owned(),
            trusted: 2,
            received: 1,
        }
    );
}

#[test]
fn refuses_a_new_snapshot_that_points_to_older_targets() {
    let (mut server, mut client, version_one) = trusted_at_version_two();
    server
        .director
        .put("targets.json", version_one.file("targets.json"));
    server.director.publish_snapshot_and_timestamp(3, 1);
    let error = refused(client.update(&mut server, now()));
    assert_eq!(
        error,
        Error::VersionRollback {
            file: "Director snapshot.json entry for targets.json".to_owned(),
            trusted: 2,
            received: 1,
        }
    );
}

#[test]
fn refuses_a_snapshot_that_drops_a_delegated_role() {
    let (mut server, mut client) = scenario();
    let supplier = Key::new(40);
    server
        .image
        .publish_delegated("dash-supplier", 1, json!({}), &[&supplier]);
    server
        .image
        .publish(json!({"dashboard-v2.img": image_target(DASH_V2, DASH_HW, 2)}));
    client.update(&mut server, now()).unwrap();

    server.image.delegated.clear();
    server
        .image
        .publish(json!({"dashboard-v2.img": image_target(DASH_V2, DASH_HW, 2)}));
    let error = refused(client.update(&mut server, now()));
    assert_eq!(
        error,
        Error::TargetsRemoved {
            file: "Image snapshot.json".to_owned(),
            targets: "dash-supplier.json".to_owned(),
        }
    );
    assert_eq!(error.attack(), Some(Attack::Rollback));
}

#[test]
fn refuses_a_root_that_skips_a_version() {
    let (mut server, mut client) = scenario();
    let root_key = server.director.root_keys[0].clone();
    let signed = server.director.root_signed(3);
    server
        .director
        .put("2.root.json", sign(&signed, &[&root_key]));
    let error = refused(client.update(&mut server, now()));
    assert_eq!(
        error,
        Error::RootVersion {
            file: "Director 2.root.json".to_owned(),
            expected: 2,
            received: 3,
        }
    );
}

fn install_dashboard_v3(server: &mut Server, client: &mut Client) {
    server.image.publish(json!({
        "dashboard-v2.img": image_target(DASH_V2, DASH_HW, 2),
        "dashboard-v3.img": image_target(DASH_V3, DASH_HW, 3),
    }));
    server
        .director
        .publish(json!({"dashboard-v3.img": director_target(DASH_V3, DASH_ECU, DASH_HW, 3)}));
    match client.update(server, now()).unwrap() {
        Outcome::Install(images) => client.record_installed(&images[0]).unwrap(),
        Outcome::UpToDate => panic!("expected dashboard v3 to install"),
    }
}

#[test]
fn refuses_an_image_older_than_the_installed_one() {
    // A compromised Director tries to send the ECU back to a vulnerable
    // release that both repositories once signed.
    let (mut server, mut client) = scenario();
    install_dashboard_v3(&mut server, &mut client);
    server
        .director
        .publish(json!({"dashboard-v2.img": director_target(DASH_V2, DASH_ECU, DASH_HW, 2)}));
    let error = refused(client.update(&mut server, now()));
    assert_eq!(
        error,
        Error::ReleaseCounterRollback {
            ecu: ecu(DASH_ECU),
            installed: 3,
            received: 2,
        }
    );
    assert_eq!(error.attack(), Some(Attack::Rollback));
}

#[test]
fn refuses_an_image_older_than_the_last_assignment() {
    // Even before v3 is installed, the Director may not walk back to v2.
    let (mut server, mut client) = scenario();
    server.image.publish(json!({
        "dashboard-v2.img": image_target(DASH_V2, DASH_HW, 2),
        "dashboard-v3.img": image_target(DASH_V3, DASH_HW, 3),
    }));
    server
        .director
        .publish(json!({"dashboard-v3.img": director_target(DASH_V3, DASH_ECU, DASH_HW, 3)}));
    client.update(&mut server, now()).unwrap();
    server
        .director
        .publish(json!({"dashboard-v2.img": director_target(DASH_V2, DASH_ECU, DASH_HW, 2)}));
    let error = refused(client.update(&mut server, now()));
    assert!(matches!(
        error,
        Error::ReleaseCounterRollback {
            installed: 3,
            received: 2,
            ..
        }
    ));
}

#[test]
fn director_metadata_verified_in_a_refused_cycle_stays_trusted() {
    // Director version 2 passes every signature and version check but names
    // an ECU this car does not have. Version 2 is still the trusted
    // version afterwards, so version 1 cannot be replayed.
    let (mut server, mut client) = scenario();
    client.update(&mut server, now()).unwrap();
    let version_one = server.director.clone();
    server
        .director
        .publish(json!({"dashboard-v2.img": director_target(DASH_V2, "unknown-ecu", DASH_HW, 2)}));
    assert!(matches!(
        client.update(&mut server, now()),
        Err(Error::UnknownEcu { .. })
    ));
    server.director = version_one;
    let error = refused(client.update(&mut server, now()));
    assert!(matches!(
        error,
        Error::VersionRollback {
            trusted: 2,
            received: 1,
            ..
        }
    ));
}

#[test]
fn the_release_floor_survives_an_empty_director_cycle() {
    // A compromised Director approves v3, then publishes nothing, then tries
    // v2. The floor came from a fully verified approval, so it holds.
    let (mut server, mut client) = scenario();
    server.image.publish(json!({
        "dashboard-v2.img": image_target(DASH_V2, DASH_HW, 2),
        "dashboard-v3.img": image_target(DASH_V3, DASH_HW, 3),
    }));
    server
        .director
        .publish(json!({"dashboard-v3.img": director_target(DASH_V3, DASH_ECU, DASH_HW, 3)}));
    client.update(&mut server, now()).unwrap();
    server.director.publish_with(json!({}), |t| {
        t["custom"] = json!({"vehicleIdentifier": VIN});
    });
    assert_eq!(client.update(&mut server, now()), Ok(Outcome::UpToDate));
    server
        .director
        .publish(json!({"dashboard-v2.img": director_target(DASH_V2, DASH_ECU, DASH_HW, 2)}));
    let error = refused(client.update(&mut server, now()));
    assert!(matches!(
        error,
        Error::ReleaseCounterRollback {
            installed: 3,
            received: 2,
            ..
        }
    ));
}

#[test]
fn the_director_alone_cannot_raise_the_release_floor() {
    // A compromised Director re-lists the installed image with release
    // counter 999, hoping to block every real update after it.
    let (mut server, mut client) = scenario();
    let Outcome::Install(images) = client.update(&mut server, now()).unwrap() else {
        panic!("expected dashboard v2 to install");
    };
    client.record_installed(&images[0]).unwrap();
    server
        .director
        .publish(json!({"dashboard-v2.img": director_target(DASH_V2, DASH_ECU, DASH_HW, 999)}));
    assert_eq!(client.update(&mut server, now()), Ok(Outcome::UpToDate));

    server.image.publish(json!({
        "dashboard-v2.img": image_target(DASH_V2, DASH_HW, 2),
        "dashboard-v3.img": image_target(DASH_V3, DASH_HW, 3),
    }));
    server
        .director
        .publish(json!({"dashboard-v3.img": director_target(DASH_V3, DASH_ECU, DASH_HW, 3)}));
    assert!(matches!(
        client.update(&mut server, now()),
        Ok(Outcome::Install(_))
    ));
}

#[test]
fn refuses_to_record_an_older_install() {
    let (mut server, mut client) = scenario();
    let Outcome::Install(old) = client.update(&mut server, now()).unwrap() else {
        panic!("expected dashboard v2 to install");
    };
    install_dashboard_v3(&mut server, &mut client);
    let error = client.record_installed(&old[0]).unwrap_err();
    assert!(matches!(
        error,
        Error::ReleaseCounterRollback {
            installed: 3,
            received: 2,
            ..
        }
    ));
}

#[test]
fn a_missing_release_counter_cannot_undercut_an_installed_one() {
    // Missing means 0, so it can never slip under an installed counter.
    let (mut server, mut client) = scenario();
    install_dashboard_v3(&mut server, &mut client);
    let mut image = image_target(DASH_V2, DASH_HW, 0);
    image["custom"]
        .as_object_mut()
        .unwrap()
        .remove("releaseCounter");
    server.image.publish(json!({"dashboard-v2.img": image}));
    let mut target = director_target(DASH_V2, DASH_ECU, DASH_HW, 0);
    target["custom"]
        .as_object_mut()
        .unwrap()
        .remove("releaseCounter");
    server.director.publish(json!({"dashboard-v2.img": target}));
    let error = refused(client.update(&mut server, now()));
    assert!(matches!(
        error,
        Error::ReleaseCounterRollback {
            installed: 3,
            received: 0,
            ..
        }
    ));
}

#[test]
fn an_install_recorded_after_a_restart_still_cannot_go_down() {
    let (mut server, mut client) = scenario();
    install_dashboard_v3(&mut server, &mut client);
    let v2 = InstalledImage::new("dashboard-v2.img", 28, hashes_of(DASH_V2), 2);
    let error = client
        .record_installed_image(&ecu(DASH_ECU), v2)
        .unwrap_err();
    assert!(matches!(
        error,
        Error::ReleaseCounterRollback {
            installed: 3,
            received: 2,
            ..
        }
    ));
}

#[test]
fn an_install_recorded_after_a_restart_raises_the_floor() {
    // The platform confirms dashboard v3 from its own record; a Director
    // that then assigns v2 again is refused as a rollback.
    let (mut server, mut client) = scenario();
    let v3 = InstalledImage::new("dashboard-v3.img", 28, hashes_of(DASH_V3), 3);
    client.record_installed_image(&ecu(DASH_ECU), v3).unwrap();
    let error = refused(client.update(&mut server, now()));
    assert_eq!(error.attack(), Some(Attack::Rollback));
}
