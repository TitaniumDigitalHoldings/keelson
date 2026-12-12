//! Interoperability with aktualizr, the Uptane project's own client:
//! repositories written by its `uptane-generator` tool and verified here
//! unchanged (DECISIONS D29). Every file under `aktualizr/` is the tool's
//! output byte for byte; `scripts/interop-generate.sh` writes them and says
//! what each step is. The files are compiled in, so these tests run on QNX as
//! they are.

use std::collections::BTreeMap;

use uptane_core::{
    ApprovedImage, Attack, Client, Error, FetchError, Fetcher, MetadataFile, Outcome,
    RepositoryKind, UtcTime, Vehicle,
};

use crate::kit::{ecu, hardware, now, refused, VIN};

const ECU: &str = "dash-01";
const HARDWARE: &str = "qnx-x86_64-dashboard";

type Files = BTreeMap<&'static str, &'static [u8]>;

/// The files one repository serves at one step of the generated history.
macro_rules! files {
    ($step:literal, $repository:literal, [$($name:literal),+ $(,)?]) => {
        Files::from([$((
            $name,
            include_bytes!(concat!("aktualizr/", $step, "/", $repository, "/", $name)).as_slice(),
        )),+])
    };
}

/// Serves one step of the generated Director and Image repositories.
struct Server {
    director: Files,
    image: Files,
}

impl Fetcher for Server {
    fn fetch(
        &mut self,
        repository: RepositoryKind,
        file: &MetadataFile,
        _max_bytes: usize,
    ) -> Result<Vec<u8>, FetchError> {
        let files = match repository {
            RepositoryKind::Director => &self.director,
            RepositoryKind::Image => &self.image,
        };
        files
            .get(file.file_name().as_str())
            .map(|bytes| bytes.to_vec())
            .ok_or(FetchError::NotFound)
    }
}

/// Step 01: dashboard v2, assigned to the dashboard ECU.
fn install() -> Server {
    Server {
        director: files!(
            "01-install",
            "director",
            ["timestamp.json", "snapshot.json", "targets.json"]
        ),
        image: files!(
            "01-install",
            "image",
            ["timestamp.json", "snapshot.json", "targets.json"]
        ),
    }
}

/// Step 02: both Root keys rotated, then dashboard v3 assigned.
fn rotated() -> Server {
    Server {
        director: files!(
            "02-rotated",
            "director",
            [
                "2.root.json",
                "timestamp.json",
                "snapshot.json",
                "targets.json"
            ]
        ),
        image: files!(
            "02-rotated",
            "image",
            [
                "2.root.json",
                "timestamp.json",
                "snapshot.json",
                "targets.json"
            ]
        ),
    }
}

/// Step 03: the delegated role "dashboards" signs dashboard v4.
fn delegated() -> Server {
    Server {
        director: files!(
            "03-delegated",
            "director",
            [
                "2.root.json",
                "timestamp.json",
                "snapshot.json",
                "targets.json"
            ]
        ),
        image: files!(
            "03-delegated",
            "image",
            [
                "2.root.json",
                "timestamp.json",
                "snapshot.json",
                "targets.json",
                "dashboards.json"
            ]
        ),
    }
}

/// Step 04: the Director's keys assign dashboard v5, which the Image
/// repository never got.
fn compromised_director() -> Server {
    Server {
        director: files!(
            "04-compromised-director",
            "director",
            [
                "2.root.json",
                "timestamp.json",
                "snapshot.json",
                "targets.json"
            ]
        ),
        image: files!(
            "04-compromised-director",
            "image",
            [
                "2.root.json",
                "timestamp.json",
                "snapshot.json",
                "targets.json",
                "dashboards.json"
            ]
        ),
    }
}

/// Step 05: the Director names the wrong hardware for the dashboard ECU.
fn wrong_hardware() -> Server {
    Server {
        director: files!(
            "05-wrong-hardware",
            "director",
            [
                "2.root.json",
                "timestamp.json",
                "snapshot.json",
                "targets.json"
            ]
        ),
        image: files!(
            "05-wrong-hardware",
            "image",
            [
                "2.root.json",
                "timestamp.json",
                "snapshot.json",
                "targets.json",
                "dashboards.json"
            ]
        ),
    }
}

/// Step 06: dashboard v2 assigned again without clearing v4, so the
/// dashboard ECU appears twice in the Director's Targets. Uptane 5.4.4.6.7
/// forbids that, and aktualizr's own client refuses it too.
fn two_images() -> Server {
    Server {
        director: files!(
            "06-two-images",
            "director",
            [
                "2.root.json",
                "timestamp.json",
                "snapshot.json",
                "targets.json"
            ]
        ),
        image: files!(
            "06-two-images",
            "image",
            [
                "2.root.json",
                "timestamp.json",
                "snapshot.json",
                "targets.json",
                "dashboards.json"
            ]
        ),
    }
}

/// A vehicle provisioned with the generator's first Root files.
fn provisioned() -> Client {
    let mut vehicle = Vehicle::new(VIN);
    vehicle.add_ecu(ecu(ECU), hardware(HARDWARE), None);
    Client::new(
        include_bytes!("aktualizr/01-install/director/1.root.json"),
        include_bytes!("aktualizr/01-install/image/1.root.json"),
        vehicle,
    )
    .unwrap()
}

fn the_one_image(outcome: Outcome) -> ApprovedImage {
    match outcome {
        Outcome::Install(mut images) if images.len() == 1 => images.remove(0),
        other => panic!("expected one image to install, got {other:?}"),
    }
}

/// The image verifies against its approved length and hashes.
fn check(image: &ApprovedImage, content: &[u8]) {
    let mut verifier = image.verifier();
    verifier.update(content).unwrap();
    assert_eq!(verifier.finish(), Ok(()));
}

#[test]
fn accepts_the_generators_repositories() {
    let image = the_one_image(provisioned().update(&mut install(), now()).unwrap());
    assert_eq!(image.ecu(), &ecu(ECU));
    assert_eq!(image.filename(), "dashboard-v2.img");
    assert_eq!(image.release_counter(), 0);
    check(&image, include_bytes!("aktualizr/images/dashboard-v2.img"));
}

#[test]
fn follows_the_generators_root_rotation_in_both_repositories() {
    let image = the_one_image(provisioned().update(&mut rotated(), now()).unwrap());
    assert_eq!(image.filename(), "dashboard-v3.img");
    check(&image, include_bytes!("aktualizr/images/dashboard-v3.img"));
}

#[test]
fn finds_an_image_through_the_generators_delegation() {
    let image = the_one_image(provisioned().update(&mut delegated(), now()).unwrap());
    assert_eq!(image.filename(), "dashboard-v4.img");
    check(&image, include_bytes!("aktualizr/images/dashboard-v4.img"));
}

#[test]
fn refuses_an_image_the_generators_image_repository_never_signed() {
    let error = refused(provisioned().update(&mut compromised_director(), now()));
    assert!(
        matches!(&error, Error::ImageNotFound { filename } if filename == "dashboard-v5.img"),
        "{error}"
    );
    assert_eq!(error.attack(), Some(Attack::ArbitrarySoftware));
}

#[test]
fn refuses_an_assignment_for_other_hardware() {
    let error = refused(provisioned().update(&mut wrong_hardware(), now()));
    assert_eq!(
        error,
        Error::HardwareMismatch {
            ecu: ecu(ECU),
            expected: hardware(HARDWARE),
            received: hardware("other-hardware"),
        }
    );
    assert_eq!(error.attack(), Some(Attack::ArbitrarySoftware));
}

#[test]
fn refuses_two_generated_assignments_for_one_ecu() {
    let error = refused(provisioned().update(&mut two_images(), now()));
    assert_eq!(error, Error::DuplicateEcu { ecu: ecu(ECU) });
}

#[test]
fn refuses_the_generators_metadata_once_it_has_expired() {
    let after_expiry = UtcTime::parse("2030-01-02T00:00:00Z").unwrap();
    let error = refused(provisioned().update(&mut install(), after_expiry));
    assert!(
        matches!(&error, Error::Expired { file, .. } if file == "Director 1.root.json"),
        "{error}"
    );
    assert_eq!(error.attack(), Some(Attack::Freeze));
}

#[test]
fn refuses_older_generated_metadata_after_newer() {
    let mut client = provisioned();
    client.update(&mut delegated(), now()).unwrap();
    let error = refused(client.update(&mut install(), now()));
    assert!(
        matches!(&error, Error::VersionRollback { file, .. } if file == "Director timestamp.json"),
        "{error}"
    );
    assert_eq!(error.attack(), Some(Attack::Rollback));
}

#[test]
fn refuses_generated_files_from_different_moments() {
    let mut server = delegated();
    server
        .director
        .insert("targets.json", install().director["targets.json"]);
    let error = refused(provisioned().update(&mut server, now()));
    assert!(
        matches!(&error, Error::Inconsistent { file, .. } if file == "Director targets.json"),
        "{error}"
    );
    assert_eq!(error.attack(), Some(Attack::MixAndMatch));
}
