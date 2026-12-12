//! Full verification with one metadata file replaced by arbitrary bytes. The
//! other files form a valid Director and Image repository pair, so whichever
//! file the input replaces, every parser and check that runs before its
//! signature check sees hostile input (RULEBOOK S1, S2). The first byte picks
//! the repository and the file; the rest is the file.

#![no_main]

use std::sync::OnceLock;

use keelson_repo::{director_target, image_target, Key, Repository, RoleKeys};
use libfuzzer_sys::fuzz_target;
use serde_json::json;
use uptane_core::{
    Client, EcuSerial, FetchError, Fetcher, HardwareId, MetadataFile, RepositoryKind, UtcTime,
    Vehicle,
};

const IMAGE: &[u8] = b"dashboard v2";
const FILES: [&str; 5] = [
    "provisioned root",
    "2.root.json",
    "timestamp.json",
    "snapshot.json",
    "targets.json",
];

struct Repositories {
    director: Repository,
    image: Repository,
}

fn keys(first: u8) -> RoleKeys {
    RoleKeys {
        root: Key::from_seed([first; 32]),
        timestamp: Key::from_seed([first.wrapping_add(1); 32]),
        snapshot: Key::from_seed([first.wrapping_add(2); 32]),
        targets: Key::from_seed([first.wrapping_add(3); 32]),
    }
}

fn repositories() -> &'static Repositories {
    static REPOSITORIES: OnceLock<Repositories> = OnceLock::new();
    REPOSITORIES.get_or_init(|| {
        let expires = "2027-06-01T00:00:00Z";
        let mut image = Repository::new(keys(10), expires).unwrap();
        image
            .publish(json!({"dashboard-v2.img": image_target(IMAGE, "hw", 2)}))
            .unwrap();
        let mut director = Repository::new(keys(20), expires).unwrap();
        director
            .publish(json!({"dashboard-v2.img": director_target(IMAGE, "ecu", "hw", 2)}))
            .unwrap();
        Repositories { director, image }
    })
}

struct Hostile<'a> {
    repositories: &'a Repositories,
    kind: RepositoryKind,
    name: &'a str,
    bytes: &'a [u8],
}

impl Fetcher for Hostile<'_> {
    fn fetch(
        &mut self,
        repository: RepositoryKind,
        file: &MetadataFile,
        _max_bytes: usize,
    ) -> Result<Vec<u8>, FetchError> {
        let name = file.file_name();
        if repository == self.kind && name == self.name {
            return Ok(self.bytes.to_vec());
        }
        let source = match repository {
            RepositoryKind::Director => &self.repositories.director,
            RepositoryKind::Image => &self.repositories.image,
        };
        source
            .files()
            .get(&name)
            .cloned()
            .ok_or(FetchError::NotFound)
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&choice, bytes)) = data.split_first() else {
        return;
    };
    let kind = if choice & 1 == 0 {
        RepositoryKind::Director
    } else {
        RepositoryKind::Image
    };
    let name = FILES[usize::from(choice >> 1) % FILES.len()];
    let repositories = repositories();
    let mut vehicle = Vehicle::new("VIN");
    vehicle.add_ecu(
        EcuSerial::new("ecu").unwrap(),
        HardwareId::new("hw").unwrap(),
        None,
    );
    let (director_root, image_root) = match (name, kind) {
        ("provisioned root", RepositoryKind::Director) => (bytes, repositories.image.root()),
        ("provisioned root", RepositoryKind::Image) => (repositories.director.root(), bytes),
        _ => (repositories.director.root(), repositories.image.root()),
    };
    let Ok(mut client) = Client::new(director_root, image_root, vehicle) else {
        return;
    };
    let mut fetcher = Hostile {
        repositories,
        kind,
        name,
        bytes,
    };
    let now = UtcTime::parse("2026-12-14T00:00:00Z").unwrap();
    let _ = client.update(&mut fetcher, now);
});
