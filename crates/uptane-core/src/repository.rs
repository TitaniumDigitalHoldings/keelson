//! One repository's trusted metadata, and how it is brought up to date
//! (Uptane 2.1.0 sections 5.4.4.3 to 5.4.4.6).

use std::collections::BTreeMap;
use std::fmt;

use crate::error::Error;
use crate::keys::{check_threshold, KeyMap, RoleKeys};
use crate::metadata::{
    Common, DelegatedRole, Envelope, MetaFile, Root, Snapshot, Targets, Timestamp,
};
use crate::time::UtcTime;

/// One of the two Uptane repositories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RepositoryKind {
    /// The Director: says which image each ECU in this vehicle should run.
    Director,
    /// The Image repository: holds the images and the carmaker's and
    /// suppliers' signatures over them.
    Image,
}

impl fmt::Display for RepositoryKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Director => "Director",
            Self::Image => "Image",
        })
    }
}

/// A metadata file the verifier asks the transport for.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum MetadataFile {
    /// A specific Root version, fetched as `VERSION.root.json` (5.4.4.3).
    Root(u64),
    /// `timestamp.json`.
    Timestamp,
    /// `snapshot.json`.
    Snapshot,
    /// The top-level `targets.json`.
    Targets,
    /// A delegated role's Targets metadata, `NAME.json`.
    Delegated(String),
}

impl MetadataFile {
    /// The file name in the repository.
    pub fn file_name(&self) -> String {
        match self {
            Self::Root(version) => format!("{version}.root.json"),
            Self::Timestamp => "timestamp.json".to_owned(),
            Self::Snapshot => "snapshot.json".to_owned(),
            Self::Targets => "targets.json".to_owned(),
            Self::Delegated(name) => format!("{name}.json"),
        }
    }
}

/// Why the transport could not deliver a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchError {
    /// The repository does not have the file. For the next Root version this
    /// is the normal end of the rotation loop.
    NotFound,
    /// Any other failure, explained.
    Failed(String),
}

/// Delivers metadata files. The caller implements this over HTTP, a USB
/// stick, a dealer tool, or a test fixture; verification does not depend
/// on the transport.
pub trait Fetcher {
    /// Returns the contents of `file` from `repository`.
    ///
    /// Must not return more than `max_bytes` bytes; anything longer is
    /// refused as an endless data attack.
    ///
    /// # Errors
    ///
    /// [`FetchError::NotFound`] if the file does not exist,
    /// [`FetchError::Failed`] for any other transport failure.
    fn fetch(
        &mut self,
        repository: RepositoryKind,
        file: &MetadataFile,
        max_bytes: usize,
    ) -> Result<Vec<u8>, FetchError>;
}

/// Byte and count limits that stop endless data attacks (Uptane 4.3.3,
/// and the X and Y byte limits of 5.4.4.3 and 5.4.4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Largest Root file accepted.
    pub root_bytes: usize,
    /// Largest Timestamp file accepted.
    pub timestamp_bytes: usize,
    /// Largest Snapshot file accepted.
    pub snapshot_bytes: usize,
    /// Largest Targets file accepted, top-level or delegated.
    pub targets_bytes: usize,
    /// Most new Root versions accepted in one update cycle.
    pub root_rotations: u64,
    /// Most delegated roles visited while looking for one image.
    pub delegations: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            root_bytes: 512 * 1024,
            timestamp_bytes: 16 * 1024,
            snapshot_bytes: 2 * 1024 * 1024,
            targets_bytes: 5 * 1024 * 1024,
            root_rotations: 32,
            delegations: 32,
        }
    }
}

/// A verified file: its raw bytes, kept for hash checks and re-verification,
/// and what it says.
#[derive(Debug, Clone)]
struct Verified<T> {
    raw: Vec<u8>,
    value: T,
}

/// Everything trusted from one repository so far.
#[derive(Debug, Clone)]
pub(crate) struct TrustedRepository {
    kind: RepositoryKind,
    root: Verified<Root>,
    timestamp: Option<Verified<Timestamp>>,
    snapshot: Option<Verified<Snapshot>>,
    targets: Option<Verified<Targets>>,
    delegated: BTreeMap<String, Verified<Targets>>,
    /// Every Root accepted after the provisioned one, in order, to save so a
    /// restart can check the chain again (DECISIONS D26).
    rotations: Vec<(u64, Vec<u8>)>,
}

impl TrustedRepository {
    /// Starts from the Root metadata provisioned in the vehicle, which is
    /// trusted because of where it came from. It must still be signed by a
    /// threshold of its own root keys. Its expiry is checked at the next
    /// update (5.4.4.3 step 3), not here, so a vehicle that sat on a shelf
    /// can still rotate to a current Root.
    pub(crate) fn new(kind: RepositoryKind, root: &[u8]) -> Result<Self, Error> {
        let file = format!("{kind} root.json");
        let envelope = Envelope::parse(root, &file)?;
        let parsed = Root::parse(&envelope, &file)?;
        check_threshold(
            &file,
            &envelope.canonical,
            &envelope.signatures,
            &parsed.root,
            &parsed.keys,
        )?;
        Ok(Self {
            kind,
            root: Verified {
                raw: root.to_vec(),
                value: parsed,
            },
            timestamp: None,
            snapshot: None,
            targets: None,
            delegated: BTreeMap::new(),
            rotations: Vec::new(),
        })
    }

    /// Runs the Root, Timestamp, Snapshot and Targets steps of full
    /// verification. Each file becomes trusted as soon as it passes its own
    /// checks, so progress survives a later failure and a verified version
    /// can never be replayed down (DECISIONS D9).
    pub(crate) fn refresh(
        &mut self,
        fetcher: &mut dyn Fetcher,
        now: UtcTime,
        limits: &Limits,
    ) -> Result<(), Error> {
        self.update_root(fetcher, now, limits)?;
        self.update_timestamp(fetcher, now, limits)?;
        self.update_snapshot(fetcher, now, limits)?;
        self.update_targets(fetcher, now, limits)
    }

    /// The verified top-level Targets metadata, once `refresh` has run.
    pub(crate) fn targets(&self) -> Option<&Targets> {
        self.targets.as_ref().map(|targets| &targets.value)
    }

    /// Loads and checks a delegated role's Targets metadata (5.4.4.6 applied
    /// to a delegation, as 5.4.4.7 step 1 requires). `delegator_keys` are the
    /// keys listed by the Targets file that delegates to `role`.
    pub(crate) fn delegated_targets(
        &mut self,
        fetcher: &mut dyn Fetcher,
        now: UtcTime,
        limits: &Limits,
        role: &DelegatedRole,
        delegator_keys: &KeyMap,
    ) -> Result<Targets, Error> {
        let request = MetadataFile::Delegated(role.name.clone());
        let file = self.label(&request);
        let listed = self.listed_in_snapshot(&request.file_name(), &file)?;
        let stored = self.delegated.get(&role.name);
        let bytes = self.stored_or_fetch(
            stored.map(|s| (s.raw.as_slice(), s.value.common.version)),
            &listed,
            fetcher,
            &request,
            limits.targets_bytes,
        )?;
        let verified = verify_targets(
            &file,
            bytes,
            &listed,
            &role.keys,
            delegator_keys,
            stored.map(|s| s.value.common.version),
            now,
        )?;
        let targets = verified.value.clone();
        self.delegated.insert(role.name.clone(), verified);
        Ok(targets)
    }

    /// 5.4.4.3: Root rotation, one version at a time.
    fn update_root(
        &mut self,
        fetcher: &mut dyn Fetcher,
        now: UtcTime,
        limits: &Limits,
    ) -> Result<(), Error> {
        let mut rotations: u64 = 0;
        loop {
            let next_version = self.next_root_version()?;
            let request = MetadataFile::Root(next_version);
            let file = self.label(&request);
            let bytes = match fetch(fetcher, self.kind, &request, &file, limits.root_bytes) {
                Ok(bytes) => bytes,
                Err(FetchError::NotFound) => break,
                Err(FetchError::Failed(reason)) => return Err(Error::Fetch { file, reason }),
            }?;
            if rotations == limits.root_rotations {
                return Err(Error::TooManyRootRotations {
                    limit: limits.root_rotations,
                });
            }
            rotations = rotations.saturating_add(1);
            self.rotate_root(bytes, next_version, &file)?;
        }
        // Step 3: freeze attack check.
        let root = &self.root.value;
        check_expiry(
            &self.label(&MetadataFile::Root(root.common.version)),
            &root.common,
            now,
        )
    }

    /// The version the next Root must have.
    fn next_root_version(&self) -> Result<u64, Error> {
        let version = self.root.value.common.version;
        version.checked_add(1).ok_or_else(|| Error::Malformed {
            file: self.label(&MetadataFile::Root(version)),
            reason: "has the largest possible version".to_owned(),
        })
    }

    /// 5.4.4.3 steps 2.3, 2.4 and 4 for one new Root, `next_version`.
    fn rotate_root(&mut self, bytes: Vec<u8>, next_version: u64, file: &str) -> Result<(), Error> {
        let current = &self.root.value;
        let envelope = Envelope::parse(&bytes, file)?;
        let new_root = Root::parse(&envelope, file)?;
        // Step 2.3: signed by a threshold of the old Root's root keys and of its own.
        check_threshold(
            file,
            &envelope.canonical,
            &envelope.signatures,
            &current.root,
            &current.keys,
        )?;
        check_threshold(
            file,
            &envelope.canonical,
            &envelope.signatures,
            &new_root.root,
            &new_root.keys,
        )?;
        // Step 2.4: exactly the next version.
        if new_root.common.version != next_version {
            return Err(Error::RootVersion {
                file: file.to_owned(),
                expected: next_version,
                received: new_root.common.version,
            });
        }
        // Step 4, applied at each version so it also holds when the rotation
        // limit stops the loop part way: after a Timestamp or Snapshot key
        // rotation, forget the old files so a fast-forward attack can be
        // recovered from.
        let rotated = |old: &RoleKeys, new: &RoleKeys| {
            old.key_set(&current.keys) != new.key_set(&new_root.keys)
                || old.threshold != new.threshold
        };
        if rotated(&current.timestamp, &new_root.timestamp)
            || rotated(&current.snapshot, &new_root.snapshot)
        {
            self.timestamp = None;
            self.snapshot = None;
        }
        self.rotations.push((next_version, bytes.clone()));
        self.root = Verified {
            raw: bytes,
            value: new_root,
        };
        Ok(())
    }

    /// 5.4.4.4: Timestamp.
    fn update_timestamp(
        &mut self,
        fetcher: &mut dyn Fetcher,
        now: UtcTime,
        limits: &Limits,
    ) -> Result<(), Error> {
        let request = MetadataFile::Timestamp;
        let file = self.label(&request);
        let bytes = fetch_required(fetcher, self.kind, &request, &file, limits.timestamp_bytes)?;
        let envelope = Envelope::parse(&bytes, &file)?;
        let timestamp = Timestamp::parse(&envelope, &file)?;
        let root = &self.root.value;
        check_threshold(
            &file,
            &envelope.canonical,
            &envelope.signatures,
            &root.timestamp,
            &root.keys,
        )?;
        if let Some(trusted) = &self.timestamp {
            check_not_older(
                &file,
                trusted.value.common.version,
                timestamp.common.version,
            )?;
            // The Snapshot version a Timestamp points to never goes down either.
            check_not_older(
                &format!("{file} entry for snapshot.json"),
                trusted.value.snapshot.version,
                timestamp.snapshot.version,
            )?;
        }
        check_expiry(&file, &timestamp.common, now)?;
        self.timestamp = Some(Verified {
            raw: bytes,
            value: timestamp,
        });
        Ok(())
    }

    /// 5.4.4.5: Snapshot. A stored Snapshot that the new Timestamp still
    /// lists is re-verified instead of fetched again (DECISIONS D9).
    fn update_snapshot(
        &mut self,
        fetcher: &mut dyn Fetcher,
        now: UtcTime,
        limits: &Limits,
    ) -> Result<(), Error> {
        let request = MetadataFile::Snapshot;
        let file = self.label(&request);
        let listed = self
            .timestamp
            .as_ref()
            .map(|timestamp| timestamp.value.snapshot.clone())
            .ok_or_else(|| Error::Missing {
                file: self.label(&MetadataFile::Timestamp),
            })?;
        let stored = self.snapshot.as_ref();
        let bytes = self.stored_or_fetch(
            stored.map(|s| (s.raw.as_slice(), s.value.common.version)),
            &listed,
            fetcher,
            &request,
            limits.snapshot_bytes,
        )?;
        // Step 1: the hashes and version the Timestamp lists (mix-and-match).
        check_listing(&file, &bytes, &listed, "timestamp.json")?;
        let envelope = Envelope::parse(&bytes, &file)?;
        let snapshot = Snapshot::parse(&envelope, &file)?;
        check_listed_version(&file, snapshot.common.version, &listed, "timestamp.json")?;
        let root = &self.root.value;
        check_threshold(
            &file,
            &envelope.canonical,
            &envelope.signatures,
            &root.snapshot,
            &root.keys,
        )?;
        if let Some(trusted) = stored {
            check_not_older(&file, trusted.value.common.version, snapshot.common.version)?;
            for (name, old) in &trusted.value.meta {
                let Some(new) = snapshot.meta.get(name) else {
                    return Err(Error::TargetsRemoved {
                        file,
                        targets: name.clone(),
                    });
                };
                check_not_older(
                    &format!("{file} entry for {name}"),
                    old.version,
                    new.version,
                )?;
            }
        }
        check_expiry(&file, &snapshot.common, now)?;
        self.snapshot = Some(Verified {
            raw: bytes,
            value: snapshot,
        });
        Ok(())
    }

    /// 5.4.4.6: top-level Targets, signed by the Root's targets keys.
    fn update_targets(
        &mut self,
        fetcher: &mut dyn Fetcher,
        now: UtcTime,
        limits: &Limits,
    ) -> Result<(), Error> {
        let request = MetadataFile::Targets;
        let file = self.label(&request);
        let listed = self.listed_in_snapshot("targets.json", &file)?;
        let stored = self.targets.as_ref();
        let bytes = self.stored_or_fetch(
            stored.map(|s| (s.raw.as_slice(), s.value.common.version)),
            &listed,
            fetcher,
            &request,
            limits.targets_bytes,
        )?;
        let root = &self.root.value;
        let verified = verify_targets(
            &file,
            bytes,
            &listed,
            &root.targets,
            &root.keys,
            stored.map(|s| s.value.common.version),
            now,
        )?;
        self.targets = Some(verified);
        Ok(())
    }

    fn listed_in_snapshot(&self, name: &str, file: &str) -> Result<MetaFile, Error> {
        let snapshot = self.snapshot.as_ref().ok_or_else(|| Error::Missing {
            file: self.label(&MetadataFile::Snapshot),
        })?;
        snapshot
            .value
            .meta
            .get(name)
            .cloned()
            .ok_or_else(|| Error::Inconsistent {
                file: file.to_owned(),
                reason: "is not listed in snapshot.json".to_owned(),
            })
    }

    /// The stored copy if it is the version now listed and still matches the
    /// listing's length and hashes; otherwise a fresh download.
    fn stored_or_fetch(
        &self,
        stored: Option<(&[u8], u64)>,
        listed: &MetaFile,
        fetcher: &mut dyn Fetcher,
        request: &MetadataFile,
        limit: usize,
    ) -> Result<Vec<u8>, Error> {
        if let Some((raw, version)) = stored {
            if version == listed.version && listed.describes(raw) {
                return Ok(raw.to_vec());
            }
        }
        let file = self.label(request);
        let limit = listed
            .length
            .and_then(|length| usize::try_from(length).ok())
            .map_or(limit, |length| length.min(limit));
        fetch_required(fetcher, self.kind, request, &file, limit)
    }

    /// The verified files to keep across restarts (DECISIONS D26): every
    /// Root accepted after the provisioned one, as `N.root.json`, and the
    /// latest Timestamp, Snapshot and top-level Targets. Delegated Targets
    /// are left out: the Snapshot lists their versions, so they cannot be
    /// rolled back, and they are fetched again when needed.
    pub(crate) fn saved_files(&self) -> BTreeMap<String, Vec<u8>> {
        let mut files: BTreeMap<String, Vec<u8>> = self
            .rotations
            .iter()
            .map(|(version, raw)| (MetadataFile::Root(*version).file_name(), raw.clone()))
            .collect();
        let latest = [
            ("timestamp.json", self.timestamp.as_ref().map(|t| &t.raw)),
            ("snapshot.json", self.snapshot.as_ref().map(|s| &s.raw)),
            ("targets.json", self.targets.as_ref().map(|t| &t.raw)),
        ];
        for (name, raw) in latest {
            if let Some(raw) = raw {
                files.insert(name.to_owned(), raw.clone());
            }
        }
        files
    }

    /// Restores a repository from the provisioned Root and
    /// [`TrustedRepository::saved_files`]. The saved Roots are applied in
    /// order with every rotation check of an update, so the chain must lead
    /// back to the provisioned Root: a saved file cannot bring in keys the
    /// Root keys never signed. Each other file must be signed by a threshold
    /// of the keys the resulting Root lists for its role. Expiry is not
    /// checked here: the next refresh checks every file again, and an expired
    /// file still stops versions from going backwards.
    pub(crate) fn restore(
        kind: RepositoryKind,
        provisioned_root: &[u8],
        files: &BTreeMap<String, Vec<u8>>,
    ) -> Result<Self, Error> {
        let mut repository = Self::new(kind, provisioned_root)?;
        loop {
            let version = repository.next_root_version()?;
            let name = MetadataFile::Root(version).file_name();
            let Some(bytes) = files.get(&name) else {
                break;
            };
            repository.rotate_root(bytes.clone(), version, &format!("{kind} saved {name}"))?;
        }
        let trusted = repository.root.value.clone();
        repository.timestamp = restore_file(
            kind,
            files,
            "timestamp.json",
            &trusted.timestamp,
            &trusted.keys,
            Timestamp::parse,
        )?;
        repository.snapshot = restore_file(
            kind,
            files,
            "snapshot.json",
            &trusted.snapshot,
            &trusted.keys,
            Snapshot::parse,
        )?;
        repository.targets = restore_file(
            kind,
            files,
            "targets.json",
            &trusted.targets,
            &trusted.keys,
            Targets::parse,
        )?;
        Ok(repository)
    }

    fn label(&self, file: &MetadataFile) -> String {
        format!("{} {}", self.kind, file.file_name())
    }
}

/// Restores one saved file, if it was saved, after checking its signatures.
fn restore_file<T>(
    kind: RepositoryKind,
    files: &BTreeMap<String, Vec<u8>>,
    name: &str,
    role: &RoleKeys,
    keys: &KeyMap,
    parse: fn(&Envelope, &str) -> Result<T, Error>,
) -> Result<Option<Verified<T>>, Error> {
    let Some(raw) = files.get(name) else {
        return Ok(None);
    };
    let file = format!("{kind} saved {name}");
    let envelope = Envelope::parse(raw, &file)?;
    let value = parse(&envelope, &file)?;
    check_threshold(&file, &envelope.canonical, &envelope.signatures, role, keys)?;
    Ok(Some(Verified {
        raw: raw.clone(),
        value,
    }))
}

/// Checks a top-level or delegated Targets file (5.4.4.6 steps common to both).
fn verify_targets(
    file: &str,
    bytes: Vec<u8>,
    listed: &MetaFile,
    role: &RoleKeys,
    keys: &KeyMap,
    trusted_version: Option<u64>,
    now: UtcTime,
) -> Result<Verified<Targets>, Error> {
    check_listing(file, &bytes, listed, "snapshot.json")?;
    let envelope = Envelope::parse(&bytes, file)?;
    let targets = Targets::parse(&envelope, file)?;
    // Step 1: the version the Snapshot lists (mix-and-match).
    check_listed_version(file, targets.common.version, listed, "snapshot.json")?;
    // Step 2: signed by a threshold of the role's keys.
    check_threshold(file, &envelope.canonical, &envelope.signatures, role, keys)?;
    // Step 3: no rollback.
    if let Some(trusted) = trusted_version {
        check_not_older(file, trusted, targets.common.version)?;
    }
    // Step 4: not expired.
    check_expiry(file, &targets.common, now)?;
    Ok(Verified {
        raw: bytes,
        value: targets,
    })
}

fn fetch(
    fetcher: &mut dyn Fetcher,
    kind: RepositoryKind,
    request: &MetadataFile,
    file: &str,
    limit: usize,
) -> Result<Result<Vec<u8>, Error>, FetchError> {
    let bytes = fetcher.fetch(kind, request, limit)?;
    if bytes.len() > limit {
        return Ok(Err(Error::TooLarge {
            file: file.to_owned(),
            limit,
        }));
    }
    Ok(Ok(bytes))
}

fn fetch_required(
    fetcher: &mut dyn Fetcher,
    kind: RepositoryKind,
    request: &MetadataFile,
    file: &str,
    limit: usize,
) -> Result<Vec<u8>, Error> {
    match fetch(fetcher, kind, request, file, limit) {
        Ok(result) => result,
        Err(FetchError::NotFound) => Err(Error::Missing {
            file: file.to_owned(),
        }),
        Err(FetchError::Failed(reason)) => Err(Error::Fetch {
            file: file.to_owned(),
            reason,
        }),
    }
}

fn check_listing(
    file: &str,
    bytes: &[u8],
    listed: &MetaFile,
    listed_in: &str,
) -> Result<(), Error> {
    if listed.describes(bytes) {
        Ok(())
    } else {
        Err(Error::Inconsistent {
            file: file.to_owned(),
            reason: format!("does not match the length or hashes listed in {listed_in}"),
        })
    }
}

fn check_listed_version(
    file: &str,
    version: u64,
    listed: &MetaFile,
    listed_in: &str,
) -> Result<(), Error> {
    if version == listed.version {
        Ok(())
    } else {
        Err(Error::Inconsistent {
            file: file.to_owned(),
            reason: format!(
                "is version {version}, but {listed_in} lists version {}",
                listed.version
            ),
        })
    }
}

fn check_not_older(file: &str, trusted: u64, received: u64) -> Result<(), Error> {
    if received < trusted {
        Err(Error::VersionRollback {
            file: file.to_owned(),
            trusted,
            received,
        })
    } else {
        Ok(())
    }
}

fn check_expiry(file: &str, common: &Common, now: UtcTime) -> Result<(), Error> {
    if now < common.expires {
        Ok(())
    } else {
        Err(Error::Expired {
            file: file.to_owned(),
            expires: common.expires,
        })
    }
}
