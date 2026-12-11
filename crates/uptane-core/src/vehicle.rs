//! What the Primary knows about its own vehicle: which ECUs it has, what
//! hardware each one is, and what each one runs.

use std::collections::BTreeMap;

use crate::hash::Hashes;
use crate::ids::{EcuSerial, HardwareId};

/// The image an ECU is running, as reported in its version report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledImage {
    filename: String,
    length: u64,
    hashes: Hashes,
    release_counter: u64,
}

impl InstalledImage {
    /// Describes an installed image.
    pub fn new(filename: &str, length: u64, hashes: Hashes, release_counter: u64) -> Self {
        Self {
            filename: filename.to_owned(),
            length,
            hashes,
            release_counter,
        }
    }

    /// The image's filename in the repositories.
    pub fn filename(&self) -> &str {
        &self.filename
    }

    /// The image's release counter; a new image may never have a lower one.
    pub fn release_counter(&self) -> u64 {
        self.release_counter
    }

    pub(crate) fn is(&self, filename: &str, length: u64, hashes: &Hashes) -> bool {
        self.filename == filename && self.length == length && &self.hashes == hashes
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Ecu {
    hardware_id: HardwareId,
    installed: Option<InstalledImage>,
    image_patterns: Vec<String>,
}

/// A vehicle's identity and its ECUs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vehicle {
    id: String,
    ecus: BTreeMap<EcuSerial, Ecu>,
}

impl Vehicle {
    /// A vehicle with identifier `id` (for example its VIN) and no ECUs yet.
    pub fn new(id: &str) -> Self {
        Self {
            id: id.to_owned(),
            ecus: BTreeMap::new(),
        }
    }

    /// Adds an ECU, or replaces the entry for that serial.
    pub fn add_ecu(
        &mut self,
        serial: EcuSerial,
        hardware_id: HardwareId,
        installed: Option<InstalledImage>,
    ) {
        self.ecus.insert(
            serial,
            Ecu {
                hardware_id,
                installed,
                image_patterns: Vec::new(),
            },
        );
    }

    /// The vehicle identifier.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The hardware of ECU `serial`, if the vehicle has it.
    pub fn hardware_id(&self, serial: &EcuSerial) -> Option<&HardwareId> {
        self.ecus.get(serial).map(|ecu| &ecu.hardware_id)
    }

    /// The image ECU `serial` runs, if known.
    pub fn installed(&self, serial: &EcuSerial) -> Option<&InstalledImage> {
        self.ecus.get(serial).and_then(|ecu| ecu.installed.as_ref())
    }

    /// Limits the image filenames ECU `serial` accepts to those matching one
    /// of `patterns` (`*` and `?` as in delegation paths), for Uptane
    /// 5.4.3.4 step 4. An ECU without patterns accepts any filename.
    /// Returns `false` if the vehicle has no such ECU.
    pub fn allow_images(&mut self, serial: &EcuSerial, patterns: &[&str]) -> bool {
        match self.ecus.get_mut(serial) {
            Some(ecu) => {
                ecu.image_patterns = patterns.iter().map(|p| (*p).to_owned()).collect();
                true
            }
            None => false,
        }
    }

    /// The filename patterns ECU `serial` accepts; empty means any.
    pub(crate) fn image_patterns(&self, serial: &EcuSerial) -> &[String] {
        self.ecus
            .get(serial)
            .map_or(&[], |ecu| ecu.image_patterns.as_slice())
    }

    /// Records that ECU `serial` now runs `image`. Returns `false` if the
    /// vehicle has no such ECU.
    pub fn set_installed(&mut self, serial: &EcuSerial, image: InstalledImage) -> bool {
        match self.ecus.get_mut(serial) {
            Some(ecu) => {
                ecu.installed = Some(image);
                true
            }
            None => false,
        }
    }
}
