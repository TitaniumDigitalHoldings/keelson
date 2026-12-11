//! The rules only the Director's Targets metadata must follow
//! (Uptane 2.1.0 sections 5.2.3.1 and 5.4.4.6, Director part).

use std::collections::BTreeSet;

use crate::delegation::path_matches;
use crate::error::Error;
use crate::ids::{EcuSerial, HardwareId};
use crate::metadata::{Target, Targets};
use crate::vehicle::Vehicle;

/// One image the Director wants installed on one ECU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Assignment {
    pub(crate) ecu: EcuSerial,
    pub(crate) hardware_id: HardwareId,
    pub(crate) filename: String,
    pub(crate) target: Target,
}

/// Checks the Director's Targets metadata against this vehicle and returns
/// what it assigns to each ECU.
pub(crate) fn assignments(
    targets: &Targets,
    vehicle: &Vehicle,
    file: &str,
) -> Result<Vec<Assignment>, Error> {
    // 5.1.2.1 and 5.4.4.6: the Director never delegates.
    if targets
        .delegations
        .as_ref()
        .is_some_and(|delegations| !delegations.roles.is_empty())
    {
        return Err(Error::DirectorDelegates);
    }
    // 5.2.3.1: metadata with no images must name the vehicle, so it cannot be
    // replayed to another vehicle to hide its updates.
    if targets.targets.is_empty() && targets.vehicle_id.as_deref() != Some(vehicle.id()) {
        return Err(Error::VehicleMismatch {
            expected: vehicle.id().to_owned(),
        });
    }
    let mut seen = BTreeSet::new();
    let mut assigned = Vec::new();
    for (filename, target) in &targets.targets {
        // 5.2.3.1.1: every Director target names the ECU that installs it.
        if target.ecus.is_empty() {
            return Err(Error::Malformed {
                file: file.to_owned(),
                reason: format!("names no ECU for {filename}"),
            });
        }
        for (ecu, hardware_id) in &target.ecus {
            // 5.4.4.6: no ECU identifier appears more than once.
            if !seen.insert(ecu.clone()) {
                return Err(Error::DuplicateEcu { ecu: ecu.clone() });
            }
            // 5.4.4.6: every ECU identifier belongs to an ECU in this vehicle.
            let expected = vehicle
                .hardware_id(ecu)
                .ok_or_else(|| Error::UnknownEcu { ecu: ecu.clone() })?;
            // 5.4.3.4 step 3: the hardware identifier matches the ECU's.
            if hardware_id != expected {
                return Err(Error::HardwareMismatch {
                    ecu: ecu.clone(),
                    expected: expected.clone(),
                    received: hardware_id.clone(),
                });
            }
            // 5.4.3.4 step 4: the filename is valid for this ECU.
            let patterns = vehicle.image_patterns(ecu);
            if !patterns.is_empty() && !patterns.iter().any(|p| path_matches(p, filename)) {
                return Err(Error::ImageNotAllowed {
                    ecu: ecu.clone(),
                    filename: filename.clone(),
                });
            }
            assigned.push(Assignment {
                ecu: ecu.clone(),
                hardware_id: hardware_id.clone(),
                filename: filename.clone(),
                target: target.clone(),
            });
        }
    }
    Ok(assigned)
}
