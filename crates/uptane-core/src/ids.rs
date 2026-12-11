//! Identifiers that must never be mixed up with each other (RULEBOOK R3).

use std::fmt;

/// The unique serial of one ECU in a vehicle (Uptane "ECU identifier").
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EcuSerial(String);

/// The kind of hardware an ECU is, which decides which images fit it
/// (Uptane "hardware identifier").
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HardwareId(String);

macro_rules! identifier {
    ($name:ident) => {
        impl $name {
            /// Wraps `value`, or returns `None` if it is empty.
            pub fn new(value: &str) -> Option<Self> {
                (!value.is_empty()).then(|| Self(value.to_owned()))
            }

            /// The identifier as text.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

identifier!(EcuSerial);
identifier!(HardwareId);

#[cfg(test)]
mod tests {
    use super::{EcuSerial, HardwareId};

    #[test]
    fn rejects_empty_identifiers() {
        assert_eq!(EcuSerial::new(""), None);
        assert_eq!(HardwareId::new(""), None);
    }

    #[test]
    fn keeps_text_unchanged() {
        let serial = EcuSerial::new("primary-01").unwrap();
        assert_eq!(serial.as_str(), "primary-01");
        assert_eq!(serial.to_string(), "primary-01");
    }
}
