//! Finding an image's metadata in the Image repository, following
//! delegations (Uptane 2.1.0 section 5.4.4.7).

use crate::error::Error;
use crate::ids::HardwareId;
use crate::metadata::{DelegatedRole, Target, Targets};
use crate::repository::{Fetcher, Limits, TrustedRepository};
use crate::time::UtcTime;

enum Search {
    Found(Target),
    NotFound,
    /// A file reached through a terminating delegation did not list the
    /// image, so the search ends without looking anywhere else, not even at
    /// that file's own delegations (5.4.4.7 step 3, DECISIONS D8).
    Stop,
}

/// Searches the Image repository for `filename`, starting at the top-level
/// Targets metadata and following delegations in their listed order.
pub(crate) fn find_image(
    repository: &mut TrustedRepository,
    fetcher: &mut dyn Fetcher,
    now: UtcTime,
    limits: &Limits,
    filename: &str,
    hardware_id: &HardwareId,
) -> Result<Target, Error> {
    let top = repository
        .targets()
        .cloned()
        .ok_or_else(|| Error::ImageNotFound {
            filename: filename.to_owned(),
        })?;
    let mut search = Searcher {
        repository,
        fetcher,
        now,
        limits,
        filename,
        hardware_id,
        visited: 0,
    };
    match search.search(&top, false)? {
        Search::Found(target) => Ok(target),
        Search::NotFound | Search::Stop => Err(Error::ImageNotFound {
            filename: filename.to_owned(),
        }),
    }
}

struct Searcher<'a> {
    repository: &'a mut TrustedRepository,
    fetcher: &'a mut dyn Fetcher,
    now: UtcTime,
    limits: &'a Limits,
    filename: &'a str,
    hardware_id: &'a HardwareId,
    visited: usize,
}

impl Searcher<'_> {
    fn search(&mut self, targets: &Targets, via_terminating: bool) -> Result<Search, Error> {
        // Step 2: this file has the image.
        if let Some(target) = targets.targets.get(self.filename) {
            return Ok(Search::Found(target.clone()));
        }
        // Step 3: reached through a terminating delegation without the image.
        if via_terminating {
            return Ok(Search::Stop);
        }
        let Some(delegations) = &targets.delegations else {
            return Ok(Search::NotFound);
        };
        // Step 4: delegations in listed order.
        for role in &delegations.roles {
            if !applies(role, self.filename, self.hardware_id) {
                continue;
            }
            if self.visited == self.limits.delegations {
                return Err(Error::TooManyDelegations {
                    limit: self.limits.delegations,
                });
            }
            self.visited = self.visited.saturating_add(1);
            // Step 1 for the delegated role: any failure ends the search.
            let child = self.repository.delegated_targets(
                self.fetcher,
                self.now,
                self.limits,
                role,
                &delegations.keys,
            )?;
            match self.search(&child, role.terminating)? {
                Search::Found(target) => return Ok(Search::Found(target)),
                Search::Stop => return Ok(Search::Stop),
                Search::NotFound => {}
            }
        }
        Ok(Search::NotFound)
    }
}

/// Step 4.1: a delegation applies if it covers the image's hardware and one
/// of its path patterns matches the filename.
fn applies(role: &DelegatedRole, filename: &str, hardware_id: &HardwareId) -> bool {
    let hardware_ok = role
        .hardware_ids
        .as_ref()
        .is_none_or(|ids| ids.contains(hardware_id));
    hardware_ok
        && role
            .paths
            .iter()
            .any(|pattern| path_matches(pattern, filename))
}

/// Matches `name` against a delegation path pattern. `*` matches any run of
/// characters except `/`, `?` matches one character except `/`, and every
/// other character matches itself (DECISIONS D8).
pub(crate) fn path_matches(pattern: &str, name: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let name: Vec<char> = name.chars().collect();
    let mut p = 0;
    let mut n = 0;
    // Where the last `*` was, and how much of the name it has absorbed.
    let mut star: Option<(usize, usize)> = None;
    while let Some(&c) = name.get(n) {
        match pattern.get(p) {
            Some('*') => {
                p = p.saturating_add(1);
                star = Some((p, n));
                continue;
            }
            Some('?') if c != '/' => {
                p = p.saturating_add(1);
                n = n.saturating_add(1);
                continue;
            }
            Some(&literal) if literal == c && literal != '?' => {
                p = p.saturating_add(1);
                n = n.saturating_add(1);
                continue;
            }
            _ => {}
        }
        // Mismatch: let the last `*` absorb one more character, unless that
        // character is `/`.
        match star {
            Some((after_star, absorbed)) if name.get(absorbed) != Some(&'/') => {
                let absorbed = absorbed.saturating_add(1);
                star = Some((after_star, absorbed));
                p = after_star;
                n = absorbed;
            }
            _ => return false,
        }
    }
    pattern
        .get(p..)
        .is_some_and(|rest| rest.iter().all(|&c| c == '*'))
}

#[cfg(test)]
mod tests {
    use super::path_matches;

    #[test]
    fn literal_patterns_match_exactly() {
        assert!(path_matches("ecu/app.img", "ecu/app.img"));
        assert!(!path_matches("ecu/app.img", "ecu/app.img2"));
        assert!(!path_matches("ecu/app.img", "ecu/app.im"));
    }

    #[test]
    fn star_stays_within_one_path_segment() {
        assert!(path_matches("ecu/*", "ecu/app.img"));
        assert!(path_matches("ecu/*.img", "ecu/app.img"));
        assert!(path_matches("*", "app.img"));
        assert!(path_matches("a*/*c", "ab/xc"));
        assert!(path_matches("*a*b/", "aab/"));
        assert!(!path_matches("ecu/*", "ecu/sub/app.img"));
        assert!(!path_matches("*", "ecu/app.img"));
        assert!(!path_matches("*.img", "ecu/app.img"));
    }

    #[test]
    fn question_mark_is_one_character_but_not_a_slash() {
        assert!(path_matches("app-v?.img", "app-v2.img"));
        assert!(!path_matches("app-v?.img", "app-v10.img"));
        assert!(!path_matches("ecu?app", "ecu/app"));
    }

    #[test]
    fn trailing_stars_match_the_empty_rest() {
        assert!(path_matches("ecu/**", "ecu/"));
        assert!(path_matches("", ""));
        assert!(!path_matches("", "x"));
    }
}
