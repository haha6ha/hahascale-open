//! A saved selection identifies the requested exit. Only the authenticated
//! directory of the current tunnel can authorize forwarding through it.
use hahascale_runtime::{
    grants::{Directory, Identity},
    hex,
};

const MAX_AGE: u64 = 90000;
// The stored record spells an unlimited grant as Java's Long.MAX_VALUE.
const FOREVER: u64 = i64::MAX as u64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Own(String),
    Shared(Identity),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Choice {
    pub slot: u16,
    /// 0 is automatic. 4 or 6 restricts the public exit only.
    pub family: u8,
    pub target: Target,
    pub verified: Option<u64>,
}

/// `id,version,until` where a dash means that the grant has no deadline.
pub fn identity(text: &str) -> Option<Identity> {
    let mut parts = text.split(',');
    let (id, version, until) = (parts.next()?, parts.next()?, parts.next()?);
    let grant = Identity {
        id: id.to_owned(),
        version: number(version)?,
        until: if until == "-" {
            None
        } else {
            Some(number(until)?)
        },
    };
    (parts.next().is_none() && hex(id, 24)).then_some(grant)
}
// One canonical spelling, positive and within a signed 64-bit integer.
fn number(text: &str) -> Option<u64> {
    let n = text.parse::<i64>().ok().filter(|n| *n > 0)? as u64;
    (n.to_string() == text).then_some(n)
}

impl Choice {
    pub fn authorized(&self, auth: &Directory, at: u64, wall: u64) -> bool {
        match &self.target {
            Target::Own(_) => self.verified.is_some_and(|v| at >= v && at - v < MAX_AGE),
            Target::Shared(grant) => auth.host(self.slot, at, wall) == Some(grant),
        }
    }
    /// A complete directory must still hold the same device at this address.
    /// An offline device may return, a replacement may not.
    pub fn verify_own(&mut self, found: Option<(&str, bool)>, at: u64) -> bool {
        let Target::Own(id) = &self.target else {
            return true;
        };
        let same = found.filter(|(other, _)| other == id);
        self.verified = same.and_then(|(_, online)| online.then_some(at));
        same.is_some()
    }
    /// The shared directory lists online peers only. An absent entry suspends
    /// forwarding. An edited or expired grant ends consent.
    pub fn ended(&self, auth: &Directory, wall: u64) -> bool {
        let Target::Shared(grant) = &self.target else {
            return false;
        };
        grant.until.is_some_and(|end| wall >= end)
            || auth.listed(self.slot).is_some_and(|next| next != grant)
    }
}

fn prefix(family: u8, scope: &str, device: &str) -> Option<String> {
    let family = match family {
        0 => 1,
        4 | 6 => family,
        _ => return None,
    };
    (hex(scope, 64) && hex(device, 24)).then(|| format!("{family}:{scope}:{device}:"))
}
pub fn encode(scope: &str, device: &str, choice: Option<&Choice>) -> Option<String> {
    let Some(c) = choice else {
        return Some(prefix(0, scope, device)? + "provide");
    };
    let head = prefix(c.family, scope, device)?;
    match &c.target {
        Target::Own(id) if id == device => None,
        Target::Own(id) => Some(format!("{head}own:{}:{id}", c.slot)),
        Target::Shared(g) => Some(format!(
            "{head}shared:{}:{}:{}:{}",
            c.slot,
            g.id,
            g.version,
            g.until.unwrap_or(FOREVER)
        )),
    }
}
/// A revoked exit must never restart on its own, even if a new grant later
/// appears at the same address. Keep just a pause marker for this identity.
pub fn paused(scope: &str, device: &str) -> Option<String> {
    Some(prefix(0, scope, device)? + "paused")
}
/// Some(None) means that this device provides the exit.
pub fn decode(text: &str, scope: &str, device: &str, wall: u64) -> Option<Option<Choice>> {
    if encode(scope, device, None).as_deref() == Some(text) {
        return Some(None);
    }
    let parts: Vec<_> = text.split(':').collect();
    let (family, slot, target) = match parts[..] {
        [family, _, _, "own", slot, id] if hex(id, 24) => (family, slot, Target::Own(id.into())),
        [family, _, _, "shared", slot, id, version, until] => {
            let until = number(until)?;
            // The last instant of year 9999. No directory can grant more.
            if until != FOREVER && until > 253402300799999 || until <= wall {
                return None;
            }
            let grant = Identity {
                id: hex(id, 24).then(|| id.to_owned())?,
                version: number(version)?,
                until: (until != FOREVER).then_some(until),
            };
            (family, slot, Target::Shared(grant))
        }
        _ => return None,
    };
    let choice = Choice {
        slot: slot.parse().ok().filter(|s| (1..65534).contains(s))?,
        family: match family {
            "1" => 0,
            "4" => 4,
            "6" => 6,
            _ => return None,
        },
        target,
        verified: None,
    };
    // Reject alternate number spellings, other accounts and other devices.
    (encode(scope, device, Some(&choice))? == text).then_some(Some(choice))
}
/// Classify even an expired selection. This does not authorize traffic.
pub fn was_consumer(text: &str, scope: &str, device: &str) -> bool {
    paused(scope, device).as_deref() == Some(text)
        || matches!(decode(text, scope, device, 0), Some(Some(_)))
}

#[cfg(test)]
mod tests {
    use super::*;
    const SCOPE: &str = "abababababababababababababababababababababababababababababababab";
    const LOCAL: &str = "111111111111111111111111";
    const OTHER: &str = "222222222222222222222222";
    fn shared(version: u64, until: Option<u64>) -> Choice {
        Choice {
            slot: 9,
            family: 0,
            target: Target::Shared(Identity {
                id: OTHER.into(),
                version,
                until,
            }),
            verified: None,
        }
    }
    fn directory(entry: &str) -> Directory {
        let mut d = Directory::default();
        d.update(&["BEGIN"], 1, 0).unwrap();
        if !entry.is_empty() {
            d.update(&[entry], 1, 0).unwrap();
        }
        d.update(&["END"], 1, 0).unwrap();
        d
    }
    #[test]
    fn records_keep_the_format_of_earlier_releases() {
        let own = Choice {
            slot: 9,
            family: 6,
            target: Target::Own(OTHER.into()),
            verified: None,
        };
        for (text, choice) in [
            (format!("6:{SCOPE}:{LOCAL}:own:9:{OTHER}"), Some(own)),
            (
                format!("1:{SCOPE}:{LOCAL}:shared:9:{OTHER}:3:9223372036854775807"),
                Some(shared(3, None)),
            ),
            (
                format!("1:{SCOPE}:{LOCAL}:shared:9:{OTHER}:3:5000"),
                Some(shared(3, Some(5000))),
            ),
            (format!("1:{SCOPE}:{LOCAL}:provide"), None),
        ] {
            assert_eq!(encode(SCOPE, LOCAL, choice.as_ref()).unwrap(), text);
            assert_eq!(decode(&text, SCOPE, LOCAL, 4999), Some(choice.clone()));
            assert_eq!(was_consumer(&text, SCOPE, LOCAL), choice.is_some());
            assert_eq!(decode(&text, SCOPE, OTHER, 0), None);
            assert_eq!(decode(&text, &"c".repeat(64), LOCAL, 0), None);
        }
        let expired = format!("1:{SCOPE}:{LOCAL}:shared:9:{OTHER}:3:5000");
        assert_eq!(decode(&expired, SCOPE, LOCAL, 5000), None);
        assert!(was_consumer(&expired, SCOPE, LOCAL));
        assert!(was_consumer(&paused(SCOPE, LOCAL).unwrap(), SCOPE, LOCAL));
    }
    #[test]
    fn records_have_one_spelling() {
        for tail in [
            format!("own:09:{OTHER}"),
            format!("own:+9:{OTHER}"),
            format!("own:0:{OTHER}"),
            format!("own:65534:{OTHER}"),
            format!("own:9:{LOCAL}"),
            format!("own:9:{OTHER}:"),
            format!("shared:9:{OTHER}:0:5000"),
            format!("shared:9:{OTHER}:01:5000"),
            format!("shared:9:{OTHER}:1:-5"),
            format!("shared:9:{OTHER}:1:253402300800000"),
            "provide:".into(),
            "paused".into(),
        ] {
            let text = format!("1:{SCOPE}:{LOCAL}:{tail}");
            assert_eq!(decode(&text, SCOPE, LOCAL, 0), None, "{tail}");
        }
        assert_eq!(
            decode(&format!("4:{SCOPE}:{LOCAL}:provide"), SCOPE, LOCAL, 0),
            None
        );
        assert_eq!(
            decode(&format!("2:{SCOPE}:{LOCAL}:own:9:{OTHER}"), SCOPE, LOCAL, 0),
            None
        );
    }
    #[test]
    fn an_absent_grant_pauses_and_a_changed_grant_ends() {
        let c = shared(3, Some(5000));
        let same = directory(&format!("E,10.203.0.9,{OTHER},3,5000"));
        assert!(c.authorized(&same, 10, 4999) && !c.ended(&same, 4999));
        assert!(!c.authorized(&same, 10, 5000) && c.ended(&same, 5000));
        assert!(!c.authorized(&same, 90000, 10) && !c.ended(&same, 10));
        let absent = directory("");
        assert!(!c.authorized(&absent, 10, 10) && !c.ended(&absent, 10));
        for entry in ["4,5000", "3,-", "3,6000"] {
            let changed = directory(&format!("E,10.203.0.9,{OTHER},{entry}"));
            assert!(!c.authorized(&changed, 10, 10) && c.ended(&changed, 10));
        }
    }
    #[test]
    fn an_own_exit_needs_the_same_online_device() {
        let d = Directory::default();
        let mut c = Choice {
            slot: 9,
            family: 0,
            target: Target::Own(OTHER.into()),
            verified: Some(100),
        };
        assert!(c.authorized(&d, 100, 0) && c.authorized(&d, 90099, 0));
        assert!(!c.authorized(&d, 90100, 0) && !c.authorized(&d, 99, 0));
        assert!(c.verify_own(Some((OTHER, false)), 200) && !c.authorized(&d, 200, 0));
        assert!(c.verify_own(Some((OTHER, true)), 300) && c.authorized(&d, 300, 0));
        assert!(!c.verify_own(Some((LOCAL, true)), 400) && !c.authorized(&d, 400, 0));
        assert!(!c.verify_own(None, 500));
    }
    #[test]
    fn directory_rows_are_strict() {
        assert_eq!(identity(&format!("{OTHER},3,-")).unwrap().until, None);
        for bad in [
            "",
            "x,1,-",
            &format!("{OTHER},0,-"),
            &format!("{OTHER},1,-,"),
            &format!("{OTHER},1"),
        ] {
            assert!(identity(bad).is_none(), "{bad}");
        }
    }
}
