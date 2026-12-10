//! Which release update installs: the newest of the network, `--to`, the floor, downgrades and
//! unstamped installs.

mod support;

use heartwood_update::UpdateError;
use heartwood_update::channel::{Channel, parse_utc};
use heartwood_update::decide::{Installed, Request, Step, decide};
use support::{NOW, TestKey, channel_text, tag};

fn channel(network: &str, newest: &str, lowest: &str, now: u64) -> Channel {
    let key = TestKey::new();
    let text = channel_text(
        network,
        newest,
        lowest,
        "2026-12-11T00:00:00Z",
        "2027-06-09T00:00:00Z",
    );
    Channel::open(
        text.as_bytes(),
        &key.sign(text.as_bytes()),
        &key.trusted(),
        network,
        now,
    )
    .unwrap()
}

fn testnet() -> Channel {
    channel("testnet", "v0.1.0-testnet.10", "v0.1.0-testnet.3", NOW)
}

fn stamped(text: &str) -> Installed {
    Installed::Stamped(tag(text))
}

fn to(text: &str, yes: bool) -> Request {
    Request {
        to: Some(tag(text)),
        yes,
        reinstall: false,
    }
}

#[test]
fn the_newest_release_of_the_network_is_chosen() {
    assert_eq!(
        decide(
            &testnet(),
            &stamped("v0.1.0-testnet.9"),
            &Request::default()
        ),
        Ok(Step::Install {
            from: Some(tag("v0.1.0-testnet.9")),
            to: tag("v0.1.0-testnet.10"),
            downgrade: false
        })
    );
    let mainnet = channel("mainnet", "v0.1.10", "v0.1.0", NOW);
    assert_eq!(
        decide(&mainnet, &stamped("v0.1.9"), &Request::default()),
        Ok(Step::Install {
            from: Some(tag("v0.1.9")),
            to: tag("v0.1.10"),
            downgrade: false
        })
    );
}

#[test]
fn the_installed_newest_release_is_up_to_date() {
    assert_eq!(
        decide(
            &testnet(),
            &stamped("v0.1.0-testnet.10"),
            &Request::default()
        ),
        Ok(Step::UpToDate(tag("v0.1.0-testnet.10")))
    );
}

#[test]
fn an_expired_channel_never_says_up_to_date_but_to_still_works() {
    let stale = channel(
        "testnet",
        "v0.1.0-testnet.10",
        "v0.1.0-testnet.3",
        parse_utc("2027-06-09T00:00:00Z").unwrap(),
    );
    assert!(matches!(
        decide(&stale, &stamped("v0.1.0-testnet.10"), &Request::default()),
        Err(UpdateError::ChannelStale { .. })
    ));
    assert_eq!(
        decide(
            &stale,
            &stamped("v0.1.0-testnet.9"),
            &to("v0.1.0-testnet.10", false)
        ),
        Ok(Step::Install {
            from: Some(tag("v0.1.0-testnet.9")),
            to: tag("v0.1.0-testnet.10"),
            downgrade: false
        })
    );
}

#[test]
fn a_release_below_the_floor_is_refused_even_with_yes() {
    assert_eq!(
        decide(
            &testnet(),
            &stamped("v0.1.0-testnet.10"),
            &to("v0.1.0-testnet.2", true)
        ),
        Err(UpdateError::BelowFloor {
            tag: "v0.1.0-testnet.2".to_owned(),
            floor: "v0.1.0-testnet.3".to_owned()
        })
    );
    assert!(matches!(
        decide(
            &testnet(),
            &Installed::Unstamped,
            &to("v0.1.0-testnet.2", true)
        ),
        Err(UpdateError::BelowFloor { .. })
    ));
}

#[test]
fn a_downgrade_needs_to_and_yes() {
    let installed = stamped("v0.1.0-testnet.10");
    let refused = Err(UpdateError::Downgrade {
        installed: "v0.1.0-testnet.10".to_owned(),
        tag: "v0.1.0-testnet.9".to_owned(),
    });
    assert_eq!(
        decide(&testnet(), &installed, &to("v0.1.0-testnet.9", false)),
        refused
    );
    // From a stamped install newer than the channel's newest, the plain update is a downgrade too.
    let ahead = stamped("v0.1.0-testnet.11");
    assert!(matches!(
        decide(
            &testnet(),
            &ahead,
            &Request {
                yes: true,
                ..Request::default()
            }
        ),
        Err(UpdateError::Downgrade { .. })
    ));
    assert_eq!(
        decide(&testnet(), &installed, &to("v0.1.0-testnet.9", true)),
        Ok(Step::Install {
            from: Some(tag("v0.1.0-testnet.10")),
            to: tag("v0.1.0-testnet.9"),
            downgrade: true
        })
    );
}

#[test]
fn an_unstamped_install_needs_yes_with_the_warning() {
    let error = decide(&testnet(), &Installed::Unstamped, &Request::default()).unwrap_err();
    assert_eq!(
        error.to_string(),
        "installed binary has no release stamp: cannot tell if v0.1.0-testnet.10 is older (pass --yes)"
    );
    assert_eq!(
        decide(
            &testnet(),
            &Installed::Unstamped,
            &Request {
                yes: true,
                ..Request::default()
            }
        ),
        Ok(Step::Install {
            from: None,
            to: tag("v0.1.0-testnet.10"),
            downgrade: false
        })
    );
}

#[test]
fn a_tag_of_another_track_is_refused() {
    assert!(matches!(
        decide(
            &testnet(),
            &stamped("v0.1.0-testnet.9"),
            &to("v0.1.0", true)
        ),
        Err(UpdateError::WrongTrack { .. })
    ));
    assert!(matches!(
        decide(
            &testnet(),
            &stamped("v0.1.0-testnet.9"),
            &to("v0.1.0-devnet.1", true)
        ),
        Err(UpdateError::WrongTrack { .. })
    ));
}

#[test]
fn reinstall_installs_the_installed_release_again() {
    let request = Request {
        reinstall: true,
        ..Request::default()
    };
    assert_eq!(
        decide(&testnet(), &stamped("v0.1.0-testnet.9"), &request),
        Ok(Step::Install {
            from: Some(tag("v0.1.0-testnet.9")),
            to: tag("v0.1.0-testnet.9"),
            downgrade: false
        })
    );
}
