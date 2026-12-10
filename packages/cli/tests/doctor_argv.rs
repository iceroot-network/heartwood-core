//! The doctor's colon forms: `doctor:checks`, `doctor:explain` and `doctor:mcp` are the same
//! commands as `doctor checks`, `doctor explain` and `doctor mcp`.

use std::ffi::OsString;

use heartwood_cli::argv::rewrite;

fn words(text: &str) -> Vec<OsString> {
    text.split_whitespace().map(OsString::from).collect()
}

#[test]
fn the_doctors_colon_forms_split_in_two() {
    for command in ["checks", "explain", "mcp"] {
        let colon = words(&format!("heartwood doctor:{command} --network testnet"));
        let spaced = words(&format!("heartwood doctor {command} --network testnet"));
        assert_eq!(rewrite(colon), spaced, "{command}");
    }
}

#[test]
fn an_unknown_doctor_colon_form_is_left_as_it_is() {
    let line = words("heartwood doctor:repair --network testnet");
    assert_eq!(rewrite(line.clone()), line);
}

#[test]
fn the_core_and_indexer_selections_keep_their_own_findings_and_the_hosts() {
    use heartwood_cli::doctor::RoleSelection;
    use heartwood_cli::doctor::seams::Subject;
    let all = [
        Subject::Host,
        Subject::Relay,
        Subject::Forger,
        Subject::Core,
        Subject::Indexer,
    ];
    let kept = |selection: RoleSelection| -> Vec<Subject> {
        all.into_iter().filter(|s| selection.wants(*s)).collect()
    };
    assert_eq!(
        kept(RoleSelection::Core),
        [
            Subject::Host,
            Subject::Relay,
            Subject::Forger,
            Subject::Core
        ]
    );
    assert_eq!(
        kept(RoleSelection::Indexer),
        [Subject::Host, Subject::Indexer]
    );
    assert_eq!(kept(RoleSelection::All), all);
}
