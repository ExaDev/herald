use herald::{
    CapabilityId, Outcome,
    runtime::{OperationEvent, OperationId, OperationState, OperationView},
};
use herald_tui::{NOTES_KEPT, OperationProgress, Phase};
use ratatui::{buffer::Buffer, layout::Rect, widgets::Widget};
use serde_json::{Value, json};

fn event(seq: u64, state: OperationState) -> OperationEvent {
    OperationEvent { seq, state }
}

fn note(seq: u64, value: Value) -> OperationEvent {
    event(seq, OperationState::Progress(value))
}

fn text(buffer: &Buffer, area: Rect) -> Vec<String> {
    (area.top()..area.bottom())
        .map(|y| {
            (area.left()..area.right())
                .map(|x| buffer[(x, y)].symbol().to_owned())
                .collect::<String>()
                .trim_end()
                .to_owned()
        })
        .collect()
}

#[test]
fn notes_then_an_outcome_move_the_operation_from_running_to_done() {
    let mut progress = OperationProgress::new("adopt");
    progress.apply(&event(0, OperationState::Accepted));
    progress.apply(&note(
        1,
        json!({"done": 1, "total": 4, "message": "indexing a"}),
    ));
    assert_eq!(progress.phase(), &Phase::Running);
    assert!(!progress.finished());
    assert_eq!(progress.fraction(), Some(0.25));
    progress.apply(&note(2, json!({"done": 3, "total": 4})));
    assert_eq!(progress.fraction(), Some(0.75));
    progress.apply(&event(
        3,
        OperationState::Completed(Outcome::Success(json!({"files": 4}))),
    ));
    assert_eq!(progress.phase(), &Phase::Succeeded);
    assert!(progress.finished());
    assert_eq!(progress.cursor(), 4);
}

#[test]
fn every_way_an_operation_can_end_is_its_own_phase() {
    for (state, phase) in [
        (
            OperationState::Completed(Outcome::Error(json!("no"))),
            Phase::Failed,
        ),
        (
            OperationState::Completed(Outcome::Unknown(json!("maybe"))),
            Phase::Unknown,
        ),
        (OperationState::Interrupted, Phase::Interrupted),
    ] {
        let mut progress = OperationProgress::new("x");
        progress.apply(&event(0, OperationState::Accepted));
        progress.apply(&event(1, state));
        assert_eq!(progress.phase(), &phase);
        assert!(progress.finished());
    }
}

#[test]
fn an_event_taken_in_twice_shows_nothing_twice_and_a_view_builds_the_whole_thing() {
    let events = vec![
        event(0, OperationState::Accepted),
        note(1, json!({"message": "one"})),
        note(2, json!({"message": "two"})),
    ];
    let mut progress = OperationProgress::new("x");
    progress.apply_all(&events);
    progress.apply_all(&events);
    assert_eq!(progress.lines(10), ["x: running", "one", "two"]);
    let view = OperationView {
        id: OperationId("op".into()),
        capability: CapabilityId {
            name: "x".into(),
            version: 1,
        },
        events,
    };
    assert_eq!(
        OperationProgress::from_view("x", &view).lines(10),
        progress.lines(10)
    );
}

#[test]
fn a_note_that_is_not_the_conventional_shape_is_shown_as_json_and_old_notes_are_dropped() {
    let mut progress = OperationProgress::new("x");
    progress.apply(&note(0, json!({"phase": "scan"})));
    assert_eq!(progress.lines(10)[1], r#"{"phase":"scan"}"#);
    for n in 1..=u64::try_from(NOTES_KEPT).unwrap() + 5 {
        progress.apply(&note(n, json!({"message": n.to_string()})));
    }
    // Only as many notes as fit are shown, the newest, and no more are kept than the bound.
    assert_eq!(progress.lines(3), ["x: running", "68", "69"]);
    assert!(
        !progress
            .lines(1000)
            .contains(&r#"{"phase":"scan"}"#.to_owned())
    );
}

#[test]
fn the_widget_draws_a_gauge_the_title_the_notes_and_the_result() {
    let mut progress = OperationProgress::new("adopt");
    progress.apply(&note(
        1,
        json!({"done": 2, "total": 4, "message": "indexing"}),
    ));
    progress.apply(&event(
        2,
        OperationState::Completed(Outcome::Success(json!({"files": 4}))),
    ));
    let area = Rect::new(0, 0, 40, 5);
    let mut buffer = Buffer::empty(area);
    (&progress).render(area, &mut buffer);
    let rows = text(&buffer, area);
    assert!(rows[0].contains("50%"), "{rows:?}");
    assert_eq!(rows[1], "adopt: done");
    assert_eq!(rows[2], "indexing");
    assert_eq!(rows[3], r#"result: {"files":4}"#);
    // Nothing to draw into is not an error.
    (&progress).render(
        Rect::new(0, 0, 0, 0),
        &mut Buffer::empty(Rect::new(0, 0, 0, 0)),
    );
}
