//! How a terminal shows a long operation, the same way for every product.
//!
//! An [`OperationProgress`] follows one operation. Feed it the events a client reads by cursor (the runtime's progress notes, then the outcome) with [`OperationProgress::apply`], and draw it as a ratatui [`Widget`]: a title, a gauge when the notes say how far along the work is, the latest note, and the outcome when there is one.
//!
//! Herald does not say what a progress note looks like, since it is the product's. This widget understands the conventional shape `{"done": n, "total": m, "message": "..."}`, every key optional, and shows any other note as compact JSON.

use herald::Outcome;
use herald::runtime::{OperationEvent, OperationState, OperationView};
use ratatui::{
    buffer::Buffer,
    layout::Rect,
    style::{Color, Style},
    text::Line,
    widgets::{Gauge, Widget},
};
use serde_json::Value;

/// How many notes the widget keeps to show, newest last.
pub const NOTES_KEPT: usize = 64;

/// Where the operation stands, as far as the events say.
#[derive(Clone, Debug, PartialEq)]
pub enum Phase {
    Running,
    Succeeded,
    /// The handler reported an error outcome.
    Failed,
    /// The outcome is unknown: the operation may or may not have taken effect.
    Unknown,
    /// The runtime that ran it stopped while the handler may have run.
    Interrupted,
}

/// One operation's progress, built from its events.
#[derive(Clone, Debug)]
pub struct OperationProgress {
    title: String,
    phase: Phase,
    notes: Vec<Value>,
    /// The next event this has not seen, which a client reads from as its cursor.
    seen: u64,
    outcome: Option<Value>,
}

impl OperationProgress {
    /// A new, running operation called `title`.
    #[must_use]
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            phase: Phase::Running,
            notes: Vec::new(),
            seen: 0,
            outcome: None,
        }
    }

    /// One built from everything a view holds.
    #[must_use]
    pub fn from_view(title: impl Into<String>, view: &OperationView) -> Self {
        let mut progress = Self::new(title);
        progress.apply_all(&view.events);
        progress
    }

    /// Takes in an event. An event at or before one already taken in is ignored, so a client that reads from the start again, or overlaps its reads, shows nothing twice.
    pub fn apply(&mut self, event: &OperationEvent) {
        if event.seq < self.seen {
            return;
        }
        self.seen = event.seq + 1;
        match &event.state {
            OperationState::Accepted => {}
            OperationState::Progress(note) => {
                self.notes.push(note.clone());
                if self.notes.len() > NOTES_KEPT {
                    self.notes.remove(0);
                }
            }
            OperationState::Completed(Outcome::Success(value)) => {
                self.phase = Phase::Succeeded;
                self.outcome = Some(value.clone());
            }
            OperationState::Completed(Outcome::Error(value)) => {
                self.phase = Phase::Failed;
                self.outcome = Some(value.clone());
            }
            OperationState::Completed(Outcome::Unknown(value)) => {
                self.phase = Phase::Unknown;
                self.outcome = Some(value.clone());
            }
            OperationState::Interrupted => self.phase = Phase::Interrupted,
        }
    }

    /// Takes in several events in order.
    pub fn apply_all<'a>(&mut self, events: impl IntoIterator<Item = &'a OperationEvent>) {
        for event in events {
            self.apply(event);
        }
    }

    /// The cursor to read the operation's events from next.
    #[must_use]
    pub const fn cursor(&self) -> u64 {
        self.seen
    }

    /// Whether the operation has stopped, one way or another.
    #[must_use]
    pub fn finished(&self) -> bool {
        self.phase != Phase::Running
    }

    #[must_use]
    pub const fn phase(&self) -> &Phase {
        &self.phase
    }

    /// How far along the work is, from 0 to 1, when the latest note that says so does.
    #[must_use]
    pub fn fraction(&self) -> Option<f64> {
        self.notes.iter().rev().find_map(|note| {
            let done = note.get("done")?.as_f64()?;
            let total = note.get("total")?.as_f64()?;
            (total > 0.0).then(|| (done / total).clamp(0.0, 1.0))
        })
    }

    fn describe(note: &Value) -> String {
        match note.get("message").and_then(Value::as_str) {
            Some(message) => message.to_owned(),
            None => note.to_string(),
        }
    }

    /// The text lines the widget shows below its gauge: the title and state, the latest notes, and the outcome.
    #[must_use]
    pub fn lines(&self, room: usize) -> Vec<String> {
        let state = match self.phase {
            Phase::Running => "running",
            Phase::Succeeded => "done",
            Phase::Failed => "failed",
            Phase::Unknown => "outcome unknown, it may have taken effect",
            Phase::Interrupted => "interrupted, it may have taken effect",
        };
        let mut lines = vec![format!("{}: {state}", self.title)];
        let wanted = room.saturating_sub(lines.len() + usize::from(self.outcome.is_some()));
        let skip = self.notes.len().saturating_sub(wanted);
        lines.extend(self.notes.iter().skip(skip).map(Self::describe));
        if let Some(outcome) = &self.outcome {
            lines.push(format!("result: {outcome}"));
        }
        lines
    }
}

impl Widget for &OperationProgress {
    fn render(self, area: Rect, buffer: &mut Buffer) {
        if area.height == 0 || area.width == 0 {
            return;
        }
        let (gauge_area, text_area) = match self.fraction() {
            Some(_) if area.height > 1 => (
                Some(Rect { height: 1, ..area }),
                Rect {
                    y: area.y + 1,
                    height: area.height - 1,
                    ..area
                },
            ),
            _ => (None, area),
        };
        if let (Some(fraction), Some(gauge_area)) = (self.fraction(), gauge_area) {
            Gauge::default()
                .ratio(fraction)
                .gauge_style(Style::default().fg(match self.phase {
                    Phase::Failed | Phase::Unknown | Phase::Interrupted => Color::Red,
                    Phase::Running | Phase::Succeeded => Color::Green,
                }))
                .render(gauge_area, buffer);
        }
        for (row, text) in self
            .lines(usize::from(text_area.height))
            .into_iter()
            .take(usize::from(text_area.height))
            .enumerate()
        {
            // The row is below the area's height, which fits a u16.
            let y = text_area.y + u16::try_from(row).unwrap_or(0);
            Line::from(text).render(
                Rect {
                    y,
                    height: 1,
                    ..text_area
                },
                buffer,
            );
        }
    }
}
