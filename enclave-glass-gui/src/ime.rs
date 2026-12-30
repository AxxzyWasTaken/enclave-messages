//! Text that an input method is composing (`zwp_text_input_v3`, through winit).
//!
//! `enclave-ui-client` draws the composition, so every change is sent to it. Committed text goes
//! out as a normal `text` event.

use rust_glass::input::Preedit;

use crate::process::HostEventMsg;

/// Longest composition that is shown. Input methods stay far below it.
const MAX_PREEDIT_BYTES: usize = 1024;

/// A composition as sent to `enclave-ui-client`. The cursor is in bytes of `text`, on character
/// boundaries, with `begin <= end`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Composition {
    text: String,
    begin: usize,
    end: usize,
}

impl Composition {
    fn new(preedit: &Preedit) -> Self {
        let clean: String = preedit.text.chars().filter(|c| !c.is_control()).collect();
        let mut text = clean;
        let mut cut = text.len().min(MAX_PREEDIT_BYTES);
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        let whole = cut == text.len() && text.len() == preedit.text.len();
        text.truncate(cut);
        // An input method that hides its cursor gets one at the end.
        let (begin, end) = preedit
            .cursor
            .filter(|(a, b)| whole && text.is_char_boundary(*a) && text.is_char_boundary(*b))
            .map_or((text.len(), text.len()), |(a, b)| (a.min(b), a.max(b)));
        Self { text, begin, end }
    }

    fn event(&self) -> HostEventMsg {
        HostEventMsg::ImePreedit {
            text: self.text.clone(),
            cursor_begin: self.begin,
            cursor_end: self.end,
        }
    }
}

/// Remembers what `enclave-ui-client` shows, so that only changes are sent.
#[derive(Debug, Default)]
pub struct ImeTracker {
    shown: Composition,
}

impl ImeTracker {
    /// A composition is on the screen.
    pub fn composing(&self) -> bool {
        !self.shown.text.is_empty()
    }

    /// Call it before the text of a frame is sent. Ends the composition when text was committed,
    /// or the window or the input method let go of it.
    pub fn before_text(&mut self, preedit: Option<&Preedit>, committed: bool, focused: bool) -> Option<HostEventMsg> {
        let ends = committed || !focused || preedit.is_none();
        (ends && self.composing()).then(|| {
            self.shown = Composition::default();
            self.shown.event()
        })
    }

    /// Call it after the text of a frame was sent, with the composition that follows it.
    pub fn after_text(&mut self, preedit: Option<&Preedit>, focused: bool) -> Option<HostEventMsg> {
        let next = preedit.filter(|_| focused).map(Composition::new).unwrap_or_default();
        (next != self.shown).then(|| {
            self.shown = next;
            self.shown.event()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn preedit(text: &str, cursor: Option<(usize, usize)>) -> Preedit {
        Preedit { text: text.into(), cursor }
    }

    fn json(ev: Option<HostEventMsg>) -> Option<String> {
        ev.map(|e| serde_json::to_string(&e).expect("json"))
    }

    const CLEAR: &str = r#"{"type":"ime_preedit","text":"","cursor_begin":0,"cursor_end":0}"#;

    #[test]
    fn composition_is_sent_on_change_and_cleared_before_the_commit() {
        let mut ime = ImeTracker::default();
        let ni = preedit("に", Some((3, 3)));
        assert_eq!(json(ime.before_text(Some(&ni), false, true)), None);
        assert_eq!(
            json(ime.after_text(Some(&ni), true)).as_deref(),
            Some(r#"{"type":"ime_preedit","text":"に","cursor_begin":3,"cursor_end":3}"#)
        );
        assert!(ime.composing());
        assert_eq!(json(ime.after_text(Some(&ni), true)), None, "sent once");

        // Commit, with the next composition in the same frame.
        let ho = preedit("ほ", Some((0, 3)));
        assert_eq!(json(ime.before_text(Some(&ho), true, true)).as_deref(), Some(CLEAR));
        assert_eq!(
            json(ime.after_text(Some(&ho), true)).as_deref(),
            Some(r#"{"type":"ime_preedit","text":"ほ","cursor_begin":0,"cursor_end":3}"#)
        );
        // Canceled.
        assert_eq!(json(ime.before_text(None, false, true)).as_deref(), Some(CLEAR));
        assert_eq!(json(ime.after_text(None, true)), None);
        // Plain typing sends nothing.
        assert_eq!(json(ime.before_text(None, true, true)), None);
        assert!(!ime.composing());
    }

    #[test]
    fn losing_focus_ends_the_composition_even_if_the_input_method_does_not() {
        let mut ime = ImeTracker::default();
        let p = preedit("´", Some((2, 2)));
        assert!(ime.after_text(Some(&p), true).is_some());
        assert_eq!(json(ime.before_text(Some(&p), false, false)).as_deref(), Some(CLEAR));
        assert_eq!(json(ime.after_text(Some(&p), false)), None);
    }

    #[test]
    fn cursor_stays_inside_the_text() {
        let c = |text: &str, cursor| {
            let c = Composition::new(&preedit(text, cursor));
            (c.begin, c.end)
        };
        assert_eq!(c("abc", Some((1, 2))), (1, 2));
        assert_eq!(c("abc", Some((2, 1))), (1, 2), "ordered");
        assert_eq!(c("abc", None), (3, 3), "hidden cursor");
        assert_eq!(c("é", Some((1, 1))), (2, 2), "inside a character");
        assert_eq!(c("abc", Some((9, 9))), (3, 3));
        let odd = Composition::new(&preedit("a\n\u{7}b", Some((1, 1))));
        assert_eq!((odd.text.as_str(), odd.begin), ("ab", 2));
        let long = Composition::new(&preedit(&"漢".repeat(1000), Some((0, 0))));
        assert_eq!((long.text.len(), long.begin), (1023, 1023));
    }
}
