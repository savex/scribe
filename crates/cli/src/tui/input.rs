//! Terminal events to [`Input`]s: keys as `scribe-ui-core` takes them, clicks on what
//! [`Areas`] recorded, and quitting on Ctrl-C (raw mode turns it into a key).

use crossterm::event::{
    Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use scribe_ui_core::ui::Key;

use super::draw::{Areas, Click};

/// What a terminal event asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    Key(Key),
    /// A click on a part drawn with an id (`Ui::click`).
    Id(String),
    /// A click on list row `n` of the whole list.
    Row(u64),
    Quit,
    /// The terminal changed size or needs drawing again.
    Redraw,
}

/// The input an event means, if any.
pub fn read(event: &Event, areas: &Areas) -> Option<Input> {
    match event {
        Event::Key(key) => key_input(key),
        Event::Mouse(mouse) => mouse_input(mouse, areas),
        Event::Resize(..) | Event::FocusGained => Some(Input::Redraw),
        _ => None,
    }
}

fn key_input(key: &KeyEvent) -> Option<Input> {
    // Windows reports releases too.
    if key.kind == KeyEventKind::Release {
        return None;
    }
    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    if ctrl {
        return match key.code {
            KeyCode::Char('c') | KeyCode::Char('d') => Some(Input::Quit),
            KeyCode::Char('l') => Some(Input::Redraw),
            _ => None,
        };
    }
    let alt = key.modifiers.contains(KeyModifiers::ALT);
    let k = match key.code {
        KeyCode::Char(c) if alt && c.is_ascii_alphabetic() => Key::Alt(c.to_ascii_lowercase()),
        KeyCode::Char(_) if alt => return None,
        KeyCode::Char(c) => Key::Char(c),
        KeyCode::Enter => Key::Enter,
        KeyCode::Esc => Key::Esc,
        KeyCode::Up => Key::Up,
        KeyCode::Down => Key::Down,
        KeyCode::Right => Key::Right,
        KeyCode::Left => Key::Left,
        KeyCode::PageUp => Key::PageUp,
        KeyCode::PageDown => Key::PageDown,
        KeyCode::Home => Key::Home,
        KeyCode::End => Key::End,
        KeyCode::Backspace => Key::Backspace,
        KeyCode::F(1) => Key::F1,
        _ => return None,
    };
    Some(Input::Key(k))
}

fn mouse_input(mouse: &MouseEvent, areas: &Areas) -> Option<Input> {
    match mouse.kind {
        MouseEventKind::Down(MouseButton::Left) => match areas.hit(mouse.column, mouse.row)? {
            Click::Key(c) => Some(Input::Key(Key::Char(c))),
            Click::Id(id) => Some(Input::Id(id)),
            Click::Row(n) => Some(Input::Row(n)),
        },
        MouseEventKind::ScrollUp => Some(Input::Key(Key::Up)),
        MouseEventKind::ScrollDown => Some(Input::Key(Key::Down)),
        _ => None,
    }
}
