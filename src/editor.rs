use std::ops::Range;

use crossterm::event::{KeyCode, KeyModifiers};
use ratatui::{Frame, layout::Rect};
use unicode_segmentation::{GraphemeCursor, UnicodeSegmentation};
use unicode_width::UnicodeWidthStr;
use zeroize::Zeroizing;

pub fn valid_name(name: &str) -> bool {
    (1..=127).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

#[derive(Default)]
pub struct Editor {
    value: Zeroizing<String>,
    // Byte offset at a grapheme boundary, including across CRLF pairs.
    cursor: usize,
    preferred_column: Option<usize>,
}

impl From<String> for Editor {
    fn from(value: String) -> Self {
        Self {
            cursor: value.len(),
            value: Zeroizing::new(value),
            preferred_column: None,
        }
    }
}

impl From<&str> for Editor {
    fn from(value: &str) -> Self {
        Self::from(value.to_owned())
    }
}

impl Editor {
    pub fn is_empty(&self) -> bool {
        self.value.is_empty()
    }

    pub fn into_value(mut self) -> String {
        std::mem::take(&mut *self.value)
    }

    pub fn paste(&mut self, text: &str) {
        self.replace(self.cursor..self.cursor, text);
    }

    pub fn key(&mut self, code: KeyCode, modifiers: KeyModifiers) {
        if modifiers.intersects(
            KeyModifiers::CONTROL
                | KeyModifiers::ALT
                | KeyModifiers::SUPER
                | KeyModifiers::META
                | KeyModifiers::HYPER,
        ) {
            return;
        }
        if !matches!(code, KeyCode::Up | KeyCode::Down) {
            self.preferred_column = None;
        }
        match code {
            KeyCode::Left => self.cursor = self.previous(self.cursor),
            KeyCode::Right => self.cursor = self.next(self.cursor),
            KeyCode::Home => self.cursor = self.line_start(self.cursor),
            KeyCode::End => self.cursor = self.line_end(self.cursor),
            KeyCode::Up => self.vertical(false),
            KeyCode::Down => self.vertical(true),
            KeyCode::Backspace => self.replace(self.previous(self.cursor)..self.cursor, ""),
            KeyCode::Delete => self.replace(self.cursor..self.next(self.cursor), ""),
            KeyCode::Enter => self.paste("\n"),
            KeyCode::Char(c) if !c.is_control() => self.paste(c.encode_utf8(&mut [0; 4])),
            _ => {}
        }
    }

    fn replace(&mut self, range: Range<usize>, text: &str) {
        self.preferred_column = None;
        self.cursor = range.start + text.len();
        self.value.replace_range(range, text);
        // An edit can join surrounding characters into one new grapheme.
        let mut cursor = GraphemeCursor::new(self.cursor, self.value.len(), true);
        if !cursor.is_boundary(&self.value, 0).unwrap() {
            self.cursor = cursor.next_boundary(&self.value, 0).unwrap().unwrap();
        }
    }

    fn previous(&self, offset: usize) -> usize {
        self.value[..offset]
            .grapheme_indices(true)
            .next_back()
            .map_or(0, |(pos, _)| pos)
    }

    fn next(&self, offset: usize) -> usize {
        offset
            + self.value[offset..]
                .graphemes(true)
                .next()
                .map_or(0, str::len)
    }

    fn line_start(&self, offset: usize) -> usize {
        self.value[..offset].rfind('\n').map_or(0, |i| i + 1)
    }

    fn line_end(&self, offset: usize) -> usize {
        offset + self.value[offset..].lines().next().map_or(0, str::len)
    }

    fn vertical(&mut self, down: bool) {
        let start = self.line_start(self.cursor);
        let target = if down {
            let end = self.line_end(self.cursor);
            if end == self.value.len() {
                return;
            }
            self.next(end)
        } else {
            if start == 0 {
                return;
            }
            self.line_start(start - 1)
        };
        let column = *self
            .preferred_column
            .get_or_insert_with(|| self.value[start..self.cursor].graphemes(true).count());
        let end = self.line_end(target);
        self.cursor = self.value[target..end]
            .grapheme_indices(true)
            .nth(column)
            .map_or(end, |(pos, _)| target + pos);
    }

    pub fn draw(&self, f: &mut Frame<'_>, area: Rect, reveal: bool, active: bool) {
        if area.is_empty() {
            return;
        }
        let width = usize::from(area.width);
        let mut first = 0;
        let mut scroll = 0;
        if active {
            first = self.line_start(self.cursor);
            let col: usize = glyphs(&self.value[first..self.cursor], reveal)
                .map(|(_, w)| w)
                .sum();
            let caret = glyphs(&self.value[self.cursor..], reveal)
                .next()
                .map_or(1, |(_, w)| w.min(width));
            scroll = (col + caret).saturating_sub(width);

            let mut row = 0;
            while first > 0 && row + 1 < area.height {
                first = self.line_start(first - 1);
                row += 1;
            }
            f.set_cursor_position((area.x + (col - scroll) as u16, area.y + row));
        }

        for (line, y) in self.value[first..].lines().zip(area.y..area.bottom()) {
            let mut col = 0;
            for (symbol, cells) in glyphs(line, reveal) {
                if col + cells > scroll + width {
                    break;
                }
                if col >= scroll {
                    f.buffer_mut()[(area.x + (col - scroll) as u16, y)].set_symbol(symbol);
                }
                col += cells;
            }
        }
    }
}

fn glyphs(text: &str, reveal: bool) -> impl Iterator<Item = (&str, usize)> {
    text.graphemes(true).map(move |glyph| {
        if !reveal {
            return ("•", 1);
        }
        let width = glyph.width();
        if width == 0 || glyph.chars().any(|c| c.is_control() || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')) {
            ("�", 1)
        } else {
            (glyph, width)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::{Terminal, backend::TestBackend, layout::Position};

    fn press(editor: &mut Editor, keys: &[KeyCode]) {
        for &code in keys {
            editor.key(code, KeyModifiers::NONE);
        }
    }

    #[test]
    fn edits_whole_graphemes_in_both_directions() {
        use KeyCode::*;
        let mut editor = Editor::from("a界e\u{301}尾");
        press(
            &mut editor,
            &[
                Left,
                Backspace,
                Home,
                Right,
                Delete,
                Char('é'),
                End,
                Char('!'),
            ],
        );
        assert_eq!(editor.into_value(), "aé尾!");
    }

    #[test]
    fn paste_and_enter_insert_verbatim_without_consuming_shortcuts() {
        let mut editor = Editor::default();
        editor.key(KeyCode::Char('s'), KeyModifiers::CONTROL);
        assert!(editor.is_empty());
        editor.paste("A尾");
        press(&mut editor, &[KeyCode::Left, KeyCode::Enter]);
        editor.paste("\t b\r\n\n\0é \n");
        editor.key(KeyCode::Char('Z'), KeyModifiers::SHIFT);
        assert_eq!(editor.into_value(), "A\n\t b\r\n\n\0é \nZ尾");
    }

    #[test]
    fn joining_a_crlf_does_not_leave_the_cursor_inside_it() {
        use KeyCode::*;
        let mut editor = Editor::from("a\r.\nb");
        press(&mut editor, &[Home, Left, Backspace, Char('!')]);
        assert_eq!(editor.into_value(), "a\r\n!b");
    }

    #[test]
    fn an_inactive_field_does_not_steal_the_cursor() {
        let editor = Editor::from("abcdef");
        let mut terminal = Terminal::new(TestBackend::new(4, 2)).unwrap();
        terminal
            .draw(|f| {
                f.set_cursor_position((2, 1));
                editor.draw(f, Rect::new(0, 0, 4, 1), false, false);
            })
            .unwrap();
        assert_eq!(terminal.get_cursor_position().unwrap(), Position::new(2, 1));
        assert!(terminal.backend().to_string().contains("••••"));
    }

    #[test]
    fn vertical_movement_keeps_the_column_across_short_lines() {
        use KeyCode::*;
        let mut editor = Editor::from(String::from("é界z\r\nx\nabc"));
        press(
            &mut editor,
            &[Left, Up, Up, Char('!'), End, Delete, Down, Home, Backspace],
        );
        assert_eq!(editor.into_value(), "é界!zxabc");
    }

    #[test]
    fn masking_covers_controls_and_reveal_never_emits_them() {
        let editor = Editor::from("test\x1b[2J\n界\t\u{202e}!");
        let mut terminal = Terminal::new(TestBackend::new(12, 2)).unwrap();
        for reveal in [true, false] {
            terminal
                .draw(|f| editor.draw(f, f.area(), reveal, true))
                .unwrap();
            let screen = terminal.backend().to_string();
            assert!(!screen.contains(['\x1b', '\t', '\u{202e}']));
            if reveal {
                assert!(screen.contains("test") && screen.contains('界'));
            } else {
                assert!(screen.contains("••••••••") && !screen.contains("test"));
                assert!(!screen.contains("[2J") && !screen.contains('界') && !screen.contains('!'));
                assert_eq!(terminal.get_cursor_position().unwrap(), Position::new(4, 1));
            }
        }
    }

    #[test]
    fn scrolls_in_terminal_cells_and_keeps_a_trailing_blank_line() {
        let mut editor = Editor::from("old\nabc界z");
        let mut terminal = Terminal::new(TestBackend::new(8, 4)).unwrap();
        let area = Rect::new(2, 1, 4, 2);
        terminal.draw(|f| editor.draw(f, area, true, true)).unwrap();
        assert_eq!(terminal.get_cursor_position().unwrap(), Position::new(5, 2));
        assert_eq!(terminal.backend().buffer()[(2, 2)].symbol(), "界");
        assert_eq!(terminal.backend().buffer()[(4, 2)].symbol(), "z");
        editor.paste("\n");
        terminal.draw(|f| editor.draw(f, area, true, true)).unwrap();
        assert_eq!(terminal.get_cursor_position().unwrap(), Position::new(2, 2));
        assert!(terminal.backend().to_string().contains("abc"));
        assert!(!terminal.backend().to_string().contains("old"));
    }

    #[test]
    fn names_require_one_to_127_ascii_letters_digits_or_hyphens() {
        assert!(valid_name("9") && valid_name("-aZ-0-") && valid_name(&"a".repeat(127)));
        for invalid in ["", "a_b", "a.b", "é", "a/", " x", "x\n", &"a".repeat(128)] {
            assert!(!valid_name(invalid));
        }
    }
}
