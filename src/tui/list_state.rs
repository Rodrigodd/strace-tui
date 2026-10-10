//! Shared list bookkeeping for every tab's main view.
//!
//! Each tab (`SyscallTabState`, `ProcessTabState`, `FileTabState`) renders a flat `Vec` of its own
//! line kind with the same selection / scroll / search behaviour. `ListState<L>` holds that common
//! state and the operations that act on it -- the viewport clamp, windowing, page and wheel
//! scrolling, and row-to-index mapping -- so each tab embeds one instead of re-implementing them.
//! The line kind `L` is tab-specific; `ListState` only ever needs its count.

use super::app::SearchState;

/// Default visible height before the first draw measures the real terminal size.
const DEFAULT_VISIBLE_HEIGHT: usize = 20;

/// The scroll/selection/search state shared by every tab's list, generic over the tab's line kind.
pub struct ListState<L> {
    /// The flattened lines currently displayed, in render order.
    pub lines: Vec<L>,
    /// Index into `lines` of the selected row (the cursor).
    pub selected: usize,
    /// Index of the first visible line.
    pub scroll_offset: usize,
    /// Height of the list area, in rows, as of the last draw.
    pub visible_height: usize,
    /// This tab's incremental search.
    pub search: SearchState,
    /// Ghost mode: show hidden entries dimmed instead of removing them.
    pub show_hidden: bool,
    /// LIFO stack of cursor positions saved by collapses, for the Left-then-Right restore (see
    /// [`push_fold`](Self::push_fold)). Only valid while the list has changed by nothing but the
    /// matching collapse/re-expand rebuilds; a stale generation discards it.
    fold_stack: Vec<FoldFrame>,
    /// Bumped on every rebuild. `pop_fold` tolerates exactly the re-expand's own rebuild; any
    /// larger gap means an unrelated list change (hide, search, jump, a different fold) happened,
    /// so the stack is discarded.
    fold_generation: u64,
    /// The generation the stack was last synced to (by `push_fold`).
    fold_stack_generation: u64,
}

/// A cursor position saved when a fold was collapsed, restored when it is re-expanded.
#[derive(Clone, Copy)]
struct FoldFrame {
    /// Line index the cursor was on at collapse.
    line: usize,
    /// Scroll offset to restore on re-expand.
    scroll: usize,
}

impl<L> ListState<L> {
    pub fn new() -> Self {
        Self {
            lines: Vec::new(),
            selected: 0,
            scroll_offset: 0,
            visible_height: DEFAULT_VISIBLE_HEIGHT,
            search: SearchState::new(),
            show_hidden: false,
            fold_stack: Vec::new(),
            fold_generation: 0,
            fold_stack_generation: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.lines.len()
    }

    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }

    /// Record that `lines` was rebuilt. Bumps the fold generation so a stale fold stack is
    /// detected by `pop_fold`. Call once per rebuild, right after reassigning `lines`.
    pub fn note_rebuild(&mut self) {
        self.fold_generation = self.fold_generation.wrapping_add(1);
    }

    /// Discard the fold cursor stack. Call on an action that is not part of a Left/Right
    /// collapse-reexpand pair -- plain cursor navigation, a jump, an Enter toggle -- so a later
    /// re-expand cannot restore a cursor the user has since moved away from.
    pub fn clear_folds(&mut self) {
        self.fold_stack.clear();
    }

    /// Remember the current cursor line and a scroll offset to restore when the fold just collapsed
    /// is re-expanded. The caller collapses (which rebuilds, bumping the generation) and then calls
    /// this, which re-syncs the stack to the new generation so the push stays valid.
    pub fn push_fold(&mut self, line: usize, scroll: usize) {
        self.fold_stack.push(FoldFrame { line, scroll });
        self.fold_stack_generation = self.fold_generation;
    }

    /// Pop the most recently pushed fold cursor, if the stack is still valid. The re-expand that
    /// calls this has itself rebuilt once (generation +1 since the matching collapse's push), which
    /// is tolerated; any larger gap means an unrelated list change invalidated the stack, so it is
    /// cleared and `None` returned. On success the returned `(line, scroll)` is re-synced so the
    /// next re-expand (restoring an earlier collapse) is in turn tolerated.
    ///
    /// Returns `(line, scroll)` clamped so `line` is a valid index into the current `lines`.
    pub fn pop_fold(&mut self) -> Option<(usize, usize)> {
        // The caller rebuilt once as part of re-expanding; accept exactly that one bump.
        if self.fold_generation != self.fold_stack_generation.wrapping_add(1) {
            self.fold_stack.clear();
            return None;
        }
        let frame = self.fold_stack.pop()?;
        // Re-sync to the generation left by this re-expand's rebuild, so popping the next (earlier)
        // frame on a subsequent re-expand is likewise tolerated.
        self.fold_stack_generation = self.fold_generation;
        if self.lines.is_empty() {
            return None;
        }
        let line = frame.line.min(self.lines.len() - 1);
        Some((line, frame.scroll))
    }

    /// Move `scroll_offset` the minimum amount so `selected` is inside the visible window.
    /// Called at the top of each draw with the real area height.
    pub fn clamp_to_selection(&mut self, height: usize) {
        self.visible_height = height;
        if height == 0 {
            return;
        }
        if self.selected >= self.scroll_offset + height {
            self.scroll_offset = self.selected.saturating_sub(height - 1);
        } else if self.selected < self.scroll_offset {
            self.scroll_offset = self.selected;
        }
    }

    /// The `[start, end)` range of lines currently visible, clamped to the line count.
    pub fn window(&self) -> std::ops::Range<usize> {
        let end = (self.scroll_offset + self.visible_height).min(self.len());
        self.scroll_offset..end
    }

    /// Page / half-page scroll (PageUp/Down, Ctrl+U/D): move the window by a (half-)page and the
    /// cursor by the same amount, so the cursor keeps its screen row, then clamp it into the
    /// window at the ends.
    pub fn scroll_page(&mut self, up: bool, half: bool) {
        if self.is_empty() {
            return;
        }
        let page = if half {
            self.visible_height / 2
        } else {
            self.visible_height
        };
        let max_scroll = self.len().saturating_sub(self.visible_height);
        if up {
            let amount = page.min(self.scroll_offset);
            self.scroll_offset -= amount;
            self.selected = self.selected.saturating_sub(amount);
        } else {
            let amount = page.min(max_scroll.saturating_sub(self.scroll_offset));
            self.scroll_offset = (self.scroll_offset + amount).min(max_scroll);
            self.selected = (self.selected + amount).min(self.len() - 1);
        }
        self.clamp_selection_into_window();
    }

    /// Mouse-wheel viewport scroll: move the window by `amount` lines, nudging the cursor only as
    /// far as needed to keep it inside the window. The renderer snaps `scroll_offset` back to the
    /// selection when it leaves the window, so the cursor must stay inside it.
    pub fn scroll_wheel(&mut self, up: bool, amount: usize) {
        let len = self.len();
        if len == 0 || self.visible_height == 0 {
            return;
        }
        let max_scroll = len.saturating_sub(self.visible_height);
        if up {
            self.scroll_offset = self.scroll_offset.saturating_sub(amount);
        } else {
            self.scroll_offset = (self.scroll_offset + amount).min(max_scroll);
        }
        self.clamp_selection_into_window();
    }

    /// Clamp `selected` into the current visible window.
    fn clamp_selection_into_window(&mut self) {
        if self.is_empty() {
            return;
        }
        let min_visible = self.scroll_offset;
        let max_visible = (self.scroll_offset + self.visible_height)
            .min(self.len())
            .saturating_sub(1);
        self.selected = self.selected.clamp(min_visible, max_visible);
    }
}

impl<L> Default for ListState<L> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `ListState` of `len` placeholder lines, a `height` window, scrolled to `scroll`, cursor at
    /// `selected`.
    fn list(len: usize, height: usize, scroll: usize, selected: usize) -> ListState<()> {
        let mut s = ListState::new();
        s.lines = vec![(); len];
        s.visible_height = height;
        s.scroll_offset = scroll;
        s.selected = selected;
        s
    }

    #[test]
    fn scroll_wheel_down_moves_window_and_keeps_selection_visible() {
        // 100 lines, window of 10, wheel down 3. The viewport moves; the cursor is nudged only as
        // far as needed to stay visible (from 0, off the top of 3..=12, up to 3).
        let mut s = list(100, 10, 0, 0);
        s.scroll_wheel(false, 3);
        assert_eq!(s.scroll_offset, 3);
        assert_eq!(s.selected, 3);
    }

    #[test]
    fn scroll_wheel_up_keeps_selection_visible() {
        let mut s = list(100, 10, 20, 29);
        s.scroll_wheel(true, 3);
        assert_eq!(s.scroll_offset, 17);
        assert_eq!(s.selected, 26); // 29 was below the new window 17..=26, clamped to the last row
    }

    #[test]
    fn scroll_wheel_leaves_selection_alone_when_it_stays_visible() {
        let mut s = list(100, 10, 20, 25);
        s.scroll_wheel(false, 3);
        assert_eq!(s.scroll_offset, 23);
        assert_eq!(s.selected, 25); // still inside 23..=32, untouched
    }

    #[test]
    fn scroll_wheel_clamps_at_the_ends() {
        // Already at the top: a visible cursor is left alone.
        let mut s = list(100, 10, 0, 5);
        s.scroll_wheel(true, 3);
        assert_eq!((s.scroll_offset, s.selected), (0, 5));

        // Near the bottom: scroll_offset cannot exceed len - height.
        let mut s = list(100, 10, 88, 95);
        s.scroll_wheel(false, 5);
        assert_eq!(s.scroll_offset, 90); // 100 - 10
        assert_eq!(s.selected, 95); // still inside the window 90..=99
    }

    #[test]
    fn scroll_wheel_handles_empty_and_short_lists() {
        let mut s = list(0, 10, 0, 0);
        s.scroll_wheel(false, 3); // empty
        assert_eq!((s.scroll_offset, s.selected), (0, 0));
        let mut s = list(5, 10, 0, 0); // fewer lines than the window
        s.scroll_wheel(false, 3);
        assert_eq!((s.scroll_offset, s.selected), (0, 0)); // max_scroll is 0
    }

    #[test]
    fn clamp_to_selection_scrolls_the_window_onto_the_cursor() {
        // Cursor below the window: the window moves down so the cursor is the last visible row.
        let mut s = list(100, 10, 0, 25);
        s.clamp_to_selection(10);
        assert_eq!(s.scroll_offset, 16); // 25 - (10 - 1)
        // Cursor above the window: the window moves up to the cursor.
        let mut s = list(100, 10, 50, 20);
        s.clamp_to_selection(10);
        assert_eq!(s.scroll_offset, 20);
    }

    #[test]
    fn window_is_clamped_to_the_line_count() {
        let s = list(5, 10, 0, 0);
        assert_eq!(s.window(), 0..5); // fewer lines than the window height
        let s = list(100, 10, 20, 25);
        assert_eq!(s.window(), 20..30);
    }

    #[test]
    fn scroll_page_keeps_the_cursor_screen_row() {
        // Cursor 3 rows into a 10-row window; a full page down keeps it 3 rows in.
        let mut s = list(100, 10, 0, 3);
        s.scroll_page(false, false);
        assert_eq!(s.scroll_offset, 10);
        assert_eq!(s.selected, 13);
    }

    #[test]
    fn fold_stack_restores_in_lifo_order() {
        // Collapse A (rebuild, push), collapse B (rebuild, push), then re-expand twice.
        let mut s = list(100, 10, 0, 0);
        s.note_rebuild(); // collapse A rebuild
        s.push_fold(5, 1);
        s.note_rebuild(); // collapse B rebuild
        s.push_fold(9, 2);

        s.note_rebuild(); // re-expand B rebuild
        assert_eq!(
            s.pop_fold(),
            Some((9, 2)),
            "last collapsed is restored first"
        );
        s.note_rebuild(); // re-expand A rebuild
        assert_eq!(s.pop_fold(), Some((5, 1)));
        // Stack is now empty.
        s.note_rebuild();
        assert_eq!(s.pop_fold(), None);
    }

    #[test]
    fn fold_stack_is_discarded_by_an_unrelated_rebuild() {
        let mut s = list(100, 10, 0, 0);
        s.note_rebuild(); // collapse rebuild
        s.push_fold(5, 1);

        // An unrelated list change (hide/search/jump) rebuilds without pushing...
        s.note_rebuild();
        // ...then the re-expand rebuilds. The gap is now 2, so the stack is invalidated.
        s.note_rebuild();
        assert_eq!(s.pop_fold(), None);
    }

    #[test]
    fn clear_folds_drops_the_stack() {
        let mut s = list(100, 10, 0, 0);
        s.note_rebuild();
        s.push_fold(5, 1);
        s.clear_folds();
        s.note_rebuild(); // re-expand rebuild
        assert_eq!(s.pop_fold(), None);
    }

    #[test]
    fn pop_fold_clamps_the_line_to_the_current_list() {
        // The saved line is past the end of a now-shorter list: it is clamped to the last line.
        let mut s = list(3, 10, 0, 0);
        s.note_rebuild();
        s.push_fold(50, 7);
        s.note_rebuild();
        assert_eq!(s.pop_fold(), Some((2, 7)));
    }
}
