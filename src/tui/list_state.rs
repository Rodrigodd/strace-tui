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
        }
    }

    pub fn len(&self) -> usize {
        self.lines.len()
    }

    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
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
