use super::file_list::{FileAction, FileCtx, FileTabState};
use super::process_graph::ProcessGraph;
use super::process_list::{ProcessAction, ProcessTabState};
use crate::parser::{
    Addr2LineResolver, FileAnalysis, ResourceRef, SummaryStats, SyscallEntry, analyze_files,
    split_arguments,
};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::layout::{Position, Rect};
use std::collections::HashSet;

/// What `toggle_current_visibility` hides
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HideTarget {
    Syscall,
    Process,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Syscalls,
    Processes,
    Files,
}

impl Tab {
    pub const ALL: [Tab; 3] = [Tab::Syscalls, Tab::Processes, Tab::Files];

    pub fn title(self) -> &'static str {
        match self {
            Tab::Syscalls => "1 Syscalls",
            Tab::Processes => "2 Processes",
            Tab::Files => "3 Files",
        }
    }
}

pub const MAX_TREE_DEPTH: usize = 4;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeElement {
    Null,       // Terminator for the prefix array
    Space,      // "  " Spacing
    Vertical,   // "│ " parent has siblings
    Branch,     // "├ " middle child
    LastBranch, // "└ " last child
}

pub type TreePrefix = [TreeElement; MAX_TREE_DEPTH];

#[derive(Debug, Clone)]
pub enum DisplayLine {
    SyscallHeader {
        entry_idx: usize,
        is_hidden: bool,
        is_search_match: bool,
    },
    ArgumentsHeader {
        entry_idx: usize,
        tree_prefix: TreePrefix,
        is_search_match: bool,
    },
    ArgumentLine {
        entry_idx: usize,
        arg_idx: usize,
        tree_prefix: TreePrefix,
        is_search_match: bool,
    },
    ReturnValue {
        entry_idx: usize,
        tree_prefix: TreePrefix,
        is_search_match: bool,
    },
    Error {
        entry_idx: usize,
        tree_prefix: TreePrefix,
        is_search_match: bool,
    },
    Duration {
        entry_idx: usize,
        tree_prefix: TreePrefix,
        is_search_match: bool,
    },
    Signal {
        entry_idx: usize,
        tree_prefix: TreePrefix,
        is_search_match: bool,
    },
    Exit {
        entry_idx: usize,
        tree_prefix: TreePrefix,
        is_search_match: bool,
    },
    EntryReference {
        entry_idx: usize,
        tree_prefix: TreePrefix,
        is_search_match: bool,
    },
    BacktraceHeader {
        entry_idx: usize,
        tree_prefix: TreePrefix,
        is_search_match: bool,
    },
    BacktraceFrame {
        entry_idx: usize,
        frame_idx: usize,
        tree_prefix: TreePrefix,
        is_search_match: bool,
    },
    BacktraceResolved {
        entry_idx: usize,
        frame_idx: usize,
        resolved_idx: usize,
        tree_prefix: TreePrefix,
        is_search_match: bool,
    },
}

impl DisplayLine {
    fn entry_idx(&self) -> usize {
        match self {
            DisplayLine::SyscallHeader { entry_idx, .. } => *entry_idx,
            DisplayLine::ArgumentsHeader { entry_idx, .. } => *entry_idx,
            DisplayLine::ArgumentLine { entry_idx, .. } => *entry_idx,
            DisplayLine::ReturnValue { entry_idx, .. } => *entry_idx,
            DisplayLine::Error { entry_idx, .. } => *entry_idx,
            DisplayLine::Duration { entry_idx, .. } => *entry_idx,
            DisplayLine::Signal { entry_idx, .. } => *entry_idx,
            DisplayLine::Exit { entry_idx, .. } => *entry_idx,
            DisplayLine::EntryReference { entry_idx, .. } => *entry_idx,
            DisplayLine::BacktraceHeader { entry_idx, .. } => *entry_idx,
            DisplayLine::BacktraceFrame { entry_idx, .. } => *entry_idx,
            DisplayLine::BacktraceResolved { entry_idx, .. } => *entry_idx,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterTab {
    Syscalls,
    Processes,
    Files,
}

impl FilterTab {
    pub const ALL: [FilterTab; 3] = [FilterTab::Syscalls, FilterTab::Processes, FilterTab::Files];

    /// Position in `ALL`, used to index the modal's per-tab saved positions
    pub fn index(self) -> usize {
        match self {
            FilterTab::Syscalls => 0,
            FilterTab::Processes => 1,
            FilterTab::Files => 2,
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            FilterTab::Syscalls => "1 Syscalls",
            FilterTab::Processes => "2 Processes",
            FilterTab::Files => "3 Files",
        }
    }
}

pub struct FilterModalState {
    pub syscall_list: Vec<(String, usize)>, // (syscall_name, count)
    /// Tab being shown; kept when the modal is closed so it reopens on it
    pub active_tab: FilterTab,
    /// Position in the active tab's list
    pub selected_index: usize,
    pub scroll_offset: usize,
    /// Saved (selected_index, scroll_offset) for every tab, indexed by `FilterTab::index`.
    /// The active tab's live position is in `selected_index`/`scroll_offset`; the others
    /// are swapped in and out of here on `set_filter_tab`.
    pub positions: [(usize, usize); 3],
}

pub struct SearchState {
    pub active: bool,
    pub query: String,
    pub matches: Vec<usize>,      // Indices of matching display lines
    pub current_match_idx: usize, // Index into matches vec
    pub original_position: usize, // Position before search (for Esc)
    pub original_scroll: usize,   // Scroll offset before search
}

impl SearchState {
    pub fn new() -> Self {
        Self {
            active: false,
            query: String::new(),
            matches: Vec::new(),
            current_match_idx: 0,
            original_position: 0,
            original_scroll: 0,
        }
    }
}

/// State owned by the Syscalls tab: the flattened `DisplayLine` tree, its selection/scroll
/// position, the fold sets, and the tab's own search. Mirrors `ProcessTabState` / `FileTabState`
/// so all three tabs expose the same list surface. The shared data the tab renders against
/// (`entries`, `files`, `process_graph`, the `hidden_*` sets) stays on `App`; the methods that
/// coordinate the Syscalls tab with that data also stay on `App` and reach this state through
/// `self.syscall_tab`.
pub struct SyscallTabState {
    pub display_lines: Vec<DisplayLine>,
    pub selected_line: usize,
    pub scroll_offset: usize,
    pub expanded_items: HashSet<usize>,
    pub expanded_arguments: HashSet<usize>,
    pub expanded_backtraces: HashSet<usize>,
    pub last_visible_height: usize,
    /// Remember position before collapse, for the right-arrow re-expand
    pub last_collapsed_position: Option<usize>,
    /// Remember scroll_offset before collapse
    pub last_collapsed_scroll: Option<usize>,
    pub search_state: SearchState,
    /// Ghost mode: show hidden syscalls dimmed instead of removing them
    pub show_hidden: bool,
}

impl SyscallTabState {
    pub fn new() -> Self {
        Self {
            display_lines: Vec::new(),
            selected_line: 0,
            scroll_offset: 0,
            expanded_items: HashSet::new(),
            expanded_arguments: HashSet::new(),
            expanded_backtraces: HashSet::new(),
            last_visible_height: 20,
            last_collapsed_position: None,
            last_collapsed_scroll: None,
            search_state: SearchState::new(),
            show_hidden: false,
        }
    }
}

impl Default for SyscallTabState {
    fn default() -> Self {
        Self::new()
    }
}

pub struct App {
    // Data
    pub entries: Vec<SyscallEntry>,
    pub resolver: Addr2LineResolver,
    pub summary: SummaryStats,
    pub file_path: Option<String>,
    pub process_graph: ProcessGraph,
    /// Files, pipes, sockets, ... touched by the trace
    pub files: FileAnalysis,

    // Filter state
    pub hidden_syscalls: HashSet<String>,
    /// Hidden processes, shared by the Syscalls, Processes and Files tabs
    pub hidden_pids: HashSet<u32>,
    /// Hidden resources (indices into `files.resources`), set from the Files tab
    pub hidden_resources: HashSet<usize>,
    /// Cache of entry indices hidden because every resource they touch is hidden.
    /// Rebuilt by `recompute_hidden_file_entries` whenever `hidden_resources` changes.
    pub hidden_file_entries: HashSet<usize>,
    pub show_filter_modal: bool,
    pub filter_modal_state: FilterModalState,

    // Search state
    pub modal_search_state: SearchState,

    // Tabs
    pub syscall_tab: SyscallTabState,
    pub active_tab: Tab,
    pub process_tab: ProcessTabState,
    pub files_tab: FileTabState,
    pub tab_hitboxes: Vec<(Rect, Tab)>, // Filled when drawing the tab bar
    pub modal_tab_hitboxes: Vec<(Rect, FilterTab)>, // Filled when drawing the filter modal
    /// Area of the main list, recorded each draw so a mouse click's row can be mapped to a
    /// display-line index. Covers whichever tab's list is currently drawn.
    pub list_area: Rect,
    /// Display-line index currently under the mouse pointer, if any. Drives the hover highlight
    /// and (on jumpable Syscalls-tab rows) the link-style underline. Updated on every mouse-move
    /// and cleared when the pointer leaves the list.
    pub hovered_line: Option<usize>,

    // Flags
    pub should_quit: bool,
    pub show_help: bool,
    pub pending_editor_open: Option<(String, u32, Option<u32>)>, // (file, line, column)
}

impl App {
    pub fn new(
        entries: Vec<SyscallEntry>,
        summary: SummaryStats,
        file_path: Option<String>,
        syscall_filter: Option<String>,
    ) -> Self {
        let process_graph = ProcessGraph::build(&entries);
        let process_tab = ProcessTabState::new(&entries, &process_graph);
        let files = analyze_files(&entries);
        let files_tab = FileTabState::new(&FileCtx {
            files: &files,
            entries: &entries,
            hidden_syscalls: &HashSet::new(),
            hidden_pids: &HashSet::new(),
            hidden_resources: &HashSet::new(),
        });

        // Build syscall list for filter modal
        let mut syscall_counts: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();
        for entry in &entries {
            if !entry.syscall_name.is_empty() {
                *syscall_counts
                    .entry(entry.syscall_name.clone())
                    .or_insert(0) += 1;
            }
        }
        let mut syscall_list: Vec<(String, usize)> = syscall_counts.into_iter().collect();
        syscall_list.sort_by(|a, b| a.0.cmp(&b.0)); // Sort by name

        let mut hidden_syscalls = HashSet::new();

        // Apply initial syscall filter if provided
        if let Some(filter_expr) = syscall_filter {
            let mut expr = filter_expr.as_str();
            if let Some(stripped) = expr.strip_prefix("trace=") {
                expr = stripped;
            }

            let is_exclusive = expr.starts_with('!');
            let syscall_names: HashSet<&str> = if is_exclusive {
                expr[1..].split(',').collect()
            } else {
                expr.split(',').collect()
            };

            if is_exclusive {
                // Hide all syscalls IN the list
                for (name, _) in &syscall_list {
                    if syscall_names.contains(name.as_str()) {
                        hidden_syscalls.insert(name.clone());
                    }
                }
            } else {
                // Hide all syscalls NOT IN the list
                for (name, _) in &syscall_list {
                    if !syscall_names.contains(name.as_str()) {
                        hidden_syscalls.insert(name.clone());
                    }
                }
            }
        }

        let mut app = Self {
            entries,
            resolver: Addr2LineResolver::new(),
            summary,
            file_path,
            process_graph,
            files,
            hidden_syscalls,
            hidden_pids: HashSet::new(),
            hidden_resources: HashSet::new(),
            hidden_file_entries: HashSet::new(),
            show_filter_modal: false,
            filter_modal_state: FilterModalState {
                syscall_list,
                active_tab: FilterTab::Syscalls,
                selected_index: 0,
                scroll_offset: 0,
                positions: [(0, 0); 3],
            },
            modal_search_state: SearchState::new(),
            active_tab: Tab::Syscalls,
            syscall_tab: SyscallTabState::new(),
            process_tab,
            files_tab,
            tab_hitboxes: Vec::new(),
            modal_tab_hitboxes: Vec::new(),
            list_area: Rect::default(),
            hovered_line: None,
            should_quit: false,
            show_help: false,
            pending_editor_open: None,
        };
        app.rebuild_display_lines();
        app
    }

    pub fn update_visible_height(&mut self, height: usize) {
        self.syscall_tab.last_visible_height = height;
    }

    /// Converts TreePrefix array to display string. Each element renders to fixed-width string
    /// with spacing.
    pub fn tree_prefix_to_string(prefix: &TreePrefix) -> String {
        let mut result = String::new();

        // Add leading indentation (2 spaces)
        result.push_str("  ");

        // Render each tree element
        for &elem in prefix.iter() {
            match elem {
                TreeElement::Null => break,
                TreeElement::Space => result.push_str("   "),
                TreeElement::Vertical => result.push_str("│  "),
                TreeElement::Branch => result.push_str("├─ "),
                TreeElement::LastBranch => result.push_str("└─ "),
            }
        }

        result
    }

    /// Converts TreePrefix array to display string for headers (no horizontal line on last
    /// element). Headers need "├" or "└" without the horizontal to place arrow directly after.
    pub fn tree_prefix_to_string_header(prefix: &TreePrefix) -> String {
        let mut result = Self::tree_prefix_to_string(prefix);
        result.pop();
        result.pop();
        result
    }

    /// Builds tree prefix for a child item
    pub fn build_tree_prefix(parent_prefix: &TreePrefix, is_last_child: bool) -> TreePrefix {
        let mut prefix = *parent_prefix;

        // Find first empty slot
        let depth = prefix
            .iter()
            .position(|&e| e == TreeElement::Null)
            .unwrap_or(MAX_TREE_DEPTH);

        if depth >= MAX_TREE_DEPTH {
            return prefix; // Max depth reached
        }

        // Add appropriate branch element (rendering adds horizontal + space)
        prefix[depth] = if is_last_child {
            TreeElement::LastBranch
        } else {
            TreeElement::Branch
        };

        prefix
    }

    /// Builds base prefix for nested children. Replaces the parent's branch element with
    /// vertical/space continuation.
    pub fn build_nested_prefix(parent_prefix: &TreePrefix, parent_is_last: bool) -> TreePrefix {
        let mut prefix = *parent_prefix;

        if let Some(last) = prefix
            .iter_mut()
            .take_while(|&&mut e| e != TreeElement::Null)
            .last()
        {
            *last = if !parent_is_last {
                // Parent has siblings after, use vertical line
                TreeElement::Vertical
            } else {
                // Parent is last, use spaces
                TreeElement::Space
            };
        }

        prefix
    }

    fn rebuild_display_lines(&mut self) {
        // Remember which entry we're looking at before rebuilding
        let current_entry_idx =
            if self.syscall_tab.selected_line < self.syscall_tab.display_lines.len() {
                Some(self.syscall_tab.display_lines[self.syscall_tab.selected_line].entry_idx())
            } else {
                None
            };
        let cursor_screen_pos = self
            .syscall_tab
            .selected_line
            .saturating_sub(self.syscall_tab.scroll_offset);

        self.syscall_tab.display_lines.clear();

        for (idx, entry) in self.entries.iter().enumerate() {
            // Check if this syscall should be hidden
            let is_hidden = self.is_entry_hidden(idx);

            // Skip hidden items unless show_hidden is true
            if is_hidden && !self.syscall_tab.show_hidden {
                continue;
            }

            // Always add the syscall header
            self.syscall_tab
                .display_lines
                .push(DisplayLine::SyscallHeader {
                    entry_idx: idx,
                    is_hidden,
                    is_search_match: false,
                });

            // Add expanded details if item is expanded
            if self.syscall_tab.expanded_items.contains(&idx) {
                // Collect all top-level items to determine which is last
                let has_arguments = !entry.arguments.is_empty();
                let has_return = entry.return_value.is_some();
                let has_error = entry.errno.is_some();
                let has_duration = entry.duration.is_some();
                let has_signal = entry.signal.is_some();
                let has_exit = entry.exit_info.is_some();
                let has_reference =
                    entry.unfinished_entry_idx.is_some() || entry.resumed_entry_idx.is_some();
                let has_backtrace = !entry.backtrace.is_empty();

                let mut items = Vec::new();
                if has_arguments {
                    items.push("arguments");
                }
                if has_return {
                    items.push("return");
                }
                if has_error {
                    items.push("error");
                }
                if has_duration {
                    items.push("duration");
                }
                if has_signal {
                    items.push("signal");
                }
                if has_exit {
                    items.push("exit");
                }
                if has_reference {
                    items.push("reference");
                }
                if has_backtrace {
                    items.push("backtrace");
                }

                let total_items = items.len();

                // Base prefix: empty (leading spaces added during rendering)
                let base_prefix: TreePrefix = [TreeElement::Null; MAX_TREE_DEPTH];
                let mut item_idx = 0;

                // Arguments
                if has_arguments {
                    let is_last = item_idx == total_items - 1;
                    let prefix = Self::build_tree_prefix(&base_prefix, is_last);

                    self.syscall_tab
                        .display_lines
                        .push(DisplayLine::ArgumentsHeader {
                            entry_idx: idx,
                            tree_prefix: prefix,
                            is_search_match: false,
                        });

                    // Add arguments if expanded
                    if self.syscall_tab.expanded_arguments.contains(&idx) {
                        let args = split_arguments(&entry.arguments);
                        let nested_base = Self::build_nested_prefix(&prefix, is_last);

                        for (arg_idx, _arg) in args.iter().enumerate() {
                            let is_last_arg = arg_idx == args.len() - 1;
                            let arg_prefix = Self::build_tree_prefix(&nested_base, is_last_arg);

                            self.syscall_tab
                                .display_lines
                                .push(DisplayLine::ArgumentLine {
                                    entry_idx: idx,
                                    arg_idx,
                                    tree_prefix: arg_prefix,
                                    is_search_match: false,
                                });
                        }
                    }
                    item_idx += 1;
                }

                // Return value
                if has_return {
                    let is_last = item_idx == total_items - 1;
                    let prefix = Self::build_tree_prefix(&base_prefix, is_last);
                    self.syscall_tab
                        .display_lines
                        .push(DisplayLine::ReturnValue {
                            entry_idx: idx,
                            tree_prefix: prefix,
                            is_search_match: false,
                        });
                    item_idx += 1;
                }

                // Error
                if has_error {
                    let is_last = item_idx == total_items - 1;
                    let prefix = Self::build_tree_prefix(&base_prefix, is_last);
                    self.syscall_tab.display_lines.push(DisplayLine::Error {
                        entry_idx: idx,
                        tree_prefix: prefix,
                        is_search_match: false,
                    });
                    item_idx += 1;
                }

                // Duration
                if has_duration {
                    let is_last = item_idx == total_items - 1;
                    let prefix = Self::build_tree_prefix(&base_prefix, is_last);
                    self.syscall_tab.display_lines.push(DisplayLine::Duration {
                        entry_idx: idx,
                        tree_prefix: prefix,
                        is_search_match: false,
                    });
                    item_idx += 1;
                }

                // Signal
                if has_signal {
                    let is_last = item_idx == total_items - 1;
                    let prefix = Self::build_tree_prefix(&base_prefix, is_last);
                    self.syscall_tab.display_lines.push(DisplayLine::Signal {
                        entry_idx: idx,
                        tree_prefix: prefix,
                        is_search_match: false,
                    });
                    item_idx += 1;
                }

                // Exit
                if has_exit {
                    let is_last = item_idx == total_items - 1;
                    let prefix = Self::build_tree_prefix(&base_prefix, is_last);
                    self.syscall_tab.display_lines.push(DisplayLine::Exit {
                        entry_idx: idx,
                        tree_prefix: prefix,
                        is_search_match: false,
                    });
                    item_idx += 1;
                }

                // Entry Reference (for unfinished/resumed links)
                if has_reference {
                    let is_last = item_idx == total_items - 1;
                    let prefix = Self::build_tree_prefix(&base_prefix, is_last);
                    self.syscall_tab
                        .display_lines
                        .push(DisplayLine::EntryReference {
                            entry_idx: idx,
                            tree_prefix: prefix,
                            is_search_match: false,
                        });
                    item_idx += 1;
                }

                // Backtrace
                if has_backtrace {
                    let is_last = item_idx == total_items - 1;
                    let prefix = Self::build_tree_prefix(&base_prefix, is_last);

                    self.syscall_tab
                        .display_lines
                        .push(DisplayLine::BacktraceHeader {
                            entry_idx: idx,
                            tree_prefix: prefix,
                            is_search_match: false,
                        });

                    // Add backtrace frames if expanded
                    if self.syscall_tab.expanded_backtraces.contains(&idx) {
                        let nested_base = Self::build_nested_prefix(&prefix, is_last);

                        // Collect all frames (flattened with resolved frames replacing raw)
                        let mut all_frames: Vec<(usize, Option<usize>)> = Vec::new();

                        for (frame_idx, frame) in entry.backtrace.iter().enumerate() {
                            if let Some(resolved_frames) = &frame.resolved {
                                // Add all resolved frames (inlined + actual)
                                for resolved_idx in 0..resolved_frames.len() {
                                    all_frames.push((frame_idx, Some(resolved_idx)));
                                }
                            } else {
                                // Add raw unresolved frame
                                all_frames.push((frame_idx, None));
                            }
                        }

                        // Create display lines
                        for (idx_in_list, (frame_idx, resolved_idx_opt)) in
                            all_frames.iter().enumerate()
                        {
                            let is_last_in_list = idx_in_list == all_frames.len() - 1;
                            let item_prefix =
                                Self::build_tree_prefix(&nested_base, is_last_in_list);

                            if let Some(resolved_idx) = resolved_idx_opt {
                                self.syscall_tab.display_lines.push(
                                    DisplayLine::BacktraceResolved {
                                        entry_idx: idx,
                                        frame_idx: *frame_idx,
                                        resolved_idx: *resolved_idx,
                                        tree_prefix: item_prefix,
                                        is_search_match: false,
                                    },
                                );
                            } else {
                                self.syscall_tab
                                    .display_lines
                                    .push(DisplayLine::BacktraceFrame {
                                        entry_idx: idx,
                                        frame_idx: *frame_idx,
                                        tree_prefix: item_prefix,
                                        is_search_match: false,
                                    });
                            }
                        }
                    }
                }
            }
        }

        // Clamp selection to valid range
        if self.syscall_tab.selected_line >= self.syscall_tab.display_lines.len()
            && !self.syscall_tab.display_lines.is_empty()
        {
            self.syscall_tab.selected_line = self.syscall_tab.display_lines.len() - 1;
        }

        // Update search matches if search is active (without moving cursor)
        if !self.syscall_tab.search_state.matches.is_empty() {
            self.update_search_matches_internal(false);
        }

        // Restore cursor to the same entry
        if let Some(entry_idx) = current_entry_idx
            && self
                .syscall_tab
                .display_lines
                .get(self.syscall_tab.selected_line)
                .is_none_or(|x| x.entry_idx() != entry_idx)
        {
            self.syscall_tab.selected_line = self
                .syscall_tab
                .display_lines
                .iter()
                .position(|line| line.entry_idx() >= entry_idx)
                .unwrap_or(0);

            // Restore cursor screen position
            self.syscall_tab.scroll_offset = self
                .syscall_tab
                .selected_line
                .saturating_sub(cursor_screen_pos);
        }

        // Hidden syscalls or processes may have changed
        self.files_tab.dirty = true;
    }

    /// Run `f` with the Files tab state and what it needs from the app
    fn with_files_tab<R>(&mut self, f: impl FnOnce(&mut FileTabState, &FileCtx) -> R) -> R {
        let ctx = FileCtx {
            files: &self.files,
            entries: &self.entries,
            hidden_syscalls: &self.hidden_syscalls,
            hidden_pids: &self.hidden_pids,
            hidden_resources: &self.hidden_resources,
        };
        f(&mut self.files_tab, &ctx)
    }

    /// Rebuild the Files tab if hidden syscalls or processes changed since it was built
    pub fn sync_files_tab(&mut self) {
        if self.files_tab.dirty {
            self.with_files_tab(|tab, ctx| tab.rebuild_display_lines(ctx));
        }
    }

    /// Switch to the Files tab with the access of `entry_idx` to a resource selected
    pub fn jump_to_file(&mut self, entry_idx: usize, resource_ref: ResourceRef) {
        // Accesses of split syscalls are recorded on their first half
        let access_idx = self
            .entries
            .get(entry_idx)
            .and_then(|e| e.unfinished_entry_idx.filter(|_| e.is_resumed))
            .unwrap_or(entry_idx);
        self.sync_files_tab();
        self.with_files_tab(|tab, ctx| {
            tab.go_to_access(
                ctx,
                resource_ref.resource,
                resource_ref.lifetime,
                access_idx,
            )
        });
        self.active_tab = Tab::Files;
    }

    /// Resources referenced by the selected argument or return value line
    fn selected_resource_ref(&self) -> Option<(usize, ResourceRef)> {
        let (entry_idx, arg_idx) = match self
            .syscall_tab
            .display_lines
            .get(self.syscall_tab.selected_line)?
        {
            DisplayLine::ArgumentLine {
                entry_idx, arg_idx, ..
            } => (*entry_idx, Some(*arg_idx)),
            DisplayLine::ReturnValue { entry_idx, .. } => (*entry_idx, None),
            _ => return None,
        };
        let r = self
            .files
            .refs(entry_idx)
            .iter()
            .find(|r| r.arg_idx == arg_idx)?;
        Some((entry_idx, *r))
    }

    /// For a Syscalls-tab display line, the entry a click/Enter would JUMP to, if any. A line
    /// jumps when it is a resource reference (an argument or return value naming a file/socket) or
    /// a split-syscall reference pointing at the other half. Foldable headers and plain lines
    /// return `None` because they toggle or do nothing rather than jump.
    pub(super) fn line_jump_target(&self, line_idx: usize) -> Option<usize> {
        match self.syscall_tab.display_lines.get(line_idx)? {
            DisplayLine::ArgumentLine {
                entry_idx, arg_idx, ..
            } => self
                .files
                .refs(*entry_idx)
                .iter()
                .find(|r| r.arg_idx == Some(*arg_idx))
                .map(|_| *entry_idx),
            DisplayLine::ReturnValue { entry_idx, .. } => self
                .files
                .refs(*entry_idx)
                .iter()
                .find(|r| r.arg_idx.is_none())
                .map(|_| *entry_idx),
            DisplayLine::EntryReference { entry_idx, .. } => {
                let entry = self.entries.get(*entry_idx)?;
                entry.unfinished_entry_idx.or(entry.resumed_entry_idx)
            }
            _ => None,
        }
    }

    /// Column width of a Syscalls-tab line's tree prefix, i.e. the first screen column of its text
    /// glyphs. The jumpable line types all render the plain (non-header) prefix followed by their
    /// text, so this marks where the clickable/underlined text begins.
    fn line_prefix_width(&self, line_idx: usize) -> Option<usize> {
        let prefix = match self.syscall_tab.display_lines.get(line_idx)? {
            DisplayLine::ArgumentLine { tree_prefix, .. }
            | DisplayLine::ReturnValue { tree_prefix, .. }
            | DisplayLine::EntryReference { tree_prefix, .. } => tree_prefix,
            _ => return None,
        };
        Some(Self::tree_prefix_to_string(prefix).chars().count())
    }

    /// Whether screen column `x` falls on the text glyphs of the Syscalls-tab line at `line_idx`
    /// (at or past the end of its tree prefix), as opposed to the prefix columns.
    fn click_on_text_glyphs(&self, line_idx: usize, x: u16) -> bool {
        let Some(prefix_width) = self.line_prefix_width(line_idx) else {
            return false;
        };
        let text_start = self.list_area.x as usize + prefix_width;
        (x as usize) >= text_start
    }

    pub fn handle_event(&mut self, event: KeyEvent) {
        // Priority 1: Search mode
        if self.active_tab == Tab::Processes && self.process_tab.search_state.active {
            self.process_tab
                .handle_key(event, &self.entries, &self.hidden_pids);
            return;
        }
        if self.active_tab == Tab::Files && self.files_tab.search_state.active {
            self.sync_files_tab();
            self.with_files_tab(|tab, ctx| tab.handle_key(event, ctx));
            return;
        }
        if self.syscall_tab.search_state.active {
            self.handle_search_event(event);
            return;
        }

        // Priority 2: Filter modal
        if self.show_filter_modal {
            self.handle_filter_modal_event(event);
            return;
        }

        // Priority 3: Help screen
        if self.show_help {
            if matches!(event.code, KeyCode::Char('?') | KeyCode::Esc) {
                self.show_help = false;
            }
            return;
        }

        let ctrl = event.modifiers.contains(KeyModifiers::CONTROL);

        // Keys shared by all tabs
        match event.code {
            KeyCode::Char('q') | KeyCode::Char('Q') => {
                self.should_quit = true;
                return;
            }
            KeyCode::Char('c') if ctrl => {
                self.should_quit = true;
                return;
            }
            KeyCode::Char('?') => {
                self.show_help = true;
                return;
            }
            KeyCode::Char('1') => {
                self.active_tab = Tab::Syscalls;
                return;
            }
            KeyCode::Char('2') => {
                self.active_tab = Tab::Processes;
                return;
            }
            KeyCode::Char('3') => {
                self.active_tab = Tab::Files;
                return;
            }
            _ => {}
        }

        if self.active_tab == Tab::Files {
            self.sync_files_tab();
            match self.with_files_tab(|tab, ctx| tab.handle_key(event, ctx)) {
                FileAction::None => {}
                FileAction::JumpToEntry(idx) => self.jump_to_entry(idx),
                FileAction::ToggleHidden(resource) => {
                    let hidden = !self.hidden_resources.contains(&resource);
                    self.set_resource_hidden(resource, hidden);
                }
                FileAction::OpenFilterModal => {
                    self.open_filter_modal();
                    self.set_filter_tab(FilterTab::Files);
                }
            }
            return;
        }

        if self.active_tab == Tab::Processes {
            match self
                .process_tab
                .handle_key(event, &self.entries, &self.hidden_pids)
            {
                ProcessAction::None => {}
                ProcessAction::JumpToEntry(idx) => self.jump_to_entry(idx),
                ProcessAction::ToggleHidden(pid) => {
                    let hidden = !self.hidden_pids.contains(&pid);
                    self.set_pid_hidden(pid, hidden);
                }
                ProcessAction::OpenFilterModal => {
                    self.open_filter_modal();
                    self.set_filter_tab(FilterTab::Processes);
                }
            }
            return;
        }

        match event.code {
            // Filter controls
            KeyCode::Char('h') => {
                self.toggle_current_visibility(HideTarget::Syscall);
            }
            KeyCode::Char('p') => {
                self.toggle_current_visibility(HideTarget::Process);
            }
            KeyCode::Char('H') => {
                self.open_filter_modal();
            }
            KeyCode::Char('.') => {
                self.toggle_show_hidden();
            }

            // Navigation
            KeyCode::Up | KeyCode::Char('k') if ctrl => {
                self.move_prev_entry();
            }
            KeyCode::Down | KeyCode::Char('j') if ctrl => {
                self.move_next_entry();
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.move_up();
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.move_down();
            }
            KeyCode::PageUp => {
                self.scroll_page(true, false);
            }
            KeyCode::PageDown => {
                self.scroll_page(false, false);
            }
            KeyCode::Char('u') if event.modifiers.contains(KeyModifiers::CONTROL) => {
                self.scroll_page(true, true);
            }
            KeyCode::Char('d') if event.modifiers.contains(KeyModifiers::CONTROL) => {
                self.scroll_page(false, true);
            }
            KeyCode::Home | KeyCode::Char('g') => {
                self.syscall_tab.selected_line = 0;
            }
            KeyCode::End | KeyCode::Char('G') if !self.syscall_tab.display_lines.is_empty() => {
                self.syscall_tab.selected_line = self.syscall_tab.display_lines.len() - 1;
            }

            // Expand/Collapse
            KeyCode::Enter | KeyCode::Char(' ') => {
                self.toggle_current_line();
            }
            KeyCode::Left => {
                self.collapse_deepest();
            }
            KeyCode::Right => {
                self.expand_current();
            }
            KeyCode::Char('e') => {
                self.expand_all();
            }
            KeyCode::Char('c') if !event.modifiers.contains(KeyModifiers::CONTROL) => {
                self.collapse_all();
            }

            // Search controls
            KeyCode::Char('/') => {
                self.start_search();
            }
            KeyCode::Char('n') if !self.syscall_tab.search_state.query.is_empty() => {
                self.search_next();
            }
            KeyCode::Char('N') if !self.syscall_tab.search_state.query.is_empty() => {
                self.search_previous();
            }

            _ => {}
        }
    }

    pub fn handle_mouse(&mut self, event: MouseEvent) {
        match event.kind {
            MouseEventKind::Down(MouseButton::Left) => {
                let pos = Position::new(event.column, event.row);
                if self.show_filter_modal {
                    if let Some(&(_, tab)) = self
                        .modal_tab_hitboxes
                        .iter()
                        .find(|(rect, _)| rect.contains(pos))
                    {
                        self.set_filter_tab(tab);
                    }
                    return;
                }
                // A tab-bar click switches tabs regardless of which list is active.
                if let Some(&(_, tab)) = self
                    .tab_hitboxes
                    .iter()
                    .find(|(rect, _)| rect.contains(pos))
                {
                    self.active_tab = tab;
                    return;
                }
                // A click inside the list selects that row and activates it (toggle fold / jump),
                // mirroring the Enter key.
                if self.list_area.contains(pos) {
                    self.click_list_row(pos);
                }
            }
            MouseEventKind::Moved => {
                let pos = Position::new(event.column, event.row);
                self.update_hover(pos);
            }
            MouseEventKind::ScrollUp => self.scroll_wheel(true),
            MouseEventKind::ScrollDown => self.scroll_wheel(false),
            _ => {}
        }
    }

    /// Track the row under the pointer for hover highlighting. Set to the display-line index when
    /// the pointer is over a list row, cleared otherwise. The filter modal owns its own surface,
    /// so no hover is tracked while it is open.
    fn update_hover(&mut self, pos: Position) {
        let hovered = if self.show_filter_modal || !self.list_area.contains(pos) {
            None
        } else {
            let (scroll_offset, len) = self.active_list_metrics();
            row_to_index(pos.y, &self.list_area, scroll_offset, len)
        };
        self.hovered_line = hovered;
    }

    /// `(scroll_offset, line_count)` of whichever tab's list is currently drawn.
    fn active_list_metrics(&self) -> (usize, usize) {
        match self.active_tab {
            Tab::Syscalls => (
                self.syscall_tab.scroll_offset,
                self.syscall_tab.display_lines.len(),
            ),
            Tab::Processes => (
                self.process_tab.scroll_offset,
                self.process_tab.display_lines.len(),
            ),
            Tab::Files => (
                self.files_tab.scroll_offset,
                self.files_tab.display_lines.len(),
            ),
        }
    }

    /// Scroll the active tab's viewport by a few lines without changing which item is selected,
    /// except to keep the selection within the visible window (the renderer snaps `scroll_offset`
    /// back to the selection otherwise, so the cursor must stay inside the window).
    fn scroll_wheel(&mut self, up: bool) {
        const WHEEL_LINES: usize = 3;
        match self.active_tab {
            Tab::Syscalls => {
                let len = self.syscall_tab.display_lines.len();
                let height = self.syscall_tab.last_visible_height;
                scroll_viewport(
                    &mut self.syscall_tab.scroll_offset,
                    &mut self.syscall_tab.selected_line,
                    len,
                    height,
                    up,
                    WHEEL_LINES,
                );
            }
            Tab::Processes => self.process_tab.scroll_wheel(up, WHEEL_LINES),
            Tab::Files => self.files_tab.scroll_wheel(up, WHEEL_LINES),
        }
    }

    /// Handle a left-click at `pos` inside the list: select the clicked row, then activate it like
    /// the Enter key. A row that would JUMP (a resource reference or a split-syscall reference)
    /// only does so when the click lands on its text glyphs, not on the tree-prefix columns; a
    /// foldable header toggles wherever it is clicked. A click past the last row is ignored.
    fn click_list_row(&mut self, pos: Position) {
        let tab = self.active_tab;
        if tab == Tab::Files {
            self.sync_files_tab();
        }
        let (scroll_offset, len) = self.active_list_metrics();
        let Some(idx) = row_to_index(pos.y, &self.list_area, scroll_offset, len) else {
            return;
        };

        match tab {
            Tab::Syscalls => {
                self.syscall_tab.selected_line = idx;
                // A jumpable row only jumps when the click is on its text glyphs. Other rows
                // (headers) toggle regardless of column.
                if self.line_jump_target(idx).is_some() && !self.click_on_text_glyphs(idx, pos.x) {
                    return;
                }
                self.toggle_current_line();
            }
            Tab::Processes => {
                self.process_tab.selected_line = idx;
                match self
                    .process_tab
                    .activate_current(&self.entries, &self.hidden_pids)
                {
                    ProcessAction::None => {}
                    ProcessAction::JumpToEntry(idx) => self.jump_to_entry(idx),
                    ProcessAction::ToggleHidden(pid) => {
                        let hidden = !self.hidden_pids.contains(&pid);
                        self.set_pid_hidden(pid, hidden);
                    }
                    ProcessAction::OpenFilterModal => {
                        self.open_filter_modal();
                        self.set_filter_tab(FilterTab::Processes);
                    }
                }
            }
            Tab::Files => {
                self.files_tab.selected_line = idx;
                match self.with_files_tab(|tab, ctx| tab.activate_current(ctx)) {
                    FileAction::None => {}
                    FileAction::JumpToEntry(idx) => self.jump_to_entry(idx),
                    FileAction::ToggleHidden(resource) => {
                        let hidden = !self.hidden_resources.contains(&resource);
                        self.set_resource_hidden(resource, hidden);
                    }
                    FileAction::OpenFilterModal => {
                        self.open_filter_modal();
                        self.set_filter_tab(FilterTab::Files);
                    }
                }
            }
        }
    }

    /// Switch to the Syscalls tab with the given entry selected, showing hidden syscalls as
    /// ghosts if the entry is hidden.
    pub fn jump_to_entry(&mut self, entry_idx: usize) {
        let Some(_entry) = self.entries.get(entry_idx) else {
            return;
        };
        if !self.syscall_tab.show_hidden && self.is_entry_hidden(entry_idx) {
            self.syscall_tab.show_hidden = true;
            self.rebuild_display_lines();
        }

        let pos = self
            .syscall_tab.display_lines
            .iter()
            .position(|line| matches!(line, DisplayLine::SyscallHeader { entry_idx: idx, .. } if *idx == entry_idx))
            .or_else(|| {
                self.syscall_tab.display_lines
                    .iter()
                    .position(|line| line.entry_idx() >= entry_idx)
            });
        if let Some(pos) = pos {
            self.syscall_tab.last_collapsed_position = None;
            self.syscall_tab.last_collapsed_scroll = None;
            self.syscall_tab.selected_line = pos;
            // Center the target on screen
            self.syscall_tab.scroll_offset =
                pos.saturating_sub(self.syscall_tab.last_visible_height / 2);
        }
        self.active_tab = Tab::Syscalls;
    }

    fn move_up(&mut self) {
        self.syscall_tab.last_collapsed_position = None; // Clear memory on navigation
        self.syscall_tab.last_collapsed_scroll = None;
        if self.syscall_tab.selected_line > 0 {
            self.syscall_tab.selected_line -= 1;
        }
    }

    fn move_down(&mut self) {
        self.syscall_tab.last_collapsed_position = None; // Clear memory on navigation
        self.syscall_tab.last_collapsed_scroll = None;
        if self.syscall_tab.selected_line + 1 < self.syscall_tab.display_lines.len() {
            self.syscall_tab.selected_line += 1;
        }
    }

    /// Move to the previous visible syscall entry made by the same PID as the currently selected
    /// entry. If already on the first entry for that PID, do nothing.
    fn move_prev_entry(&mut self) {
        let Some(current_pid) = self
            .syscall_tab
            .display_lines
            .get(self.syscall_tab.selected_line)
            .and_then(|line| self.entries.get(line.entry_idx()).map(|entry| entry.pid))
        else {
            log::error!(
                "Select line {} is out of bounds or has no corresponding entry",
                self.syscall_tab.selected_line
            );
            debug_assert!(
                false,
                "Selected line {} is invalid during move_prev_entry",
                self.syscall_tab.selected_line
            );
            return;
        };

        let mut pos = self.syscall_tab.selected_line;

        // find the entry header
        while pos > 0 {
            if let Some(line) = self.syscall_tab.display_lines.get(pos)
                && let DisplayLine::SyscallHeader { .. } = line
            {
                break;
            }
            pos -= 1;
        }

        pos = pos.saturating_sub(1);

        while pos > 0 {
            if let Some(line) = self.syscall_tab.display_lines.get(pos)
                && let DisplayLine::SyscallHeader { .. } = line
                && let Some(entry) = self.entries.get(line.entry_idx())
                && entry.pid == current_pid
            {
                self.syscall_tab.last_collapsed_position = None;
                self.syscall_tab.last_collapsed_scroll = None;
                self.syscall_tab.selected_line = pos;
                return;
            }
            pos -= 1;
        }
    }

    /// Move to the next visible syscall entry made by the same PID as the currently selected
    /// entry. If already on the last entry for that PID, do nothing.
    fn move_next_entry(&mut self) {
        let Some(current_pid) = self
            .syscall_tab
            .display_lines
            .get(self.syscall_tab.selected_line)
            .and_then(|line| self.entries.get(line.entry_idx()).map(|entry| entry.pid))
        else {
            log::error!(
                "Select line {} is out of bounds or has no corresponding entry",
                self.syscall_tab.selected_line
            );
            debug_assert!(
                false,
                "Selected line {} is invalid during move_next_entry",
                self.syscall_tab.selected_line
            );
            return;
        };

        let mut pos = self.syscall_tab.selected_line;

        // find the entry header
        while pos > 0 {
            if let Some(line) = self.syscall_tab.display_lines.get(pos)
                && let DisplayLine::SyscallHeader { .. } = line
            {
                break;
            }
            pos -= 1;
        }

        pos += 1;

        while pos < self.syscall_tab.display_lines.len() {
            if let Some(line) = self.syscall_tab.display_lines.get(pos)
                && let DisplayLine::SyscallHeader { .. } = line
                && let Some(entry) = self.entries.get(line.entry_idx())
                && entry.pid == current_pid
            {
                self.syscall_tab.last_collapsed_position = None;
                self.syscall_tab.last_collapsed_scroll = None;
                self.syscall_tab.selected_line = pos;
                return;
            }
            pos = pos.saturating_add(1);
        }
    }

    fn scroll_page(&mut self, up: bool, half: bool) {
        if self.syscall_tab.display_lines.is_empty() {
            return;
        }

        // Calculate scroll amount
        let page_size = if half {
            self.syscall_tab.last_visible_height / 2
        } else {
            self.syscall_tab.last_visible_height
        };

        if up {
            // Scroll up
            let scroll_amount = page_size.min(self.syscall_tab.scroll_offset);
            self.syscall_tab.scroll_offset =
                self.syscall_tab.scroll_offset.saturating_sub(scroll_amount);
            self.syscall_tab.selected_line =
                self.syscall_tab.selected_line.saturating_sub(scroll_amount);
        } else {
            // Scroll down
            let max_scroll = self
                .syscall_tab
                .display_lines
                .len()
                .saturating_sub(self.syscall_tab.last_visible_height);
            let scroll_amount =
                page_size.min(max_scroll.saturating_sub(self.syscall_tab.scroll_offset));
            self.syscall_tab.scroll_offset =
                (self.syscall_tab.scroll_offset + scroll_amount).min(max_scroll);
            self.syscall_tab.selected_line = (self.syscall_tab.selected_line + scroll_amount)
                .min(self.syscall_tab.display_lines.len().saturating_sub(1));
        }

        // Try to maintain cursor position on screen
        // Clamp selected_line to visible range
        let min_visible = self.syscall_tab.scroll_offset;
        let max_visible = (self.syscall_tab.scroll_offset + self.syscall_tab.last_visible_height)
            .min(self.syscall_tab.display_lines.len())
            .saturating_sub(1);

        if self.syscall_tab.selected_line < min_visible {
            self.syscall_tab.selected_line = min_visible;
        } else if self.syscall_tab.selected_line > max_visible {
            self.syscall_tab.selected_line = max_visible;
        }
    }

    fn adjust_scroll_after_expansion(&mut self, header_line: usize) {
        // Find the last line of the expanded item
        let entry_idx = self.syscall_tab.display_lines[header_line].entry_idx();

        // Find the last line that belongs to this entry
        let last_line = self
            .syscall_tab
            .display_lines
            .iter()
            .enumerate()
            .rev()
            .find(|(_, line)| line.entry_idx() == entry_idx)
            .map(|(idx, _)| idx)
            .unwrap_or(header_line);

        // Check if last_line is below the bottom of the screen
        let visible_bottom = self.syscall_tab.scroll_offset + self.syscall_tab.last_visible_height;

        if last_line + 1 > visible_bottom {
            // Need to scroll down to show the entire expanded item

            // Calculate how much we need to scroll to show last_line with 2-line gap
            let desired_bottom = last_line + 3; // last_line + 2 gap lines + 1 for indexing
            let needed_scroll = desired_bottom.saturating_sub(self.syscall_tab.last_visible_height);

            // But don't scroll so far that header_line goes above 2 lines from top
            let max_scroll = header_line.saturating_sub(2);

            // Also respect the maximum possible scroll
            let max_possible_scroll = self
                .syscall_tab
                .display_lines
                .len()
                .saturating_sub(self.syscall_tab.last_visible_height);

            // Use the minimum of all constraints
            self.syscall_tab.scroll_offset = needed_scroll.min(max_scroll).min(max_possible_scroll);
        }
    }

    fn toggle_current_line(&mut self) {
        if self.syscall_tab.selected_line >= self.syscall_tab.display_lines.len() {
            return;
        }

        // Arguments and return values referring to a file jump to it in the Files tab
        if let Some((entry_idx, resource_ref)) = self.selected_resource_ref() {
            self.jump_to_file(entry_idx, resource_ref);
            return;
        }

        // An unfinished/resumed reference jumps to the other half of the split syscall
        if let DisplayLine::EntryReference { entry_idx, .. } =
            &self.syscall_tab.display_lines[self.syscall_tab.selected_line]
        {
            let entry = &self.entries[*entry_idx];
            if let Some(linked_idx) = entry.unfinished_entry_idx.or(entry.resumed_entry_idx) {
                self.jump_to_entry(linked_idx);
            }
            return;
        }

        match &self.syscall_tab.display_lines[self.syscall_tab.selected_line] {
            DisplayLine::SyscallHeader { entry_idx, .. } => {
                // Toggle syscall expansion
                let idx = *entry_idx;
                if self.syscall_tab.expanded_items.contains(&idx) {
                    log::debug!("Collapsing syscall {}", idx);
                    self.syscall_tab.expanded_items.remove(&idx);
                    self.syscall_tab.expanded_backtraces.remove(&idx);
                } else {
                    // Save scroll position before expanding
                    log::debug!(
                        "Expanding syscall {}, saving scroll_offset={}",
                        idx,
                        self.syscall_tab.scroll_offset
                    );
                    self.syscall_tab.last_collapsed_scroll = Some(self.syscall_tab.scroll_offset);
                    let header_line = self.syscall_tab.selected_line;

                    self.syscall_tab.expanded_items.insert(idx);
                    self.rebuild_display_lines();

                    // Adjust scroll to show entire expanded item
                    self.adjust_scroll_after_expansion(header_line);
                    log::debug!(
                        "After expansion adjustment, scroll_offset={}",
                        self.syscall_tab.scroll_offset
                    );
                    return;
                }
                self.rebuild_display_lines();
            }
            DisplayLine::BacktraceHeader { entry_idx, .. } => {
                // Toggle backtrace expansion
                let idx = *entry_idx;
                if self.syscall_tab.expanded_backtraces.contains(&idx) {
                    log::debug!("Collapsing backtrace {}", idx);
                    self.syscall_tab.expanded_backtraces.remove(&idx);
                } else {
                    // Save scroll position before expanding
                    log::debug!(
                        "Expanding backtrace {}, saving scroll_offset={}",
                        idx,
                        self.syscall_tab.scroll_offset
                    );
                    self.syscall_tab.last_collapsed_scroll = Some(self.syscall_tab.scroll_offset);
                    let header_line = self.syscall_tab.selected_line;

                    self.syscall_tab.expanded_backtraces.insert(idx);
                    // Resolve on-demand
                    if let Some(entry) = self.entries.get_mut(idx)
                        && !entry.backtrace.is_empty()
                    {
                        let _ = self.resolver.resolve_frames(&mut entry.backtrace);
                    }
                    self.rebuild_display_lines();

                    // Adjust scroll to show entire expanded item
                    self.adjust_scroll_after_expansion(header_line);
                    log::debug!(
                        "After expansion adjustment, scroll_offset={}",
                        self.syscall_tab.scroll_offset
                    );
                    return;
                }
                self.rebuild_display_lines();
            }
            DisplayLine::ArgumentsHeader { entry_idx, .. } => {
                // Toggle arguments expansion
                let idx = *entry_idx;
                if self.syscall_tab.expanded_arguments.contains(&idx) {
                    log::debug!("Collapsing arguments {}", idx);
                    self.syscall_tab.expanded_arguments.remove(&idx);
                } else {
                    // Save scroll position before expanding
                    log::debug!(
                        "Expanding arguments {}, saving scroll_offset={}",
                        idx,
                        self.syscall_tab.scroll_offset
                    );
                    self.syscall_tab.last_collapsed_scroll = Some(self.syscall_tab.scroll_offset);
                    let header_line = self.syscall_tab.selected_line;

                    self.syscall_tab.expanded_arguments.insert(idx);
                    self.rebuild_display_lines();

                    // Adjust scroll to show entire expanded item
                    self.adjust_scroll_after_expansion(header_line);
                    log::debug!(
                        "After expansion adjustment, scroll_offset={}",
                        self.syscall_tab.scroll_offset
                    );
                    return;
                }
                self.rebuild_display_lines();
            }
            DisplayLine::BacktraceResolved {
                entry_idx,
                frame_idx,
                resolved_idx,
                ..
            } => {
                // Set pending editor open - will be handled by main loop
                let entry = &self.entries[*entry_idx];
                if let Some(frame) = entry.backtrace.get(*frame_idx)
                    && let Some(resolved_frames) = &frame.resolved
                    && let Some(resolved) = resolved_frames.get(*resolved_idx)
                {
                    self.pending_editor_open =
                        Some((resolved.file.clone(), resolved.line, resolved.column));
                }
            }
            _ => {
                // For other line types, do nothing on Enter
            }
        }
    }

    fn expand_current(&mut self) {
        if self.syscall_tab.selected_line >= self.syscall_tab.display_lines.len() {
            return;
        }

        let saved_position = self.syscall_tab.last_collapsed_position;

        log::debug!(
            "expand_current: selected_line={}, saved_position={:?}",
            self.syscall_tab.selected_line,
            saved_position
        );

        match &self.syscall_tab.display_lines[self.syscall_tab.selected_line] {
            DisplayLine::SyscallHeader { entry_idx, .. } => {
                // Expand syscall if not already expanded
                let idx = *entry_idx;
                if !self.syscall_tab.expanded_items.contains(&idx) {
                    log::debug!("Expanding syscall {}", idx);
                    let header_line = self.syscall_tab.selected_line;

                    // Save current scroll for future collapse (always save before expanding)
                    log::debug!(
                        "Saving scroll_offset={} for future collapse",
                        self.syscall_tab.scroll_offset
                    );
                    self.syscall_tab.last_collapsed_scroll = Some(self.syscall_tab.scroll_offset);

                    self.syscall_tab.expanded_items.insert(idx);
                    self.rebuild_display_lines();

                    // Restore cursor position if we just collapsed this
                    if let Some(saved_line) = saved_position
                        && saved_line < self.syscall_tab.display_lines.len()
                    {
                        log::debug!("Restoring cursor position to {}", saved_line);
                        self.syscall_tab.selected_line = saved_line;
                    }

                    // Always adjust scroll to show full list when expanding
                    log::debug!("Adjusting scroll after expansion");
                    self.adjust_scroll_after_expansion(header_line);
                    log::debug!(
                        "After expand_current (syscall), scroll_offset={}",
                        self.syscall_tab.scroll_offset
                    );
                }
            }
            DisplayLine::ArgumentsHeader { entry_idx, .. } => {
                // Expand arguments if not already expanded
                let idx = *entry_idx;
                if !self.syscall_tab.expanded_arguments.contains(&idx) {
                    log::debug!("Expanding arguments {}", idx);
                    let header_line = self.syscall_tab.selected_line;

                    // Save current scroll for future collapse (always save before expanding)
                    log::debug!(
                        "Saving scroll_offset={} for future collapse",
                        self.syscall_tab.scroll_offset
                    );
                    self.syscall_tab.last_collapsed_scroll = Some(self.syscall_tab.scroll_offset);

                    self.syscall_tab.expanded_arguments.insert(idx);
                    self.rebuild_display_lines();

                    // Restore cursor position if we just collapsed this
                    if let Some(saved_line) = saved_position
                        && saved_line < self.syscall_tab.display_lines.len()
                    {
                        log::debug!("Restoring cursor position to {}", saved_line);
                        self.syscall_tab.selected_line = saved_line;
                    }

                    // Always adjust scroll to show full list when expanding
                    log::debug!("Adjusting scroll after expansion");
                    self.adjust_scroll_after_expansion(header_line);
                    log::debug!(
                        "After expand_current (arguments), scroll_offset={}",
                        self.syscall_tab.scroll_offset
                    );
                }
            }
            DisplayLine::BacktraceHeader { entry_idx, .. } => {
                // Expand backtrace if not already expanded
                let idx = *entry_idx;
                if !self.syscall_tab.expanded_backtraces.contains(&idx) {
                    log::debug!("Expanding backtrace {}", idx);
                    let header_line = self.syscall_tab.selected_line;

                    // Save current scroll for future collapse (always save before expanding)
                    log::debug!(
                        "Saving scroll_offset={} for future collapse",
                        self.syscall_tab.scroll_offset
                    );
                    self.syscall_tab.last_collapsed_scroll = Some(self.syscall_tab.scroll_offset);

                    self.syscall_tab.expanded_backtraces.insert(idx);
                    // Resolve on-demand
                    if let Some(entry) = self.entries.get_mut(idx)
                        && !entry.backtrace.is_empty()
                    {
                        let _ = self.resolver.resolve_frames(&mut entry.backtrace);
                    }
                    self.rebuild_display_lines();

                    // Restore cursor position if we just collapsed this
                    if let Some(saved_line) = saved_position
                        && saved_line < self.syscall_tab.display_lines.len()
                    {
                        log::debug!("Restoring cursor position to {}", saved_line);
                        self.syscall_tab.selected_line = saved_line;
                    }

                    // Always adjust scroll to show full list when expanding
                    log::debug!("Adjusting scroll after expansion");
                    self.adjust_scroll_after_expansion(header_line);
                    log::debug!(
                        "After expand_current (backtrace), scroll_offset={}",
                        self.syscall_tab.scroll_offset
                    );
                }
            }
            _ => {
                // For other line types, do nothing
            }
        }

        // Only clear saved position if we used it (restored cursor)
        if saved_position.is_some() {
            log::debug!("Clearing saved position after restore");
            self.syscall_tab.last_collapsed_position = None;
        }
        // Keep last_collapsed_scroll for the next collapse
    }

    fn collapse_deepest(&mut self) {
        if self.syscall_tab.selected_line >= self.syscall_tab.display_lines.len() {
            return;
        }

        log::debug!(
            "collapse_deepest: selected_line={}, scroll_offset={}, last_collapsed_scroll={:?}",
            self.syscall_tab.selected_line,
            self.syscall_tab.scroll_offset,
            self.syscall_tab.last_collapsed_scroll
        );

        // Save current position for potential re-expansion with right arrow
        let saved_position = Some(self.syscall_tab.selected_line);

        // Get the saved scroll from before expansion (to restore it)
        let scroll_to_restore = self.syscall_tab.last_collapsed_scroll;

        // Collapse the deepest surrounding fold based on current line type
        match &self.syscall_tab.display_lines[self.syscall_tab.selected_line] {
            DisplayLine::ArgumentLine { entry_idx, .. } => {
                // In an argument line -> collapse arguments
                let idx = *entry_idx;
                log::debug!("Collapsing arguments {} from ArgumentLine", idx);
                self.syscall_tab.expanded_arguments.remove(&idx);
                self.rebuild_display_lines();

                // Move cursor to ArgumentsHeader
                self.syscall_tab.selected_line = self.syscall_tab.display_lines.iter()
                    .position(|line| matches!(line, DisplayLine::ArgumentsHeader { entry_idx: i, .. } if *i == idx))
                    .unwrap_or(self.syscall_tab.selected_line);
            }
            DisplayLine::BacktraceFrame { entry_idx, .. }
            | DisplayLine::BacktraceResolved { entry_idx, .. } => {
                // In a backtrace frame -> collapse backtrace
                let idx = *entry_idx;
                self.syscall_tab.expanded_backtraces.remove(&idx);
                self.rebuild_display_lines();

                // Move cursor to BacktraceHeader
                self.syscall_tab.selected_line = self.syscall_tab.display_lines.iter()
                    .position(|line| matches!(line, DisplayLine::BacktraceHeader { entry_idx: i, .. } if *i == idx))
                    .unwrap_or(self.syscall_tab.selected_line);
            }
            DisplayLine::ArgumentsHeader { entry_idx, .. } => {
                // On arguments header -> collapse arguments if expanded, else collapse syscall
                let idx = *entry_idx;
                if self.syscall_tab.expanded_arguments.contains(&idx) {
                    log::debug!("Collapsing arguments {} from ArgumentsHeader", idx);
                    self.syscall_tab.expanded_arguments.remove(&idx);
                    self.rebuild_display_lines();
                    // Already on header, no need to move
                } else {
                    // Arguments already collapsed, collapse the parent syscall
                    log::debug!(
                        "Arguments {} already collapsed, collapsing parent syscall",
                        idx
                    );
                    self.syscall_tab.expanded_items.remove(&idx);
                    self.syscall_tab.expanded_arguments.remove(&idx);
                    self.syscall_tab.expanded_backtraces.remove(&idx);
                    self.rebuild_display_lines();

                    // Move cursor to SyscallHeader
                    self.syscall_tab.selected_line = self.syscall_tab.display_lines.iter()
                        .position(|line| matches!(line, DisplayLine::SyscallHeader { entry_idx: i, .. } if *i == idx))
                        .unwrap_or(self.syscall_tab.selected_line);
                }
            }
            DisplayLine::BacktraceHeader { entry_idx, .. } => {
                // On backtrace header -> collapse backtrace if expanded, else collapse syscall
                let idx = *entry_idx;
                if self.syscall_tab.expanded_backtraces.contains(&idx) {
                    log::debug!("Collapsing backtrace {} from BacktraceHeader", idx);
                    self.syscall_tab.expanded_backtraces.remove(&idx);
                    self.rebuild_display_lines();
                    // Already on header, no need to move
                } else {
                    // Backtrace already collapsed, collapse the parent syscall
                    log::debug!(
                        "Backtrace {} already collapsed, collapsing parent syscall",
                        idx
                    );
                    self.syscall_tab.expanded_items.remove(&idx);
                    self.syscall_tab.expanded_arguments.remove(&idx);
                    self.syscall_tab.expanded_backtraces.remove(&idx);
                    self.rebuild_display_lines();

                    // Move cursor to SyscallHeader
                    self.syscall_tab.selected_line = self.syscall_tab.display_lines.iter()
                        .position(|line| matches!(line, DisplayLine::SyscallHeader { entry_idx: i, .. } if *i == idx))
                        .unwrap_or(self.syscall_tab.selected_line);
                }
            }
            DisplayLine::SyscallHeader { entry_idx, .. }
            | DisplayLine::ReturnValue { entry_idx, .. }
            | DisplayLine::Error { entry_idx, .. }
            | DisplayLine::Duration { entry_idx, .. }
            | DisplayLine::Signal { entry_idx, .. }
            | DisplayLine::Exit { entry_idx, .. }
            | DisplayLine::EntryReference { entry_idx, .. } => {
                // On syscall header or other top-level items -> collapse entire syscall
                let idx = *entry_idx;
                self.syscall_tab.expanded_items.remove(&idx);
                self.syscall_tab.expanded_arguments.remove(&idx);
                self.syscall_tab.expanded_backtraces.remove(&idx);
                self.rebuild_display_lines();

                // Move cursor to SyscallHeader
                self.syscall_tab.selected_line = self.syscall_tab.display_lines.iter()
                    .position(|line| matches!(line, DisplayLine::SyscallHeader { entry_idx: i, .. } if *i == idx))
                    .unwrap_or(self.syscall_tab.selected_line);
            }
        }

        // Restore the scroll position from before expansion
        if let Some(scroll) = scroll_to_restore {
            log::debug!(
                "Restoring scroll_offset from {} to {}",
                self.syscall_tab.scroll_offset,
                scroll
            );
            self.syscall_tab.scroll_offset = scroll;
        } else {
            log::debug!("No saved scroll to restore");
        }

        // Save position for potential re-expansion with right arrow
        self.syscall_tab.last_collapsed_position = saved_position;
        // Keep the scroll saved for re-expansion (don't change last_collapsed_scroll)
    }

    fn expand_all(&mut self) {
        // Remember which entry we're currently on and cursor position on screen
        let current_entry_idx =
            if self.syscall_tab.selected_line < self.syscall_tab.display_lines.len() {
                Some(self.syscall_tab.display_lines[self.syscall_tab.selected_line].entry_idx())
            } else {
                None
            };
        let cursor_screen_pos = self
            .syscall_tab
            .selected_line
            .saturating_sub(self.syscall_tab.scroll_offset);

        for i in 0..self.entries.len() {
            self.syscall_tab.expanded_items.insert(i);
        }
        self.rebuild_display_lines();

        // Restore cursor to the same entry
        if let Some(entry_idx) = current_entry_idx {
            self.syscall_tab.selected_line = self
                .syscall_tab
                .display_lines
                .iter()
                .position(|line| line.entry_idx() == entry_idx)
                .unwrap_or(0);

            // Restore cursor screen position
            self.syscall_tab.scroll_offset = self
                .syscall_tab
                .selected_line
                .saturating_sub(cursor_screen_pos);
        }
    }

    fn collapse_all(&mut self) {
        // Remember which entry we're currently on and cursor position on screen
        let current_entry_idx =
            if self.syscall_tab.selected_line < self.syscall_tab.display_lines.len() {
                Some(self.syscall_tab.display_lines[self.syscall_tab.selected_line].entry_idx())
            } else {
                None
            };
        let cursor_screen_pos = self
            .syscall_tab
            .selected_line
            .saturating_sub(self.syscall_tab.scroll_offset);

        self.syscall_tab.expanded_items.clear();
        self.syscall_tab.expanded_arguments.clear();
        self.syscall_tab.expanded_backtraces.clear();
        self.rebuild_display_lines();

        // Restore cursor to the same entry (should be header line)
        if let Some(entry_idx) = current_entry_idx {
            self.syscall_tab.selected_line = self
                .syscall_tab
                .display_lines
                .iter()
                .position(|line| line.entry_idx() == entry_idx)
                .unwrap_or(0);

            // Restore cursor screen position
            self.syscall_tab.scroll_offset = self
                .syscall_tab
                .selected_line
                .saturating_sub(cursor_screen_pos);
        }
    }

    // Filter management methods
    /// Whether an entry is hidden: by its syscall name, its process, or because
    /// every resource it touches is hidden.
    pub fn is_entry_hidden(&self, entry_idx: usize) -> bool {
        if self.hidden_file_entries.contains(&entry_idx) {
            return true;
        }
        let Some(entry) = self.entries.get(entry_idx) else {
            return false;
        };
        self.hidden_syscalls.contains(&entry.syscall_name) || self.hidden_pids.contains(&entry.pid)
    }

    /// Hide or show a process in every tab
    pub fn set_pid_hidden(&mut self, pid: u32, hidden: bool) {
        if hidden {
            self.hidden_pids.insert(pid);
        } else {
            self.hidden_pids.remove(&pid);
        }
        self.process_tab
            .rebuild_display_lines(&self.entries, &self.hidden_pids);
        self.rebuild_display_lines();
    }

    /// Hide or show a resource (and so every entry whose touched resources are all hidden)
    pub fn set_resource_hidden(&mut self, resource: usize, hidden: bool) {
        if hidden {
            self.hidden_resources.insert(resource);
        } else {
            self.hidden_resources.remove(&resource);
        }
        self.recompute_hidden_file_entries();
        self.rebuild_display_lines();
        self.files_tab.dirty = true;
    }

    /// Hide all resources if none is hidden, otherwise show all
    fn toggle_all_resources(&mut self) {
        let hide = self.hidden_resources.is_empty();
        if hide {
            self.hidden_resources = (0..self.files.resources.len()).collect();
        } else {
            self.hidden_resources.clear();
        }
        self.recompute_hidden_file_entries();
        self.rebuild_display_lines();
        self.files_tab.dirty = true;
    }

    /// Rebuild `hidden_file_entries` from `hidden_resources`: an entry is hidden only
    /// when it touches at least one resource and *every* resource it touches is hidden.
    fn recompute_hidden_file_entries(&mut self) {
        self.hidden_file_entries.clear();
        if self.hidden_resources.is_empty() {
            return;
        }
        for (&entry_idx, refs) in &self.files.by_entry {
            if !refs.is_empty()
                && refs
                    .iter()
                    .all(|r| self.hidden_resources.contains(&r.resource))
            {
                self.hidden_file_entries.insert(entry_idx);
            }
        }
    }

    /// Toggle the visibility of the selected entry's syscall name or process
    pub fn toggle_current_visibility(&mut self, target: HideTarget) {
        if self.syscall_tab.selected_line >= self.syscall_tab.display_lines.len() {
            return;
        }

        let entry_idx = self.syscall_tab.display_lines[self.syscall_tab.selected_line].entry_idx();
        let entry = &self.entries[entry_idx];
        let was_hiding = match target {
            HideTarget::Syscall => !self.hidden_syscalls.contains(&entry.syscall_name),
            HideTarget::Process => !self.hidden_pids.contains(&entry.pid),
        };

        // Save screen position (0 = top of screen, increases downward)
        let screen_position = self
            .syscall_tab
            .selected_line
            .saturating_sub(self.syscall_tab.scroll_offset);

        // Toggle visibility
        match target {
            HideTarget::Syscall => {
                let syscall_name = entry.syscall_name.clone();
                if !self.hidden_syscalls.remove(&syscall_name) {
                    self.hidden_syscalls.insert(syscall_name);
                }
                self.rebuild_display_lines();
            }
            HideTarget::Process => self.set_pid_hidden(entry.pid, was_hiding),
        }

        // If we're showing hidden items (ghost mode), the item is still visible
        // Just keep cursor on it
        if self.syscall_tab.show_hidden
            && let Some(new_line) = self
                .syscall_tab
                .display_lines
                .iter()
                .position(|line| line.entry_idx() == entry_idx)
        {
            self.syscall_tab.selected_line = new_line;
            self.syscall_tab.scroll_offset = new_line.saturating_sub(screen_position);
            return;
        }

        // If we just hid an item (and not in ghost mode), find next visible item
        if was_hiding && !self.syscall_tab.show_hidden {
            // Try to find next non-hidden line starting from next entry
            let next_line = self.find_next_visible_line_after(entry_idx);

            if let Some(line) = next_line {
                self.syscall_tab.selected_line = line;
            } else {
                // No visible line after, try from beginning
                self.syscall_tab.selected_line = self.find_first_visible_line().unwrap_or(0);
            }

            // Preserve screen position: adjust scroll to keep cursor at same vertical position
            self.syscall_tab.scroll_offset = self
                .syscall_tab
                .selected_line
                .saturating_sub(screen_position);

            // Clamp scroll_offset to valid range
            let max_scroll = self
                .syscall_tab
                .display_lines
                .len()
                .saturating_sub(self.syscall_tab.last_visible_height);
            self.syscall_tab.scroll_offset = self.syscall_tab.scroll_offset.min(max_scroll);
        } else {
            // Just unhid something, keep cursor clamped
            if self.syscall_tab.selected_line >= self.syscall_tab.display_lines.len()
                && !self.syscall_tab.display_lines.is_empty()
            {
                self.syscall_tab.selected_line = self.syscall_tab.display_lines.len() - 1;
            }
        }
    }

    fn find_next_visible_line_after(&self, entry_idx: usize) -> Option<usize> {
        // Find the first display line after entry_idx that belongs to a non-hidden entry
        self.syscall_tab
            .display_lines
            .iter()
            .enumerate()
            .find(|(_, line)| {
                let idx = line.entry_idx();
                idx > entry_idx && (self.syscall_tab.show_hidden || !self.is_entry_hidden(idx))
            })
            .map(|(i, _)| i)
    }

    fn find_first_visible_line(&self) -> Option<usize> {
        self.syscall_tab
            .display_lines
            .iter()
            .enumerate()
            .find(|(_, line)| {
                let idx = line.entry_idx();
                self.syscall_tab.show_hidden || !self.is_entry_hidden(idx)
            })
            .map(|(i, _)| i)
    }

    pub fn toggle_show_hidden(&mut self) {
        self.syscall_tab.show_hidden = !self.syscall_tab.show_hidden;
        self.rebuild_display_lines();
    }

    pub fn open_filter_modal(&mut self) {
        self.show_filter_modal = true;
        self.filter_modal_state.selected_index = 0;
        self.filter_modal_state.scroll_offset = 0;
        self.filter_modal_state.positions = [(0, 0); 3];
    }

    /// Switch the filter modal's tab, keeping each tab's position
    pub fn set_filter_tab(&mut self, tab: FilterTab) {
        let state = &mut self.filter_modal_state;
        if state.active_tab == tab {
            return;
        }
        // Save the current tab's position, then restore the target tab's.
        state.positions[state.active_tab.index()] = (state.selected_index, state.scroll_offset);
        (state.selected_index, state.scroll_offset) = state.positions[tab.index()];
        state.active_tab = tab;

        self.modal_search_state = SearchState::new();
    }

    /// Number of items in the filter modal's active list
    fn modal_list_len(&self) -> usize {
        match self.filter_modal_state.active_tab {
            FilterTab::Syscalls => self.filter_modal_state.syscall_list.len(),
            FilterTab::Processes => self.process_tab.summaries.len(),
            FilterTab::Files => self.files.resources.len(),
        }
    }

    /// Text of an item in the filter modal's active list, used for search
    fn modal_item_text(&self, idx: usize) -> String {
        match self.filter_modal_state.active_tab {
            FilterTab::Syscalls => self
                .filter_modal_state
                .syscall_list
                .get(idx)
                .map(|(name, _)| name.clone())
                .unwrap_or_default(),
            FilterTab::Processes => self
                .process_tab
                .summaries
                .get(idx)
                .map(|s| format!("{} {}", s.pid, self.process_tab.command_label(s.pid).0))
                .unwrap_or_default(),
            FilterTab::Files => self
                .files
                .resources
                .get(idx)
                .map(|r| r.name.clone())
                .unwrap_or_default(),
        }
    }

    /// Toggle the selected item of the filter modal's active list
    fn toggle_modal_item(&mut self) {
        let idx = self.filter_modal_state.selected_index;
        match self.filter_modal_state.active_tab {
            FilterTab::Syscalls => {
                if let Some((syscall_name, _)) = self.filter_modal_state.syscall_list.get(idx) {
                    let syscall_name = syscall_name.clone();
                    if !self.hidden_syscalls.remove(&syscall_name) {
                        self.hidden_syscalls.insert(syscall_name);
                    }
                    self.rebuild_display_lines();
                }
            }
            FilterTab::Processes => {
                if let Some(pid) = self.process_tab.summaries.get(idx).map(|s| s.pid) {
                    let hidden = !self.hidden_pids.contains(&pid);
                    self.set_pid_hidden(pid, hidden);
                }
            }
            FilterTab::Files => {
                if idx < self.files.resources.len() {
                    let hidden = !self.hidden_resources.contains(&idx);
                    self.set_resource_hidden(idx, hidden);
                }
            }
        }
    }

    /// Hide all processes if none is hidden, otherwise show all
    fn toggle_all_processes(&mut self) {
        let hide = self.hidden_pids.is_empty();
        let pids: Vec<u32> = self.process_tab.summaries.iter().map(|s| s.pid).collect();
        for pid in pids {
            if hide {
                self.hidden_pids.insert(pid);
            } else {
                self.hidden_pids.remove(&pid);
            }
        }
        self.process_tab
            .rebuild_display_lines(&self.entries, &self.hidden_pids);
        self.rebuild_display_lines();
    }

    pub fn close_filter_modal(&mut self) {
        self.show_filter_modal = false;
    }

    pub fn toggle_all_syscalls(&mut self) {
        if self.hidden_syscalls.is_empty() {
            // Hide all
            for (syscall_name, _) in &self.filter_modal_state.syscall_list {
                self.hidden_syscalls.insert(syscall_name.clone());
            }
        } else {
            // Show all
            self.hidden_syscalls.clear();
        }
        self.rebuild_display_lines();
    }

    pub fn handle_filter_modal_event(&mut self, event: KeyEvent) {
        // Priority: Modal search mode
        if self.modal_search_state.active {
            self.handle_modal_search_event(event);
            return;
        }

        // Get visible height for scroll calculations (estimate based on typical modal size)
        // The modal takes 70% of screen height, minus 2 for borders
        let visible_height = (self.syscall_tab.last_visible_height * 70 / 100).saturating_sub(2);

        match event.code {
            KeyCode::Char('/') => {
                self.start_modal_search();
            }
            KeyCode::Char('n') if !self.modal_search_state.query.is_empty() => {
                self.modal_search_next();
            }
            KeyCode::Char('N') if !self.modal_search_state.query.is_empty() => {
                self.modal_search_previous();
            }
            KeyCode::Esc | KeyCode::Char('H') | KeyCode::Char('q') => {
                self.close_filter_modal();
            }
            KeyCode::Up | KeyCode::Char('k') if self.filter_modal_state.selected_index > 0 => {
                self.filter_modal_state.selected_index -= 1;

                // Adjust scroll if needed
                if self.filter_modal_state.selected_index < self.filter_modal_state.scroll_offset {
                    self.filter_modal_state.scroll_offset = self.filter_modal_state.selected_index;
                }
            }
            KeyCode::Down | KeyCode::Char('j')
                if self.filter_modal_state.selected_index + 1 < self.modal_list_len() =>
            {
                self.filter_modal_state.selected_index += 1;

                // Adjust scroll if needed
                let max_visible = self.filter_modal_state.scroll_offset + visible_height;
                if self.filter_modal_state.selected_index >= max_visible {
                    self.filter_modal_state.scroll_offset = self
                        .filter_modal_state
                        .selected_index
                        .saturating_sub(visible_height)
                        + 1;
                }
            }
            KeyCode::PageUp => {
                let scroll_amount = visible_height;
                self.filter_modal_state.selected_index = self
                    .filter_modal_state
                    .selected_index
                    .saturating_sub(scroll_amount);
                self.filter_modal_state.scroll_offset = self
                    .filter_modal_state
                    .scroll_offset
                    .saturating_sub(scroll_amount);
            }
            KeyCode::PageDown => {
                let scroll_amount = visible_height;
                let max_index = self.modal_list_len().saturating_sub(1);
                self.filter_modal_state.selected_index =
                    (self.filter_modal_state.selected_index + scroll_amount).min(max_index);

                let max_scroll = self.modal_list_len().saturating_sub(visible_height);
                self.filter_modal_state.scroll_offset =
                    (self.filter_modal_state.scroll_offset + scroll_amount).min(max_scroll);
            }
            KeyCode::Char('u') if event.modifiers.contains(KeyModifiers::CONTROL) => {
                let scroll_amount = visible_height / 2;
                self.filter_modal_state.selected_index = self
                    .filter_modal_state
                    .selected_index
                    .saturating_sub(scroll_amount);
                self.filter_modal_state.scroll_offset = self
                    .filter_modal_state
                    .scroll_offset
                    .saturating_sub(scroll_amount);
            }
            KeyCode::Char('d') if event.modifiers.contains(KeyModifiers::CONTROL) => {
                let scroll_amount = visible_height / 2;
                let max_index = self.modal_list_len().saturating_sub(1);
                self.filter_modal_state.selected_index =
                    (self.filter_modal_state.selected_index + scroll_amount).min(max_index);

                let max_scroll = self.modal_list_len().saturating_sub(visible_height);
                self.filter_modal_state.scroll_offset =
                    (self.filter_modal_state.scroll_offset + scroll_amount).min(max_scroll);
            }
            KeyCode::Home | KeyCode::Char('g') => {
                self.filter_modal_state.selected_index = 0;
                self.filter_modal_state.scroll_offset = 0;
            }
            KeyCode::End | KeyCode::Char('G') => {
                let max_index = self.modal_list_len().saturating_sub(1);
                self.filter_modal_state.selected_index = max_index;

                let max_scroll = self.modal_list_len().saturating_sub(visible_height);
                self.filter_modal_state.scroll_offset = max_scroll;
            }
            KeyCode::Char(' ') | KeyCode::Enter => {
                self.toggle_modal_item();
            }
            KeyCode::Char('a') => match self.filter_modal_state.active_tab {
                FilterTab::Syscalls => self.toggle_all_syscalls(),
                FilterTab::Processes => self.toggle_all_processes(),
                FilterTab::Files => self.toggle_all_resources(),
            },
            KeyCode::Char('1') => self.set_filter_tab(FilterTab::Syscalls),
            KeyCode::Char('2') => self.set_filter_tab(FilterTab::Processes),
            KeyCode::Char('3') => self.set_filter_tab(FilterTab::Files),
            KeyCode::Left => {
                let idx = self.filter_modal_state.active_tab.index();
                let prev = (idx + FilterTab::ALL.len() - 1) % FilterTab::ALL.len();
                self.set_filter_tab(FilterTab::ALL[prev]);
            }
            KeyCode::Right => {
                let idx = self.filter_modal_state.active_tab.index();
                let next = (idx + 1) % FilterTab::ALL.len();
                self.set_filter_tab(FilterTab::ALL[next]);
            }
            _ => {}
        }
    }

    // Search methods
    pub fn start_search(&mut self) {
        self.syscall_tab.search_state.active = true;
        self.syscall_tab.search_state.original_position = self.syscall_tab.selected_line;
        self.syscall_tab.search_state.original_scroll = self.syscall_tab.scroll_offset;
        self.syscall_tab.search_state.query.clear();
        self.syscall_tab.search_state.matches.clear();
        self.syscall_tab.search_state.current_match_idx = 0;
    }

    pub fn start_modal_search(&mut self) {
        self.modal_search_state.active = true;
        self.modal_search_state.original_position = self.filter_modal_state.selected_index;
        self.modal_search_state.original_scroll = self.filter_modal_state.scroll_offset;
        self.modal_search_state.query.clear();
        self.modal_search_state.matches.clear();
        self.modal_search_state.current_match_idx = 0;
    }

    fn get_line_text(&self, line: &DisplayLine) -> String {
        match line {
            DisplayLine::SyscallHeader { entry_idx, .. } => {
                let entry = &self.entries[*entry_idx];
                format!(
                    "{} {} {}",
                    entry.syscall_name,
                    entry.arguments,
                    entry.return_value.as_deref().unwrap_or("")
                )
            }
            DisplayLine::ArgumentLine {
                entry_idx, arg_idx, ..
            } => {
                let entry = &self.entries[*entry_idx];
                let args = split_arguments(&entry.arguments);
                args.get(*arg_idx).cloned().unwrap_or_default()
            }
            DisplayLine::ArgumentsHeader { .. } => "Arguments".to_string(),
            DisplayLine::ReturnValue { entry_idx, .. } => {
                let entry = &self.entries[*entry_idx];
                format!("Return: {}", entry.return_value.as_deref().unwrap_or("?"))
            }
            DisplayLine::Error { entry_idx, .. } => {
                let entry = &self.entries[*entry_idx];
                if let Some(errno) = &entry.errno {
                    format!("Error: {} {}", errno.code, errno.message)
                } else {
                    String::new()
                }
            }
            DisplayLine::Signal { entry_idx, .. } => {
                let entry = &self.entries[*entry_idx];
                if let Some(signal) = &entry.signal {
                    format!("Signal: {}", signal.signal_name)
                } else {
                    String::new()
                }
            }
            DisplayLine::Exit { entry_idx, .. } => {
                let entry = &self.entries[*entry_idx];
                if let Some(exit) = &entry.exit_info {
                    format!("Exit: code={} killed={}", exit.code, exit.killed)
                } else {
                    String::new()
                }
            }
            DisplayLine::EntryReference { entry_idx, .. } => {
                let entry = &self.entries[*entry_idx];
                if let Some(unfinished_idx) = entry.unfinished_entry_idx {
                    match self.entries.get(unfinished_idx) {
                        Some(other) if !other.timestamp.is_empty() => {
                            format!("Suspended at {}", other.timestamp)
                        }
                        Some(_) => "Suspended above".to_string(),
                        None => String::new(),
                    }
                } else if let Some(resumed_idx) = entry.resumed_entry_idx {
                    match self.entries.get(resumed_idx) {
                        Some(other) if !other.timestamp.is_empty() => {
                            format!("Resumed at {}", other.timestamp)
                        }
                        Some(_) => "Resumed below".to_string(),
                        None => String::new(),
                    }
                } else {
                    String::new()
                }
            }
            DisplayLine::BacktraceHeader { .. } => "Backtrace".to_string(),
            DisplayLine::BacktraceFrame {
                entry_idx,
                frame_idx,
                ..
            } => {
                let entry = &self.entries[*entry_idx];
                if let Some(frame) = entry.backtrace.get(*frame_idx) {
                    format!("{} {}", frame.binary, frame.address)
                } else {
                    String::new()
                }
            }
            DisplayLine::BacktraceResolved {
                entry_idx,
                frame_idx,
                resolved_idx,
                ..
            } => {
                let entry = &self.entries[*entry_idx];
                if let Some(frame) = entry.backtrace.get(*frame_idx) {
                    if let Some(resolved_frames) = &frame.resolved {
                        if let Some(resolved) = resolved_frames.get(*resolved_idx) {
                            format!("{} {}:{}", resolved.function, resolved.file, resolved.line)
                        } else {
                            String::new()
                        }
                    } else {
                        String::new()
                    }
                } else {
                    String::new()
                }
            }
            DisplayLine::Duration { .. } => String::new(),
        }
    }

    pub fn update_search_matches(&mut self) {
        self.update_search_matches_internal(true);
    }

    fn update_search_matches_internal(&mut self, move_cursor: bool) {
        log::debug!(
            "Updating search matches for query '{}'",
            self.syscall_tab.search_state.query
        );
        self.syscall_tab.search_state.matches.clear();

        if self.syscall_tab.search_state.query.is_empty() {
            // Clear search match flags
            for line in &mut self.syscall_tab.display_lines {
                match line {
                    DisplayLine::SyscallHeader {
                        is_search_match, ..
                    } => *is_search_match = false,
                    DisplayLine::ArgumentsHeader {
                        is_search_match, ..
                    } => *is_search_match = false,
                    DisplayLine::ArgumentLine {
                        is_search_match, ..
                    } => *is_search_match = false,
                    DisplayLine::ReturnValue {
                        is_search_match, ..
                    } => *is_search_match = false,
                    DisplayLine::Error {
                        is_search_match, ..
                    } => *is_search_match = false,
                    DisplayLine::Duration {
                        is_search_match, ..
                    } => *is_search_match = false,
                    DisplayLine::Signal {
                        is_search_match, ..
                    } => *is_search_match = false,
                    DisplayLine::Exit {
                        is_search_match, ..
                    } => *is_search_match = false,
                    DisplayLine::EntryReference {
                        is_search_match, ..
                    } => *is_search_match = false,
                    DisplayLine::BacktraceHeader {
                        is_search_match, ..
                    } => *is_search_match = false,
                    DisplayLine::BacktraceFrame {
                        is_search_match, ..
                    } => *is_search_match = false,
                    DisplayLine::BacktraceResolved {
                        is_search_match, ..
                    } => *is_search_match = false,
                }
            }
            return;
        }

        let query_lower = self.syscall_tab.search_state.query.to_lowercase();

        // First pass: collect match information
        let mut matches_and_texts: Vec<(usize, bool)> = Vec::new();
        for (idx, line) in self.syscall_tab.display_lines.iter().enumerate() {
            let text = self.get_line_text(line);
            let is_match = text.to_lowercase().contains(&query_lower);
            matches_and_texts.push((idx, is_match));
        }

        // Second pass: mark matches
        for (idx, is_match) in matches_and_texts {
            match &mut self.syscall_tab.display_lines[idx] {
                DisplayLine::SyscallHeader {
                    is_search_match, ..
                } => *is_search_match = is_match,
                DisplayLine::ArgumentsHeader {
                    is_search_match, ..
                } => *is_search_match = is_match,
                DisplayLine::ArgumentLine {
                    is_search_match, ..
                } => *is_search_match = is_match,
                DisplayLine::ReturnValue {
                    is_search_match, ..
                } => *is_search_match = is_match,
                DisplayLine::Error {
                    is_search_match, ..
                } => *is_search_match = is_match,
                DisplayLine::Duration {
                    is_search_match, ..
                } => *is_search_match = is_match,
                DisplayLine::Signal {
                    is_search_match, ..
                } => *is_search_match = is_match,
                DisplayLine::Exit {
                    is_search_match, ..
                } => *is_search_match = is_match,
                DisplayLine::EntryReference {
                    is_search_match, ..
                } => *is_search_match = is_match,
                DisplayLine::BacktraceHeader {
                    is_search_match, ..
                } => *is_search_match = is_match,
                DisplayLine::BacktraceFrame {
                    is_search_match, ..
                } => *is_search_match = is_match,
                DisplayLine::BacktraceResolved {
                    is_search_match, ..
                } => *is_search_match = is_match,
            }

            if is_match {
                self.syscall_tab.search_state.matches.push(idx);
            }
        }

        // Update current_match_idx to point to nearest match
        if !self.syscall_tab.search_state.matches.is_empty() {
            // Find first match at or after current position
            let match_idx = self
                .syscall_tab
                .search_state
                .matches
                .iter()
                .position(|&idx| idx >= self.syscall_tab.selected_line)
                .unwrap_or(0); // Wrap to first if no match after cursor

            self.syscall_tab.search_state.current_match_idx = match_idx;

            if move_cursor {
                log::debug!(
                    "Moving cursor to first match at line {}",
                    self.syscall_tab.search_state.matches[match_idx]
                );
                self.syscall_tab.selected_line = self.syscall_tab.search_state.matches[match_idx];
                self.ensure_visible();
            }
        }
    }

    pub fn search_next(&mut self) {
        if self.syscall_tab.search_state.matches.is_empty() {
            return;
        }

        // Find first match AFTER current cursor position
        let next_match = self
            .syscall_tab
            .search_state
            .matches
            .iter()
            .position(|&idx| idx > self.syscall_tab.selected_line);

        if let Some(match_idx) = next_match {
            // Found a match after cursor
            self.syscall_tab.search_state.current_match_idx = match_idx;
        } else {
            // Wrap to first match
            self.syscall_tab.search_state.current_match_idx = 0;
        }

        let match_line =
            self.syscall_tab.search_state.matches[self.syscall_tab.search_state.current_match_idx];
        self.syscall_tab.selected_line = match_line;
        self.ensure_visible();
    }

    pub fn search_previous(&mut self) {
        if self.syscall_tab.search_state.matches.is_empty() {
            return;
        }

        // Find last match BEFORE current cursor position
        let prev_match = self
            .syscall_tab
            .search_state
            .matches
            .iter()
            .rposition(|&idx| idx < self.syscall_tab.selected_line);

        if let Some(match_idx) = prev_match {
            // Found a match before cursor
            self.syscall_tab.search_state.current_match_idx = match_idx;
        } else {
            // Wrap to last match
            self.syscall_tab.search_state.current_match_idx =
                self.syscall_tab.search_state.matches.len() - 1;
        }

        let match_line =
            self.syscall_tab.search_state.matches[self.syscall_tab.search_state.current_match_idx];
        self.syscall_tab.selected_line = match_line;
        self.ensure_visible();
    }

    fn ensure_visible(&mut self) {
        if self.syscall_tab.selected_line < self.syscall_tab.scroll_offset {
            self.syscall_tab.scroll_offset = self.syscall_tab.selected_line;
        } else if self.syscall_tab.selected_line
            >= self.syscall_tab.scroll_offset + self.syscall_tab.last_visible_height
        {
            self.syscall_tab.scroll_offset = self
                .syscall_tab
                .selected_line
                .saturating_sub(self.syscall_tab.last_visible_height)
                + 1;
        }
    }

    pub fn handle_search_event(&mut self, event: KeyEvent) {
        match event.code {
            KeyCode::Char(c) if !event.modifiers.contains(KeyModifiers::CONTROL) => {
                self.syscall_tab.search_state.query.push(c);
                self.update_search_matches();
            }
            KeyCode::Backspace => {
                self.syscall_tab.search_state.query.pop();
                self.update_search_matches();
            }
            KeyCode::Enter => {
                // Accept search, stay at current position
                self.syscall_tab.search_state.active = false;
            }
            KeyCode::Esc => {
                // Cancel search, return to original position
                self.syscall_tab.selected_line = self.syscall_tab.search_state.original_position;
                self.syscall_tab.scroll_offset = self.syscall_tab.search_state.original_scroll;
                self.syscall_tab.search_state.active = false;
                self.syscall_tab.search_state.query.clear();
                self.update_search_matches(); // Clear highlights
            }
            KeyCode::Char('n') if event.modifiers.contains(KeyModifiers::CONTROL) => {
                self.search_next();
            }
            KeyCode::Char('p') if event.modifiers.contains(KeyModifiers::CONTROL) => {
                self.search_previous();
            }
            _ => {}
        }
    }

    pub fn handle_modal_search_event(&mut self, event: KeyEvent) {
        match event.code {
            KeyCode::Char(c) if !event.modifiers.contains(KeyModifiers::CONTROL) => {
                self.modal_search_state.query.push(c);
                self.update_modal_search_matches();
            }
            KeyCode::Backspace => {
                self.modal_search_state.query.pop();
                self.update_modal_search_matches();
            }
            KeyCode::Enter => {
                // Accept search, stay at current position
                self.modal_search_state.active = false;
            }
            KeyCode::Esc => {
                // Cancel search, return to original position
                self.filter_modal_state.selected_index = self.modal_search_state.original_position;
                self.filter_modal_state.scroll_offset = self.modal_search_state.original_scroll;
                self.modal_search_state.active = false;
                self.modal_search_state.query.clear();
                self.modal_search_state.matches.clear();
            }
            KeyCode::Char('n') if event.modifiers.contains(KeyModifiers::CONTROL) => {
                self.modal_search_next();
            }
            KeyCode::Char('p') if event.modifiers.contains(KeyModifiers::CONTROL) => {
                self.modal_search_previous();
            }
            _ => {}
        }
    }

    fn update_modal_search_matches(&mut self) {
        self.modal_search_state.matches.clear();

        if self.modal_search_state.query.is_empty() {
            return;
        }

        let query_lower = self.modal_search_state.query.to_lowercase();

        // Search in the active list
        for idx in 0..self.modal_list_len() {
            if self
                .modal_item_text(idx)
                .to_lowercase()
                .contains(&query_lower)
            {
                self.modal_search_state.matches.push(idx);
            }
        }

        // Focus on first match after current position
        if !self.modal_search_state.matches.is_empty() {
            let match_idx = self
                .modal_search_state
                .matches
                .iter()
                .position(|&idx| idx >= self.filter_modal_state.selected_index)
                .unwrap_or(0);

            self.modal_search_state.current_match_idx = match_idx;
            self.filter_modal_state.selected_index = self.modal_search_state.matches[match_idx];
            self.ensure_modal_visible();
        }
    }

    pub fn modal_search_next(&mut self) {
        if self.modal_search_state.matches.is_empty() {
            return;
        }

        // Find first match AFTER current cursor position
        let next_match = self
            .modal_search_state
            .matches
            .iter()
            .position(|&idx| idx > self.filter_modal_state.selected_index);

        if let Some(match_idx) = next_match {
            self.modal_search_state.current_match_idx = match_idx;
        } else {
            // Wrap to first match
            self.modal_search_state.current_match_idx = 0;
        }

        let match_idx = self.modal_search_state.matches[self.modal_search_state.current_match_idx];
        self.filter_modal_state.selected_index = match_idx;
        self.ensure_modal_visible();
    }

    pub fn modal_search_previous(&mut self) {
        if self.modal_search_state.matches.is_empty() {
            return;
        }

        // Find last match BEFORE current cursor position
        let prev_match = self
            .modal_search_state
            .matches
            .iter()
            .rposition(|&idx| idx < self.filter_modal_state.selected_index);

        if let Some(match_idx) = prev_match {
            self.modal_search_state.current_match_idx = match_idx;
        } else {
            // Wrap to last match
            self.modal_search_state.current_match_idx = self.modal_search_state.matches.len() - 1;
        }

        let match_idx = self.modal_search_state.matches[self.modal_search_state.current_match_idx];
        self.filter_modal_state.selected_index = match_idx;
        self.ensure_modal_visible();
    }

    fn ensure_modal_visible(&mut self) {
        let visible_height = (self.syscall_tab.last_visible_height * 70 / 100).saturating_sub(2);

        if self.filter_modal_state.selected_index < self.filter_modal_state.scroll_offset {
            self.filter_modal_state.scroll_offset = self.filter_modal_state.selected_index;
        } else if self.filter_modal_state.selected_index
            >= self.filter_modal_state.scroll_offset + visible_height
        {
            self.filter_modal_state.scroll_offset = self
                .filter_modal_state
                .selected_index
                .saturating_sub(visible_height)
                + 1;
        }
    }
}

/// Map a screen `row` to a display-line index, given the list `area`, the current `scroll_offset`,
/// and the number of lines. Returns `None` when the row is outside the list or past the last line.
fn row_to_index(row: u16, area: &Rect, scroll_offset: usize, len: usize) -> Option<usize> {
    if row < area.y || row >= area.y + area.height {
        return None;
    }
    let idx = scroll_offset + (row - area.y) as usize;
    (idx < len).then_some(idx)
}

/// Scroll a viewport by `amount` lines in the `up` direction, nudging `selected` only as far as
/// needed to keep it inside the visible window. The renderer snaps `scroll_offset` back to
/// `selected` when the selection leaves the window, so the cursor must stay inside the window.
pub(super) fn scroll_viewport(
    scroll_offset: &mut usize,
    selected: &mut usize,
    len: usize,
    height: usize,
    up: bool,
    amount: usize,
) {
    if len == 0 || height == 0 {
        return;
    }
    let max_scroll = len.saturating_sub(height);
    if up {
        *scroll_offset = scroll_offset.saturating_sub(amount);
    } else {
        *scroll_offset = (*scroll_offset + amount).min(max_scroll);
    }
    let last_visible = (*scroll_offset + height).min(len).saturating_sub(1);
    *selected = (*selected).clamp(*scroll_offset, last_visible);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::StraceParser;

    fn app(lines: &[&str]) -> App {
        let entries = StraceParser::new()
            .parse_lines(lines.iter().map(|l| l.to_string()), false)
            .unwrap();
        let summary = SummaryStats {
            total_syscalls: entries.len(),
            failed_syscalls: 0,
            signals: 0,
            unfinished: 0,
            unique_pids: Vec::new(),
            total_duration: None,
        };
        App::new(entries, summary, None, None)
    }

    fn key(app: &mut App, code: KeyCode) {
        app.handle_event(KeyEvent::from(code));
    }

    /// A left-button-down mouse event at `(col, row)`.
    fn mouse_click(col: u16, row: u16) -> MouseEvent {
        MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: col,
            row,
            modifiers: KeyModifiers::empty(),
        }
    }

    /// A mouse-move event at `(col, row)`.
    fn mouse_move(col: u16, row: u16) -> MouseEvent {
        MouseEvent {
            kind: MouseEventKind::Moved,
            column: col,
            row,
            modifiers: KeyModifiers::empty(),
        }
    }

    fn visible_pids(app: &App) -> Vec<u32> {
        app.syscall_tab
            .display_lines
            .iter()
            .map(|line| app.entries[line.entry_idx()].pid)
            .collect()
    }

    const TRACE: &[&str] = &[
        r#"1 execve("/bin/sh", ["sh"], 0x1 /* 1 var */) = 0"#,
        "1 fork() = 2",
        "2 getpid() = 2",
        r#"2 execve("/bin/ls", ["ls"], 0x1 /* 1 var */) = 0"#,
        "1 getpid() = 1",
    ];

    #[test]
    fn test_hide_process_from_syscalls_tab() {
        let mut app = app(TRACE);
        app.syscall_tab.selected_line = 2; // getpid of PID 2
        key(&mut app, KeyCode::Char('p'));

        assert_eq!(visible_pids(&app), vec![1, 1, 1]);
        assert_eq!(app.syscall_tab.selected_line, 2); // moved to the next visible entry
        assert!(app.hidden_pids.contains(&2));

        // Ghost mode shows it again
        key(&mut app, KeyCode::Char('.'));
        assert_eq!(visible_pids(&app), vec![1, 1, 2, 2, 1]);
    }

    #[test]
    fn test_jump_to_hidden_process_turns_on_ghost_mode() {
        let mut app = app(TRACE);
        app.set_pid_hidden(2, true);
        assert!(!app.syscall_tab.show_hidden);

        app.jump_to_entry(3);
        assert!(app.syscall_tab.show_hidden);
        assert_eq!(
            app.syscall_tab.display_lines[app.syscall_tab.selected_line].entry_idx(),
            3
        );
    }

    #[test]
    fn test_filter_modal_tabs() {
        let mut app = app(TRACE);

        // `H` on the Processes tab opens the modal on its Processes list
        key(&mut app, KeyCode::Char('2'));
        key(&mut app, KeyCode::Char('H'));
        assert!(app.show_filter_modal);
        assert_eq!(app.filter_modal_state.active_tab, FilterTab::Processes);

        // Space toggles the selected process in both tabs
        key(&mut app, KeyCode::Down);
        key(&mut app, KeyCode::Char(' '));
        assert!(app.hidden_pids.contains(&2));
        assert_eq!(visible_pids(&app), vec![1, 1, 1]);

        // Each list keeps its own position
        key(&mut app, KeyCode::Left);
        assert_eq!(app.filter_modal_state.active_tab, FilterTab::Syscalls);
        assert_eq!(app.filter_modal_state.selected_index, 0);
        key(&mut app, KeyCode::Char('2'));
        assert_eq!(app.filter_modal_state.selected_index, 1);

        // `a` shows all processes again (some are hidden)
        key(&mut app, KeyCode::Char('a'));
        assert!(app.hidden_pids.is_empty());

        // `H` on the Syscalls tab reopens the last used modal tab
        key(&mut app, KeyCode::Esc);
        key(&mut app, KeyCode::Char('1'));
        key(&mut app, KeyCode::Char('H'));
        assert_eq!(app.filter_modal_state.active_tab, FilterTab::Processes);
    }

    // A trace touching two files and one no-resource syscall.
    // Resource 0 = /a (openat/read/close), resource 1 = /b (failed stat).
    const FILE_TRACE: &[&str] = &[
        r#"1 openat(AT_FDCWD, "/a", O_RDONLY) = 3"#,
        r#"1 read(3, "x", 1) = 1"#,
        r#"1 close(3) = 0"#,
        r#"1 stat("/b", 0x7fff) = -1 ENOENT (No such file or directory)"#,
        "1 getpid() = 1",
    ];

    /// Entry indices still visible in the Syscalls tab
    fn visible_entry_idxs(app: &App) -> Vec<usize> {
        app.syscall_tab
            .display_lines
            .iter()
            .filter_map(|line| match line {
                DisplayLine::SyscallHeader { entry_idx, .. } => Some(*entry_idx),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn test_hide_resource_hides_its_syscalls() {
        let mut app = app(FILE_TRACE);
        // Resource 0 is /a; hiding it hides openat/read/close (entries 0,1,2) but not
        // the /b stat (entry 3) or the no-resource getpid (entry 4).
        app.set_resource_hidden(0, true);
        assert_eq!(visible_entry_idxs(&app), vec![3, 4]);

        // Ghost mode brings the hidden entries back
        app.syscall_tab.show_hidden = true;
        app.rebuild_display_lines();
        assert_eq!(visible_entry_idxs(&app), vec![0, 1, 2, 3, 4]);

        // Showing the resource again restores it
        app.syscall_tab.show_hidden = false;
        app.set_resource_hidden(0, false);
        assert_eq!(visible_entry_idxs(&app), vec![0, 1, 2, 3, 4]);
    }

    #[test]
    fn test_no_resource_syscall_never_hidden_by_file_hiding() {
        let mut app = app(FILE_TRACE);
        // Hide every resource; getpid (entry 4) touches none, so it stays visible.
        app.set_resource_hidden(0, true);
        app.set_resource_hidden(1, true);
        assert!(!app.is_entry_hidden(4));
        assert_eq!(visible_entry_idxs(&app), vec![4]);
    }

    #[test]
    fn test_files_tab_h_hides_resource() {
        let mut app = app(FILE_TRACE);
        key(&mut app, KeyCode::Char('3')); // Files tab
        app.sync_files_tab();
        // Select the first resource row (/a) and hide it.
        app.files_tab.selected_line = 0;
        key(&mut app, KeyCode::Char('h'));
        assert!(app.hidden_resources.contains(&0));
        // Its syscalls are hidden on the Syscalls tab too.
        assert_eq!(visible_entry_idxs(&app), vec![3, 4]);
    }

    #[test]
    fn test_files_modal_tab_toggle_all() {
        let mut app = app(FILE_TRACE);
        key(&mut app, KeyCode::Char('3'));
        key(&mut app, KeyCode::Char('H'));
        assert_eq!(app.filter_modal_state.active_tab, FilterTab::Files);

        // `a` hides every resource, so only the no-resource getpid stays.
        key(&mut app, KeyCode::Char('a'));
        assert_eq!(app.hidden_resources.len(), 2);
        assert_eq!(visible_entry_idxs(&app), vec![4]);

        // `a` again shows them all.
        key(&mut app, KeyCode::Char('a'));
        assert!(app.hidden_resources.is_empty());
        assert_eq!(visible_entry_idxs(&app), vec![0, 1, 2, 3, 4]);
    }

    #[test]
    fn row_to_index_maps_rows_within_the_list_area() {
        // List occupies rows 2..=11 (y=2, height=10), scrolled down by 5.
        let area = Rect::new(0, 2, 80, 10);
        assert_eq!(row_to_index(2, &area, 5, 100), Some(5)); // first visible row
        assert_eq!(row_to_index(7, &area, 5, 100), Some(10)); // middle row
        assert_eq!(row_to_index(11, &area, 5, 100), Some(14)); // last visible row
    }

    #[test]
    fn row_to_index_rejects_rows_outside_the_list() {
        let area = Rect::new(0, 2, 80, 10);
        assert_eq!(row_to_index(1, &area, 0, 100), None); // above the list
        assert_eq!(row_to_index(12, &area, 0, 100), None); // below the list
    }

    #[test]
    fn row_to_index_rejects_rows_past_the_last_line() {
        // Only 3 lines exist; the list area is taller than the content.
        let area = Rect::new(0, 2, 80, 10);
        assert_eq!(row_to_index(2, &area, 0, 3), Some(0));
        assert_eq!(row_to_index(4, &area, 0, 3), Some(2)); // last real line
        assert_eq!(row_to_index(5, &area, 0, 3), None); // first empty row
    }

    #[test]
    fn scroll_viewport_down_moves_window_and_keeps_selection_visible() {
        let (mut scroll, mut sel) = (0usize, 0usize);
        // 100 lines, window of 10, scroll down 3. The viewport moves; the selection stays put
        // until it would leave the window, then is nudged to the first visible row.
        scroll_viewport(&mut scroll, &mut sel, 100, 10, false, 3);
        assert_eq!(scroll, 3);
        assert_eq!(sel, 3); // was 0, off the top of 3..=12, clamped up to 3
    }

    #[test]
    fn scroll_viewport_up_keeps_selection_visible() {
        let (mut scroll, mut sel) = (20usize, 29usize);
        scroll_viewport(&mut scroll, &mut sel, 100, 10, true, 3);
        assert_eq!(scroll, 17);
        assert_eq!(sel, 26); // 29 was below the new window 17..=26, clamped to the last row
    }

    #[test]
    fn scroll_viewport_leaves_selection_alone_when_it_stays_visible() {
        // Selection in the middle of the window: a scroll that keeps it visible must not move it.
        let (mut scroll, mut sel) = (20usize, 25usize);
        scroll_viewport(&mut scroll, &mut sel, 100, 10, false, 3);
        assert_eq!(scroll, 23);
        assert_eq!(sel, 25); // still inside 23..=32, untouched
    }

    #[test]
    fn scroll_viewport_clamps_at_the_ends() {
        // Already at the top: scrolling up cannot move the window and leaves a visible cursor be.
        let (mut scroll, mut sel) = (0usize, 5usize);
        scroll_viewport(&mut scroll, &mut sel, 100, 10, true, 3);
        assert_eq!((scroll, sel), (0, 5));

        // Near the bottom: scroll_offset cannot exceed len - height.
        let (mut scroll, mut sel) = (88usize, 95usize);
        scroll_viewport(&mut scroll, &mut sel, 100, 10, false, 5);
        assert_eq!(scroll, 90); // 100 - 10
        assert_eq!(sel, 95); // still inside the window 90..=99
    }

    #[test]
    fn scroll_viewport_handles_empty_and_short_lists() {
        let (mut scroll, mut sel) = (0usize, 0usize);
        scroll_viewport(&mut scroll, &mut sel, 0, 10, false, 3); // empty
        assert_eq!((scroll, sel), (0, 0));
        scroll_viewport(&mut scroll, &mut sel, 5, 10, false, 3); // fewer lines than window
        assert_eq!((scroll, sel), (0, 0)); // max_scroll is 0, selection stays visible
    }

    /// The list area starts at the very top so a screen row equals a display-line index
    /// (scroll_offset 0), which keeps the click-coordinate math obvious in these tests.
    fn with_full_list_area(app: &mut App) {
        app.list_area = Rect::new(0, 0, 80, 40);
    }

    #[test]
    fn single_click_selects_and_activates_a_header() {
        let mut app = app(TRACE);
        with_full_list_area(&mut app);
        let entry_idx = app.syscall_tab.display_lines[1].entry_idx();

        // One click on a foldable header both selects and toggles it, like Enter.
        app.handle_mouse(mouse_click(0, 1));
        assert_eq!(app.syscall_tab.selected_line, 1);
        assert!(
            app.syscall_tab.expanded_items.contains(&entry_idx),
            "a single click should expand the header"
        );

        // Clicking it again collapses it.
        app.handle_mouse(mouse_click(0, 1));
        assert!(!app.syscall_tab.expanded_items.contains(&entry_idx));
    }

    #[test]
    fn click_past_the_last_row_keeps_the_selection() {
        let mut app = app(TRACE);
        with_full_list_area(&mut app);
        app.syscall_tab.selected_line = 2;

        // TRACE has 5 entries (display lines 0..=4); row 20 is empty space.
        app.handle_mouse(mouse_click(0, 20));
        assert_eq!(
            app.syscall_tab.selected_line, 2,
            "an empty-space click changes nothing"
        );
    }

    #[test]
    fn hover_tracks_the_row_under_the_pointer() {
        let mut app = app(TRACE);
        with_full_list_area(&mut app);

        app.handle_mouse(mouse_move(10, 2));
        assert_eq!(app.hovered_line, Some(2));

        // Moving onto empty space clears the hover.
        app.handle_mouse(mouse_move(10, 30));
        assert_eq!(app.hovered_line, None);
    }

    #[test]
    fn jumpable_row_jumps_only_when_clicking_the_text_glyphs() {
        // Build a trace whose open() names a file, so its argument line is a jumpable resource ref.
        let trace = &[r#"1 openat(AT_FDCWD, "/etc/passwd", O_RDONLY) = 3</etc/passwd>"#];
        let mut app = app(trace);
        with_full_list_area(&mut app);

        // Expand the syscall and its arguments to surface the ArgumentLine.
        app.syscall_tab.selected_line = 0;
        key(&mut app, KeyCode::Enter); // expand syscall
        let args_line = app
            .syscall_tab
            .display_lines
            .iter()
            .position(|l| matches!(l, DisplayLine::ArgumentsHeader { .. }))
            .expect("arguments header present");
        app.syscall_tab.selected_line = args_line;
        key(&mut app, KeyCode::Enter); // expand arguments

        // Find a jumpable argument line and its text-start column.
        let (jump_line, prefix_width) = app
            .syscall_tab
            .display_lines
            .iter()
            .enumerate()
            .find_map(|(i, _)| {
                app.line_jump_target(i)
                    .map(|_| (i, app.line_prefix_width(i)))
            })
            .map(|(i, w)| (i, w.unwrap()))
            .expect("a jumpable argument/return line exists");

        // A click on the tree-prefix columns does not jump: it selects the row but stays on the
        // Syscalls tab.
        app.handle_mouse(mouse_click(0, jump_line as u16));
        assert_eq!(app.active_tab, Tab::Syscalls);
        assert_eq!(app.syscall_tab.selected_line, jump_line);

        // A click on the text glyphs jumps to the Files tab.
        app.handle_mouse(mouse_click(prefix_width as u16, jump_line as u16));
        assert_eq!(
            app.active_tab,
            Tab::Files,
            "clicking the text glyphs of a resource ref should jump to the Files tab"
        );
    }
}
