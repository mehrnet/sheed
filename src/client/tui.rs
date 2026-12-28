//! Curated interactive terminal UI over the panel API.
//!
//! The TUI never reads the API manifest to build navigation or forms. Screens,
//! panel layout, labels, actions, and fields come from the hand-authored
//! `src/panel/surface/tui.json` catalog. The authenticated API client handles
//! transport, permissions, and audit attribution.

use std::io::{self, IsTerminal, Write, stdout};
use std::time::Duration;

use anyhow::{Result, bail};
use crossterm::cursor;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Clear, Paragraph, Row, Table, TableState, Wrap};
use serde_json::{Map, Value, json};

use crate::api::{Field, FieldKind};
use crate::panel::surface::tui::{TuiAction, TuiCatalog, TuiScreen};

use super::{ApiClient, ClientOptions, parse_field_value};

const SCREEN_KEYS: &str = "Tab/Shift-Tab screens · ↑↓/jk rows · a actions · r reload · q quit";

type PanelTerminal = Terminal<CrosstermBackend<io::Stdout>>;

pub async fn run(options: ClientOptions) -> Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        bail!("tui requires an interactive terminal");
    }
    let api = ApiClient::from_options(&options).await?;
    let principal = api.principal().await?;
    let catalog = TuiCatalog::parse().map_err(anyhow::Error::msg)?;
    if catalog.screens.is_empty() {
        bail!("curated TUI catalog has no screens");
    }
    let mut app = TuiApp::new(api, catalog, principal);
    app.load_screen().await;
    install_panic_hook();
    let _guard = TerminalGuard::enter()?;
    let backend = CrosstermBackend::new(stdout());
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;
    event_loop(&mut terminal, &mut app).await
}

async fn event_loop(terminal: &mut PanelTerminal, app: &mut TuiApp) -> Result<()> {
    loop {
        terminal.draw(|frame| draw(frame, app))?;
        if !event::poll(Duration::from_millis(250))? {
            continue;
        }
        let Event::Key(key) = event::read()? else {
            continue;
        };
        if key.kind != KeyEventKind::Press {
            continue;
        }
        app.handle_key(key).await;
        if app.should_quit {
            break;
        }
    }
    Ok(())
}

struct PaletteState {
    filter: String,
    selected: usize,
}

struct FormState {
    action_index: usize,
    values: Vec<String>,
    selected: usize,
    editing: Option<String>,
    error: Option<String>,
}

struct ConfirmState {
    title: String,
    body: String,
    confirm_label: String,
    action_index: usize,
    payload: Value,
}

struct TuiApp {
    api: ApiClient,
    catalog: TuiCatalog,
    principal: crate::api::Principal,
    screen_index: usize,
    rows: Vec<Value>,
    detail: Value,
    selected_row: usize,
    loading: bool,
    status: String,
    error: Option<String>,
    palette: Option<PaletteState>,
    form: Option<FormState>,
    confirm: Option<ConfirmState>,
    should_quit: bool,
}

impl TuiApp {
    fn new(api: ApiClient, catalog: TuiCatalog, principal: crate::api::Principal) -> Self {
        Self {
            api,
            catalog,
            principal,
            screen_index: 0,
            rows: Vec::new(),
            detail: Value::Null,
            selected_row: 0,
            loading: true,
            status: String::new(),
            error: None,
            palette: None,
            form: None,
            confirm: None,
            should_quit: false,
        }
    }

    fn screen(&self) -> &TuiScreen {
        &self.catalog.screens[self.screen_index]
    }

    async fn load_screen(&mut self) {
        self.loading = true;
        self.rows.clear();
        self.detail = Value::Null;
        self.selected_row = 0;
        let screen = self.screen().clone();
        match self.api.action(&screen.load_action, &json!({})).await {
            Ok(value) => {
                if let Some(key) = &screen.list_key {
                    self.rows = value
                        .get(key.as_str())
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();
                    self.detail = self.rows.first().cloned().unwrap_or(Value::Null);
                } else {
                    self.detail = value;
                }
                self.error = None;
                self.status = format!("{} — {} row(s)", screen.title, self.rows.len());
            }
            Err(error) => {
                self.error = Some(format!("{}: {error}", screen.load_action));
                self.status.clear();
            }
        }
        self.loading = false;
    }

    async fn handle_key(&mut self, key: KeyEvent) {
        if self.confirm.is_some() {
            self.handle_confirm_key(key).await;
            return;
        }
        if self.form.is_some() {
            self.handle_form_key(key).await;
            return;
        }
        if self.palette.is_some() {
            self.handle_palette_key(key);
            return;
        }
        self.handle_normal_key(key).await;
    }

    async fn handle_normal_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('q') => self.should_quit = true,
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.should_quit = true;
            }
            KeyCode::Char('a') => {
                self.palette = Some(PaletteState {
                    filter: String::new(),
                    selected: 0,
                });
            }
            KeyCode::Tab | KeyCode::Right | KeyCode::Char('l') => {
                self.screen_index = (self.screen_index + 1) % self.catalog.screens.len();
                self.load_screen().await;
            }
            KeyCode::BackTab | KeyCode::Left | KeyCode::Char('h') => {
                self.screen_index = if self.screen_index == 0 {
                    self.catalog.screens.len() - 1
                } else {
                    self.screen_index - 1
                };
                self.load_screen().await;
            }
            KeyCode::Up | KeyCode::Char('k') => self.select_row(-1),
            KeyCode::Down | KeyCode::Char('j') => self.select_row(1),
            KeyCode::Char('r') => self.load_screen().await,
            _ => {}
        }
    }

    fn select_row(&mut self, delta: isize) {
        if self.rows.is_empty() {
            return;
        }
        let len = self.rows.len() as isize;
        let next = (self.selected_row as isize + delta).clamp(0, len - 1);
        self.selected_row = next as usize;
        self.detail = self.rows[self.selected_row].clone();
    }

    fn palette_indices(&self) -> Vec<usize> {
        let filter = self
            .palette
            .as_ref()
            .map(|palette| palette.filter.to_ascii_lowercase())
            .unwrap_or_default();
        self.catalog
            .actions
            .iter()
            .enumerate()
            .filter(|(_, action)| {
                filter.is_empty()
                    || action.action.to_ascii_lowercase().contains(&filter)
                    || action.title.to_ascii_lowercase().contains(&filter)
                    || action.screen.to_ascii_lowercase().contains(&filter)
            })
            .map(|(index, _)| index)
            .collect()
    }

    fn handle_palette_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => {
                let clear_first = self
                    .palette
                    .as_ref()
                    .is_some_and(|palette| !palette.filter.is_empty());
                if clear_first {
                    if let Some(palette) = self.palette.as_mut() {
                        palette.filter.clear();
                        palette.selected = 0;
                    }
                } else {
                    self.palette = None;
                }
            }
            KeyCode::Up => {
                let count = self.palette_indices().len();
                if let Some(palette) = self.palette.as_mut() {
                    palette.selected = palette
                        .selected
                        .saturating_sub(1)
                        .min(count.saturating_sub(1));
                }
            }
            KeyCode::Down => {
                let count = self.palette_indices().len();
                if let Some(palette) = self.palette.as_mut() {
                    if count > 0 {
                        palette.selected = (palette.selected + 1).min(count - 1);
                    }
                }
            }
            KeyCode::Enter => {
                let indices = self.palette_indices();
                let selected = self.palette.as_ref().map(|p| p.selected).unwrap_or(0);
                if let Some(action_index) = indices.get(selected).copied() {
                    self.palette = None;
                    self.open_form(action_index);
                }
            }
            KeyCode::Backspace => {
                if let Some(palette) = self.palette.as_mut() {
                    palette.filter.pop();
                    palette.selected = 0;
                }
            }
            KeyCode::Char(ch) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                if let Some(palette) = self.palette.as_mut() {
                    palette.filter.push(ch);
                    palette.selected = 0;
                }
            }
            _ => {}
        }
    }

    fn open_form(&mut self, action_index: usize) {
        let action = self.catalog.actions[action_index].clone();
        let row = if self.rows.is_empty() {
            None
        } else {
            self.rows.get(self.selected_row)
        };
        let values = action
            .fields
            .iter()
            .map(|field| initial_value(field, row))
            .collect::<Vec<_>>();
        self.form = Some(FormState {
            action_index,
            values,
            selected: 0,
            editing: None,
            error: None,
        });
    }

    async fn handle_form_key(&mut self, key: KeyEvent) {
        let Some(action_index) = self.form.as_ref().map(|form| form.action_index) else {
            return;
        };
        let action = self.catalog.actions[action_index].clone();
        let mut submit: Option<(usize, Map<String, Value>)> = None;
        let mut confirm: Option<ConfirmState> = None;
        let mut close_form = false;
        if let Some(form) = self.form.as_mut() {
            if let Some(buffer) = form.editing.as_mut() {
                match key.code {
                    KeyCode::Esc => form.editing = None,
                    KeyCode::Enter => {
                        let value = buffer.clone();
                        if let Some(slot) = form.values.get_mut(form.selected) {
                            *slot = value;
                        }
                        form.editing = None;
                    }
                    KeyCode::Backspace => {
                        buffer.pop();
                    }
                    KeyCode::Char(ch) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                        buffer.push(ch);
                    }
                    _ => {}
                }
            } else if key.modifiers.contains(KeyModifiers::CONTROL)
                && matches!(key.code, KeyCode::Char('s') | KeyCode::Enter)
            {
                match build_form_body(&action, &form.values) {
                    Ok(body) => {
                        if let Some(copy) = &action.confirm {
                            confirm = Some(ConfirmState {
                                title: copy.title.clone(),
                                body: copy.body.clone(),
                                confirm_label: copy.confirm_label.clone(),
                                action_index,
                                payload: Value::Object(body),
                            });
                        } else {
                            submit = Some((action_index, body));
                        }
                    }
                    Err(error) => form.error = Some(error),
                }
            } else {
                match key.code {
                    KeyCode::Esc => close_form = true,
                    KeyCode::Up | KeyCode::BackTab => {
                        form.selected = form.selected.saturating_sub(1);
                        form.error = None;
                    }
                    KeyCode::Down | KeyCode::Tab => {
                        let count = action.fields.len();
                        if count > 0 {
                            form.selected = (form.selected + 1) % count;
                        }
                        form.error = None;
                    }
                    KeyCode::Enter | KeyCode::Char(' ') => {
                        if let Some(field) = action.fields.get(form.selected) {
                            if field.kind == FieldKind::Boolean {
                                let next = if form.values[form.selected] == "true" {
                                    "false"
                                } else {
                                    "true"
                                };
                                form.values[form.selected] = next.to_owned();
                                form.error = None;
                            } else if field.kind == FieldKind::Select && !field.choices.is_empty() {
                                let current = form.values[form.selected].clone();
                                let next_index = field
                                    .choices
                                    .iter()
                                    .position(|choice| choice.value == current)
                                    .map(|index| (index + 1) % field.choices.len())
                                    .unwrap_or(0);
                                form.values[form.selected] =
                                    field.choices[next_index].value.clone();
                                form.error = None;
                            } else {
                                form.editing = Some(form.values[form.selected].clone());
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        if close_form {
            self.form = None;
        } else if let Some(confirm) = confirm {
            self.confirm = Some(confirm);
        } else if let Some((action_index, body)) = submit {
            self.execute_action(action_index, Value::Object(body)).await;
        }
    }

    async fn handle_confirm_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                let Some(confirm) = self.confirm.take() else {
                    return;
                };
                self.execute_action(confirm.action_index, confirm.payload)
                    .await;
            }
            KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => {
                self.confirm = None;
            }
            _ => {}
        }
    }

    async fn execute_action(&mut self, action_index: usize, payload: Value) {
        let action = self.catalog.actions[action_index].clone();
        match self.api.action(&action.action, &payload).await {
            Ok(result) => {
                self.form = None;
                self.confirm = None;
                self.status = format!("{}: ok", action.action);
                self.error = None;
                self.load_screen().await;
                self.detail = result;
            }
            Err(error) => {
                self.status.clear();
                if let Some(form) = self.form.as_mut() {
                    form.error = Some(format!("{error:#}"));
                } else {
                    self.error = Some(format!("{error:#}"));
                }
            }
        }
    }
}

fn initial_value(field: &Field, row: Option<&Value>) -> String {
    if let Some(value) = row.and_then(|row| row.get(field.name.as_str()))
        && !value.is_null()
    {
        return match value {
            Value::String(value) => value.clone(),
            other => other.to_string(),
        };
    }
    match &field.default {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(value)) => value.clone(),
        Some(value) => value.to_string(),
    }
}

fn build_form_body(action: &TuiAction, values: &[String]) -> Result<Map<String, Value>, String> {
    let mut body = Map::new();
    for (index, field) in action.fields.iter().enumerate() {
        let raw = values.get(index).map(String::as_str).unwrap_or("");
        if raw.trim().is_empty() {
            if field.required {
                return Err(format!("{} is required", field.label));
            }
            continue;
        }
        let value =
            parse_field_value(field, raw).map_err(|error| format!("{}: {error}", field.label))?;
        field
            .validate(&value)
            .map_err(|error| format!("{}: {error}", field.label))?;
        body.insert(field.name.clone(), value);
    }
    Ok(body)
}

fn draw(frame: &mut ratatui::Frame<'_>, app: &TuiApp) {
    let area = frame.area();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(3),
            Constraint::Length(2),
        ])
        .split(area);
    draw_header(frame, chunks[0], app);
    draw_tabs(frame, chunks[1], app);
    draw_body(frame, chunks[2], app);
    draw_footer(frame, chunks[3], app);
    if let Some(palette) = &app.palette {
        draw_palette(frame, area, app, palette);
    }
    if let Some(form) = &app.form {
        draw_form(frame, area, app, form);
    }
    if let Some(confirm) = &app.confirm {
        draw_confirm(frame, area, confirm);
    }
}

fn draw_header(frame: &mut ratatui::Frame<'_>, area: Rect, app: &TuiApp) {
    let line = Line::from(vec![
        Span::styled(
            format!(" sheed {} ", crate::update::VERSION),
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
        Span::styled(
            app.screen().title.clone(),
            Style::default().add_modifier(Modifier::BOLD),
        ),
        Span::raw("  "),
        Span::styled(
            format!("{} ({})", app.principal.username, app.principal.role),
            Style::default().fg(Color::Magenta),
        ),
    ]);
    frame.render_widget(Paragraph::new(line), area);
}

fn draw_tabs(frame: &mut ratatui::Frame<'_>, area: Rect, app: &TuiApp) {
    let mut spans = Vec::new();
    for (index, screen) in app.catalog.screens.iter().enumerate() {
        let style = if index == app.screen_index {
            Style::default()
                .fg(Color::Black)
                .bg(Color::Yellow)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::Gray)
        };
        spans.push(Span::styled(
            format!(" {}:{} ", index + 1, screen.title),
            style,
        ));
        spans.push(Span::raw(" "));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn draw_body(frame: &mut ratatui::Frame<'_>, area: Rect, app: &TuiApp) {
    if app.loading {
        frame.render_widget(
            Paragraph::new("Loading…")
                .block(Block::default().borders(Borders::ALL).title("Loading")),
            area,
        );
        return;
    }
    if let Some(error) = &app.error {
        frame.render_widget(
            Paragraph::new(error.as_str())
                .style(Style::default().fg(Color::Red))
                .block(Block::default().borders(Borders::ALL).title("Error"))
                .wrap(Wrap { trim: false }),
            area,
        );
        return;
    }
    let screen = app.screen();
    if screen.list_key.is_none() || screen.columns.is_empty() {
        let text = serde_json::to_string_pretty(&app.detail).unwrap_or_default();
        frame.render_widget(
            Paragraph::new(text)
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(screen.title.clone()),
                )
                .wrap(Wrap { trim: false }),
            area,
        );
        return;
    }
    if app.rows.is_empty() {
        frame.render_widget(
            Paragraph::new("No rows. Press r to refresh or a to run an action.").block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(screen.title.clone()),
            ),
            area,
        );
        return;
    }
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
        .split(area);
    let headers = screen
        .columns
        .iter()
        .map(|column| Cell::from(column.label.clone()))
        .collect::<Vec<_>>();
    let rows = app
        .rows
        .iter()
        .map(|row| {
            Row::new(
                screen
                    .columns
                    .iter()
                    .map(|column| {
                        Cell::from(
                            value_at(row, &column.path)
                                .map(display_value)
                                .unwrap_or_else(|| "—".to_owned()),
                        )
                    })
                    .collect::<Vec<_>>(),
            )
        })
        .collect::<Vec<_>>();
    let widths = screen
        .columns
        .iter()
        .map(|column| Constraint::Length(column_width(column)))
        .collect::<Vec<_>>();
    let table = Table::new(rows, widths)
        .header(Row::new(headers).style(Style::default().fg(Color::Yellow)))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(screen.title.clone()),
        )
        .row_highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        );
    let mut state = TableState::default();
    state.select(Some(app.selected_row.min(app.rows.len() - 1)));
    frame.render_stateful_widget(table, chunks[0], &mut state);
    let detail = serde_json::to_string_pretty(&app.detail).unwrap_or_default();
    frame.render_widget(
        Paragraph::new(detail)
            .block(Block::default().borders(Borders::ALL).title("Selected row"))
            .wrap(Wrap { trim: false }),
        chunks[1],
    );
}

fn draw_footer(frame: &mut ratatui::Frame<'_>, area: Rect, app: &TuiApp) {
    let status = if let Some(error) = &app.error {
        Span::styled(error.clone(), Style::default().fg(Color::Red))
    } else if !app.status.is_empty() {
        Span::styled(app.status.clone(), Style::default().fg(Color::Green))
    } else {
        Span::raw("")
    };
    let lines = vec![
        Line::from(Span::styled(
            SCREEN_KEYS,
            Style::default().fg(Color::DarkGray),
        )),
        Line::from(status),
    ];
    frame.render_widget(Paragraph::new(lines), area);
}

fn draw_palette(frame: &mut ratatui::Frame<'_>, area: Rect, app: &TuiApp, palette: &PaletteState) {
    let popup = centered_rect(area, 78, 70);
    frame.render_widget(Clear, popup);
    let indices = app.palette_indices();
    let height = popup.height.saturating_sub(4) as usize;
    let selected = palette.selected.min(indices.len().saturating_sub(1));
    let start = selected.saturating_sub(height / 2);
    let end = (start + height).min(indices.len());
    let mut lines = Vec::new();
    for (position, index) in indices[start..end].iter().enumerate() {
        let action = &app.catalog.actions[*index];
        let absolute = start + position;
        let marker = if absolute == selected { ">" } else { " " };
        let style = if absolute == selected {
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        };
        lines.push(Line::from(Span::styled(
            format!(
                "{marker} {:<36} [{:<15}] {}",
                action.action, action.screen, action.title
            ),
            style,
        )));
    }
    let title = format!(
        "Actions — filter: {}█  ({} match{}, Enter open, Esc back)",
        palette.filter,
        indices.len(),
        if indices.len() == 1 { "" } else { "es" }
    );
    frame.render_widget(
        Paragraph::new(lines)
            .block(Block::default().borders(Borders::ALL).title(title))
            .wrap(Wrap { trim: false }),
        popup,
    );
}

fn draw_form(frame: &mut ratatui::Frame<'_>, area: Rect, app: &TuiApp, form: &FormState) {
    let action = &app.catalog.actions[form.action_index];
    let popup = centered_rect(area, 84, 82);
    frame.render_widget(Clear, popup);
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Min(4),
            Constraint::Length(4),
            Constraint::Length(2),
        ])
        .split(popup);
    frame.render_widget(
        Paragraph::new(action.description.clone())
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(format!("{} — {}", action.action, action.title)),
            )
            .wrap(Wrap { trim: true }),
        chunks[0],
    );
    let available = chunks[1].height.saturating_sub(2) as usize;
    let selected = form.selected.min(action.fields.len().saturating_sub(1));
    let start = selected.saturating_sub(available / 2);
    let end = (start + available).min(action.fields.len());
    let mut lines = Vec::new();
    for index in start..end {
        let field = &action.fields[index];
        let value = if form.editing.is_some() && form.selected == index {
            format!("{}█", form.editing.clone().unwrap_or_default())
        } else {
            form.values.get(index).cloned().unwrap_or_default()
        };
        let marker = if index == form.selected { ">" } else { " " };
        let required = if field.required { "*" } else { " " };
        let choices = if field.choices.is_empty() {
            String::new()
        } else {
            format!(
                " [{}]",
                field
                    .choices
                    .iter()
                    .map(|choice| choice.value.as_str())
                    .collect::<Vec<_>>()
                    .join("|")
            )
        };
        let style = if index == form.selected {
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        };
        lines.push(Line::from(Span::styled(
            format!(
                "{marker} {required} {:<22} {} ({}){choices}",
                field.label,
                value,
                kind_label(field.kind)
            ),
            style,
        )));
    }
    frame.render_widget(
        Paragraph::new(lines)
            .block(Block::default().borders(Borders::ALL).title("Fields"))
            .wrap(Wrap { trim: false }),
        chunks[1],
    );
    let help = action.fields.get(selected).map(|field| {
        format!(
            "{}: {}{}",
            field.label,
            field.description,
            field
                .placeholder
                .as_ref()
                .map(|value| format!(" (placeholder: {value})"))
                .unwrap_or_default()
        )
    });
    let error = form.error.clone().unwrap_or_else(|| {
        action
            .confirm
            .as_ref()
            .map(|c| c.title.clone())
            .unwrap_or_default()
    });
    let info = vec![
        Line::from(help.unwrap_or_default()),
        Line::from(Span::styled(
            error,
            Style::default().fg(if form.error.is_some() {
                Color::Red
            } else {
                Color::Gray
            }),
        )),
    ];
    frame.render_widget(
        Paragraph::new(info)
            .block(Block::default().borders(Borders::ALL).title("Help"))
            .wrap(Wrap { trim: true }),
        chunks[2],
    );
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            "↑↓/Tab fields · Enter edit/toggle/cycle · Ctrl+S submit · Esc cancel/back",
            Style::default().fg(Color::DarkGray),
        ))),
        chunks[3],
    );
}

fn draw_confirm(frame: &mut ratatui::Frame<'_>, area: Rect, confirm: &ConfirmState) {
    let popup = centered_rect(area, 62, 34);
    frame.render_widget(Clear, popup);
    let text = vec![
        Line::from(Span::styled(
            confirm.title.clone(),
            Style::default().add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(confirm.body.clone()),
        Line::from(""),
        Line::from(Span::styled(
            format!("Enter/y to {} · n/Esc cancel", confirm.confirm_label),
            Style::default().fg(Color::Yellow),
        )),
    ];
    frame.render_widget(
        Paragraph::new(text)
            .block(Block::default().borders(Borders::ALL).title("Confirm"))
            .wrap(Wrap { trim: false }),
        popup,
    );
}

fn centered_rect(area: Rect, percent_x: u16, percent_y: u16) -> Rect {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(area);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vertical[1])[1]
}

fn column_width(column: &crate::panel::surface::tui::TuiColumn) -> u16 {
    let label = column.label.len().min(20);
    let path = column.path.len().min(18);
    let width = label.max(path).max(8) + 2;
    u16::try_from(width).unwrap_or(20).min(26)
}

fn value_at<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.')
        .try_fold(value, |current, segment| current.get(segment))
}

fn display_value(value: &Value) -> String {
    let text = match value {
        Value::Null => "—".to_owned(),
        Value::String(value) => value.clone(),
        Value::Bool(value) => {
            if *value {
                "yes".to_owned()
            } else {
                "no".to_owned()
            }
        }
        Value::Number(value) => value.to_string(),
        other => other.to_string(),
    };
    text.replace(['\n', '\r'], " ")
}

fn kind_label(kind: FieldKind) -> &'static str {
    match kind {
        FieldKind::String => "string",
        FieldKind::Text => "text",
        FieldKind::Secret => "secret",
        FieldKind::Integer => "integer",
        FieldKind::Boolean => "boolean",
        FieldKind::Select => "select",
        FieldKind::MultiSelect => "multi",
        FieldKind::Json => "json",
    }
}

fn install_panic_hook() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(stdout(), LeaveAlternateScreen, cursor::Show);
        previous(info);
    }));
}

struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        if let Err(error) = execute!(stdout(), EnterAlternateScreen) {
            let _ = disable_raw_mode();
            return Err(error);
        }
        Ok(Self)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(stdout(), LeaveAlternateScreen, cursor::Show);
        let _ = io::stdout().flush();
    }
}
