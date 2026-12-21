use crate::events::{EventBus, EventSeverity, FlightEvent};
use crate::shadow::ShadowRegistry;
use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph, Wrap};
use ratatui::{Frame, Terminal};
use std::io::{self, IsTerminal};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Live Ratatui Flight Recorder dashboard.
/// Runs on a dedicated blocking thread until either `done` is signaled and the user presses `q`
/// (or immediately if `auto_exit_after_done` is set).
pub fn run_tui_loop(
    title: String,
    proxy_addr: String,
    registry: Arc<ShadowRegistry>,
    events: EventBus,
    child_output: Arc<Mutex<Vec<String>>>,
    session_done: Arc<AtomicBool>,
    hold_on_finish: bool,
) -> Result<()> {
    if !io::stdout().is_terminal() {
        return Ok(());
    }

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut scroll_offset: usize = 0;

    let res = (|| -> Result<()> {
        loop {
            let snap = events.snapshot();
            let history = events.history();
            let out_lines = child_output.lock().map(|g| g.clone()).unwrap_or_default();
            let is_done = session_done.load(Ordering::Relaxed);

            terminal.draw(|f| {
                draw_dashboard(
                    f,
                    &title,
                    &proxy_addr,
                    &registry,
                    &snap,
                    &history,
                    &out_lines,
                    is_done,
                    scroll_offset,
                );
            })?;

            if is_done && !hold_on_finish {
                std::thread::sleep(Duration::from_millis(800));
                break;
            }

            if event::poll(Duration::from_millis(60))? {
                if let Event::Key(key) = event::read()? {
                    if key.kind == KeyEventKind::Press {
                        match key.code {
                            KeyCode::Char('q') | KeyCode::Esc => break,
                            KeyCode::Up | KeyCode::Char('k') => {
                                scroll_offset = scroll_offset.saturating_add(1);
                            }
                            KeyCode::Down | KeyCode::Char('j') => {
                                scroll_offset = scroll_offset.saturating_sub(1);
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        Ok(())
    })();

    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = terminal.show_cursor();
    res
}

#[allow(clippy::too_many_arguments)]
fn draw_dashboard(
    f: &mut Frame,
    title: &str,
    proxy_addr: &str,
    registry: &ShadowRegistry,
    snap: &crate::events::TelemetrySnapshot,
    history: &[FlightEvent],
    child_output: &[String],
    is_done: bool,
    scroll_offset: usize,
) {
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Min(10),
            Constraint::Length(1),
        ])
        .split(f.area());

    // 1. Header bar
    let (status_text, status_style) = if snap.kills > 0 {
        (
            " ✖ KILL-SWITCH FIRED — EXFILTRATION TERMINATED ",
            Style::default()
                .fg(Color::White)
                .bg(Color::Red)
                .add_modifier(Modifier::BOLD),
        )
    } else if snap.blocked_exfils > 0 {
        (
            " ⚠ EXFILTRATION BLOCKED ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )
    } else if is_done {
        (
            " ✓ SESSION COMPLETE ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        (
            " ● ARMED & MONITORING ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Green)
                .add_modifier(Modifier::BOLD),
        )
    };

    let header_line = Line::from(vec![
        Span::styled(
            format!(" VEILCAGE // {title} "),
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("  "),
        Span::styled(status_text, status_style),
        Span::raw(format!("   proxy: {proxy_addr}")),
    ]);
    let header = Paragraph::new(header_line).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::DarkGray)),
    );
    f.render_widget(header, root[0]);

    // 2. KPI Strip
    let kpis = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(25),
            Constraint::Percentage(25),
            Constraint::Percentage(25),
            Constraint::Percentage(25),
        ])
        .split(root[1]);

    render_kpi(f, kpis[0], "IN-FLIGHT SWAPS", snap.swaps, Color::Green);
    render_kpi(f, kpis[1], "REVERSE SCRUBS", snap.scrubs, Color::Cyan);
    render_kpi(
        f,
        kpis[2],
        "EXFILS BLOCKED",
        snap.blocked_exfils,
        if snap.blocked_exfils > 0 {
            Color::Red
        } else {
            Color::Gray
        },
    );
    render_kpi(
        f,
        kpis[3],
        "KILL-SWITCH",
        snap.kills,
        if snap.kills > 0 {
            Color::LightRed
        } else {
            Color::Gray
        },
    );

    // 3. Main body split
    let body = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
        .split(root[2]);

    let left = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
        .split(body[0]);

    // Left-top: Armed Shadow Vault (NEVER displays real secrets!)
    let vault_items: Vec<ListItem> = registry
        .entries()
        .iter()
        .map(|e| {
            let preview = if e.shadow_token.len() > 22 {
                format!("{}...", &e.shadow_token[..22])
            } else {
                e.shadow_token.clone()
            };
            let hosts = if e.allow_hosts.is_empty() {
                "(none — trap only)".to_string()
            } else {
                e.allow_hosts.join(", ")
            };
            ListItem::new(vec![
                Line::from(vec![
                    Span::styled(
                        format!("• {} ", e.name),
                        Style::default()
                            .fg(Color::Yellow)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(preview, Style::default().fg(Color::DarkGray)),
                ]),
                Line::from(Span::styled(
                    format!("    allow -> {hosts}"),
                    Style::default().fg(Color::Green),
                )),
            ])
        })
        .collect();

    let vault_widget = List::new(vault_items).block(
        Block::default()
            .title(" Armed Shadow Vault (Real Keys Isolated) ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Yellow)),
    );
    f.render_widget(vault_widget, left[0]);

    // Left-bottom: Sandboxed child stdout/stderr
    let out_height = left[1].height.saturating_sub(2) as usize;
    let start_out = child_output.len().saturating_sub(out_height);
    let out_text: Vec<Line> = child_output[start_out..]
        .iter()
        .map(|l| Line::from(Span::styled(l.as_str(), Style::default().fg(Color::White))))
        .collect();
    let out_widget = Paragraph::new(out_text).wrap(Wrap { trim: false }).block(
        Block::default()
            .title(" Sandboxed Child Process Output ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::DarkGray)),
    );
    f.render_widget(out_widget, left[1]);

    // Right: Live Flight Recorder Events
    let ev_height = body[1].height.saturating_sub(2) as usize;
    let total = history.len();
    let end_idx = total.saturating_sub(scroll_offset);
    let start_idx = end_idx.saturating_sub(ev_height.max(1));

    let ev_items: Vec<ListItem> = history[start_idx..end_idx]
        .iter()
        .map(|ev| {
            let ts = ev.timestamp.format("%H:%M:%S%.3f");
            let (tag, style) = match ev.severity {
                EventSeverity::Allow => (
                    "[SWAP ]",
                    Style::default()
                        .fg(Color::Green)
                        .add_modifier(Modifier::BOLD),
                ),
                EventSeverity::Scrub => (
                    "[SCRUB]",
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                ),
                EventSeverity::Alert => (
                    "[ALERT]",
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                ),
                EventSeverity::Kill => (
                    "[KILL!]",
                    Style::default()
                        .fg(Color::White)
                        .bg(Color::Red)
                        .add_modifier(Modifier::BOLD),
                ),
                EventSeverity::Info => ("[INFO ]", Style::default().fg(Color::Gray)),
            };

            ListItem::new(Line::from(vec![
                Span::styled(format!("{ts} "), Style::default().fg(Color::DarkGray)),
                Span::styled(format!("{tag} "), style),
                Span::styled(
                    ev.summary(),
                    if ev.severity == EventSeverity::Kill || ev.severity == EventSeverity::Alert {
                        Style::default()
                            .fg(Color::LightRed)
                            .add_modifier(Modifier::BOLD)
                    } else {
                        Style::default().fg(Color::White)
                    },
                ),
            ]))
        })
        .collect();

    let border_col = if snap.kills > 0 {
        Color::Red
    } else {
        Color::Cyan
    };
    let ev_widget = List::new(ev_items).block(
        Block::default()
            .title(" Live Flight Recorder Telemetry ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(border_col)),
    );
    f.render_widget(ev_widget, body[1]);

    // 4. Footer
    let footer_msg = if is_done {
        " Session finished — press [q] or [Esc] to exit | ↑/↓ scroll flight log "
    } else {
        " [q] quit | ↑/↓ scroll | Real secrets NEVER enter child process memory or disk "
    };
    let footer = Paragraph::new(footer_msg).style(Style::default().fg(Color::DarkGray));
    f.render_widget(footer, root[3]);
}

fn render_kpi(f: &mut Frame, area: Rect, label: &str, value: u64, color: Color) {
    let p = Paragraph::new(Line::from(vec![
        Span::styled(format!(" {label}: "), Style::default().fg(Color::Gray)),
        Span::styled(
            format!("{value}"),
            Style::default().fg(color).add_modifier(Modifier::BOLD),
        ),
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::DarkGray)),
    );
    f.render_widget(p, area);
}

/// Plain-text structured summary printer for non-TUI / `--no-tui` / CI runs.
pub fn print_plain_summary(events: &EventBus) {
    let snap = events.snapshot();
    eprintln!("\n================ VEILCAGE FLIGHT RECORDER ================");
    for ev in events.history() {
        let ts = ev.timestamp.format("%H:%M:%S%.3f");
        eprintln!("[{ts}] [{:?}] {}", ev.severity, ev.summary());
    }
    eprintln!("----------------------------------------------------------");
    eprintln!(
        "Swaps: {} | Reverse-Scrubs: {} | Blocked Exfils: {} | Kill-Switches: {}",
        snap.swaps, snap.scrubs, snap.blocked_exfils, snap.kills
    );
    eprintln!("==========================================================\n");
}
