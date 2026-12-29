//! The window: its frame, the sidebar, and what happens when.

use std::sync::{Arc, Mutex, PoisonError};

use eframe::egui::{
    Align, Align2, Color32, Context, CornerRadius, CursorIcon, Frame as Border, Id, Key, Layout,
    Modifiers, Order, Pos2, RawInput, Rect, ResizeDirection, Role, Sense, Stroke, StrokeKind, Ui,
    UiBuilder, ViewportCommand, WidgetInfo, pos2, vec2,
};

use crate::desktop::{self, Settings};
use crate::engine::{self, Data, Engine, Event};
use crate::icon::{self, Icon};
use crate::look::{HEADER, Look, MARGIN, SIDEBAR, Type, install_font};
use crate::mark::{self, Pose};
use crate::motion::new_scene;
use crate::pages::{FILTERS, Filter, badge};
use crate::report::{Audit, Report, Tier};
use crate::scroll::Wheel;
use crate::sheet::{Sheet, WIDTH};
use crate::widgets::{
    Kind, button, focus_mark, glide, icon_button, pulse, scroll_edge, search, text_at,
};

/// Corners of the window, while it does not fill the screen.
const CORNER: u8 = 14;
/// How far from the edge of the window it can be resized.
const EDGE: f32 = 6.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Page {
    Summary,
    Vulnerabilities,
    Settings,
    NotChecked,
    Data,
}

impl Page {
    const ALL: [Self; 5] = [
        Self::Summary,
        Self::Vulnerabilities,
        Self::Settings,
        Self::NotChecked,
        Self::Data,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::Summary => "Summary",
            Self::Vulnerabilities => "Vulnerabilities",
            Self::Settings => "Settings",
            Self::NotChecked => "Not checked",
            Self::Data => "Security data",
        }
    }

    fn icon(self) -> Icon {
        match self {
            Self::Summary => Icon::Shield,
            Self::Vulnerabilities => Icon::Warning,
            Self::Settings => Icon::Sliders,
            Self::NotChecked => Icon::Question,
            Self::Data => Icon::Download,
        }
    }
}

/// What a page asks for. Carried out after everything is drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Action {
    Go(Page),
    /// Shows the list of vulnerabilities.
    List(Option<Tier>),
    /// Shows the package with this position.
    Open(usize),
    Check,
    CheckAsAdmin,
    Update,
    StopUpdate,
}

pub(crate) struct App {
    engine: Engine,
    settings: Arc<Mutex<Settings>>,
    /// The settings that `look` is made for.
    applied: Settings,
    pub(crate) look: Look,
    pub(crate) page: Page,
    pub(crate) data: Data,
    pub(crate) report: Option<Report>,
    pub(crate) audit: Option<Audit>,
    pub(crate) scan_error: Option<String>,
    pub(crate) audit_error: Option<String>,
    is_scanning: bool,
    is_auditing: bool,
    /// What the download is doing, and how far it is.
    pub(crate) updating: Option<(String, Option<f32>)>,
    pub(crate) update_error: Option<String>,
    pub(crate) can_use_admin: bool,
    pub(crate) filter: Filter,
    pub(crate) sheet: Sheet,
    pub(crate) shows_passed: bool,
    /// When something was copied last.
    pub(crate) copied: Option<f64>,
    pub(crate) actions: Vec<Action>,
    pub(crate) wheel: Wheel,
    scrolled: f32,
}

impl App {
    pub(crate) fn new(context: &eframe::CreationContext<'_>) -> Self {
        let ctx = &context.egui_ctx;
        install_font(ctx);
        let look = Look::new(Settings::default());
        look.apply(ctx);
        let mut app = Self {
            engine: Engine::new(ctx.clone()),
            settings: desktop::watch(ctx.clone()),
            applied: Settings::default(),
            look,
            page: Page::Summary,
            data: engine::data(),
            report: None,
            audit: None,
            scan_error: None,
            audit_error: None,
            is_scanning: false,
            is_auditing: false,
            updating: None,
            update_error: None,
            can_use_admin: engine::can_use_admin(),
            filter: Filter::default(),
            sheet: Sheet::default(),
            shows_passed: false,
            copied: None,
            actions: Vec::new(),
            wheel: Wheel::default(),
            scrolled: 0.0,
        };
        if app.data != Data::Missing {
            app.act(Action::Check);
        }
        app
    }

    pub(crate) fn is_busy(&self) -> bool {
        self.is_scanning || self.is_auditing
    }

    fn act(&mut self, action: Action) {
        match action {
            Action::Go(page) => self.go(page),
            Action::List(tier) => {
                self.filter = Filter {
                    tier,
                    ..Filter::default()
                };
                new_scene(self.engine.ctx());
                self.go(Page::Vulnerabilities);
            }
            Action::Open(index) => {
                let Some(package) = self.report.as_ref().and_then(|r| r.packages.get(index)) else {
                    return;
                };
                if self.sheet.shows(package) {
                    self.sheet.close();
                } else {
                    self.sheet.open(package);
                }
                if self.page != Page::Vulnerabilities {
                    self.page = Page::Vulnerabilities;
                    new_scene(self.engine.ctx());
                }
            }
            Action::Check | Action::CheckAsAdmin if self.is_busy() => {}
            Action::Check => {
                (self.is_scanning, self.is_auditing) = (true, true);
                (self.scan_error, self.audit_error) = (None, None);
                self.engine.check(&self.data);
            }
            Action::CheckAsAdmin => {
                (self.is_scanning, self.is_auditing) = (true, true);
                self.engine.check_as_admin(&self.data);
            }
            Action::Update if self.updating.is_some() => {}
            Action::Update => {
                self.updating = Some(("Connecting".to_owned(), None));
                self.update_error = None;
                self.engine.update();
            }
            Action::StopUpdate => self.engine.stop_update(),
        }
    }

    fn go(&mut self, page: Page) {
        if self.page != page {
            self.page = page;
            self.sheet.close();
            new_scene(self.engine.ctx());
        }
    }

    fn receive(&mut self, event: Event) {
        match event {
            Event::Scanned(result) => {
                self.is_scanning = false;
                match result {
                    Ok(report) => {
                        if self.report.is_none() {
                            // Takes the place of the grey shapes.
                            new_scene(self.engine.ctx());
                        }
                        self.report = Some(*report);
                        self.scan_error = None;
                    }
                    Err(error) => self.scan_error = Some(error),
                }
            }
            Event::Audited(result) => {
                self.is_auditing = false;
                match result {
                    Ok(audit) => (self.audit, self.audit_error) = (Some(audit), None),
                    Err(error) => self.audit_error = Some(error),
                }
            }
            Event::Declined => (self.is_scanning, self.is_auditing) = (false, false),
            Event::AdminFailed(error) => {
                (self.is_scanning, self.is_auditing) = (false, false);
                self.scan_error = Some(error);
            }
            Event::Progress(step, fraction) => {
                if let Some(updating) = &mut self.updating {
                    *updating = (step, fraction);
                }
            }
            Event::Updated(result) => {
                self.updating = None;
                match result {
                    None => {}
                    Some(Err(error)) => self.update_error = Some(error),
                    Some(Ok(())) => {
                        self.data = engine::data();
                        self.act(Action::Check);
                    }
                }
            }
        }
    }

    /// Follows the settings of the desktop.
    fn refresh_look(&mut self, ui: &Ui) {
        let settings = *self.settings.lock().unwrap_or_else(PoisonError::into_inner);
        if settings != self.applied {
            self.applied = settings;
            self.look = Look::new(settings);
            self.look.apply(ui.ctx());
        }
    }

    fn shortcuts(&mut self, ui: &Ui) {
        let ctrl = |key| ui.input_mut(|input| input.consume_key(Modifiers::COMMAND, key));
        for (key, page) in [Key::Num1, Key::Num2, Key::Num3, Key::Num4, Key::Num5]
            .into_iter()
            .zip(Page::ALL)
        {
            if ctrl(key) {
                self.go(page);
            }
        }
        if ctrl(Key::R) {
            self.actions.push(Action::Check);
        }
        if ctrl(Key::F) {
            self.go(Page::Vulnerabilities);
            ui.memory_mut(|memory| memory.request_focus(Id::unique("search")));
        }
        if ctrl(Key::W) || ctrl(Key::Q) {
            ui.ctx().send_viewport_cmd(ViewportCommand::Close);
        }
        if self.sheet.is_open()
            && ui.input_mut(|input| input.consume_key(Modifiers::NONE, Key::Escape))
        {
            self.sheet.close();
        }
    }

    fn sidebar(&mut self, ui: &mut Ui, rect: Rect) {
        let look = self.look;
        drag_window(ui, rect, "sidebar");
        let mark = pos2(rect.left() + 32.0, rect.top() + HEADER / 2.0);
        #[expect(clippy::cast_possible_truncation, reason = "seconds")]
        let time = ui.input(|input| input.time) as f32;
        let (pose, still) = if look.reduced_motion {
            (Pose::STILL, true)
        } else {
            Pose::at(time)
        };
        if !still {
            ui.ctx().request_repaint();
        }
        // With 32 points, all straight edges lie between two pixels.
        mark::paint(ui.painter(), &look, mark, 32.0, look.sidebar, pose);
        let name = Type::new(16.0, 600.0).line("hostscan", look.text, 140.0);
        text_at(
            ui.painter(),
            mark + vec2(23.0, 0.0),
            Align2::LEFT_CENTER,
            name,
        );

        const HEIGHT: f32 = 38.0;
        let top = rect.top() + HEADER + 10.0;
        #[expect(clippy::cast_precision_loss, reason = "five pages")]
        let place = |index: usize| {
            let min = pos2(rect.left() + 12.0, top + index as f32 * (HEIGHT + 3.0));
            Rect::from_min_size(min, vec2(rect.width() - 24.0, HEIGHT))
        };
        let current = Page::ALL
            .iter()
            .position(|page| *page == self.page)
            .unwrap_or(0);
        let y = glide(
            ui.ctx(),
            &look,
            Id::unique("page-mark"),
            place(current).top() - top,
            0.32,
        );
        let mark = Rect::from_min_size(pos2(place(0).left(), top + y), place(0).size());
        ui.painter().rect_filled(mark, 9.0, look.fill);

        for (index, page) in Page::ALL.into_iter().enumerate() {
            let rect = place(index);
            let response = ui.interact(rect, Id::unique(("page", index)), Sense::click());
            let is_current = page == self.page;
            response.widget_info(|| WidgetInfo::selected(Role::Tab, true, is_current, page.name()));
            if !is_current && (response.hovered() || response.is_pointer_button_down_on()) {
                let down = response.is_pointer_button_down_on();
                let fill = if down { look.press } else { look.hover };
                ui.painter().rect_filled(rect, 9.0, fill);
            }
            let color = if is_current {
                look.accent
            } else {
                look.secondary
            };
            let words = if is_current {
                look.text
            } else {
                look.secondary
            };
            let center = pos2(rect.left() + 20.0, rect.center().y);
            ui.painter()
                .extend(icon::shapes(page.icon(), center, 18.0, color));
            let label = Type::new(14.0, 500.0).line(page.name(), words, 130.0);
            text_at(
                ui.painter(),
                center + vec2(18.0, 0.0),
                Align2::LEFT_CENTER,
                label,
            );
            if let Some((count, color)) = badge(self, page) {
                let job = Type::mono(12.5, 520.0).line(&count, color, 60.0);
                let right = pos2(rect.right() - 12.0, rect.center().y);
                text_at(ui.painter(), right, Align2::RIGHT_CENTER, job);
            }
            focus_mark(ui, &look, &response, 9);
            if response.clicked() {
                self.go(page);
            }
        }

        if let Some(report) = &self.report {
            let width = rect.width() - 48.0;
            let bottom = pos2(rect.left() + 24.0, rect.bottom() - 20.0);
            // The rest of the release rarely fits and rarely matters.
            let release = report.kernel.as_deref().unwrap_or_default();
            let version = release.split('-').next().unwrap_or_default();
            let kernel = Type::CODE.line(&format!("Linux {version}"), look.secondary, width);
            let line = text_at(ui.painter(), bottom, Align2::LEFT_BOTTOM, kernel);
            ui.interact(line, Id::unique("kernel"), Sense::hover())
                .on_hover_text(release);
            let name = Type::LABEL.line(&report.os.name, look.text, width);
            let above = pos2(bottom.x, line.top() - 1.0);
            text_at(ui.painter(), above, Align2::LEFT_BOTTOM, name);
        }
    }

    /// The strip at the top of the page, with content under it.
    fn header(&mut self, ui: &mut Ui, rect: Rect, page_width: f32) {
        let look = self.look;
        let has_filters = self.page == Page::Vulnerabilities && self.report.is_some();
        let height = HEADER + if has_filters { FILTERS } else { 0.0 };
        let strip = Rect::from_min_size(rect.min, vec2(rect.width(), height));
        // Not over the scroll bar, which is at the right edge.
        let covered = strip.with_max_x(rect.right() - 12.0);
        scroll_edge(ui.painter(), strip, look.window, self.scrolled / 24.0);
        // Nothing under the strip can be clicked.
        ui.interact(covered, Id::unique("strip"), Sense::click_and_drag());
        let bar = Rect::from_min_size(rect.min, vec2(rect.width(), HEADER));
        drag_window(ui, bar, "header");

        let inner = bar
            .shrink2(vec2(MARGIN, 0.0))
            .with_max_x(rect.right() - 14.0);
        let mut row = ui.new_child(
            UiBuilder::new()
                .max_rect(inner)
                .layout(Layout::right_to_left(Align::Center)),
        );
        window_buttons(&mut row, &look);
        row.add_space(6.0);
        let has_data = self.data != Data::Missing || self.report.is_some();
        if self.is_busy() {
            let (rect, response) = row.allocate_exact_size(vec2(96.0, 34.0), Sense::hover());
            response.widget_info(|| WidgetInfo::labeled(Role::Status, true, "Checking"));
            let center = pos2(rect.left() + 12.0, rect.center().y);
            pulse(&row, &look, center);
            let label = Type::new(13.5, 480.0).line("Checking", look.secondary, 80.0);
            text_at(
                row.painter(),
                center + vec2(13.0, 0.0),
                Align2::LEFT_CENTER,
                label,
            );
        } else if has_data
            && button(
                &mut row,
                &look,
                "Check again",
                Some(Icon::Refresh),
                Kind::Normal,
            )
            .clicked()
        {
            self.actions.push(Action::Check);
        }
        let left = pos2(inner.left(), inner.center().y);
        let title = Type::TITLE.line(self.page.name(), look.text, 200.0);
        let title = text_at(ui.painter(), left, Align2::LEFT_CENTER, title);
        if has_filters {
            let room = row.available_width() - (title.right() - inner.left()) - 32.0;
            row.add_space(8.0);
            let had = self.filter.query.clone();
            search(
                &mut row,
                &look,
                &mut self.filter.query,
                room.clamp(120.0, 280.0),
            );
            // A search is over everything.
            if had.is_empty() && !self.filter.query.is_empty() {
                (self.filter.tier, self.filter.fixable) = (None, false);
            }
            let filters = Rect::from_min_size(
                pos2(inner.left(), bar.bottom() - 4.0),
                vec2(page_width - 2.0 * MARGIN, FILTERS),
            );
            ui.scope_builder(UiBuilder::new().max_rect(filters), |ui| self.filters(ui));
        }
    }

    fn draw(&mut self, ui: &mut Ui) {
        self.refresh_look(ui);
        self.shortcuts(ui);
        self.wheel.read_keys(ui);
        let look = self.look;
        let window = ui.max_rect();
        let is_full = ui.input(|input| {
            let viewport = input.viewport();
            viewport.maximized.unwrap_or(false) || viewport.fullscreen.unwrap_or(false)
        });
        let corner = if is_full { 0 } else { CORNER };
        ui.painter().rect_filled(window, corner, look.window);
        let sidebar = window.with_max_x(window.left() + SIDEBAR);
        let rounded = CornerRadius {
            ne: 0,
            se: 0,
            ..CornerRadius::same(corner)
        };
        ui.painter().rect_filled(sidebar, rounded, look.sidebar);

        self.sheet.step(ui.ctx(), &look);
        let content = window.with_min_x(sidebar.right());
        // The panel takes its room from the page if the page can spare it. If
        // not, it lies on top.
        let room = if content.width() > WIDTH + 340.0 {
            WIDTH + 12.0
        } else {
            0.0
        };
        let page = content.with_max_x(content.right() - room * self.sheet.presence());

        self.scrolled = ui
            .scope_builder(
                UiBuilder::new().max_rect(page).id_salt(self.page.name()),
                |ui| {
                    ui.set_clip_rect(page.intersect(ui.clip_rect()));

                    self.page(ui)
                },
            )
            .inner;
        self.header(ui, content, page.width());
        self.sidebar(ui, sidebar);

        if let Some(report) = &self.report {
            let area = content.with_min_y(content.top() + HEADER);

            let ctx = ui.ctx().clone();
            self.sheet
                .show(&ctx, &look, area, report, &mut self.wheel, &mut self.copied);
        }
        if !is_full {
            let edge = Stroke::new(1.0, look.line);
            let painter = ui.ctx().layer_painter(eframe::egui::LayerId::new(
                Order::Foreground,
                Id::unique("window-edge"),
            ));
            painter.rect_stroke(window, corner, edge, StrokeKind::Inside);
            resize_edges(ui, window);
        }
    }
}

/// Moves the window with the pointer, as a title bar does.
fn drag_window(ui: &Ui, rect: Rect, name: &str) {
    let response = ui.interact(rect, Id::unique(("drag", name)), Sense::click_and_drag());
    if response.double_clicked() {
        let is_maximized = ui.input(|input| input.viewport().maximized.unwrap_or(false));
        ui.ctx()
            .send_viewport_cmd(ViewportCommand::Maximized(!is_maximized));
    } else if response.drag_started() {
        ui.ctx().send_viewport_cmd(ViewportCommand::StartDrag);
    }
}

fn window_buttons(ui: &mut Ui, look: &Look) {
    ui.spacing_mut().item_spacing.x = 4.0;
    if icon_button(ui, look, Icon::Close, "Close").clicked() {
        ui.ctx().send_viewport_cmd(ViewportCommand::Close);
    }
    let is_maximized = ui.input(|input| input.viewport().maximized.unwrap_or(false));
    let label = if is_maximized { "Restore" } else { "Maximize" };
    if icon_button(ui, look, Icon::Maximize, label).clicked() {
        ui.ctx()
            .send_viewport_cmd(ViewportCommand::Maximized(!is_maximized));
    }
    if icon_button(ui, look, Icon::Minimize, "Minimize").clicked() {
        ui.ctx().send_viewport_cmd(ViewportCommand::Minimized(true));
    }
}

/// Which edge or corner of the window the pointer is on.
fn edge_at(window: Rect, pointer: Pos2) -> Option<(ResizeDirection, CursorIcon)> {
    if !window.contains(pointer) {
        return None;
    }
    // Corners are easier to hit if they are larger.
    let near = |distance: f32| distance < EDGE;
    let (left, right) = (pointer.x - window.left(), window.right() - pointer.x);
    let (top, bottom) = (pointer.y - window.top(), window.bottom() - pointer.y);
    let corner = |a: f32, b: f32| a < 2.0 * EDGE && b < 2.0 * EDGE && (near(a) || near(b));
    Some(match () {
        () if corner(left, top) => (ResizeDirection::NorthWest, CursorIcon::ResizeNorthWest),
        () if corner(right, top) => (ResizeDirection::NorthEast, CursorIcon::ResizeNorthEast),
        () if corner(left, bottom) => (ResizeDirection::SouthWest, CursorIcon::ResizeSouthWest),
        () if corner(right, bottom) => (ResizeDirection::SouthEast, CursorIcon::ResizeSouthEast),
        () if near(left) => (ResizeDirection::West, CursorIcon::ResizeWest),
        () if near(right) => (ResizeDirection::East, CursorIcon::ResizeEast),
        () if near(top) => (ResizeDirection::North, CursorIcon::ResizeNorth),
        () if near(bottom) => (ResizeDirection::South, CursorIcon::ResizeSouth),
        () => return None,
    })
}

fn resize_edges(ui: &Ui, window: Rect) {
    let pointer = ui.input(|input| input.pointer.latest_pos());
    if let Some((direction, cursor)) = pointer.and_then(|pointer| edge_at(window, pointer)) {
        ui.ctx().set_cursor_icon(cursor);
        if ui.input(|input| input.pointer.primary_pressed()) {
            ui.ctx()
                .send_viewport_cmd(ViewportCommand::BeginResize(direction));
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        for event in self.engine.events() {
            self.receive(event);
        }
        Border::NONE.show(ui, |ui| self.draw(ui));
        for action in std::mem::take(&mut self.actions) {
            self.act(action);
            ui.ctx().request_repaint();
        }
    }

    /// The wheel of the mouse goes to our own scrolling.
    fn raw_input_hook(&mut self, _ctx: &Context, raw_input: &mut RawInput) {
        self.wheel.take(raw_input);
    }

    /// The corners of the window are cut out.
    fn clear_color(&self, _visuals: &eframe::egui::Visuals) -> [f32; 4] {
        Color32::TRANSPARENT.to_normalized_gamma_f32()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_edge() {
        let window = Rect::from_min_size(Pos2::ZERO, vec2(800.0, 600.0));
        let at = |x, y| edge_at(window, pos2(x, y)).map(|(direction, _)| direction);
        assert_eq!(at(400.0, 300.0), None);
        assert_eq!(at(2.0, 300.0), Some(ResizeDirection::West));
        assert_eq!(at(2.0, 10.0), Some(ResizeDirection::NorthWest));
        assert_eq!(at(10.0, 598.0), Some(ResizeDirection::SouthWest));
        assert_eq!(at(400.0, 1.0), Some(ResizeDirection::North));
        assert_eq!(at(900.0, 1.0), None);
    }
}
