//! The panel with the details of one package. It comes in from the right and
//! leaves to the right. It can be dragged at any time, also while it moves.

use eframe::egui::{
    Align2, Area, Color32, Context, CursorIcon, Frame, Id, Margin, Order, Rect, Role, Sense,
    Shadow, Stroke, StrokeKind, Ui, UiBuilder, WidgetInfo, pos2, vec2,
};

use crate::icon::{self, Icon};
use crate::look::{Look, Type};
use crate::report::{
    Finding, Package, Rating, Remedy, Report, Status, advisory_url, count_of, short, update_command,
};
use crate::scroll::{self, Wheel};
use crate::spring::{Spring, project, rubber_band};
use crate::widgets::{Kind, button, glide, icon_button, mark, text, text_at};

pub(crate) const WIDTH: f32 = 400.0;
/// Space around the panel.
const GAP: f32 = 12.0;
const HIDDEN: f32 = WIDTH + 2.0 * GAP;
const ROW: f32 = 60.0;
/// Above this speed, in points per second, letting go counts as a flick.
const FLICK: f32 = 250.0;

pub(crate) struct Sheet {
    /// Name and version of the package. Kept while the panel leaves.
    package: Option<(String, String)>,
    is_open: bool,
    /// How far the panel is to the right of its place.
    offset: Spring,
    /// Offset that the pointer alone would lead to, while dragging.
    dragged: Option<f32>,
    expanded: Option<usize>,
}

impl Default for Sheet {
    fn default() -> Self {
        Self {
            package: None,
            is_open: false,
            offset: Spring::at(HIDDEN),
            dragged: None,
            expanded: None,
        }
    }
}

/// Where a panel ends up that was let go at `offset`, moving at `velocity`:
/// open or not.
fn stays_open(offset: f32, velocity: f32) -> bool {
    offset + project(velocity) < HIDDEN / 2.0
}

impl Sheet {
    pub(crate) fn open(&mut self, package: &Package) {
        let key = (package.name.clone(), package.version.clone());
        if self.package.as_ref() != Some(&key) {
            self.package = Some(key);
            self.expanded = None;
        }
        self.is_open = true;
        self.aim(0.0, 1.0);
    }

    pub(crate) fn close(&mut self) {
        self.is_open = false;
        self.aim(HIDDEN, 1.0);
    }

    pub(crate) fn shows(&self, package: &Package) -> bool {
        self.is_open
            && self
                .package
                .as_ref()
                .is_some_and(|(n, v)| *n == package.name && *v == package.version)
    }

    pub(crate) fn is_open(&self) -> bool {
        self.is_open
    }

    fn aim(&mut self, target: f32, damping: f32) {
        self.offset.target = target;
        self.offset.damping = damping;
        self.offset.response = 0.34;
    }

    /// How much of its room the panel takes, from 0 to 1.
    pub(crate) fn presence(&self) -> f32 {
        (1.0 - self.offset.value / HIDDEN).clamp(0.0, 1.0)
    }

    /// Moves the panel on by one frame.
    pub(crate) fn step(&mut self, ctx: &Context, look: &Look) {
        if self.dragged.is_some() {
            return;
        }
        if look.reduced_motion {
            self.offset = Spring::at(self.offset.target);
            return;
        }
        let was_still = self.offset.value == self.offset.target;
        if !was_still {
            // The first frame can come long after the last one.
            let dt = ctx.input(|input| input.stable_dt).min(1.0 / 20.0);
            self.offset.step(dt);
            ctx.request_repaint();
        }
    }

    pub(crate) fn show(
        &mut self,
        ctx: &Context,
        look: &Look,
        area: Rect,
        report: &Report,
        wheel: &mut Wheel,
        copied: &mut Option<f64>,
    ) {
        if self.offset.value >= HIDDEN - 0.5 && !self.is_open {
            return;
        }
        let Some((name, version)) = &self.package else {
            return;
        };
        let ecosystem = report.os.ecosystem.as_deref();
        let Some(package) = report
            .packages
            .iter()
            .find(|p| p.name == *name && p.version == *version)
        else {
            self.close();
            return;
        };
        let size = vec2(WIDTH.min(area.width() - 2.0 * GAP), area.height() - GAP);
        let place = pos2(area.right() - GAP - size.x + self.offset.value, area.top());
        // With less motion the panel fades instead of sliding.
        let opacity = if look.reduced_motion {
            glide(
                ctx,
                &Look {
                    reduced_motion: false,
                    ..*look
                },
                Id::unique("sheet-fade"),
                1.0,
                0.2,
            )
        } else {
            1.0
        };
        Area::new(Id::unique("sheet"))
            .order(Order::Foreground)
            .fixed_pos(place)
            .constrain(false)
            .fade_in(false)
            .accessible_name(format!("Details of {name}"))
            .show(ctx, |ui| {
                ui.set_opacity(opacity);
                let rect = Rect::from_min_size(place, size);
                let shadow = Shadow {
                    offset: [0, 8],
                    blur: 28,
                    spread: 0,
                    color: Color32::from_black_alpha(130),
                };
                ui.painter().add(shadow.as_shape(rect, 16.0));
                ui.painter().rect_filled(rect, 16.0, look.panel);
                let edge = Stroke::new(1.0, look.line);
                ui.painter()
                    .rect_stroke(rect, 16.0, edge, StrokeKind::Inside);
                // Light from above catches the upper edge.
                let light = Stroke::new(1.0, Color32::from_white_alpha(30));
                ui.painter()
                    .hline(rect.x_range().shrink(16.0), rect.top() + 0.5, light);
                let mut ui = ui.new_child(UiBuilder::new().max_rect(rect.shrink2(vec2(20.0, 0.0))));
                ui.set_clip_rect(rect.shrink(1.0));
                self.drag(&mut ui, rect);
                self.content(&mut ui, look, package, ecosystem, wheel, copied);
            });
    }

    /// The top of the panel is its handle.
    fn drag(&mut self, ui: &mut Ui, rect: Rect) {
        let handle = Rect::from_min_size(rect.min, vec2(rect.width() - 56.0, 64.0));
        let response = ui
            .interact(handle, Id::unique("sheet-handle"), Sense::drag())
            .on_hover_cursor(CursorIcon::Grab);
        if response.drag_started() {
            // Take it from where it is on the screen, not from where it was going.
            self.dragged = Some(self.offset.value);
        }
        if let Some(raw) = &mut self.dragged {
            *raw += response.drag_delta().x;
            // To the left there is nothing more, which should be felt.
            self.offset.value = if *raw < 0.0 {
                rubber_band(*raw, WIDTH)
            } else {
                *raw
            };
        }
        if response.drag_stopped() && self.dragged.take().is_some() {
            let velocity = ui.input(|input| input.pointer.velocity().x);
            self.offset.velocity = velocity;
            self.is_open = stays_open(self.offset.value, velocity);
            // It may swing a little if it was thrown.
            let damping = if velocity.abs() > FLICK { 0.82 } else { 1.0 };
            self.aim(if self.is_open { 0.0 } else { HIDDEN }, damping);
            ui.ctx().request_repaint();
        }
    }

    fn content(
        &mut self,
        ui: &mut Ui,
        look: &Look,
        package: &Package,
        ecosystem: Option<&str>,
        wheel: &mut Wheel,
        copied: &mut Option<f64>,
    ) {
        ui.add_space(18.0);
        ui.horizontal(|ui| {
            let width = ui.available_width() - 38.0;
            ui.vertical(|ui| {
                ui.set_width(width);
                ui.add(
                    eframe::egui::Label::new(Type::TITLE.line(&package.name, look.text, width))
                        .selectable(false),
                );
                ui.add_space(1.0);
                text(ui, Type::CODE, short(&package.version), look.secondary);
            });
            if icon_button(ui, look, Icon::Close, "Close the details").clicked() {
                self.close();
            }
        });
        ui.add_space(14.0);
        remedy(ui, look, package, ecosystem, copied);
        ui.add_space(16.0);
        text(
            ui,
            Type::HEADING,
            &count_of(package.findings.len(), "vulnerability", "vulnerabilities"),
            look.text,
        );
        ui.add_space(6.0);
        self.findings(ui, look, package, ecosystem, wheel);
    }

    /// The list. Only the visible rows are drawn, since there can be thousands.
    fn findings(
        &mut self,
        ui: &mut Ui,
        look: &Look,
        package: &Package,
        ecosystem: Option<&str>,
        wheel: &mut Wheel,
    ) {
        let width = ui.available_width();
        // Height of the open row's details, which slides open.
        let details = self
            .expanded
            .and_then(|index| package.findings.get(index))
            .map(|finding| details_height(ui, look, finding, width, ecosystem));
        let id = Id::unique(("details", &package.name, self.expanded));
        let extra = details.map_or(0.0, |height| {
            // Starts closed when a row has just been chosen.
            glide(ui.ctx(), look, id.with("start"), 0.0, 0.1);
            let shown = ui
                .ctx()
                .data(|data| data.get_temp::<bool>(id))
                .unwrap_or(false);
            ui.ctx().data_mut(|data| data.insert_temp(id, true));
            if !shown {
                ui.ctx().request_repaint();
            }
            glide(
                ui.ctx(),
                look,
                id.with("height"),
                if shown { height } else { 0.0 },
                0.3,
            )
        });
        #[expect(clippy::cast_precision_loss, reason = "small numbers")]
        let top = |index: usize| {
            index as f32 * ROW
                + if self.expanded.is_some_and(|e| index > e) {
                    extra
                } else {
                    0.0
                }
        };
        let total = top(package.findings.len());
        let mut chosen = None;
        let name = Id::unique(("findings", &package.name, &package.version));
        scroll::area(ui, look, name, wheel, false, |ui, viewport| {
            ui.set_height(total + 16.0);
            ui.set_width(width);
            let origin = ui.max_rect().min;
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "a row"
            )]
            let first = ((viewport.top() - extra).max(0.0) / ROW) as usize;
            for (index, finding) in package.findings.iter().enumerate().skip(first) {
                if top(index) > viewport.bottom() {
                    break;
                }
                let is_open = self.expanded == Some(index);
                let rect = Rect::from_min_size(origin + vec2(0.0, top(index)), vec2(width, ROW));
                if finding_row(ui, look, rect, finding, index, is_open) {
                    chosen = Some(index);
                }
                if is_open && extra > 0.5 {
                    let area = Rect::from_min_size(rect.left_bottom(), vec2(width, extra));
                    let mut child = ui.new_child(UiBuilder::new().max_rect(area));
                    child.set_clip_rect(area.intersect(ui.clip_rect()));
                    child.set_opacity((extra / details.unwrap_or(1.0)).clamp(0.0, 1.0));
                    details_of(&mut child, look, finding, ecosystem);
                }
            }
        });
        if let Some(index) = chosen {
            self.expanded = if self.expanded == Some(index) {
                None
            } else {
                Some(index)
            };
            // The next opening of this row starts closed again.
            let id = Id::unique(("details", &package.name, self.expanded));
            ui.ctx().data_mut(|data| data.remove::<bool>(id));
        }
    }
}

/// What to do about the package.
fn remedy(
    ui: &mut Ui,
    look: &Look,
    package: &Package,
    ecosystem: Option<&str>,
    copied: &mut Option<f64>,
) {
    let fixed = package
        .findings
        .iter()
        .filter(|f| matches!(&f.status, Status::Affected { channel, .. } if channel == "standard"))
        .count();
    let (title, detail, color) = match package.remedy {
        Remedy::Update => (
            "An update is available",
            format!("It fixes {} of {}.", crate::report::number(fixed), count_of(package.findings.len(), "vulnerability", "vulnerabilities")),
            look.accent,
        ),
        Remedy::Restart => (
            "Restart the computer",
            "The fixed version is installed, but the old one is still running.".to_owned(),
            look.accent,
        ),
        Remedy::Subscription => (
            "The fix needs a subscription",
            match ecosystem {
                Some(e) if e.starts_with("Ubuntu") => "Canonical provides it to machines with Ubuntu Pro, which is free for personal use on a few machines.",
                _ => "The vendor provides it to machines with extended support.",
            }
            .to_owned(),
            look.amber,
        ),
        Remedy::None => (
            "There is no fix yet",
            "If you do not use this package, removing it also removes the risk.".to_owned(),
            look.secondary,
        ),
    };
    Frame::NONE
        .fill(color.gamma_multiply(0.1))
        .corner_radius(12)
        .inner_margin(Margin::symmetric(14, 12))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            text(ui, Type::STRONG, title, color);
            ui.add_space(2.0);
            text(ui, Type::SMALL, &detail, look.text);
            let Some(command) = update_command(package, ecosystem) else {
                return;
            };
            ui.add_space(10.0);
            let now = ui.input(|input| input.time);
            let done = copied.is_some_and(|time| now - time < 2.0);
            let (label, symbol) = if done {
                ("Copied", Icon::Check)
            } else {
                ("Copy the update command", Icon::Copy)
            };
            if button(ui, look, label, Some(symbol), Kind::Normal)
                .on_hover_text(&command)
                .clicked()
            {
                ui.ctx().copy_text(command);
                *copied = Some(now);
                ui.ctx()
                    .request_repaint_after(std::time::Duration::from_secs(2));
            }
        });
}

/// Returns whether it was clicked.
fn finding_row(
    ui: &mut Ui,
    look: &Look,
    rect: Rect,
    finding: &Finding,
    index: usize,
    is_open: bool,
) -> bool {
    let response = ui.interact(rect, ui.scope_id().with(("finding", index)), Sense::click());
    let tier = finding.priority.tier;
    let label = format!(
        "{}, {}, {}",
        finding.id,
        tier.name(),
        Rating::name(finding.rating)
    );
    response.widget_info(|| WidgetInfo::selected(Role::DisclosureTriangle, true, is_open, &label));
    let fill = if response.is_pointer_button_down_on() {
        look.press
    } else if response.hovered() || is_open {
        look.hover
    } else {
        Color32::TRANSPARENT
    };
    let painter = ui.painter();
    painter.rect_filled(rect.expand2(vec2(8.0, -1.0)), 9.0, fill);
    if response.has_focus() {
        let stroke = Stroke::new(2.0, look.accent);
        painter.rect_stroke(
            rect.expand2(vec2(8.0, -1.0)),
            9.0,
            stroke,
            StrokeKind::Inside,
        );
    }
    // The arrow turns with the row.
    let turn = glide(
        ui.ctx(),
        look,
        response.id.with("turn"),
        if is_open { 1.0 } else { 0.0 },
        0.3,
    );
    let center = pos2(rect.left() + 7.0, rect.center().y);
    let rotation = eframe::egui::emath::Rot2::from_angle(turn * std::f32::consts::FRAC_PI_2);
    for mut shape in icon::shapes(Icon::ChevronRight, center, 13.0, look.secondary) {
        if let eframe::egui::Shape::Path(path) = &mut shape {
            for point in &mut path.points {
                *point = center + rotation * (*point - center);
            }
        }
        painter.add(shape);
    }
    let tag = mark(
        painter,
        pos2(rect.right(), rect.top() + 19.0),
        tier.name(),
        look.tier(tier),
    );
    let left = rect.left() + 24.0;
    let id = Type::mono(13.5, 520.0).line(&finding.id, look.text, tag.left() - left - 8.0);
    text_at(
        painter,
        pos2(left, rect.top() + 19.0),
        Align2::LEFT_CENTER,
        id,
    );
    let why = match finding.rating {
        Some(_) => format!("{} severity", Rating::name(finding.rating)),
        None => "Not rated".to_owned(),
    };
    let why = finding
        .priority
        .reasons
        .first()
        .map_or(why.clone(), |r| format!("{why} · {r}"));
    let line = Type::SMALL.line(&why, look.secondary, rect.right() - left);
    text_at(
        painter,
        pos2(left, rect.top() + 41.0),
        Align2::LEFT_CENTER,
        line,
    );
    response.clicked()
}

fn facts(finding: &Finding) -> Vec<String> {
    let mut facts: Vec<String> = finding
        .priority
        .reasons
        .iter()
        .chain(&finding.reasons)
        .map(|reason| {
            let mut text = reason.clone();
            if let Some(first) = text.get_mut(0..1) {
                first.make_ascii_uppercase();
            }
            text + "."
        })
        .collect();
    facts.push(match &finding.status {
        Status::Affected { fixed_in, channel } => {
            let who = match channel.as_str() {
                "ubuntu_pro" => ", with Ubuntu Pro",
                "extended_support" => ", with extended support",
                _ => "",
            };
            format!("Fixed in {}{who}.", short(fixed_in))
        }
        Status::AffectedNoFix => "No version fixes this yet.".to_owned(),
        Status::FixedPendingRestart { installed } => {
            format!("Restart to use {}, which is installed.", short(installed))
        }
    });
    facts
}

fn details_height(
    ui: &Ui,
    look: &Look,
    finding: &Finding,
    width: f32,
    ecosystem: Option<&str>,
) -> f32 {
    let texts: f32 = facts(finding)
        .iter()
        .map(|fact| {
            let mut job = Type::SMALL.job(fact, look.text);
            job.wrap.max_width = width - 24.0;
            ui.painter().layout_job(job).size().y + 4.0
        })
        .sum();
    let link = if advisory_url(&finding.id, ecosystem).is_some() {
        44.0
    } else {
        0.0
    };
    texts + link + 12.0
}

fn details_of(ui: &mut Ui, look: &Look, finding: &Finding, ecosystem: Option<&str>) {
    let indent = Margin {
        left: 24,
        ..Margin::ZERO
    };
    Frame::NONE.inner_margin(indent).show(ui, |ui| {
        for fact in facts(finding) {
            text(ui, Type::SMALL, &fact, look.text);
            ui.add_space(4.0);
        }
        if let Some(url) = advisory_url(&finding.id, ecosystem) {
            ui.add_space(4.0);
            let link = button(
                ui,
                look,
                "Read about it",
                Some(Icon::External),
                Kind::Normal,
            );
            if link.on_hover_text(&url).clicked() {
                crate::engine::open_page(url);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The speed decides, not only the place.
    #[test]
    fn a_flick_goes_where_it_points() {
        assert!(stays_open(0.0, 0.0));
        assert!(stays_open(100.0, 0.0));
        assert!(!stays_open(HIDDEN - 10.0, 0.0));
        assert!(!stays_open(20.0, 900.0));
        assert!(stays_open(HIDDEN - 60.0, -900.0));
    }
}
