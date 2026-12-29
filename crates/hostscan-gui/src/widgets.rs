//! Controls. They react when the button goes down, not when it comes up, and
//! they move with springs.

use std::sync::Arc;

use eframe::egui::emath::TSTransform;
use eframe::egui::text::LayoutJob;
use eframe::egui::{
    Align2, Color32, Context, CornerRadius, CursorIcon, Frame, Galley, Id, Label, Margin, Mesh,
    Painter, Pos2, Rect, Response, Role, Sense, Shadow, Shape, Stroke, StrokeKind, TextEdit, Ui,
    UiBuilder, Vec2, WidgetInfo, pos2, vec2,
};

use crate::icon::{self, Icon};
use crate::look::{Look, Type};
use crate::spring::Spring;

#[derive(Clone)]
struct Moving {
    spring: Spring,
    time: f64,
    settled: bool,
}

/// A value that follows `target`. Wherever it is when the target changes, it
/// goes on from there.
pub(crate) fn follow(ctx: &Context, id: Id, target: f32, response: f32) -> f32 {
    let now = ctx.input(|input| input.time);
    let (value, settled) = ctx.data_mut(|data| {
        let state = data.get_temp_mut_or_insert_with(id, || Moving {
            spring: Spring::at(target),
            time: now,
            settled: true,
        });
        #[expect(clippy::cast_possible_truncation, reason = "a short time")]
        let elapsed = (now - state.time) as f32;
        state.time = now;
        // Nothing is drawn while everything rests, so the last frame can be
        // long ago when something starts to move.
        let dt = if state.settled {
            elapsed.min(1.0 / 60.0)
        } else {
            elapsed.min(0.1)
        };
        state.spring.target = target;
        state.spring.response = response;
        if elapsed > 0.0 {
            state.settled = !state.spring.step(dt);
        } else if state.spring.value != target {
            state.settled = false;
        }
        (state.spring.value, state.settled)
    });
    if !settled {
        ctx.request_repaint();
    }
    value
}

/// Like [`follow`], but jumps if the user wants less motion.
pub(crate) fn glide(ctx: &Context, look: &Look, id: Id, target: f32, response: f32) -> f32 {
    follow(
        ctx,
        id,
        target,
        if look.reduced_motion { 0.01 } else { response },
    )
}

fn unit(on: bool) -> f32 {
    if on { 1.0 } else { 0.0 }
}

/// Fades between two colours. This stays with reduced motion.
fn fade(ctx: &Context, id: Id, on: bool, from: Color32, to: Color32) -> Color32 {
    from.lerp_to_gamma(to, follow(ctx, id, unit(on), 0.18).clamp(0.0, 1.0))
}

/// Draws `shapes` a little smaller while the button is down, and moved by
/// `shift`.
fn pressed(ui: &Ui, look: &Look, response: &Response, shift: Vec2, shapes: Vec<Shape>) {
    let down = response.is_pointer_button_down_on();
    let id = response.id.with("press");
    let amount = glide(
        ui.ctx(),
        look,
        id,
        unit(down),
        if down { 0.12 } else { 0.3 },
    );
    let scale = 1.0 - 0.025 * amount;
    let center = response.rect.center().to_vec2();
    let transform = TSTransform::new(center * (1.0 - scale) + shift, scale);
    ui.painter().extend(shapes.into_iter().map(|mut shape| {
        if amount > 0.001 || shift != Vec2::ZERO {
            shape.transform(transform);
        }
        shape
    }));
}

/// The most important button leans towards the pointer when it comes close.
fn magnet(ui: &Ui, look: &Look, response: &Response) -> Vec2 {
    const REACH: f32 = 22.0;
    const PULL: f32 = 0.14;
    if look.reduced_motion {
        return Vec2::ZERO;
    }
    let near = ui
        .input(|input| input.pointer.hover_pos())
        .filter(|pointer| response.enabled() && response.rect.expand(REACH).contains(*pointer))
        .map_or(Vec2::ZERO, |pointer| {
            (pointer - response.rect.center()) * PULL
        });
    let axis = |name: &str, to: f32| follow(ui.ctx(), response.id.with(name), to, 0.3);
    // One spring for each direction, or they would not stay in step.
    vec2(
        axis("x", near.x.clamp(-7.0, 7.0)),
        axis("y", near.y.clamp(-4.0, 4.0)),
    )
}

pub(crate) fn focus_mark(ui: &Ui, look: &Look, response: &Response, radius: u8) {
    if response.has_focus() {
        ui.painter().rect_stroke(
            response.rect.expand(2.0),
            CornerRadius::same(radius.saturating_add(2)),
            Stroke::new(2.0, look.accent),
            StrokeKind::Outside,
        );
    }
}

fn galley(ui: &Ui, job: LayoutJob) -> Arc<Galley> {
    ui.painter().layout_job(job)
}

/// Draws one line of text and returns where it is. `align` says which part of
/// the text is at `pos`.
pub(crate) fn text_at(painter: &Painter, pos: Pos2, align: Align2, job: LayoutJob) -> Rect {
    let galley = painter.layout_job(job);
    let rect = align.anchor_size(pos, galley.size());
    painter.galley(rect.min, galley, Color32::PLACEHOLDER);
    rect
}

/// Text that wraps, can be selected, and is read by screen readers.
pub(crate) fn text(ui: &mut Ui, style: Type, text: &str, color: Color32) -> Response {
    ui.add(Label::new(style.job(text, color)).wrap())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Primary,
    Normal,
}

pub(crate) fn button(
    ui: &mut Ui,
    look: &Look,
    label: &str,
    symbol: Option<Icon>,
    kind: Kind,
) -> Response {
    let enabled = ui.is_enabled();
    let (color, fill) = match kind {
        Kind::Primary => (look.on_accent, look.accent),
        Kind::Normal => (look.text, look.fill),
    };
    let text = galley(ui, Type::new(13.5, 530.0).job(label, color));
    let icon_width = if symbol.is_some() { 22.0 } else { 0.0 };
    let size = vec2(text.size().x + icon_width + 28.0, 34.0);
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    response.widget_info(|| WidgetInfo::labeled(Role::Button, enabled, label));

    let hovered = response.hovered();
    let down = response.is_pointer_button_down_on();
    let target = match kind {
        Kind::Primary => fill.lerp_to_gamma(look.text, if down { 0.18 } else { 0.08 }),
        Kind::Normal => fill.blend(if down { look.press } else { look.hover }),
    };
    // Down is instant, up fades.
    let fill = if down {
        target
    } else {
        fade(ui.ctx(), response.id.with("fill"), hovered, fill, target)
    };
    let mut shapes = vec![Shape::rect_filled(rect, 9.0, fill)];
    if let Some(symbol) = symbol {
        let center = pos2(rect.left() + 14.0 + 8.0, rect.center().y);
        shapes.extend(icon::shapes(symbol, center, 16.0, color));
    }
    let position = pos2(
        rect.left() + 14.0 + icon_width,
        rect.center().y - text.size().y / 2.0,
    );
    shapes.push(Shape::galley(position, text, color));
    let shift = if kind == Kind::Primary {
        magnet(ui, look, &response)
    } else {
        Vec2::ZERO
    };
    pressed(ui, look, &response, shift, shapes);
    focus_mark(ui, look, &response, 9);
    response.on_hover_cursor(CursorIcon::PointingHand)
}

/// A round button with an icon only. `label` is for screen readers and shows
/// when the pointer rests on it.
pub(crate) fn icon_button(ui: &mut Ui, look: &Look, symbol: Icon, label: &str) -> Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(30.0), Sense::click());
    response.widget_info(|| WidgetInfo::labeled(Role::Button, true, label));
    let down = response.is_pointer_button_down_on();
    let clear = look.hover.gamma_multiply(0.0);
    let hovered = response.hovered();
    let fill = fade(
        ui.ctx(),
        response.id.with("fill"),
        hovered,
        clear,
        look.fill,
    );
    let fill = if down { look.press } else { fill };
    let color = if hovered { look.text } else { look.secondary };
    let mut shapes = vec![Shape::circle_filled(rect.center(), 15.0, fill)];
    shapes.extend(icon::shapes(symbol, rect.center(), 15.0, color));
    pressed(ui, look, &response, Vec2::ZERO, shapes);
    focus_mark(ui, look, &response, 15);
    response.on_hover_text(label)
}

/// Choices next to each other. The highlight moves to the chosen one.
pub(crate) fn segments<T: PartialEq + Copy>(
    ui: &mut Ui,
    look: &Look,
    choices: &[(T, String)],
    chosen: &mut T,
) {
    const HEIGHT: f32 = 32.0;
    let id = ui.scope_id().with("segments");
    let labels: Vec<_> = choices
        .iter()
        .map(|(value, label)| {
            let color = if value == chosen {
                look.text
            } else {
                look.secondary
            };
            galley(ui, Type::new(13.0, 520.0).job(label, color))
        })
        .collect();
    let widths: Vec<f32> = labels
        .iter()
        .map(|label| label.size().x.round() + 24.0)
        .collect();
    let size = vec2(widths.iter().sum::<f32>() + 4.0, HEIGHT);
    let (track, _) = ui.allocate_exact_size(size, Sense::hover());
    ui.painter().rect_filled(track, 9.0, look.fill);

    let mut left = track.left() + 2.0;
    let mut rects = Vec::new();
    for width in &widths {
        let min = pos2(left, track.top() + 2.0);
        rects.push(Rect::from_min_size(min, vec2(*width, HEIGHT - 4.0)));
        left += width;
    }
    for (index, ((value, label), rect)) in choices.iter().zip(&rects).enumerate() {
        let response = ui.interact(*rect, id.with(index), Sense::click());
        let selected = value == chosen;
        response.widget_info(|| WidgetInfo::selected(Role::Tab, true, selected, label));
        // The choice follows the press at once, since it can be taken back.
        if response.is_pointer_button_down_on() || response.clicked() {
            *chosen = *value;
        }
        focus_mark(ui, look, &response, 7);
    }
    let Some(rect) = choices
        .iter()
        .zip(&rects)
        .find(|((v, _), _)| v == chosen)
        .map(|(_, r)| r)
    else {
        return;
    };
    // Two springs, one for each edge, relative to the track.
    let edge = |name: &str, x: f32| {
        glide(ui.ctx(), look, id.with(name), x - track.left(), 0.3) + track.left()
    };
    let highlight = Rect::from_min_max(
        pos2(edge("left", rect.left()), rect.top()),
        pos2(edge("right", rect.right()), rect.bottom()),
    );
    let shadow = Shadow {
        offset: [0, 1],
        blur: 4,
        spread: 0,
        color: Color32::from_black_alpha(70),
    };
    ui.painter().add(shadow.as_shape(highlight, 7.0));
    ui.painter().rect_filled(highlight, 7.0, look.raised);
    for (label, rect) in labels.into_iter().zip(&rects) {
        let position = rect.center() - label.size() / 2.0;
        ui.painter().galley(position, label, look.text);
    }
}

pub(crate) fn switch(ui: &mut Ui, look: &Look, label: &str, on: &mut bool) -> Response {
    let text = galley(ui, Type::new(13.0, 440.0).job(label, look.text));
    let size = vec2(38.0 + 10.0 + text.size().x, 32.0);
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    if response.clicked() {
        *on = !*on;
    }
    response.widget_info(|| WidgetInfo::selected(Role::Switch, true, *on, label));
    let amount = glide(ui.ctx(), look, response.id.with("on"), unit(*on), 0.28);
    let track = Rect::from_min_size(pos2(rect.left(), rect.center().y - 11.0), vec2(38.0, 22.0));
    let off = look.fill.blend(look.hover);
    let fill = off.lerp_to_gamma(look.accent, amount.clamp(0.0, 1.0));
    ui.painter().rect_filled(track, 11.0, fill);
    // The knob gets wider while it is held, towards where it will go.
    let down = response.is_pointer_button_down_on();
    let stretch = 4.0 * glide(ui.ctx(), look, response.id.with("held"), unit(down), 0.2);
    let left = track.left() + 2.0 + amount * (16.0 - stretch);
    let knob = Rect::from_min_size(pos2(left, track.top() + 2.0), vec2(18.0 + stretch, 18.0));
    let shadow = Shadow {
        offset: [0, 1],
        blur: 4,
        spread: 0,
        color: Color32::from_black_alpha(110),
    };
    ui.painter().add(shadow.as_shape(knob, 9.0));
    ui.painter().rect_filled(knob, 9.0, Color32::WHITE);
    let position = pos2(track.right() + 10.0, rect.center().y - text.size().y / 2.0);
    ui.painter().galley(position, text, look.text);
    focus_mark(ui, look, &response, 11);
    response.on_hover_cursor(CursorIcon::PointingHand)
}

pub(crate) fn search(ui: &mut Ui, look: &Look, query: &mut String, width: f32) -> Response {
    let (rect, _) = ui.allocate_exact_size(vec2(width, 32.0), Sense::hover());
    ui.painter().rect_filled(rect, 9.0, look.fill);
    let center = pos2(rect.left() + 17.0, rect.center().y);
    ui.painter()
        .extend(icon::shapes(Icon::Search, center, 15.0, look.secondary));
    let right = if query.is_empty() { 8.0 } else { 34.0 };
    let inner = Rect::from_center_size(rect.center(), vec2(rect.width(), 20.0))
        .with_min_x(rect.left() + 30.0)
        .with_max_x(rect.right() - right);
    let format = Type::BODY.format(look.text);
    let edit = TextEdit::singleline(query)
        .id(Id::unique("search"))
        .frame(Frame::NONE)
        .font(format.font_id)
        .margin(Margin::ZERO)
        .desired_width(inner.width())
        .hint_text(Type::BODY.job("Package or CVE", look.secondary));
    let builder = UiBuilder::new().max_rect(inner);
    let response = ui.scope_builder(builder, |ui| ui.add(edit)).inner;
    response.widget_info(|| {
        WidgetInfo::labeled(Role::SearchInput, true, "Search for a package or CVE")
    });
    if response.has_focus() {
        let stroke = Stroke::new(2.0, look.accent);
        ui.painter()
            .rect_stroke(rect, 9.0, stroke, StrokeKind::Inside);
    }
    if !query.is_empty() {
        let area = Rect::from_center_size(
            pos2(rect.right() - 17.0, rect.center().y),
            Vec2::splat(30.0),
        );
        let clear = ui
            .scope_builder(UiBuilder::new().max_rect(area), |ui| {
                icon_button(ui, look, Icon::Close, "Clear the search")
            })
            .inner;
        if clear.clicked() {
            query.clear();
        }
    }
    response
}

/// A coloured dot with a word. The word carries the meaning, not only the
/// colour. `right` is where the word ends.
pub(crate) fn mark(painter: &Painter, right: Pos2, label: &str, color: Color32) -> Rect {
    let job = Type::LABEL.job(label, color);
    let words = text_at(painter, right, Align2::RIGHT_CENTER, job);
    let dot = pos2(words.left() - 10.0, right.y);
    painter.circle_filled(dot, 3.0, color);
    words.with_min_x(dot.x - 3.0)
}

/// A line across the page, which separates what is above and below.
pub(crate) fn rule(ui: &mut Ui, look: &Look) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 1.0), Sense::hover());
    ui.painter()
        .hline(rect.x_range(), rect.center().y, look.hairline());
}

/// One row of a list. Its text starts at the edge of the page, and the
/// highlight reaches a little further. Returns its area and the response.
pub(crate) fn row(
    ui: &mut Ui,
    look: &Look,
    height: f32,
    selected: bool,
    label: &str,
) -> (Rect, Response) {
    let (rect, response) =
        ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::click());
    response.widget_info(|| WidgetInfo::selected(Role::ListItem, true, selected, label));
    let area = rect.expand2(vec2(14.0, 0.0));
    let clear = look.hover.gamma_multiply(0.0);
    let hovered = response.hovered();
    let fill = if response.is_pointer_button_down_on() || selected {
        look.press
    } else {
        fade(
            ui.ctx(),
            response.id.with("fill"),
            hovered,
            clear,
            look.hover,
        )
    };
    ui.painter()
        .hline(rect.x_range(), rect.bottom() - 0.5, look.hairline());
    ui.painter().rect_filled(area, 10.0, fill);
    if response.has_focus() {
        let stroke = Stroke::new(2.0, look.accent);
        ui.painter()
            .rect_stroke(area, 10.0, stroke, StrokeKind::Inside);
    }
    (rect, response)
}

/// Lets content fade out below a floating strip, instead of cutting it with a
/// line. `strength` is 0 while nothing is under the strip.
pub(crate) fn scroll_edge(painter: &Painter, strip: Rect, color: Color32, strength: f32) {
    const FADE: f32 = 18.0;
    painter.rect_filled(strip, 0.0, color);
    if strength <= 0.0 {
        return;
    }
    let mut mesh = Mesh::default();
    let mut bands = vec![(0.0, 1.0), (0.4, 0.72), (0.75, 0.24), (1.0, 0.0)]
        .into_iter()
        .peekable();
    while let Some((position, alpha)) = bands.next() {
        let base = u32::try_from(mesh.vertices.len()).unwrap_or(0);
        let y = strip.bottom() + position * FADE;
        let color = color.gamma_multiply(alpha * strength.min(1.0));
        mesh.colored_vertex(pos2(strip.left(), y), color);
        mesh.colored_vertex(pos2(strip.right(), y), color);
        if bands.peek().is_some() {
            mesh.add_triangle(base, base + 1, base + 2);
            mesh.add_triangle(base + 1, base + 2, base + 3);
        }
    }
    painter.add(Shape::mesh(mesh));
}

/// How far something is, or that it is working if that is not known.
pub(crate) fn progress(ui: &mut Ui, look: &Look, fraction: Option<f32>, label: &str) {
    let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), 6.0), Sense::hover());
    response.widget_info(|| WidgetInfo::labeled(Role::ProgressIndicator, true, label));
    ui.painter().rect_filled(rect, 3.0, look.fill);
    let filled = match fraction {
        Some(fraction) => {
            let shown = glide(ui.ctx(), look, response.id.with("fraction"), fraction, 0.5);
            let width = (rect.width() * shown.clamp(0.0, 1.0)).max(6.0);
            Rect::from_min_size(rect.min, vec2(width, rect.height()))
        }
        None => rect,
    };
    let color = if fraction.is_some() {
        look.accent
    } else {
        look.accent.gamma_multiply(0.45)
    };
    ui.painter().rect_filled(filled, 3.0, color);
}

/// Breathes while something works. This is the only thing in the window that
/// repeats, and only for as long as there is work.
pub(crate) fn pulse(ui: &Ui, look: &Look, center: Pos2) {
    let strength = if look.reduced_motion {
        1.0
    } else {
        ui.ctx().request_repaint();
        #[expect(clippy::cast_possible_truncation, reason = "an angle")]
        let turn = (ui.input(|input| input.time) % 1.6 / 1.6) as f32 * std::f32::consts::TAU;
        0.65 + 0.35 * turn.cos()
    };
    ui.painter()
        .circle_filled(center, 4.0, look.accent.gamma_multiply(strength));
}

/// Stands where text will be, while it is worked out.
pub(crate) fn skeleton(ui: &mut Ui, look: &Look, width: f32, height: f32) {
    let width = width.min(ui.available_width());
    let (rect, _) = ui.allocate_exact_size(vec2(width, height), Sense::hover());
    ui.painter()
        .rect_filled(rect, (height / 3.0).min(8.0), look.fill);
    if look.reduced_motion {
        return;
    }
    // Light passes over all of them together, from left to right.
    const BAND: f32 = 220.0;
    #[expect(clippy::cast_possible_truncation, reason = "a position")]
    let phase = (ui.input(|input| input.time) % 1.8 / 1.8) as f32;
    let page = ui.clip_rect();
    let middle = page.left() - BAND + phase * (page.width() + 2.0 * BAND);
    let mut mesh = Mesh::default();
    for (x, color) in [
        (middle - BAND / 2.0, look.hover.gamma_multiply(0.0)),
        (middle, look.fill),
        (middle + BAND / 2.0, look.hover.gamma_multiply(0.0)),
    ] {
        mesh.colored_vertex(pos2(x, rect.top()), color);
        mesh.colored_vertex(pos2(x, rect.bottom()), color);
    }
    for first in [0, 2] {
        mesh.add_triangle(first, first + 1, first + 2);
        mesh.add_triangle(first + 1, first + 2, first + 3);
    }
    ui.painter_at(rect).add(Shape::mesh(mesh));
    ui.ctx().request_repaint();
}
