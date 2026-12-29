//! A dot for every package on the computer. It shows at a glance how much is
//! affected, and how much could not be checked.

use eframe::egui::{
    Color32, Id, Pos2, Rect, Role, Sense, Shape, Stroke, Ui, WidgetInfo, pos2, vec2,
};

use crate::look::{Look, Type};
use crate::motion::{back_out, hop};
use crate::report::{Census, Tier, number};
use crate::widgets::{glide, text_at};

/// With more packages than this, a dot stands for several. They would be smaller
/// than a pixel, and drawing them would take too long.
const MAX_DOTS: usize = 20_000;

/// What a dot stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Group {
    Affected(Tier),
    Clean,
    Unchecked,
}

impl Group {
    fn name(self) -> &'static str {
        match self {
            Self::Affected(Tier::ActNow) => "act now",
            Self::Affected(Tier::High) => "high",
            Self::Affected(Tier::Planned) => "planned",
            Self::Affected(Tier::Low) => "low",
            Self::Clean => "nothing known",
            Self::Unchecked => "not checked",
        }
    }

    /// Colour, and size compared with the largest.
    fn style(self, look: &Look) -> (Color32, f32) {
        match self {
            Self::Affected(Tier::ActNow) => (look.red, 1.0),
            Self::Affected(Tier::High) => (look.amber, 1.0),
            Self::Affected(Tier::Planned) => (look.planned, 0.94),
            Self::Affected(Tier::Low) => (look.low, 0.9),
            Self::Clean => (look.clean, 0.86),
            Self::Unchecked => (look.unknown, 0.86),
        }
    }

    /// One of its dots. What was not checked is empty inside, so that it can be
    /// told apart without colours too.
    fn dot(self, center: Pos2, radius: f32, color: Color32) -> Shape {
        let line = (radius * 0.36).max(1.0);
        if self == Self::Unchecked && radius > 1.6 {
            Shape::circle_stroke(center, radius - line / 2.0, Stroke::new(line, color))
        } else {
            Shape::circle_filled(center, radius, color)
        }
    }
}

/// Groups in the order of their dots, with how many there are.
fn groups(census: &Census) -> Vec<(Group, usize)> {
    let mut groups: Vec<_> = Tier::ALL
        .into_iter()
        .zip(census.affected)
        .map(|(tier, count)| (Group::Affected(tier), count))
        .collect();
    groups.extend([
        (Group::Clean, census.clean),
        (Group::Unchecked, census.unchecked),
    ]);
    groups.retain(|(_, count)| *count > 0);
    groups
}

/// Columns, and the distance between dots, so that `count` dots fill `width`
/// by `height` as well as possible.
fn grid(count: usize, width: f32, height: f32, pixels_per_point: f32) -> (usize, f32) {
    // Larger dots look like buttons.
    const WIDEST: f32 = 20.0;
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_precision_loss,
        clippy::cast_sign_loss,
        reason = "some thousand dots"
    )]
    {
        let count = count.max(1) as f32;
        // Whole pixels, or the dots would look different from each other.
        let widest = (width * height / count).sqrt().min(WIDEST) * pixels_per_point;
        let mut pixels = widest.floor().max(1.0);
        loop {
            let pitch = pixels / pixels_per_point;
            let columns = (width / pitch).floor().max(1.0);
            if pixels <= 1.0 || (count / columns).ceil() * pitch <= height {
                return (columns as usize, pitch);
            }
            pixels -= 1.0;
        }
    }
}

#[expect(clippy::cast_precision_loss, reason = "some thousand dots")]
fn place(area: Rect, columns: usize, pitch: f32, index: usize) -> Pos2 {
    let (column, row) = (index % columns, index / columns);
    area.min + vec2(column as f32 + 0.5, row as f32 + 0.5) * pitch
}

/// A group of dots that jumps, because the pointer came to it.
#[derive(Debug, Clone, Copy)]
struct Hop {
    started: f64,
    /// Where the pointer was. The jump spreads from there.
    from: Pos2,
}

impl Hop {
    /// Seconds in the air, with the small second jump.
    const AIR: f32 = 0.46;
    /// Points per second at which it spreads.
    const SPREAD: f32 = 2400.0;
    /// Even the last dot starts after this many seconds.
    const LONGEST: f32 = 0.34;

    /// How high a dot at `place` is, from 0 to 1.
    fn height(self, now: f64, place: Pos2) -> f32 {
        let delay = (place.distance(self.from) / Self::SPREAD).min(Self::LONGEST);
        hop((self.age(now) - delay) / Self::AIR)
    }

    fn age(self, now: f64) -> f32 {
        #[expect(clippy::cast_possible_truncation, reason = "seconds")]
        let age = (now - self.started) as f32;
        age
    }

    fn is_over(self, now: f64) -> bool {
        self.age(now) > Self::LONGEST + Self::AIR
    }
}

/// Which groups jump, by their position.
type Hops = [Option<Hop>; 6];

/// Lets the group under the pointer jump once. A jump that has begun always
/// ends, also if the pointer goes away or comes back, so nothing ever snaps.
fn hops(ui: &Ui, look: &Look, chosen: Option<usize>, from: Option<Pos2>) -> Hops {
    #[derive(Clone, Copy, Default)]
    struct State {
        chosen: Option<usize>,
        hops: Hops,
    }
    let id = Id::unique("field-hops");
    let now = ui.input(|input| input.time);
    let mut state: State = ui.data(|data| data.get_temp(id)).unwrap_or_default();
    for hop in &mut state.hops {
        *hop = hop.filter(|hop| !hop.is_over(now));
    }
    if chosen != state.chosen
        && !look.reduced_motion
        && let (Some(from), Some(hop)) = (from, chosen.and_then(|i| state.hops.get_mut(i)))
    {
        hop.get_or_insert(Hop { started: now, from });
    }
    state.chosen = chosen;
    if state.hops.iter().any(Option::is_some) {
        ui.ctx().request_repaint();
    }
    ui.data_mut(|data| data.insert_temp(id, state));
    state.hops
}

/// Draws the field and its key. `time` is how long it has been on the screen.
pub(crate) fn show(ui: &mut Ui, look: &Look, census: &Census, height: f32, time: f32) {
    let groups = groups(census);
    let total: usize = groups.iter().map(|(_, count)| count).sum();
    if total == 0 {
        return;
    }
    let share = total.div_ceil(MAX_DOTS);
    let dots_of = |count: usize| count.div_ceil(share);
    let all_dots: usize = groups.iter().map(|(_, count)| dots_of(*count)).sum();
    let width = ui.available_width();
    let (columns, pitch) = grid(all_dots, width, height, ui.pixels_per_point());
    #[expect(clippy::cast_precision_loss, reason = "some thousand dots")]
    let size = vec2(width, all_dots.div_ceil(columns) as f32 * pitch);
    let (area, response) = ui.allocate_exact_size(size, Sense::hover());
    // Start on a whole pixel too.
    let area = area.translate(
        ui.painter().round_to_pixel_center(area.min.x) * vec2(1.0, 0.0)
            + ui.painter().round_to_pixel_center(area.min.y) * vec2(0.0, 1.0)
            - area.min.to_vec2(),
    );
    let words: Vec<String> = groups
        .iter()
        .map(|(group, count)| format!("{} {}", number(*count), group.name()))
        .collect();
    let label = format!("{} packages: {}", number(total), words.join(", "));
    response.widget_info(|| WidgetInfo::labeled(Role::Image, true, &label));

    ui.add_space(14.0);
    let meaning = if share == 1 {
        "Each dot is an installed package.".to_owned()
    } else {
        format!("Each dot stands for {} installed packages.", number(share))
    };
    ui.add(eframe::egui::Label::new(
        Type::SMALL.job(&meaning, look.secondary),
    ));
    ui.add_space(8.0);
    let entries = key(ui, look, &groups);
    let in_key = entries.iter().position(|(_, is_hovered)| *is_hovered);
    let chosen = in_key.or_else(|| {
        let pointer = response.hover_pos()? - area.min;
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "inside"
        )]
        let (column, row) = ((pointer.x / pitch) as usize, (pointer.y / pitch) as usize);
        let index = row * columns + column.min(columns - 1);
        let mut end = 0;
        groups.iter().position(|(_, count)| {
            end += dots_of(*count);
            index < end
        })
    });
    // From the key, the jump spreads from the nearest edge of the field.
    let from = ui
        .input(|input| input.pointer.hover_pos())
        .map(|pointer| area.clamp(pointer));
    let hops = hops(ui, look, chosen, from);
    let now = ui.input(|input| input.time);

    // The dots pop up in a wave from the first one, the most urgent.
    const WAVE: f32 = 0.75;
    const POP: f32 = 0.55;
    let is_moving = !look.reduced_motion && time < WAVE + POP;
    if is_moving {
        ui.ctx().request_repaint();
    }
    let reach = size.length().max(1.0);
    let jump = (pitch * 0.75).clamp(3.0, 10.0);
    // Dots in the air are in front of the others.
    let (mut dots, mut in_front) = (Vec::new(), Vec::new());
    let mut index = 0;
    for (position, (group, count)) in groups.iter().enumerate() {
        let (color, scale) = group.style(look);
        let is_dim = chosen.is_some_and(|chosen| chosen != position);
        let id = Id::unique(("field-dim", position));
        let dim = glide(ui.ctx(), look, id, f32::from(u8::from(is_dim)), 0.2);
        let color = color.gamma_multiply(1.0 - 0.72 * dim.clamp(0.0, 1.0));
        let hop = hops.get(position).copied().flatten();
        let radius = pitch * 0.38 * scale;
        for _ in 0..dots_of(*count) {
            let center = place(area, columns, pitch, index);
            index += 1;
            let shown = if is_moving {
                let delay = (center - area.min).length() / reach * WAVE;
                if time < delay {
                    continue;
                }
                back_out((time - delay) / POP)
            } else {
                1.0
            };
            if let Some(hop) = hop {
                let up = vec2(0.0, jump * hop.height(now, center));
                in_front.push(group.dot(center - up, radius * shown, color));
            } else {
                dots.push(group.dot(center, radius * shown, color));
            }
        }
        // Its colour in the key jumps along.
        if let Some((dot, _)) = entries.get(position) {
            let up = hop.map_or(0.0, |hop| 4.0 * hop.height(now, hop.from));
            in_front.push(group.dot(*dot - vec2(0.0, up), 4.0 * scale, color));
        }
    }
    ui.painter().extend(dots);
    ui.painter().extend(in_front);
}

/// What the dots mean. Returns for each group where its dot belongs, and whether
/// the pointer is on it.
fn key(ui: &mut Ui, look: &Look, groups: &[(Group, usize)]) -> Vec<(Pos2, bool)> {
    let mut entries = Vec::new();
    let left = ui.cursor().left();
    let right = left + ui.available_width();
    let mut corner = ui.cursor().min;
    for (index, (group, count)) in groups.iter().enumerate() {
        let words = Type::SMALL.job(group.name(), look.secondary);
        let mut job = Type::LABEL.job(&number(*count), look.text);
        job.append(" ", 0.0, Type::SMALL.format(look.secondary));
        for section in &words.sections {
            job.append(group.name(), 0.0, section.format.clone());
        }
        let size = ui.painter().layout_job(job.clone()).size() + vec2(13.0, 0.0);
        if corner.x + size.x > right && corner.x > left {
            corner = pos2(left, corner.y + size.y + 4.0);
        }
        let rect = Rect::from_min_size(corner, size);
        let response = ui.interact(rect, Id::unique(("field-key", index)), Sense::hover());
        let dot = pos2(rect.left() + 4.0, rect.center().y);
        entries.push((dot, response.hovered()));
        text_at(
            ui.painter(),
            rect.min + vec2(13.0, 0.0),
            eframe::egui::Align2::LEFT_TOP,
            job,
        );
        corner.x += size.x + 18.0;
        ui.advance_cursor_after_rect(rect);
        ui.add_space(-size.y);
    }
    ui.add_space(corner.y - ui.cursor().top() + 22.0);
    entries
}

/// Dots that light up as a download goes on. For the first start, when there
/// is nothing to show yet.
pub(crate) fn waiting(ui: &Ui, look: &Look, area: Rect, fraction: f32, time: f32) {
    const PITCH: f32 = 11.0;
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a screen"
    )]
    let (columns, rows) = (
        (area.width() / PITCH).max(1.0) as usize,
        (area.height() / PITCH).max(1.0) as usize,
    );
    let total = columns * rows;
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_precision_loss,
        clippy::cast_sign_loss,
        reason = "some thousand dots"
    )]
    let lit = (total as f32 * fraction.clamp(0.0, 1.0)) as usize;
    let mut dots = Vec::new();
    let is_moving = !look.reduced_motion && time < 1.4;
    for index in 0..total {
        let center = place(area, columns, PITCH, index);
        let delay = (center - area.min).length() / area.size().length() * 0.8;
        let shown = if is_moving {
            back_out((time - delay) / 0.6).max(0.0)
        } else {
            1.0
        };
        let (color, radius) = if index < lit {
            (look.accent, 3.0)
        } else {
            (look.faint, 1.5)
        };
        dots.push(Shape::circle_filled(center, radius * shown, color));
    }
    if is_moving {
        ui.ctx().request_repaint();
    }
    ui.painter().extend(dots);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dots_fit() {
        for count in [1, 7, 101, 2768, 9999] {
            for (width, height) in [(330.0, 230.0), (600.0, 90.0), (868.0, 312.0)] {
                let (columns, pitch) = grid(count, width, height, 1.0);
                assert_eq!(pitch.fract(), 0.0);
                let rows = count.div_ceil(columns);
                #[expect(clippy::cast_precision_loss, reason = "small numbers")]
                let (w, h) = (columns as f32 * pitch, rows as f32 * pitch);
                assert!(w <= width + 0.1 && h <= height + 0.1, "{count}: {w} x {h}");
            }
        }
    }

    /// Otherwise dots would snap back to their places.
    #[test]
    fn a_jump_is_over_after_the_last_dot_has_landed() {
        let hop = Hop {
            started: 10.0,
            from: pos2(0.0, 0.0),
        };
        let (near, far) = (pos2(1.0, 0.0), pos2(9000.0, 0.0));
        assert!(hop.height(10.15, near) > 0.9);
        assert_eq!(hop.height(10.15, far), 0.0);
        assert!(hop.height(10.5, far) > 0.9);
        assert!(!hop.is_over(10.5));
        for place in [near, far] {
            assert_eq!(hop.height(10.81, place), 0.0);
        }
        assert!(hop.is_over(10.81));
    }

    #[test]
    fn every_package_has_a_dot() {
        let census = Census {
            affected: [3, 0, 40, 7],
            clean: 100,
            unchecked: 9,
        };
        let groups = groups(&census);
        assert_eq!(groups.iter().map(|(_, count)| count).sum::<usize>(), 159);
        assert_eq!(groups[1], (Group::Affected(Tier::Planned), 40));
    }
}
