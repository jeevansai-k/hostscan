//! Movement that follows a fixed course: entrances, counting numbers, lines
//! that draw themselves.
//!
//! The curves and the way things start one after another are those of GSAP
//! (<https://gsap.com>), which is a library for web pages and cannot be used
//! here. Anything the user moves uses a [`Spring`](crate::spring::Spring)
//! instead, because it must be able to turn around.
//!
//! Nothing here waits: everything can be used from the first frame on.

use eframe::egui::emath::TSTransform;
use eframe::egui::{Context, Id, Ui, vec2};

use crate::look::Look;

/// Seconds an entrance takes.
const DURATION: f32 = 0.62;
/// Seconds between two things that enter together.
const STAGGER: f64 = 0.065;
/// How far below its place something starts.
const RISE: f32 = 26.0;

/// `power3.out`: fast at first, then a long, soft landing.
pub(crate) fn power3_out(t: f32) -> f32 {
    1.0 - (1.0 - t.clamp(0.0, 1.0)).powi(4)
}

/// `power2.inOut`, for something that starts and stops in view.
pub(crate) fn power2_in_out(t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    if t < 0.5 {
        (t * 2.0).powi(3) / 2.0
    } else {
        1.0 - ((1.0 - t) * 2.0).powi(3) / 2.0
    }
}

/// `back.out(1.7)`: goes a little too far and comes back.
pub(crate) fn back_out(t: f32) -> f32 {
    const OVERSHOOT: f32 = 1.70158;
    let p = t.clamp(0.0, 1.0) - 1.0;
    p * p * ((OVERSHOOT + 1.0) * p + OVERSHOOT) + 1.0
}

/// A small jump, from 0 to 1 and back: up and down as gravity has it, then once
/// more, much lower.
pub(crate) fn hop(t: f32) -> f32 {
    const LANDS: f32 = 0.64;
    let arc = |t: f32| 4.0 * t * (1.0 - t);
    if !(0.0..1.0).contains(&t) {
        0.0
    } else if t < LANDS {
        arc(t / LANDS)
    } else {
        0.16 * arc((t - LANDS) / (1.0 - LANDS))
    }
}

/// What is entering now. A new scene lets everything enter again.
#[derive(Clone, Copy, Default)]
struct Scene {
    number: u64,
    started: f64,
    /// When the last thing began to enter.
    last: f64,
}

fn scene_id() -> Id {
    Id::unique("scene")
}

fn scene(ctx: &Context) -> Scene {
    ctx.data(|data| data.get_temp(scene_id()))
        .unwrap_or_default()
}

/// Begins a new scene, for example after switching to another page.
pub(crate) fn new_scene(ctx: &Context) {
    let now = ctx.input(|input| input.time);
    let number = scene(ctx).number + 1;
    let scene = Scene {
        number,
        started: now,
        last: f64::NEG_INFINITY,
    };
    ctx.data_mut(|data| data.insert_temp(scene_id(), scene));
    ctx.request_repaint();
}

/// Seconds since the scene began.
pub(crate) fn scene_time(ctx: &Context) -> f32 {
    let now = ctx.input(|input| input.time);
    #[expect(clippy::cast_possible_truncation, reason = "seconds")]
    let time = (now - scene(ctx).started) as f32;
    time
}

/// How far the entrance of `name` is, from 0 to 1. It begins when it first
/// comes into view, shortly after whatever came into view just before.
fn entrance(ui: &Ui, name: Id) -> f32 {
    let ctx = ui.ctx();
    let mut scene = scene(ctx);
    let id = name.with(scene.number);
    let now = ctx.input(|input| input.time);
    let start = ctx.data(|data| data.get_temp::<f64>(id));
    let start = match start {
        Some(start) => start,
        // Not in view yet.
        None if ui.cursor().top() > ui.clip_rect().bottom() => return 0.0,
        None => {
            let start = now.max(scene.last + STAGGER);
            scene.last = start;
            ctx.data_mut(|data| {
                data.insert_temp(id, start);
                data.insert_temp(scene_id(), scene);
            });
            start
        }
    };
    #[expect(clippy::cast_possible_truncation, reason = "seconds")]
    let t = ((now - start) as f32 / DURATION).clamp(0.0, 1.0);
    if t < 1.0 {
        ctx.request_repaint();
    }
    t
}

/// Draws something at `t` of its entrance: a little lower, and fainter.
pub(crate) fn enter<R>(ui: &mut Ui, look: &Look, t: f32, add: impl FnOnce(&mut Ui) -> R) -> R {
    if t >= 1.0 {
        return add(ui);
    }
    let shown = power3_out(t);
    // Fading alone is gentle enough for people who avoid motion.
    let rise = if look.reduced_motion {
        0.0
    } else {
        RISE * (1.0 - shown)
    };
    ui.with_visual_transform(TSTransform::from_translation(vec2(0.0, rise)), |ui| {
        ui.multiply_opacity(shown);
        add(ui)
    })
    .inner
}

/// Lets a part of a page enter when it comes into view.
pub(crate) fn reveal<R>(ui: &mut Ui, look: &Look, name: &str, add: impl FnOnce(&mut Ui) -> R) -> R {
    let t = entrance(ui, Id::unique(("reveal", name)));
    enter(ui, look, t, add)
}

/// Like [`enter`], for row `index` of a list that began to enter `time` seconds
/// ago. Rows further down do not make anybody wait.
pub(crate) fn row_entrance(ctx: &Context, time: f32, index: usize) -> f32 {
    const ROWS: u8 = 14;
    let Some(index) = u8::try_from(index).ok().filter(|index| *index < ROWS) else {
        return 1.0;
    };
    let t = ((time - f32::from(index) * 0.028) / 0.5).clamp(0.0, 1.0);
    if t < 1.0 {
        ctx.request_repaint();
    }
    t
}

/// A number that counts up to `value` the first time it is shown.
pub(crate) fn count_up(ui: &Ui, look: &Look, name: &str, value: usize) -> usize {
    if look.reduced_motion {
        return value;
    }
    let id = Id::unique(("count", name, value));
    let now = ui.input(|input| input.time);
    let start = ui.data_mut(|data| *data.get_temp_mut_or(id, now));
    #[expect(clippy::cast_possible_truncation, reason = "seconds")]
    let t = ((now - start) as f32 / 0.9).clamp(0.0, 1.0);
    if t >= 1.0 {
        return value;
    }
    ui.ctx().request_repaint();
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_precision_loss,
        clippy::cast_sign_loss,
        reason = "only shown for a moment"
    )]
    let shown = (value as f32 * power3_out(t)).round() as usize;
    shown.min(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hop_starts_and_ends_on_the_ground() {
        for t in [-1.0, 0.0, 0.64, 1.0, 5.0] {
            assert!(hop(t).abs() < 1e-4, "{t}");
        }
        assert!((hop(0.32) - 1.0).abs() < 1e-4);
        assert!(hop(0.82) > 0.1 && hop(0.82) < 0.2);
    }

    /// Expected values worked out by hand from the formulas in GSAP's source.
    #[test]
    fn curves() {
        let close = |a: f32, b: f32| assert!((a - b).abs() < 1e-4, "{a} {b}");
        close(power3_out(0.5), 0.9375);
        close(power2_in_out(0.25), 0.0625);
        close(power2_in_out(0.75), 0.9375);
        close(back_out(0.5), 1.0877);
        for ease in [power3_out, power2_in_out, back_out] {
            close(ease(0.0), 0.0);
            close(ease(1.0), 1.0);
            close(ease(7.0), 1.0);
        }
    }
}
