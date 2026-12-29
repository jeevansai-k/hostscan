//! The mark: a cat that looks into every box.
//!
//! It has the measures of `design/logo/final/symbol-dark.svg`, a square of 256.

use std::f32::consts::{FRAC_PI_2, PI, TAU};

use eframe::egui::{Color32, Painter, Pos2, Rect, Shape, Stroke, Vec2, pos2, vec2};

use crate::look::Look;
use crate::motion::{back_out, power2_in_out, power3_out};

/// Cardboard. Only the box has this colour.
const CARD: Color32 = Color32::from_rgb(196, 131, 63);
/// The lower edge of the head. The box begins a little below.
const RIM: f32 = 128.0;
const BOX_TOP: f32 = 144.0;
const PAW: f32 = 38.0;
const PAW_END: f32 = 174.0;
/// Space around a paw.
const GAP: f32 = 11.0;

/// Seconds after the start at which the mark stays as it is.
const REST: f32 = 2.1;

/// How far the cat has come out of its box.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Pose {
    /// The head, from inside the box (0) to its place (1).
    head: f32,
    /// The paws, from hidden (0) to over the rim (1).
    paws: f32,
    /// The eyes, from closed (0) to open (1).
    eyes: f32,
}

impl Pose {
    pub(crate) const STILL: Self = Self {
        head: 1.0,
        paws: 1.0,
        eyes: 1.0,
    };

    /// The pose `time` seconds after the window opened, and whether it is the
    /// last one. The cat comes up, holds on to the rim and blinks once.
    pub(crate) fn at(time: f32) -> (Self, bool) {
        if time >= REST {
            return (Self::STILL, true);
        }
        let blink = power2_in_out((time - 1.7) / 0.26);
        let pose = Self {
            head: back_out((time - 0.3) / 0.6),
            paws: power3_out((time - 0.78) / 0.3),
            eyes: 1.0 - (blink * PI).sin(),
        };
        (pose, false)
    }
}

fn arc(center: Pos2, radius: f32, from: f32, to: f32) -> impl Iterator<Item = Pos2> {
    (0u8..=12)
        .map(move |i| center + radius * Vec2::angled(from + (to - from) * f32::from(i) / 12.0))
}

/// An area with straight sides that is round at the bottom.
fn round_below(left: f32, right: f32, top: f32, bottom: f32, radius: f32) -> Vec<Pos2> {
    let mut points = vec![pos2(left, top), pos2(right, top)];
    let y = bottom - radius;
    points.extend(arc(pos2(right - radius, y), radius, 0.0, FRAC_PI_2));
    points.extend(arc(pos2(left + radius, y), radius, FRAC_PI_2, PI));
    points
}

/// The left ear. It reaches into the head, so that no seam is visible.
fn ear() -> Vec<Pos2> {
    // The tip is an arc that touches both edges.
    let mut points: Vec<_> = arc(pos2(55.0, 18.69), 7.0, PI, PI + 2.425).collect();
    points.extend([pos2(102.0, 62.0), pos2(102.0, 80.0), pos2(48.0, 80.0)]);
    points
}

fn mirror(points: &[Pos2]) -> Vec<Pos2> {
    let other_side = |p: &Pos2| pos2(256.0 - p.x, p.y);
    points.iter().rev().map(other_side).collect()
}

/// Draws the mark, as large as `size` around `center`, on `background`.
pub(crate) fn paint(
    painter: &Painter,
    look: &Look,
    center: Pos2,
    size: f32,
    background: Color32,
    pose: Pose,
) {
    let scale = size / 256.0;
    let at = |p: Pos2| center + (p - pos2(128.0, 128.0)) * scale;
    let fill = |points: Vec<Pos2>, down: f32, color: Color32| {
        let points = points.into_iter().map(|p| at(p + vec2(0.0, down)));
        Shape::convex_polygon(points.collect(), color, Stroke::NONE)
    };

    painter.add(fill(
        round_below(16.0, 240.0, BOX_TOP, 240.0, 18.0),
        0.0,
        CARD,
    ));
    if pose.paws > 0.0 {
        let end = RIM + (PAW_END - RIM) * pose.paws;
        let around = round_below(
            48.0 - GAP,
            48.0 + PAW + GAP,
            RIM,
            end + GAP,
            PAW / 2.0 + GAP,
        );
        let paw = round_below(48.0, 48.0 + PAW, 116.0, end, PAW / 2.0);
        for (points, color) in [(around, background), (paw, look.text)] {
            painter.add(fill(mirror(&points), 0.0, color));
            painter.add(fill(points, 0.0, color));
        }
    }

    // While the head comes up, the box hides what is still inside.
    let down = (1.0 - pose.head) * 132.0;
    let above = Rect::everything_above(at(pos2(0.0, RIM)).y);
    let painter = if down > 0.5 {
        painter.with_clip_rect(painter.clip_rect().intersect(above))
    } else {
        painter.clone()
    };
    let face = vec![
        pos2(48.0, 62.0),
        pos2(208.0, 62.0),
        pos2(208.0, RIM),
        pos2(48.0, RIM),
    ];
    for points in [mirror(&ear()), ear(), face] {
        painter.add(fill(points, down, look.text));
    }
    for x in [95.0, 161.0] {
        let eye = (0u8..32).map(|i| {
            let around = Vec2::angled(TAU * f32::from(i) / 32.0);
            pos2(x, 96.0) + 17.0 * vec2(around.x, around.y * pose.eyes.max(0.08))
        });
        painter.add(fill(eye.collect(), down, background));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn begins_in_the_box_and_comes_to_rest() {
        let (first, done) = Pose::at(0.0);
        assert!(first.head.abs() < 1e-5 && first.paws == 0.0 && !done);
        let (before, done) = Pose::at(REST - 0.001);
        assert!(!done);
        assert!((before.head - 1.0).abs() < 1e-3 && (before.eyes - 1.0).abs() < 1e-3);
        assert_eq!(Pose::at(REST), (Pose::STILL, true));
    }

    /// egui fills only convex areas without errors.
    #[test]
    fn areas_are_convex() {
        for points in [
            ear(),
            mirror(&ear()),
            round_below(16.0, 240.0, BOX_TOP, 240.0, 18.0),
            round_below(48.0, 86.0, 116.0, PAW_END, PAW / 2.0),
        ] {
            for i in 0..points.len() {
                let [a, b, c] = [0, 1, 2].map(|step| points[(i + step) % points.len()]);
                let turn = (b - a).x * (c - b).y - (b - a).y * (c - b).x;
                assert!(turn > -0.05, "{a} {b} {c}: {turn}");
            }
        }
    }
}
