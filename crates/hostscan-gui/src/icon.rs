//! Icons, drawn as lines on a grid of 20 by 20.

use std::f32::consts::{PI, TAU};

use eframe::egui::{Color32, Pos2, Rect, Shape, Stroke, StrokeKind, Vec2, pos2, vec2};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Icon {
    Shield,
    Warning,
    Sliders,
    Question,
    Download,
    Search,
    Refresh,
    ChevronRight,
    Close,
    Minimize,
    Maximize,
    Copy,
    External,
    Check,
    Lock,
}

/// Points on a cubic curve, without the first.
fn curve(points: &mut Vec<Pos2>, a: Pos2, b: Pos2, c: Pos2, d: Pos2) {
    points.extend((1u8..=12).map(|i| {
        let t = f32::from(i) / 12.0;
        let u = 1.0 - t;
        let at = |a: f32, b: f32, c: f32, d: f32| {
            u * u * u * a + 3.0 * u * u * t * b + 3.0 * u * t * t * c + t * t * t * d
        };
        pos2(at(a.x, b.x, c.x, d.x), at(a.y, b.y, c.y, d.y))
    }));
}

fn arc(center: Pos2, radius: f32, from: f32, to: f32) -> Vec<Pos2> {
    (0u8..=28)
        .map(|i| center + radius * Vec2::angled(from + (to - from) * f32::from(i) / 28.0))
        .collect()
}

/// The shapes of `icon`, as large as `size` around `center`.
pub(crate) fn shapes(icon: Icon, center: Pos2, size: f32, color: Color32) -> Vec<Shape> {
    let scale = size / 20.0;
    let at = |p: Pos2| center + (p - pos2(10.0, 10.0)) * scale;
    let stroke = Stroke::new((1.55 * scale).max(1.2), color);
    let line = |points: Vec<Pos2>| Shape::line(points.into_iter().map(at).collect(), stroke);
    let path = |points: &[(f32, f32)]| line(points.iter().map(|(x, y)| pos2(*x, *y)).collect());
    let ring = |x: f32, y: f32, r: f32| Shape::circle_stroke(at(pos2(x, y)), r * scale, stroke);
    let dot = |x: f32, y: f32| Shape::circle_filled(at(pos2(x, y)), 1.05 * scale, color);
    let frame = |x: f32, y: f32, w: f32, h: f32, corner: f32| {
        let rect = Rect::from_min_size(at(pos2(x, y)), vec2(w, h) * scale);
        Shape::rect_stroke(rect, corner * scale, stroke, StrokeKind::Middle)
    };
    match icon {
        Icon::Shield => {
            let mut points = vec![pos2(10.0, 2.4)];
            curve(
                &mut points,
                pos2(10.0, 2.4),
                pos2(12.0, 4.0),
                pos2(14.0, 4.7),
                pos2(16.4, 4.9),
            );
            points.push(pos2(16.4, 9.4));
            curve(
                &mut points,
                pos2(16.4, 9.4),
                pos2(16.4, 13.2),
                pos2(13.8, 16.2),
                pos2(10.0, 17.7),
            );
            let mirror: Vec<_> = points.iter().rev().map(|p| pos2(20.0 - p.x, p.y)).collect();
            points.extend(mirror);
            vec![line(points)]
        }
        Icon::Warning => vec![
            path(&[
                (10.0, 3.0),
                (17.8, 16.4),
                (2.2, 16.4),
                (10.0, 3.0),
                (10.4, 3.7),
            ]),
            path(&[(10.0, 8.0), (10.0, 11.8)]),
            dot(10.0, 14.1),
        ],
        Icon::Sliders => vec![
            path(&[(2.5, 6.5), (10.4, 6.5)]),
            path(&[(15.2, 6.5), (17.5, 6.5)]),
            ring(12.8, 6.5, 2.4),
            path(&[(2.5, 13.5), (4.8, 13.5)]),
            path(&[(9.6, 13.5), (17.5, 13.5)]),
            ring(7.2, 13.5, 2.4),
        ],
        Icon::Question => {
            let mut mark = arc(pos2(10.0, 8.2), 2.3, PI, TAU + 0.6);
            mark.push(pos2(10.0, 11.6));
            vec![ring(10.0, 10.0, 7.6), line(mark), dot(10.0, 14.0)]
        }
        Icon::Download => vec![
            path(&[(10.0, 2.8), (10.0, 12.4)]),
            path(&[(6.2, 8.8), (10.0, 12.6), (13.8, 8.8)]),
            path(&[(3.0, 13.4), (3.0, 16.8), (17.0, 16.8), (17.0, 13.4)]),
        ],
        Icon::Search => vec![ring(8.6, 8.6, 5.4), path(&[(12.6, 12.6), (17.0, 17.0)])],
        Icon::Refresh => vec![
            line(arc(pos2(10.0, 10.0), 6.6, -0.35, -TAU + 0.55)),
            path(&[(16.9, 3.6), (16.4, 8.0), (12.2, 7.2)]),
        ],
        Icon::ChevronRight => vec![path(&[(7.6, 4.8), (12.8, 10.0), (7.6, 15.2)])],
        Icon::Close => {
            vec![
                path(&[(5.2, 5.2), (14.8, 14.8)]),
                path(&[(14.8, 5.2), (5.2, 14.8)]),
            ]
        }
        Icon::Minimize => vec![path(&[(4.6, 10.0), (15.4, 10.0)])],
        Icon::Maximize => vec![frame(5.0, 5.0, 10.0, 10.0, 1.0)],
        Icon::Copy => vec![
            frame(7.0, 7.0, 10.0, 10.0, 2.0),
            path(&[
                (4.6, 13.0),
                (3.0, 13.0),
                (3.0, 3.0),
                (13.0, 3.0),
                (13.0, 4.6),
            ]),
        ],
        Icon::External => vec![
            path(&[
                (8.6, 4.4),
                (4.0, 4.4),
                (4.0, 16.0),
                (15.6, 16.0),
                (15.6, 11.4),
            ]),
            path(&[(11.6, 3.0), (17.0, 3.0), (17.0, 8.4)]),
            path(&[(17.0, 3.0), (9.6, 10.4)]),
        ],
        Icon::Check => vec![path(&[(4.0, 10.6), (8.2, 14.8), (16.0, 5.8)])],
        Icon::Lock => {
            let mut bow = vec![pos2(6.6, 9.0)];
            bow.extend(arc(pos2(10.0, 6.4), 3.4, PI, TAU));
            bow.push(pos2(13.4, 9.0));
            vec![frame(4.4, 9.0, 11.2, 8.0, 2.2), line(bow)]
        }
    }
}

/// Draws only the first part of each line, so that an icon can draw itself.
/// `t` goes from 0 to 1.
pub(crate) fn partly(shapes: Vec<Shape>, t: f32) -> Vec<Shape> {
    if t >= 1.0 {
        return shapes;
    }
    let cut = |shape| match shape {
        Shape::Path(mut path) => {
            let steps = || path.points.iter().zip(path.points.iter().skip(1));
            let mut left = steps().map(|(a, b)| a.distance(*b)).sum::<f32>() * t.max(0.0);
            let mut points: Vec<Pos2> = path.points.first().copied().into_iter().collect();
            for (a, b) in steps() {
                let length = a.distance(*b);
                if length >= left {
                    points.push(*a + (*b - *a) * (left / length.max(f32::EPSILON)));
                    break;
                }
                left -= length;
                points.push(*b);
            }
            path.points = points;
            Shape::Path(path)
        }
        other => other,
    };
    shapes.into_iter().map(cut).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn half_a_line() {
        let line = Shape::line(
            vec![pos2(0.0, 0.0), pos2(10.0, 0.0), pos2(10.0, 30.0)],
            Stroke::new(1.0, Color32::WHITE),
        );
        let Some(Shape::Path(path)) = partly(vec![line], 0.5).pop() else {
            panic!("no line")
        };
        assert_eq!(
            path.points,
            [pos2(0.0, 0.0), pos2(10.0, 0.0), pos2(10.0, 10.0)]
        );
    }
}
