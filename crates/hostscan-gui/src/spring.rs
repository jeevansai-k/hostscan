//! Motion that can be interrupted at any moment.
//!
//! A spring has no fixed duration. A new target only changes where it is
//! going, so that position and speed never jump.

use std::f32::consts::TAU;

/// How far a flick travels, for each unit of speed, before it would come to
/// rest. This is the deceleration of normal scrolling.
const DECELERATION: f32 = 0.998;

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Spring {
    pub(crate) value: f32,
    pub(crate) velocity: f32,
    pub(crate) target: f32,
    /// Seconds to get close to the target. Smaller is snappier.
    pub(crate) response: f32,
    /// 1 settles without overshoot, less bounces.
    pub(crate) damping: f32,
}

impl Spring {
    pub(crate) fn at(value: f32) -> Self {
        Self {
            value,
            velocity: 0.0,
            target: value,
            response: 0.35,
            damping: 1.0,
        }
    }

    /// Moves on by `dt` seconds. The solution is exact, so that slow frames do
    /// not change the path. Returns whether it is still moving.
    pub(crate) fn step(&mut self, dt: f32) -> bool {
        let omega = TAU / self.response.max(0.01);
        let x = self.value - self.target;
        let v = self.velocity;
        let (x, v) = if self.damping >= 1.0 {
            let slope = v + omega * x;
            let decay = (-omega * dt).exp();
            ((x + slope * dt) * decay, (v - omega * slope * dt) * decay)
        } else {
            let own = omega * (1.0 - self.damping * self.damping).sqrt();
            let decay = (-self.damping * omega * dt).exp();
            let (sin, cos) = (own * dt).sin_cos();
            (
                decay * (x * cos + (v + self.damping * omega * x) / own * sin),
                decay * (v * cos - (self.damping * omega * v + omega * omega * x) / own * sin),
            )
        };
        // Most values run from 0 to 1, others are in points. Both look still
        // at a thousandth.
        let moving = x.abs() > 0.001 || v.abs() > 0.01;
        if moving {
            (self.value, self.velocity) = (self.target + x, v);
        } else {
            (self.value, self.velocity) = (self.target, 0.0);
        }
        moving
    }
}

/// Where something would come to rest that was let go at `velocity` points per
/// second.
pub(crate) fn project(velocity: f32) -> f32 {
    velocity / 1000.0 * DECELERATION / (1.0 - DECELERATION)
}

/// Resistance beyond an edge: the further, the less it follows.
pub(crate) fn rubber_band(beyond: f32, size: f32) -> f32 {
    const STIFFNESS: f32 = 0.55;
    beyond * size * STIFFNESS / (size + STIFFNESS * beyond.abs())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(mut spring: Spring, dt: f32, seconds: f32) -> (Spring, f32) {
        let (mut time, mut furthest) = (0.0, f32::MIN);
        while time < seconds {
            spring.step(dt);
            time += dt;
            furthest = furthest.max(spring.value);
        }
        (spring, furthest)
    }

    #[test]
    fn settles_without_overshoot_unless_asked() {
        let calm = Spring {
            target: 100.0,
            ..Spring::at(0.0)
        };
        let (end, furthest) = run(calm, 1.0 / 60.0, 2.0);
        assert_eq!((end.value, end.velocity), (100.0, 0.0));
        assert!(furthest <= 100.0);
        let (end, furthest) = run(
            Spring {
                damping: 0.8,
                ..calm
            },
            1.0 / 60.0,
            2.0,
        );
        assert_eq!(end.value, 100.0);
        assert!(furthest > 100.5 && furthest < 105.0, "{furthest}");
    }

    #[test]
    fn frame_rate_does_not_matter() {
        for damping in [1.0, 0.8] {
            let start = Spring {
                target: 100.0,
                velocity: 300.0,
                damping,
                ..Spring::at(0.0)
            };
            let (fast, _) = run(start, 1.0 / 240.0, 0.1);
            let (slow, _) = run(start, 0.05, 0.1);
            assert!(
                (fast.value - slow.value).abs() < 0.5,
                "{} {}",
                fast.value,
                slow.value
            );
        }
    }

    /// Turning around keeps the speed, which then changes gradually.
    #[test]
    fn can_be_redirected() {
        let (mut spring, _) = run(
            Spring {
                target: 100.0,
                ..Spring::at(0.0)
            },
            0.01,
            0.1,
        );
        let before = spring;
        spring.target = 0.0;
        spring.step(0.001);
        assert!((spring.value - before.value).abs() < 1.0);
        assert!((spring.velocity - before.velocity).abs() < before.velocity.abs() * 0.1 + 40.0);
    }

    #[test]
    fn flicks_and_edges() {
        assert!((project(1000.0) - 499.0).abs() < 0.1);
        assert!(rubber_band(10.0, 400.0) < 10.0);
        assert!(rubber_band(1e6, 400.0) <= 400.0);
        assert!(rubber_band(-50.0, 400.0) < 0.0);
    }
}
