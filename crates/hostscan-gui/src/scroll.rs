//! Smooth scrolling with a mouse wheel.
//!
//! A wheel moves in steps, which makes a page jump. As in Lenis
//! (<https://lenis.dev>), a library for web pages, the page follows the wheel
//! with a soft delay instead, at the same speed for any frame rate. Fingers on
//! a touchpad move the page directly, since anything else would feel loose.

use eframe::egui::{
    Event, Id, Key, Modifiers, MouseWheelSource, MouseWheelUnit, RawInput, Rect, ScrollArea, Ui,
};

use crate::look::Look;

/// The default of Lenis: a tenth of the way in each sixtieth of a second.
const LERP: f32 = 0.1;
/// Closer than this counts as there. Smaller than a pixel on any screen.
const EPSILON: f32 = 0.05;
/// Points for one step of the wheel.
const STEP: f32 = 100.0;

/// Frame-rate independent smoothing.
fn damp(value: f32, target: f32, lambda: f32, dt: f32) -> f32 {
    value + (target - value) * (1.0 - (-lambda * dt).exp())
}

/// Where a page goes on its own.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
struct Glide {
    offset: f32,
    target: f32,
    is_running: bool,
    /// The furthest that the page can scroll.
    end: f32,
}

impl Glide {
    fn go(&mut self, target: f32) {
        self.target = target.clamp(0.0, self.end);
        self.is_running = self.target != self.offset;
    }

    /// Adds to what is still to come, so that several steps add up.
    fn push(&mut self, by: f32) {
        let from = if self.is_running {
            self.target
        } else {
            self.offset
        };
        self.go(from + by);
    }

    fn step(&mut self, dt: f32) {
        self.offset = damp(self.offset, self.target, LERP * 60.0, dt);
        if (self.target - self.offset).abs() < EPSILON {
            self.offset = self.target;
            self.is_running = false;
        }
    }
}

/// Steps of the wheel, and keys, that no page has used yet.
#[derive(Debug, Default)]
pub(crate) struct Wheel {
    steps: f32,
    key: Option<Key>,
}

impl Wheel {
    /// Takes the wheel out of the input, before the toolkit scrolls with it.
    pub(crate) fn take(&mut self, input: &mut RawInput) {
        self.steps = 0.0;
        input.events.retain(|event| match event {
            Event::MouseWheel {
                unit,
                delta,
                modifiers,
                source,
                ..
            } if modifiers.is_none() && delta.x == 0.0 => {
                match (unit, source) {
                    (MouseWheelUnit::Line, _) => self.steps -= delta.y,
                    (MouseWheelUnit::Point, MouseWheelSource::Wheel) => {
                        self.steps -= delta.y / STEP;
                    }
                    _ => return true,
                }
                false
            }
            _ => true,
        });
    }

    /// Looks for the keys that scroll the page, unless somebody is typing.
    pub(crate) fn read_keys(&mut self, ui: &Ui) {
        self.key = None;
        if ui.ctx().egui_wants_keyboard_input() {
            return;
        }
        for key in [Key::PageUp, Key::PageDown, Key::Home, Key::End] {
            if ui.input_mut(|input| input.consume_key(Modifiers::NONE, key)) {
                self.key = Some(key);
            }
        }
    }
}

/// A scrollable area. `add` gets the visible part of the content. Returns how
/// far it is scrolled.
pub(crate) fn area(
    ui: &mut Ui,
    look: &Look,
    name: Id,
    wheel: &mut Wheel,
    uses_keys: bool,
    add: impl FnOnce(&mut Ui, Rect),
) -> f32 {
    let mut glide = ui
        .data(|data| data.get_temp::<Glide>(name))
        .unwrap_or_default();
    let room = ui.available_rect_before_wrap();
    if wheel.steps != 0.0 && ui.rect_contains_pointer(room) {
        glide.push(std::mem::take(&mut wheel.steps) * STEP);
    }
    if uses_keys && let Some(key) = wheel.key.take() {
        let page = room.height() * 0.8;
        match key {
            Key::PageUp => glide.push(-page),
            Key::PageDown => glide.push(page),
            Key::Home => glide.go(0.0),
            _ => glide.go(glide.end),
        }
    }
    let was_running = glide.is_running;
    if was_running {
        // The first frame can come long after the last one.
        let dt = ui.input(|input| input.stable_dt).min(1.0 / 20.0);
        glide.step(if look.reduced_motion {
            f32::INFINITY
        } else {
            dt
        });
        ui.ctx().request_repaint();
    }
    let mut area = ScrollArea::vertical().id_salt(name).auto_shrink(false);
    if was_running {
        area = area.vertical_scroll_offset(glide.offset);
    }
    let output = area.show_viewport(ui, add);
    let offset = output.state.unclamped_offset().y;
    glide.end = (output.content_size.y - output.inner_rect.height()).max(0.0);
    // Fingers and the scroll bar win over what is still to come.
    if (offset - glide.offset).abs() > 1.0 {
        glide.is_running = false;
    }
    if !glide.is_running {
        glide.offset = offset;
    }
    ui.data_mut(|data| data.insert_temp(name, glide));
    offset
}

#[cfg(test)]
mod tests {
    use eframe::egui::{Vec2, vec2};

    use super::*;

    fn page() -> Glide {
        Glide {
            end: 1000.0,
            ..Glide::default()
        }
    }

    /// Lenis moves 10% of the way in a sixtieth of a second, more or less.
    #[test]
    fn follows_the_wheel_softly() {
        let mut glide = page();
        glide.push(100.0);
        glide.step(1.0 / 60.0);
        assert!((glide.offset - 9.516).abs() < 0.01, "{}", glide.offset);
        // The same time in other steps leads to the same place.
        let mut slow = page();
        slow.push(100.0);
        slow.step(0.1);
        for _ in 0..5 {
            glide.step(1.0 / 60.0);
        }
        assert!((glide.offset - slow.offset).abs() < 0.01);
        for _ in 0..200 {
            glide.step(1.0 / 60.0);
        }
        assert_eq!((glide.offset, glide.is_running), (100.0, false));
    }

    #[test]
    fn steps_add_up_and_stop_at_the_end() {
        let mut glide = page();
        glide.push(100.0);
        glide.step(1.0 / 60.0);
        glide.push(100.0);
        assert_eq!(glide.target, 200.0);
        glide.push(5000.0);
        assert_eq!(glide.target, 1000.0);
        glide.push(-100.0);
        assert_eq!(glide.target, 900.0);
        let mut at_top = page();
        at_top.push(-100.0);
        assert!(!at_top.is_running);
    }

    #[test]
    fn takes_only_the_wheel() {
        let event = |unit, delta: Vec2, modifiers| Event::MouseWheel {
            unit,
            delta,
            modifiers,
            phase: eframe::egui::TouchPhase::Move,
            source: MouseWheelSource::Unknown,
        };
        let mut input = RawInput {
            events: vec![
                event(MouseWheelUnit::Line, vec2(0.0, -1.0), Modifiers::NONE),
                event(MouseWheelUnit::Line, vec2(0.0, -2.0), Modifiers::NONE),
                event(MouseWheelUnit::Point, vec2(0.0, -9.0), Modifiers::NONE),
                event(MouseWheelUnit::Line, vec2(0.0, 1.0), Modifiers::CTRL),
            ],
            ..RawInput::default()
        };
        let mut wheel = Wheel::default();
        wheel.take(&mut input);
        assert_eq!((wheel.steps, input.events.len()), (3.0, 2));
    }
}
