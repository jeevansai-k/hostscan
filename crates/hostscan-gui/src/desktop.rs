//! Settings of the desktop that help people with disabilities, through its
//! settings portal.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;

use eframe::egui::Context;
use zbus::blocking::{Connection, Proxy};
use zbus::zvariant::{OwnedValue, Value};

const APPEARANCE: &str = "org.freedesktop.appearance";
const GNOME: &str = "org.gnome.desktop.interface";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Settings {
    pub(crate) more_contrast: bool,
    pub(crate) reduced_motion: bool,
}

impl Settings {
    fn set(&mut self, group: &str, key: &str, value: &Value<'_>) {
        // Some portals wrap the value twice.
        let value = if let Value::Value(inner) = value {
            inner
        } else {
            value
        };
        match (group, key, value) {
            (APPEARANCE, "contrast", Value::U32(contrast)) => self.more_contrast = *contrast == 1,
            (APPEARANCE, "reduced-motion", Value::U32(motion)) => {
                self.reduced_motion = *motion == 1;
            }
            (GNOME, "enable-animations", Value::Bool(on)) => self.reduced_motion = !on,
            _ => {}
        }
    }
}

/// Reads the settings and keeps them up to date in the background.
pub(crate) fn watch(ctx: Context) -> Arc<Mutex<Settings>> {
    // Without a portal, everything moves.
    let shared = Arc::new(Mutex::new(Settings::default()));
    let settings = Arc::clone(&shared);
    thread::spawn(move || {
        // There may be no desktop bus. Then the defaults stay.
        let _ = follow(&ctx, &settings);
    });
    shared
}

fn follow(ctx: &Context, shared: &Mutex<Settings>) -> zbus::Result<()> {
    let update = |change: &dyn Fn(&mut Settings)| {
        change(&mut shared.lock().unwrap_or_else(PoisonError::into_inner));
        ctx.request_repaint();
    };
    let connection = Connection::session()?;
    let portal = Proxy::new(
        &connection,
        "org.freedesktop.portal.Desktop",
        "/org/freedesktop/portal/desktop",
        "org.freedesktop.portal.Settings",
    )?;
    // Listen first, so that no change is missed.
    let changes = portal.receive_signal("SettingChanged")?;
    let groups: HashMap<String, HashMap<String, OwnedValue>> =
        portal.call("ReadAll", &(vec![APPEARANCE, GNOME],))?;
    update(&|settings| {
        for (group, values) in &groups {
            for (key, value) in values {
                settings.set(group, key, value);
            }
        }
    });
    for change in changes {
        let body = change.body();
        if let Ok((group, key, value)) = body.deserialize::<(&str, &str, Value<'_>)>() {
            update(&|settings| settings.set(group, key, &value));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_settings() {
        let mut settings = Settings::default();
        settings.set(
            APPEARANCE,
            "contrast",
            &Value::Value(Box::new(Value::U32(1))),
        );
        settings.set(GNOME, "enable-animations", &Value::Bool(false));
        assert_eq!(
            settings,
            Settings {
                more_contrast: true,
                reduced_motion: true
            }
        );
        settings.set(APPEARANCE, "reduced-motion", &Value::U32(0));
        settings.set(APPEARANCE, "contrast", &Value::from("text"));
        assert_eq!(
            settings,
            Settings {
                more_contrast: true,
                reduced_motion: false
            }
        );
    }
}
