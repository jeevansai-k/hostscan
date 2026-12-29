//! What each page shows. Lines and space separate things, not boxes.

use eframe::egui::text::LayoutJob;
use eframe::egui::{
    Align, Align2, Color32, Id, Layout, Rect, Sense, Ui, UiBuilder, WidgetInfo, pos2, vec2,
};

use crate::app::{Action, App, Page};
use crate::engine::{self, Data};
use crate::field;
use crate::icon::{self, Icon};
use crate::look::{HEADER, Look, MARGIN, Type};
use crate::motion::{count_up, enter, power3_out, reveal, row_entrance, scene_time};
use crate::report::{
    Audit, Check, Outcome, Package, Rating, Remedy, Report, Tier, Unchecked, age, count_of, number,
    short,
};
use crate::scroll::{self, Wheel};
use crate::widgets::{
    Kind, button, focus_mark, mark, progress, row, rule, segments, skeleton, switch, text, text_at,
};

/// Lines longer than this are hard to read.
const WIDEST: f32 = 1120.0;
/// Below this width, columns go below each other.
const NARROW: f32 = 680.0;
/// Height of the row with the filters.
pub(crate) const FILTERS: f32 = 46.0;
const ROW: f32 = 62.0;
const MAX_ROWS: usize = 5;

/// Which vulnerabilities to list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Filter {
    pub(crate) tier: Option<Tier>,
    pub(crate) fixable: bool,
    pub(crate) query: String,
}

impl Filter {
    fn accepts(&self, package: &Package) -> bool {
        let query = self.query.trim().to_lowercase();
        self.tier.is_none_or(|tier| package.count(tier) > 0)
            && (!self.fixable || matches!(package.remedy, Remedy::Update | Remedy::Restart))
            && (query.is_empty()
                || package.name.to_lowercase().contains(&query)
                || package
                    .binaries
                    .iter()
                    .any(|name| name.to_lowercase().contains(&query))
                || package
                    .findings
                    .iter()
                    .any(|f| f.id.to_lowercase().contains(&query)))
    }

    /// Positions of the packages to show.
    pub(crate) fn apply(&self, report: &Report) -> Vec<usize> {
        let packages = report.packages.iter().enumerate();
        packages
            .filter(|(_, package)| self.accepts(package))
            .map(|(index, _)| index)
            .collect()
    }
}

/// A page that scrolls under the strip at the top. Returns how far it is
/// scrolled.
fn scrolling(
    ui: &mut Ui,
    look: &Look,
    name: &str,
    wheel: &mut Wheel,
    add: impl FnOnce(&mut Ui),
) -> f32 {
    scroll::area(
        ui,
        look,
        Id::unique(("page", name)),
        wheel,
        true,
        |ui, _| {
            let width = (ui.available_width() - 2.0 * MARGIN).min(WIDEST);
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                ui.add_space(MARGIN);
                ui.vertical(|ui| {
                    ui.set_width(width);
                    ui.add_space(HEADER + 14.0);
                    add(ui);
                    ui.add_space(56.0);
                });
            });
        },
    )
}

/// Two columns of unequal width, or one below the other if there is no room.
fn split(
    ui: &mut Ui,
    share: f32,
    gap: f32,
    left: impl FnOnce(&mut Ui),
    right: impl FnOnce(&mut Ui),
) {
    let width = ui.available_width();
    if width < NARROW {
        left(ui);
        ui.add_space(20.0);
        right(ui);
        return;
    }
    let first = ((width - gap) * share).round();
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        ui.vertical(|ui| {
            ui.set_width(first);
            left(ui);
        });
        ui.add_space(gap);
        ui.vertical(|ui| {
            ui.set_width(width - gap - first);
            right(ui);
        });
    });
}

fn heading(ui: &mut Ui, look: &Look, title: &str) {
    ui.add_space(52.0);
    text(ui, Type::HEADING, title, look.text);
    ui.add_space(12.0);
    rule(ui, look);
}

/// Large text at the top of a page, with a sentence below it.
fn opening(ui: &mut Ui, look: &Look, title: &str, detail: &str) {
    reveal(ui, look, "title", |ui| {
        text(ui, Type::DISPLAY, title, look.text)
    });
    if !detail.is_empty() {
        ui.add_space(14.0);
        reveal(ui, look, "detail", |ui| {
            ui.set_max_width(560.0);
            text(ui, Type::BODY, detail, look.secondary)
        });
    }
}

/// How much was checked, which belongs to every result.
fn scope(report: &Report) -> String {
    format!(
        "{} of {} packages checked, with {} data from {}.",
        number(report.assessed),
        number(report.installed),
        report.database.source,
        age(report.database.age_days)
    )
}

fn headline(report: &Report) -> (String, String) {
    let (act, high) = (report.count(Tier::ActNow), report.count(Tier::High));
    if act > 0 {
        let verb = if act == 1 { "needs" } else { "need" };
        let them = if act == 1 { "it" } else { "them" };
        (
            format!(
                "{} {verb} attention now",
                count_of(act, "vulnerability", "vulnerabilities")
            ),
            format!("Attackers are known to use {them}."),
        )
    } else if high > 0 {
        let count = count_of(high, "vulnerability", "vulnerabilities");
        let (verb, detail) = if high == 1 {
            (
                "needs",
                "It is likely to be used by attackers, or severe and reachable. It is not known to be used yet.",
            )
        } else {
            (
                "need",
                "They are likely to be used by attackers, or severe and reachable. None is known to be used yet.",
            )
        };
        (format!("{count} {verb} attention soon"), detail.to_owned())
    } else if report.total() > 0 {
        (
            "Nothing urgent".to_owned(),
            "No vulnerability here is known or likely to be used by attackers.".to_owned(),
        )
    } else if report.assessed == 0 {
        (
            "Nothing could be checked".to_owned(),
            "“Not checked” gives the reason.".to_owned(),
        )
    } else {
        ("No known vulnerabilities".to_owned(), String::new())
    }
}

/// The four levels, the most important one with the most room. Returns the
/// one that was clicked.
fn tiers(ui: &mut Ui, look: &Look, report: &Report) -> Option<Tier> {
    const SHARES: [f32; 4] = [1.55, 1.0, 1.0, 1.0];
    const HEIGHT: f32 = 128.0;
    let (area, _) = ui.allocate_exact_size(vec2(ui.available_width(), HEIGHT), Sense::hover());
    ui.painter()
        .hline(area.x_range(), area.top(), look.hairline());
    ui.painter()
        .hline(area.x_range(), area.bottom(), look.hairline());
    let unit = area.width() / SHARES.iter().sum::<f32>();
    let mut left = area.left();
    let mut chosen = None;
    for (index, (tier, share)) in Tier::ALL.into_iter().zip(SHARES).enumerate() {
        let rect = Rect::from_min_size(pos2(left, area.top()), vec2(unit * share, HEIGHT));
        left += unit * share;
        let count = report.count(tier);
        let response = ui.interact(rect, Id::unique(("tier", index)), Sense::click());
        let label = format!("{}: {}. {}", tier.name(), number(count), tier.meaning());
        response.widget_info(|| WidgetInfo::labeled(eframe::egui::Role::Button, true, &label));
        let shown = count_up(ui, look, tier.name(), count);
        let painter = ui.painter();
        if response.is_pointer_button_down_on() {
            painter.rect_filled(rect, 0.0, look.press);
        } else if response.hovered() {
            painter.rect_filled(rect, 0.0, look.hover);
        }
        // The first column starts at the edge of the page.
        let inset = if index == 0 { 0.0 } else { 20.0 };
        if index > 0 {
            let line = rect.shrink2(vec2(0.0, 18.0));
            painter.vline(rect.left(), line.y_range(), look.hairline());
        }
        let color = if count == 0 {
            look.faint
        } else {
            look.tier(tier)
        };
        let start = pos2(rect.left() + inset, rect.top() + 18.0);
        let width = rect.width() - inset - 14.0;
        let digits = Type::new(30.0, 500.0).line(&number(shown), color, width);
        text_at(painter, start, Align2::LEFT_TOP, digits);
        let name = Type::STRONG.line(tier.name(), look.text, width);
        text_at(painter, start + vec2(0.0, 38.0), Align2::LEFT_TOP, name);
        let mut meaning = Type::new(12.0, 400.0).job(tier.meaning(), look.secondary);
        meaning.wrap.max_width = width;
        text_at(painter, start + vec2(0.0, 59.0), Align2::LEFT_TOP, meaning);
        focus_mark(ui, look, &response, 4);
        if response.clicked() {
            chosen = Some(tier);
        }
    }
    chosen
}

fn remedy_label(remedy: Remedy, report: &Report) -> &'static str {
    match remedy {
        Remedy::Update => "Update available",
        Remedy::Restart => "Restart needed",
        Remedy::Subscription => match &report.os.ecosystem {
            Some(e) if e.starts_with("Ubuntu") => "Needs Ubuntu Pro",
            _ => "Needs extended support",
        },
        Remedy::None => "No fix yet",
    }
}

/// A line of words followed by a version or another identifier.
fn with_code(words: &str, code: &str, look: &Look, width: f32) -> LayoutJob {
    let mut job = Type::SMALL.line(words, look.secondary, width);
    job.append(code, 10.0, Type::CODE.format(look.secondary));
    job
}

fn package_row(ui: &mut Ui, look: &Look, report: &Report, package: &Package, chosen: bool) -> bool {
    let count = count_of(package.findings.len(), "vulnerability", "vulnerabilities");
    let remedy = remedy_label(package.remedy, report);
    let label = format!(
        "{}, {}, {count}, {remedy}",
        package.name,
        package.tier().name()
    );
    let (rect, response) = row(ui, look, ROW, chosen, &label);
    let painter = ui.painter();
    let middle = rect.center().y;
    let arrow = pos2(rect.right() - 5.0, middle);
    painter.extend(icon::shapes(
        Icon::ChevronRight,
        arrow,
        13.0,
        look.secondary,
    ));
    // Columns of their own, so that the eye can run down them.
    let tier = package.tier();
    let tag = mark(
        painter,
        pos2(rect.right() - 24.0, middle),
        tier.name(),
        look.tier(tier),
    );
    let mut right = tag.left() - 14.0;
    if rect.width() > 560.0 {
        let color = match package.remedy {
            Remedy::Update | Remedy::Restart => look.accent,
            _ => look.secondary,
        };
        let column = rect.right() - 290.0;
        let job = Type::SMALL.line(remedy, color, 170.0);
        text_at(painter, pos2(column, middle), Align2::LEFT_CENTER, job);
        right = column - 16.0;
    }
    let width = right - rect.left();
    let name = Type::STRONG.line(&package.name, look.text, width);
    text_at(
        painter,
        pos2(rect.left(), middle - 11.0),
        Align2::LEFT_CENTER,
        name,
    );
    let detail = with_code(&count, short(&package.version), look, width);
    text_at(
        painter,
        pos2(rect.left(), middle + 11.0),
        Align2::LEFT_CENTER,
        detail,
    );
    response.clicked()
}

/// A line that leads to another page.
fn link_row(ui: &mut Ui, look: &Look, title: &str, detail: &str) -> bool {
    let (rect, response) = row(ui, look, ROW, false, &format!("{title}. {detail}"));
    let painter = ui.painter();
    let width = rect.width() - 40.0;
    let title = Type::STRONG.line(title, look.text, width);
    let middle = rect.center().y;
    text_at(
        painter,
        pos2(rect.left(), middle - 11.0),
        Align2::LEFT_CENTER,
        title,
    );
    let detail = Type::SMALL.line(detail, look.secondary, width);
    text_at(
        painter,
        pos2(rect.left(), middle + 11.0),
        Align2::LEFT_CENTER,
        detail,
    );
    let arrow = pos2(rect.right() - 5.0, middle);
    painter.extend(icon::shapes(
        Icon::ChevronRight,
        arrow,
        13.0,
        look.secondary,
    ));
    response.clicked()
}

fn problem(ui: &mut Ui, look: &Look, title: &str, detail: &str) -> bool {
    text(ui, Type::DISPLAY, title, look.text);
    ui.add_space(14.0);
    ui.scope(|ui| {
        ui.set_max_width(560.0);
        text(ui, Type::BODY, &sentence(detail), look.red);
    });
    ui.add_space(20.0);
    let again = button(ui, look, "Try again", Some(Icon::Refresh), Kind::Primary).clicked();
    ui.add_space(36.0);
    again
}

/// The shape of the summary, before there is a report.
fn summary_skeleton(ui: &mut Ui, look: &Look) {
    skeleton(ui, look, 520.0, 32.0);
    ui.add_space(20.0);
    skeleton(ui, look, 330.0, 12.0);
    ui.add_space(8.0);
    skeleton(ui, look, 290.0, 12.0);
    ui.add_space(30.0);
    skeleton(ui, look, f32::INFINITY, field_height(ui));
    ui.add_space(56.0);
    rows_skeleton(ui, look, 5);
}

fn rows_skeleton(ui: &mut Ui, look: &Look, count: u16) {
    for index in 0..count {
        ui.add_space(14.0);
        // Names have different lengths.
        skeleton(ui, look, 110.0 + f32::from(index * 37 % 90), 13.0);
        ui.add_space(8.0);
        skeleton(ui, look, 210.0 + f32::from(index * 53 % 70), 10.0);
        ui.add_space(16.0);
        rule(ui, look);
    }
}

fn system_update(ecosystem: Option<&str>) -> Option<&'static str> {
    Some(match ecosystem?.split(':').next()? {
        "Ubuntu" | "Debian" => "sudo apt update && sudo apt upgrade",
        "Red Hat" | "Rocky Linux" | "AlmaLinux" => "sudo dnf upgrade",
        "Alpine" => "sudo apk upgrade --update-cache",
        _ => return None,
    })
}

fn copy_button(ui: &mut Ui, look: &Look, command: &str, copied: &mut Option<f64>) {
    let now = ui.input(|input| input.time);
    let done = copied.is_some_and(|time| now - time < 2.0);
    let (label, symbol) = if done {
        ("Copied", Icon::Check)
    } else {
        ("Copy the command", Icon::Copy)
    };
    if button(ui, look, label, Some(symbol), Kind::Normal)
        .on_hover_text(command)
        .clicked()
    {
        ui.ctx().copy_text(command.to_owned());
        *copied = Some(now);
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_secs(2));
    }
}

impl App {
    /// Shows the chosen page in `ui`. Returns how far it is scrolled.
    pub(crate) fn page(&mut self, ui: &mut Ui) -> f32 {
        if self.data == Data::Missing && self.report.is_none() {
            self.welcome(ui);
            return 0.0;
        }
        // Without a report there is nothing to show on these pages either, and it
        // must not look as if something were still going on.
        let needs_report = matches!(self.page, Page::Vulnerabilities | Page::NotChecked);
        if let Some(error) = self
            .scan_error
            .clone()
            .filter(|_| needs_report && self.report.is_none())
        {
            let (look, mut again) = (self.look, false);
            let scrolled = scrolling(ui, &look, "failed", &mut self.wheel, |ui| {
                again = problem(ui, &look, "The check did not work", &error);
            });
            if again {
                self.actions.push(Action::Check);
            }
            return scrolled;
        }
        match self.page {
            Page::Summary => self.summary(ui),
            Page::Vulnerabilities => self.vulnerabilities(ui),
            Page::Settings => self.settings(ui),
            Page::NotChecked => self.not_checked(ui),
            Page::Data => self.security_data(ui),
        }
    }

    /// The first start: words on the left, and dots that wait for data.
    fn welcome(&mut self, ui: &mut Ui) {
        let look = self.look;
        let size = engine::download_size();
        let page = ui.available_rect_before_wrap();
        let fraction = self.updating.as_ref().and_then(|(_, fraction)| *fraction);
        let left = page.left() + MARGIN;
        let words = Rect::from_min_max(
            pos2(left, page.top() + (page.height() * 0.24).max(HEADER + 10.0)),
            pos2(left + 380.0, page.bottom()),
        );
        let field = Rect::from_min_max(
            pos2(words.right() + 56.0, page.top() + HEADER + 20.0),
            page.max - vec2(MARGIN, 44.0),
        );
        if field.width() > 60.0 {
            let target = fraction.unwrap_or(0.0);
            let shown = crate::widgets::follow(ui.ctx(), Id::unique("lit"), target, 0.6);
            field::waiting(ui, &look, field, shown, scene_time(ui.ctx()));
        }
        ui.scope_builder(UiBuilder::new().max_rect(words), |ui| {
            reveal(ui, &look, "title", |ui| {
                text(ui, Type::DISPLAY, "Find what is vulnerable on this computer", look.text)
            });
            ui.add_space(18.0);
            reveal(ui, &look, "what", |ui| {
                let explain = match size {
                    Some(size) => format!(
                        "hostscan compares your packages with the vulnerability list of your distribution. It downloads that list once, about {size}. Later updates are small."
                    ),
                    None => "hostscan has no vulnerability list for your distribution. It works on Debian, Ubuntu and systems based on it, RHEL, Rocky Linux, AlmaLinux and Alpine.".to_owned(),
                };
                text(ui, Type::BODY, &explain, look.secondary)
            });
            let Some(size) = size else { return };
            ui.add_space(10.0);
            reveal(ui, &look, "privacy", |ui| {
                let private = "The comparison happens here. The list of your packages is not sent anywhere.";
                text(ui, Type::BODY, private, look.secondary)
            });
            ui.add_space(28.0);
            reveal(ui, &look, "download", |ui| self.download(ui, &format!("Download {size}")));
        });
    }

    /// The button that starts a download, or how far it is.
    fn download(&mut self, ui: &mut Ui, label: &str) {
        let look = self.look;
        if let Some((step, fraction)) = &self.updating {
            ui.horizontal(|ui| {
                text(ui, Type::BODY, step, look.text);
                if let Some(fraction) = fraction {
                    let percent = format!("{:.0}%", fraction * 100.0);
                    text(ui, Type::CODE, &percent, look.secondary);
                }
            });
            ui.add_space(12.0);
            progress(ui, &look, *fraction, step);
            ui.add_space(20.0);
            if button(ui, &look, "Stop", Some(Icon::Close), Kind::Normal).clicked() {
                self.actions.push(Action::StopUpdate);
            }
        } else {
            if button(ui, &look, label, Some(Icon::Download), Kind::Primary).clicked() {
                self.actions.push(Action::Update);
            }
            if let Some(error) = &self.update_error {
                ui.add_space(16.0);
                text(ui, Type::STRONG, "The download did not work", look.red);
                ui.add_space(2.0);
                text(ui, Type::SMALL, error, look.secondary);
            }
        }
    }

    fn summary(&mut self, ui: &mut Ui) -> f32 {
        let look = self.look;
        let mut actions = Vec::new();
        let (report, audit) = (&self.report, &self.audit);
        let copied = &mut self.copied;
        let error = self.scan_error.as_ref();
        let has_failed = self.audit_error.is_some();
        let scrolled = scrolling(ui, &look, "summary", &mut self.wheel, |ui| {
            if let Some(error) = error
                && problem(ui, &look, "The check did not work", error)
            {
                actions.push(Action::Check);
            }
            let Some(report) = report else {
                if error.is_none() {
                    summary_skeleton(ui, &look);
                }
                return;
            };
            result(ui, &look, report, &mut actions);
            ui.add_space(48.0);
            if let Some(tier) = reveal(ui, &look, "tiers", |ui| tiers(ui, &look, report)) {
                actions.push(Action::List(Some(tier)));
            }

            let fixable = report.fixable();
            if fixable > 0
                && let Some(command) = system_update(report.os.ecosystem.as_deref())
            {
                ui.add_space(36.0);
                reveal(ui, &look, "updates", |ui| {
                    split(
                        ui,
                        0.5,
                        24.0,
                        |ui| {
                            let title = count_of(fixable, "vulnerability", "vulnerabilities");
                            let title = format!("Updates fix {title}");
                            text(ui, Type::HEADING, &title, look.accent);
                            ui.add_space(4.0);
                            text(ui, Type::BODY, "Run this in a terminal.", look.secondary);
                        },
                        |ui| {
                            text(ui, Type::CODE, command, look.text);
                            ui.add_space(10.0);
                            copy_button(ui, &look, command, copied);
                        },
                    );
                });
            }

            urgent(ui, &look, report, &mut actions);
            settings_part(ui, &look, audit.as_ref(), has_failed, &mut actions);
            let old: Vec<_> = report
                .outdated
                .iter()
                .map(|o| (o.program.as_str(), o.files.join(", ")))
                .collect();
            let why = "These programs still use files from before an update.";
            facts(ui, &look, "Restart needed", why, &old);
            let flaws: Vec<_> = report
                .processor
                .iter()
                .map(|(n, s)| (n.as_str(), s.clone()))
                .collect();
            let why = "The kernel does not fully protect against these flaws.";
            facts(ui, &look, "Processor", why, &flaws);

            let missing = report.installed.saturating_sub(report.assessed);
            if missing > 0 || !report.unchecked.is_empty() {
                reveal(ui, &look, "unchecked", |ui| {
                    heading(ui, &look, "Not checked");
                    let title = if missing > 0 {
                        format!(
                            "{} could not be checked",
                            count_of(missing, "package", "packages")
                        )
                    } else {
                        "Some things could not be checked".to_owned()
                    };
                    if link_row(ui, &look, &title, "This does not mean that they are safe.") {
                        actions.push(Action::Go(Page::NotChecked));
                    }
                });
            }
        });
        self.actions.append(&mut actions);
        scrolled
    }

    fn vulnerabilities(&mut self, ui: &mut Ui) -> f32 {
        let look = self.look;
        let Some(report) = &self.report else {
            return scrolling(ui, &look, "no-list", &mut self.wheel, |ui| {
                ui.add_space(FILTERS);
                rows_skeleton(ui, &look, 8);
            });
        };
        let rows = self.filter.apply(report);
        if rows.is_empty() {
            return scrolling(ui, &look, "empty", &mut self.wheel, |ui| {
                ui.add_space(FILTERS + 44.0);
                let (title, detail) = if report.total() == 0 {
                    (
                        "No known vulnerabilities",
                        "None in the packages that were checked.",
                    )
                } else {
                    ("Nothing matches", "Try another word, or choose “All”.")
                };
                text(ui, Type::DISPLAY, title, look.text);
                ui.add_space(12.0);
                text(ui, Type::BODY, detail, look.secondary);
            });
        }
        let mut chosen = None;
        let top = HEADER + FILTERS + 6.0;
        let time = scene_time(ui.ctx());
        let name = Id::unique("packages");
        let sheet = &self.sheet;
        let scrolled = scroll::area(ui, &look, name, &mut self.wheel, true, |ui, viewport| {
            #[expect(clippy::cast_precision_loss, reason = "small numbers")]
            let height = top + rows.len() as f32 * ROW + 32.0;
            ui.set_height(height);
            let width = (ui.available_width() - 2.0 * MARGIN).min(WIDEST);
            let origin = ui.max_rect().min;
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "a row"
            )]
            let first = ((viewport.top() - top).max(0.0) / ROW) as usize;
            for (place, index) in rows.iter().enumerate().skip(first) {
                #[expect(clippy::cast_precision_loss, reason = "small numbers")]
                let y = top + place as f32 * ROW;
                if y > viewport.bottom() {
                    break;
                }
                let Some(package) = report.packages.get(*index) else {
                    continue;
                };
                let rect = Rect::from_min_size(origin + vec2(MARGIN, y), vec2(width, ROW));
                let builder = UiBuilder::new()
                    .max_rect(rect)
                    .id_salt((&package.name, &package.version));
                let mut child = ui.new_child(builder);
                let t = row_entrance(child.ctx(), time, place);
                enter(&mut child, &look, t, |ui| {
                    if package_row(ui, &look, report, package, sheet.shows(package)) {
                        chosen = Some(*index);
                    }
                });
            }
        });
        if let Some(index) = chosen {
            self.actions.push(Action::Open(index));
        }
        scrolled
    }

    /// The controls above the list. They float over it.
    pub(crate) fn filters(&mut self, ui: &mut Ui) {
        let look = self.look;
        let Some(report) = &self.report else { return };
        let mut choices = vec![(None, "All".to_owned())];
        choices.extend(Tier::ALL.map(|tier| (Some(tier), tier.name().to_owned())));
        let before = (self.filter.tier, self.filter.fixable);
        ui.horizontal(|ui| {
            segments(ui, &look, &choices, &mut self.filter.tier);
            ui.add_space(8.0);
            switch(ui, &look, "Fixable", &mut self.filter.fixable);
            let shown = self.filter.apply(report).len();
            let width = ui.available_width();
            if width > 90.0 {
                let (rect, _) = ui.allocate_exact_size(vec2(width, 32.0), Sense::hover());
                let words = if shown == 1 { " package" } else { " packages" };
                let mut job = Type::LABEL.line(&number(shown), look.text, width);
                job.append(words, 0.0, Type::SMALL.format(look.secondary));
                text_at(ui.painter(), rect.right_center(), Align2::RIGHT_CENTER, job);
            }
        });
        if before != (self.filter.tier, self.filter.fixable) {
            // Another list enters. Typing in the search does not do this.
            crate::motion::new_scene(ui.ctx());
        }
    }

    fn settings(&mut self, ui: &mut Ui) -> f32 {
        let look = self.look;
        let mut actions = Vec::new();
        let (audit, error) = (&self.audit, &self.audit_error);
        let shows_passed = &mut self.shows_passed;
        let scrolled = scrolling(ui, &look, "settings", &mut self.wheel, |ui| {
            if let Some(error) = error
                && problem(ui, &look, "The settings could not be checked", error)
            {
                actions.push(Action::Check);
            }
            let Some(audit) = audit else {
                if error.is_none() {
                    let wait = "hostscan looks at every file once. That can take a minute.";
                    opening(ui, &look, "Checking your settings", wait);
                    ui.add_space(40.0);
                    rows_skeleton(ui, &look, 4);
                }
                return;
            };
            let title = match audit.count(Outcome::Fail) {
                0 => "No unsafe settings found".to_owned(),
                n => format!("{} to change", count_of(n, "setting", "settings")),
            };
            let open = audit.count(Outcome::NotAssessed);
            let passed = count_of(audit.count(Outcome::Pass), "check", "checks");
            let mut detail = format!("{passed} passed.");
            if open > 0 {
                detail += &format!(" {} could not be done.", count_of(open, "check", "checks"));
            }
            opening(ui, &look, &title, &detail);
            ui.add_space(44.0);
            for check in &audit.checks {
                if matches!(check.outcome, Outcome::Fail | Outcome::NotAssessed) {
                    reveal(ui, &look, &check.title, |ui| {
                        rule(ui, &look);
                        ui.add_space(24.0);
                        one_check(ui, &look, check);
                        ui.add_space(30.0);
                    });
                }
            }
            passed_checks(ui, &look, audit, shows_passed);
        });
        self.actions.append(&mut actions);
        scrolled
    }

    fn not_checked(&mut self, ui: &mut Ui) -> f32 {
        let look = self.look;
        let mut actions = Vec::new();
        let can_use_admin = self.can_use_admin;
        let is_busy = self.is_busy();
        let report = &self.report;
        let scrolled = scrolling(ui, &look, "not-checked", &mut self.wheel, |ui| {
            let Some(report) = report else {
                summary_skeleton(ui, &look);
                return;
            };
            let missing = report.installed.saturating_sub(report.assessed);
            let title = match missing {
                0 => "Limits of this check".to_owned(),
                n => format!("{} not checked", count_of(n, "package", "packages")),
            };
            let lead = "Not checked does not mean safe. It means that hostscan cannot tell.";
            opening(ui, &look, &title, lead);
            ui.add_space(44.0);
            if report.needs_admin {
                reveal(ui, &look, "admin", |ui| {
                    rule(ui, &look);
                    ui.add_space(24.0);
                    if admin(ui, &look, can_use_admin, is_busy) {
                        actions.push(Action::CheckAsAdmin);
                    }
                    ui.add_space(30.0);
                });
            }
            for (index, item) in report.unchecked.iter().enumerate() {
                reveal(ui, &look, &item.title, |ui| {
                    rule(ui, &look);
                    ui.add_space(22.0);
                    unchecked(ui, &look, index, item);
                    ui.add_space(26.0);
                });
            }
            if !report.notes.is_empty() {
                heading(ui, &look, "Good to know");
                for note in &report.notes {
                    ui.add_space(12.0);
                    ui.scope(|ui| {
                        ui.set_max_width(640.0);
                        text(ui, Type::BODY, note, look.secondary);
                    });
                }
            }
        });
        self.actions.append(&mut actions);
        scrolled
    }

    fn security_data(&mut self, ui: &mut Ui) -> f32 {
        let look = self.look;
        // Taken out, because the button below needs all of `self`.
        let (report, mut wheel) = (self.report.take(), std::mem::take(&mut self.wheel));
        let scrolled = scrolling(ui, &look, "data", &mut wheel, |ui| {
            let title = report
                .as_ref()
                .map_or("Security data".to_owned(), |report| {
                    format!(
                        "{} data from {}",
                        report.database.source,
                        age(report.database.age_days)
                    )
                });
            let lead = "New vulnerabilities become known every day. hostscan finds only those that are in its data.";
            opening(ui, &look, &title, lead);
            ui.add_space(44.0);
            reveal(ui, &look, "update", |ui| {
                rule(ui, &look);
                ui.add_space(24.0);
                let is_shared = self.data == Data::System;
                let (title, how) = if is_shared {
                    (
                        "Your system updates this data",
                        "The service hostscan-update downloads it for everybody who uses this computer.",
                    )
                } else {
                    (
                        "Get the latest data",
                        "Only what changed is downloaded. After that, everything is checked again.",
                    )
                };
                split(
                    ui,
                    0.5,
                    40.0,
                    |ui| {
                        text(ui, Type::HEADING, title, look.text);
                        ui.add_space(4.0);
                        text(ui, Type::BODY, how, look.secondary);
                    },
                    |ui| {
                        if !is_shared {
                            self.download(ui, "Update now");
                        }
                    },
                );
                ui.add_space(30.0);
            });
            if let Some(kev) = report
                .as_ref()
                .and_then(|report| report.database.kev.as_ref())
            {
                reveal(ui, &look, "kev", |ui| {
                    rule(ui, &look);
                    ui.add_space(24.0);
                    split(
                        ui,
                        0.5,
                        40.0,
                        |ui| {
                            text(ui, Type::HEADING, "What attackers use", look.text);
                            ui.add_space(4.0);
                            let what = "“Act now” comes from the list of exploited vulnerabilities that the US agency CISA keeps.";
                            text(ui, Type::BODY, what, look.secondary);
                        },
                        |ui| {
                            text(ui, Type::CODE, &format!("Version {kev}"), look.text);
                        },
                    );
                });
            }
        });
        (self.report, self.wheel) = (report, wheel);
        scrolled
    }
}

/// How high the field of dots is: a good part of the window, but never so much
/// that the numbers below it are out of sight.
fn field_height(ui: &Ui) -> f32 {
    (ui.clip_rect().height() * 0.4).clamp(200.0, 460.0)
}

/// The answer in words, and below it in dots, as wide as the page.
fn result(ui: &mut Ui, look: &Look, report: &Report, actions: &mut Vec<Action>) {
    let (title, detail) = headline(report);
    let time = scene_time(ui.ctx());
    let height = field_height(ui);
    reveal(ui, look, "title", |ui| {
        text(ui, Type::DISPLAY, &title, look.text)
    });
    ui.add_space(12.0);
    split(
        ui,
        0.7,
        24.0,
        |ui| {
            reveal(ui, look, "detail", |ui| {
                for line in [detail, scope(report)]
                    .iter()
                    .filter(|line| !line.is_empty())
                {
                    text(ui, Type::BODY, line, look.secondary);
                }
            });
        },
        |ui| {
            if report.total() == 0 {
                return;
            }
            let first = Tier::ALL.into_iter().find(|tier| report.count(*tier) > 0);
            let urgent = first.filter(|tier| *tier <= Tier::High);
            let label = if urgent.is_some() {
                "Show these first"
            } else {
                "Show the list"
            };
            reveal(ui, look, "button", |ui| {
                let align = if ui.available_width() < NARROW / 2.0 {
                    Align::Max
                } else {
                    Align::Min
                };
                ui.with_layout(Layout::top_down(align), |ui| {
                    ui.add_space(4.0);
                    if button(ui, look, label, None, Kind::Primary).clicked() {
                        actions.push(Action::List(urgent));
                    }
                });
            });
        },
    );
    ui.add_space(30.0);
    field::show(ui, look, &report.census, height, time);
}

/// A heading with a sentence on the left, and names with details on the right.
fn facts(ui: &mut Ui, look: &Look, title: &str, why: &str, items: &[(&str, String)]) {
    if items.is_empty() {
        return;
    }
    reveal(ui, look, title, |ui| {
        heading(ui, look, title);
        ui.add_space(16.0);
        split(
            ui,
            0.4,
            40.0,
            |ui| {
                text(ui, Type::BODY, why, look.secondary);
            },
            |ui| {
                for (name, detail) in items {
                    text(ui, Type::CODE, name, look.text);
                    text(ui, Type::SMALL, detail, look.secondary);
                    ui.add_space(12.0);
                }
            },
        );
    });
}

fn urgent(ui: &mut Ui, look: &Look, report: &Report, actions: &mut Vec<Action>) {
    let is_urgent = |package: &Package| package.tier() <= Tier::High;
    let count = report.packages.iter().filter(|p| is_urgent(p)).count();
    if count == 0 {
        return;
    }
    reveal(ui, look, "urgent", |ui| {
        heading(ui, look, "Look at these first")
    });
    let packages = report
        .packages
        .iter()
        .enumerate()
        .filter(|(_, p)| is_urgent(p));
    for (index, package) in packages.take(MAX_ROWS) {
        let name = format!("{} {}", package.name, package.version);
        if reveal(ui, look, &name, |ui| {
            package_row(ui, look, report, package, false)
        }) {
            actions.push(Action::Open(index));
        }
    }
    if count > MAX_ROWS {
        let title = format!("{} more", number(count - MAX_ROWS));
        if link_row(ui, look, &title, "Show all packages, most urgent first") {
            actions.push(Action::List(None));
        }
    }
}

fn settings_part(
    ui: &mut Ui,
    look: &Look,
    audit: Option<&Audit>,
    has_failed: bool,
    actions: &mut Vec<Action>,
) {
    reveal(ui, look, "settings", |ui| heading(ui, look, "Settings"));
    let Some(audit) = audit else {
        if has_failed {
            if link_row(
                ui,
                look,
                "The settings could not be checked",
                "Show the reason",
            ) {
                actions.push(Action::Go(Page::Settings));
            }
        } else {
            rows_skeleton(ui, look, 2);
        }
        return;
    };
    let failed: Vec<_> = audit
        .checks
        .iter()
        .filter(|c| c.outcome == Outcome::Fail)
        .collect();
    if failed.is_empty() {
        let detail = format!(
            "{} passed",
            count_of(audit.count(Outcome::Pass), "check", "checks")
        );
        if link_row(ui, look, "No unsafe settings found", &detail) {
            actions.push(Action::Go(Page::Settings));
        }
    }
    for check in failed {
        let severity = Rating::name(Some(check.severity)).to_lowercase();
        let detail = format!("Failed, {severity} severity");
        if reveal(ui, look, &check.title, |ui| {
            link_row(ui, look, &check.title, &detail)
        }) {
            actions.push(Action::Go(Page::Settings));
        }
    }
}

/// What should be true on the left, what is and what to do on the right.
fn one_check(ui: &mut Ui, look: &Look, check: &Check) {
    let has_failed = check.outcome == Outcome::Fail;
    split(
        ui,
        0.36,
        44.0,
        |ui| {
            text(ui, Type::HEADING, &check.title, look.text);
            ui.add_space(8.0);
            let (label, color) = if !has_failed {
                ("Not checked", look.secondary)
            } else if check.severity >= Rating::High {
                (Rating::name(Some(check.severity)), look.red)
            } else {
                (Rating::name(Some(check.severity)), look.amber)
            };
            let (rect, _) = ui.allocate_exact_size(vec2(120.0, 18.0), Sense::hover());
            let dot = pos2(rect.left() + 3.0, rect.center().y);
            ui.painter().circle_filled(dot, 3.0, color);
            let job = Type::LABEL.job(label, color);
            text_at(
                ui.painter(),
                dot + vec2(10.0, 0.0),
                Align2::LEFT_CENTER,
                job,
            );
        },
        |ui| {
            text(ui, Type::BODY, &sentence(&check.found), look.text);
            if has_failed {
                for (name, content) in [
                    ("Why it matters", &check.rationale),
                    ("What to do", &check.remediation),
                ] {
                    ui.add_space(14.0);
                    text(ui, Type::LABEL, name, look.secondary);
                    ui.add_space(1.0);
                    text(ui, Type::BODY, content, look.text);
                }
            }
        },
    );
}

/// Begins with a capital letter.
fn sentence(text: &str) -> String {
    let mut text = text.to_owned();
    if let Some(first) = text.get_mut(0..1) {
        first.make_ascii_uppercase();
    }
    text
}

fn passed_checks(ui: &mut Ui, look: &Look, audit: &Audit, shows: &mut bool) {
    let passed: Vec<_> = audit
        .checks
        .iter()
        .filter(|c| c.outcome == Outcome::Pass)
        .collect();
    if passed.is_empty() {
        return;
    }
    rule(ui, look);
    ui.add_space(24.0);
    let id = Id::unique("passed-since");
    let label = if *shows {
        "Hide what passed"
    } else {
        "Show what passed"
    };
    if button(ui, look, label, None, Kind::Normal).clicked() {
        *shows = !*shows;
        let now = ui.input(|input| input.time);
        ui.data_mut(|data| data.insert_temp(id, now));
    }
    if !*shows {
        return;
    }
    let since = ui.data(|data| data.get_temp::<f64>(id)).unwrap_or(0.0);
    #[expect(clippy::cast_possible_truncation, reason = "seconds")]
    let time = (ui.input(|input| input.time) - since) as f32;
    ui.add_space(18.0);
    for (index, check) in passed.into_iter().enumerate() {
        let t = row_entrance(ui.ctx(), time, index);
        enter(ui, look, t, |ui| {
            ui.horizontal_top(|ui| {
                let (rect, _) = ui.allocate_exact_size(vec2(20.0, 21.0), Sense::hover());
                // The tick draws itself.
                let tick = icon::shapes(Icon::Check, rect.center(), 14.0, look.accent);
                let drawn = if look.reduced_motion {
                    1.0
                } else {
                    power3_out(t * 1.4 - 0.4)
                };
                ui.painter().extend(icon::partly(tick, drawn));
                ui.vertical(|ui| {
                    text(ui, Type::BODY, &check.title, look.text);
                    text(ui, Type::SMALL, &sentence(&check.found), look.secondary);
                });
            });
        });
        ui.add_space(12.0);
    }
}

/// Offers the check with administrator rights. Returns whether to start it.
fn admin(ui: &mut Ui, look: &Look, can_use_admin: bool, is_busy: bool) -> bool {
    let mut start = false;
    split(
        ui,
        0.4,
        40.0,
        |ui| {
            text(
                ui,
                Type::HEADING,
                "Some checks need administrator rights",
                look.text,
            );
            ui.add_space(4.0);
            let what = "They show which programs accept connections, which ones to restart, and who can use sudo without a password.";
            text(ui, Type::BODY, what, look.secondary);
        },
        |ui| {
            if can_use_admin {
                ui.add_enabled_ui(!is_busy, |ui| {
                    let label = "Check as administrator";
                    start = button(ui, look, label, Some(Icon::Lock), Kind::Primary).clicked();
                });
            } else {
                let how = "This works with the installed package only. Other programs could replace the files of an AppImage.";
                text(ui, Type::BODY, how, look.secondary);
            }
        },
    );
    start
}

fn unchecked(ui: &mut Ui, look: &Look, index: usize, item: &Unchecked) {
    /// Names shown before the list is cut short.
    const SHORT: usize = 8;
    let id = Id::unique(("unchecked", index));
    let is_open = ui.data(|data| data.get_temp::<bool>(id)).unwrap_or(false);
    split(
        ui,
        0.4,
        40.0,
        |ui| {
            text(ui, Type::HEADING, &item.title, look.text);
            if !item.names.is_empty() {
                ui.add_space(4.0);
                text(ui, Type::BODY, &item.detail, look.secondary);
            }
        },
        |ui| {
            if item.names.is_empty() {
                text(ui, Type::BODY, &sentence(&item.detail), look.secondary);
                return;
            }
            let shown = if is_open {
                item.names.len()
            } else {
                SHORT.min(item.names.len())
            };
            let names: Vec<&str> = item.names.iter().take(shown).map(String::as_str).collect();
            text(ui, Type::CODE, &names.join(", "), look.text);
            if item.names.len() > SHORT {
                ui.add_space(14.0);
                let label = if is_open {
                    "Show fewer".to_owned()
                } else {
                    format!("Show all {}", number(item.names.len()))
                };
                if button(ui, look, &label, None, Kind::Normal).clicked() {
                    ui.data_mut(|data| data.insert_temp(id, !is_open));
                }
            }
        },
    );
}

/// The number next to a page in the sidebar, and its colour.
pub(crate) fn badge(app: &App, page: Page) -> Option<(String, Color32)> {
    let (count, color) = match page {
        Page::Vulnerabilities => {
            let report = app.report.as_ref()?;
            match (report.count(Tier::ActNow), report.count(Tier::High)) {
                (0, 0) => return None,
                (0, high) => (high, app.look.amber),
                (act, _) => (act, app.look.red),
            }
        }
        Page::Settings => (app.audit.as_ref()?.count(Outcome::Fail), app.look.amber),
        _ => return None,
    };
    (count > 0).then(|| (number(count), color))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report;

    fn fixture() -> Report {
        let json = include_bytes!("../../hostscan/tests/fixtures/expected.json");
        report::report(report::parse(json).unwrap()).unwrap()
    }

    #[test]
    fn filters() {
        let report = fixture();
        let names = |filter: Filter| -> Vec<&str> {
            filter
                .apply(&report)
                .iter()
                .map(|i| report.packages[*i].name.as_str())
                .collect()
        };
        let query = |query: &str| Filter {
            query: query.to_owned(),
            ..Filter::default()
        };
        assert_eq!(names(Filter::default()), ["glibc", "openssl", "zlib"]);
        assert_eq!(
            names(Filter {
                fixable: true,
                ..Filter::default()
            }),
            ["openssl"]
        );
        assert_eq!(
            names(Filter {
                tier: Some(Tier::Low),
                ..Filter::default()
            }),
            ["zlib"]
        );
        assert_eq!(names(query(" LIBSSL ")), ["openssl"]);
        assert_eq!(names(query("cve-2023-45853")), ["zlib"]);
        assert_eq!(names(query("nothing")), [""; 0]);
    }

    #[test]
    fn any_number_of_rows_can_load() {
        let look = Look::new(crate::desktop::Settings::default());
        eframe::egui::__run_test_ui(|ui| rows_skeleton(ui, &look, 1000));
    }

    #[test]
    fn says_what_is_true() {
        let mut report = fixture();
        assert_eq!(headline(&report).0, "1 vulnerability needs attention now");
        report.packages.remove(0);
        assert_eq!(headline(&report).0, "1 vulnerability needs attention soon");
        report.packages.remove(0);
        assert_eq!(headline(&report).0, "Nothing urgent");
        report.packages.clear();
        assert_eq!(headline(&report).0, "No known vulnerabilities");
        report.assessed = 0;
        assert_eq!(headline(&report).0, "Nothing could be checked");
    }
}
