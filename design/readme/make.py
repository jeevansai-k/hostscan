#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["fonttools", "uharfbuzz"]
# ///
"""Draws the moving pictures of the README. Run: uv run design/readme/make.py

GitHub shows SVG files as pictures: no scripts and no fonts, but CSS animations
work. So all text becomes outlines, and everything that moves is a keyframe.
"""
import math
from pathlib import Path

import uharfbuzz as hb
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.ttLib import TTFont

HERE = Path(__file__).parent
ASSETS = HERE.parent.parent / "crates/hostscan-gui/assets"
NIGHT, PAPER, CARD, DEEP, INK, ASH = "#121214", "#ededef", "#c4833f", "#8f5a26", "#1b1b1e", "#a1a1aa"
HEAD = "M48 18.7C48 15.78 49.81 13.17 52.54 12.14C55.28 11.12 58.36 11.9 60.28 14.1L102 62H154L195.72 14.1C197.64 11.9 200.72 11.12 203.46 12.14C206.19 13.17 208 15.78 208 18.7V155C208 165.49 199.49 174 189 174C178.51 174 170 165.49 170 155V128H86V155C86 165.49 77.49 174 67 174C56.51 174 48 165.49 48 155ZM95 113C104.39 113 112 105.39 112 96C112 86.61 104.39 79 95 79C85.61 79 78 86.61 78 96C78 105.39 85.61 113 95 113ZM161 113C170.39 113 178 105.39 178 96C178 86.61 170.39 79 161 79C151.61 79 144 86.61 144 96C144 105.39 151.61 113 161 113Z"
BOX = "M16 144H240V222C240 231.94 231.94 240 222 240H34C24.06 240 16 231.94 16 222Z"


class Type:
    """Text as outlines, shaped as a browser would."""

    def __init__(self, file):
        data = (ASSETS / file).read_bytes()
        self.face = hb.Face(data)
        self.tt = TTFont(ASSETS / file)
        self.order = self.tt.getGlyphOrder()

    def line(self, text, x, y, size, weight=420, spacing=0.0, fill=PAPER, extra="", align="left"):
        font = hb.Font(self.face)
        font.set_variations({"wght": weight})
        glyphs = self.tt.getGlyphSet(location={"wght": weight})
        buffer = hb.Buffer()
        buffer.add_str(text)
        buffer.guess_segment_properties()
        hb.shape(font, buffer, {"kern": True, "liga": True})
        scale = size / self.face.upem
        places, pen_x = [], 0.0
        for info, pos in zip(buffer.glyph_infos, buffer.glyph_positions):
            places.append((self.order[info.codepoint], pen_x + pos.x_offset * scale))
            pen_x += pos.x_advance * scale + spacing * size
        width = pen_x - spacing * size
        x -= {"left": 0, "center": width / 2, "right": width}[align]
        out = SVGPathPen(glyphs, ntos=lambda v: f"{v:.1f}".rstrip("0").rstrip("."))
        for name, left in places:
            glyphs[name].draw(TransformPen(out, (scale, 0, 0, -scale, x + left, y)))
        self.width = width
        return f'<path fill="{fill}" {extra} d="{out.getCommands()}"/>'


sans, mono = Type("Geist.ttf"), Type("GeistMono.ttf")
CALM = "@media (prefers-reduced-motion:reduce){*{animation:none!important}}"


def cat(key, fur, box, ground, head="", paws="", pupils="", lids=""):
    paw = '<rect x="48" y="110" width="38" height="64" rx="19"/><rect x="170" y="110" width="38" height="64" rx="19"/>'
    return f'''<defs><clipPath id="{key}u"><rect x="-60" y="-300" width="376" height="444.2"/></clipPath><clipPath id="{key}d"><rect y="144" width="256" height="90"/></clipPath><clipPath id="{key}f"><rect y="140" width="256" height="90"/></clipPath></defs>
<g clip-path="url(#{key}u)"><g class="{head}"><path fill="{fur}" fill-rule="evenodd" d="{HEAD}"/><g class="{pupils}" fill="{fur}"><ellipse cx="95" cy="96" rx="5" ry="11.5"/><ellipse cx="161" cy="96" rx="5" ry="11.5"/></g><g fill="{fur}"><rect class="{lids}" x="76" y="77" width="38" height="38"/><rect class="{lids}" x="142" y="77" width="38" height="38"/></g></g></g>
<path fill="{box}" d="{BOX}"/><g clip-path="url(#{key}d)"><g class="{paws}" fill="{ground}" stroke="{ground}" stroke-width="22">{paw}</g></g><g clip-path="url(#{key}f)"><g class="{paws}" fill="{fur}">{paw}</g></g>'''


def corrugated(x, y, width, color=CARD):
    waves = "".join(f'<circle cx="{x + 12 + 24 * i}" cy="{y + 9}" r="5.5"/>' for i in range(int(width // 24)))
    return f'<rect x="{x}" y="{y}" width="{width}" height="18" fill="{DEEP}"/><g fill="{color}">{waves}</g>'


def save(name, width, height, title, style, body):
    svg = f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}" role="img"><title>{title}</title><style>{style}{CALM}</style>{body}</svg>\n'
    (HERE / name).write_text(svg)
    if name == "dots.svg":
        # The website shows it to people without scripts
        (HERE.parent.parent / "site/img" / name).write_text(svg)
    print(name, len(svg) // 1024, "KB")


def hero():
    style = """
.eyes{animation:gone .01s 3.05s both}
.lid{transform-box:fill-box;transform-origin:50% 0;transform:scaleY(0)}
.first{animation:open 3.1s both}
.glance{animation:glance 3.1s both}
.boxin{animation:rise .5s 3.1s cubic-bezier(.16,1,.3,1) both}
.head{animation:pop .62s 3.45s cubic-bezier(.3,1.5,.5,1) both}
.paws{animation:paws .22s 3.95s cubic-bezier(.3,1.6,.5,1) both}
.relax{animation:show .5s 4.25s both}
.blink{animation:blink 6s 5.5s infinite}
.look{animation:look 12s 5s infinite}
@keyframes gone{to{opacity:0}}
@keyframes open{0%,14%{transform:scaleY(1)}24%{transform:none;transform:scaleY(0)}62%{transform:scaleY(0)}65%{transform:scaleY(1)}69%{transform:scaleY(0)}92%{transform:scaleY(0)}98%,100%{transform:scaleY(1)}}
@keyframes glance{0%,30%{transform:none}36%,48%{transform:translateX(-9px)}54%,74%{transform:translateX(9px)}80%,100%{transform:none}}
@keyframes rise{from{transform:translateY(150px)}}
@keyframes pop{from{transform:translateY(175px)}}
@keyframes paws{from{transform:translateY(-46px)}}
@keyframes show{from{opacity:0}}
@keyframes blink{0%,3.5%,100%{transform:scaleY(0)}1.2%,1.8%{transform:scaleY(1)}}
@keyframes look{0%,8%,100%{transform:none}10%,30%{transform:translate(-7px,1px)}33%,55%{transform:translate(6px,3px)}58%,80%{transform:translate(-7px,-2px)}84%{transform:none}}
@media (prefers-reduced-motion:reduce){.eyes{opacity:0}}"""
    body = f'<defs><clipPath id="card"><rect width="1200" height="520" rx="28"/></clipPath></defs><g clip-path="url(#card)"><rect width="1200" height="520" fill="{NIGHT}"/>'
    body += sans.line("Something is hiding", 64, 158, 84, 720, -0.045) + sans.line("in your Linux box.", 64, 246, 84, 720, -0.045)
    body += f'<g class="relax">{sans.line("Relax. That’s the inspector.", 68, 330, 38, 560, -0.03, CARD)}</g>'
    # Before the light goes on, there are only eyes
    body += f'''<g transform="translate(838 52) scale(1.42)"><g class="eyes"><g fill="{PAPER}"><circle cx="95" cy="96" r="17"/><circle cx="161" cy="96" r="17"/></g><g class="glance" fill="{NIGHT}"><ellipse cx="95" cy="96" rx="5" ry="11.5"/><ellipse cx="161" cy="96" rx="5" ry="11.5"/></g><g fill="{NIGHT}"><rect class="lid first" x="76" y="77" width="38" height="38"/><rect class="lid first" x="142" y="77" width="38" height="38"/></g></g>
<g class="boxin">{cat("h", PAPER, CARD, NIGHT, "head", "paws", "look", "lid blink")}</g></g>'''
    body += f'<rect y="430" width="1200" height="90" fill="{CARD}"/>' + corrugated(0, 412, 1200)
    body += sans.line("hostscan finds known vulnerabilities and unsafe settings, offline.", 64, 485, 33, 640, -0.03, INK) + "</g>"
    save("hero.svg", 1200, 520, "Something is hiding in your Linux box. Relax. That’s the inspector.", style, body)


def dots():
    groups = [(8, "#e8766c", 1, "act now"), (50, "#efac13", 1, "high"), (164, "#e9ef9c", 0.94, "planned"), (43, "#6ba6ef", 0.9, "low"), (230, "#21784e", 0.86, "nothing known")]
    pitch, columns, left, top, cycle = 26, 42, 54, 50, 9.0
    starts = [1.0 + 1.25 * g for g in range(5)]
    aims = [(3, 0), (24, 0), (12, 3), (30, 5), (20, 8)]
    pct = lambda t: f"{100 * t / cycle:.2f}%"
    style = f".d{{animation:hop {cycle}s infinite}}@keyframes hop{{0%{{transform:none;animation-timing-function:cubic-bezier(.33,.67,.67,1)}}{pct(.147)}{{transform:translateY(-15px);animation-timing-function:cubic-bezier(.33,0,.67,.33)}}{pct(.294)}{{transform:none;animation-timing-function:cubic-bezier(.33,.67,.67,1)}}{pct(.377)}{{transform:translateY(-2.5px);animation-timing-function:cubic-bezier(.33,0,.67,.33)}}{pct(.46)},100%{{transform:none}}}}"
    first, last = starts[0], starts[-1] + 1.25
    for g, start in enumerate(starts):
        stops = [(0, 1), (first - 0.12, 1)]
        if g == 0:
            stops += [(start + 1.13, 1), (start + 1.3, 0.28)]
        else:
            stops += [(first + 0.05, 0.28), (start - 0.12, 0.28), (start + 0.05, 1)]
            if g < 4:
                stops += [(start + 1.13, 1), (start + 1.3, 0.28)]
        stops += [(last, 1 if g == 4 else 0.28), (last + 0.25, 1), (cycle, 1)]
        frames = "".join(f"{pct(t)}{{opacity:{o}}}" for t, o in stops)
        style += f".g{g}{{animation:f{g} {cycle}s infinite}}@keyframes f{g}{{{frames}}}"
    body, n = f'<rect width="1200" height="452" rx="28" fill="{NIGHT}"/>', 0
    rows = math.ceil(sum(c for c, *_ in groups) / columns)
    key_x, key_y = 56, top + rows * pitch + 48
    for g, (count, color, size, name) in enumerate(groups):
        body += f'<g class="g{g}"><g fill="{color}">'
        for _ in range(count):
            column, row = n % columns, n // columns
            wait = starts[g] + min(0.34, math.hypot(column - aims[g][0], row - aims[g][1]) * pitch / 2400)
            body += f'<circle class="d" cx="{left + (column + .5) * pitch:g}" cy="{top + (row + .5) * pitch:g}" r="{pitch * .38 * size:.1f}" style="animation-delay:{wait:.2f}s"/>'
            n += 1
        body += f'<circle cx="{key_x + 7}" cy="{key_y - 8}" r="{7 * size:.1f}"/></g>'
        body += sans.line(str(count), key_x + 24, key_y, 25, 640, -0.01)
        key_x += 24 + sans.width + 9
        body += sans.line(name, key_x, key_y, 25, 430, -0.01, ASH) + "</g>"
        key_x += sans.width + 44
    save("dots.svg", 1200, 452, "495 packages as dots: 8 act now, 50 high, 164 planned, 43 low, 230 nothing known", style, body)


def box():
    style = f""".data{{stroke-dasharray:2 26;animation:data 1.6s linear infinite}}@keyframes data{{to{{stroke-dashoffset:-28}}}}
.lid{{transform-box:fill-box;transform-origin:50% 0;transform:scaleY(0)}}.blink{{animation:blink 5s 1s infinite}}@keyframes blink{{0%,4%,100%{{transform:scaleY(0)}}1.4%,2.1%{{transform:scaleY(1)}}}}"""
    body = f'<rect width="1200" height="560" rx="28" fill="{PAPER}"/>'
    body += f'<path d="M150 62L64 104V476Q64 506 94 506H722Q752 506 752 476V104L666 62" fill="none" stroke="{INK}" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/>'
    body += mono.line("hostscan", 100, 146, 32, 560, -0.02, INK)
    body += sans.line("Opens the few files it needs,", 100, 186, 25, 450, -0.01, INK) + sans.line("never looks inside them.", 100, 218, 25, 450, -0.01, INK)
    body += f'<path d="M100 270H716V442Q716 466 692 466H124Q100 466 100 442Z" fill="{CARD}"/>' + corrugated(100, 252, 616)
    body += f'<g transform="translate(128 278) scale(.66)">{cat("b", INK, DEEP, CARD, lids="lid blink")}</g>'
    body += sans.line("The worker reads everything", 330, 324, 28, 680, -0.03, INK)
    for i, text in enumerate(["no root, no network,", "no starting programs,", "no writing files"]):
        body += sans.line(text, 330, 364 + 34 * i, 26, 460, -0.015, INK)
    cable = "M752 300C800 300 800 262 836 262S872 300 912 300"
    body += f'<path d="{cable}" fill="none" stroke="{INK}" stroke-width="5"/><path class="data" d="M912 300C872 300 872 262 836 262S800 300 752 300" fill="none" stroke="{CARD}" stroke-width="13" stroke-linecap="round"/>'
    body += f'<rect x="912" y="176" width="236" height="250" rx="22" fill="none" stroke="{INK}" stroke-width="5"/>'
    body += mono.line("hostscan-db", 936, 224, 29, 560, -0.03, INK)
    for i, text in enumerate(["The only part", "with a network", "cable. Fetches", "public data,", "sends nothing."]):
        body += sans.line(text, 936, 264 + 31 * i, 24.5, 450, -0.01, INK)
    save("box.svg", 1200, 560, "hostscan opens files, a locked-in worker reads them, and only hostscan-db uses the network", style, body)


hero()
dots()
box()
