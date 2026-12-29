# The hostscan logo

A cat in a box: hostscan looks into every package.

| File | Use |
|---|---|
| `logo-light.svg`, `logo-dark.svg` | Mark and name, for light and dark backgrounds |
| `symbol-light.svg`, `symbol-dark.svg` | The mark alone, from 32 pixels |
| `symbol-small-*.svg` | The mark up to 24 pixels, drawn without paws |
| `*-black.svg`, `*-white.svg` | One colour, for example for print or engraving |
| `app-icon.svg`, `app-icon-small.svg` | The app icon; the small one up to 32 pixels |

Colours: ink `#1B1B1E`, paper `#EDEDEF`, cardboard `#C4833F`. Only the box is
cardboard. Cardboard has a contrast of 3.15:1 on white, enough for the mark
but not for text.

Keep free space of at least one paw's width around the logo. Do not turn it,
stretch it, or fill the eyes: they show the background.

The name is set in Geist Bold and converted to outlines, so no font is needed.
Geist is under the SIL Open Font License.

`packaging/desktop/hostscan.svg` and `hostscan-small.svg` are copies of the app
icons with a fixed size. `crates/hostscan-gui/assets/icon-64.rgba` is the app
icon at 64 pixels, and `crates/hostscan-gui/src/mark.rs` draws the mark in the
window. A change to the logo must reach all of them.

No trademark search has been done.
