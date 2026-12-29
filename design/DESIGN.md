# Design System: hostscan website

The app, the launch film and the website share one world: a cat that inspects a cardboard box.

## 1. Visual theme and atmosphere
Dry, warm and a little sneaky. Large quiet type on three flat grounds that change like flaps of a box: dark, paper, cardboard. Density 4 (airy), variance 8 (left-heavy, offset), motion 6 (short and physical, never floating). The product does the talking: real screens, real output, real limits.

## 2. Colour palette and roles
- **Night** (#121214): ground of the hero, the dots and the pause
- **Paper** (#EDEDEF): ground of the explanations, text on night
- **Cardboard** (#C4833F): the one accent. Main button, labels, ground of "Get it"
- **Deep cardboard** (#8F5A26): corrugated edges, the box on cardboard
- **Ink** (#1B1B1E): text on paper and cardboard, the cat on light grounds
- **Ash** (#A1A1AA on night, #55555E on paper): secondary text
- Levels, inside the app and the dots only: red #E8766C, amber #EFAC13, yellow #E9EF9C, blue #6BA6EF, green #21784E, violet rings #825EBA. Chosen with a simulation of colour blindness

## 3. Typography rules
- **Display:** Geist 720, tracking -0.045em, line height 0.98, `clamp(2.75rem, 7.2vw, 6.25rem)`
- **Body:** Geist 420, 1.0625rem to 1.25rem, line height 1.55, at most 58 characters a line
- **Mono:** Geist Mono 450, for commands, output and labels on boxes
- Headlines are short sentences with a full stop

## 4. Components
- **Main button:** cardboard with ink text, radius 12px. Moves down 1px when pressed. One for each view
- **Labels:** printed on cardboard with a corrugated edge, as in the film
- **Screens:** real screenshots in a flat frame, radius 16px, with a tinted shadow on light grounds
- **Questions:** native `details`, separated by lines, no boxes
- **The cat:** drawn as in the logo. Eyes follow the pointer. A click makes it duck and come back

## 5. Layout
12 columns, at most 1400px, side margin `clamp(1.25rem, 5vw, 5rem)`. Heroes are split, never centred. No row of three equal cards. One column below 860px. Full-height parts use `100dvh`.

## 6. Motion
Springs for eyes and dots, `cubic-bezier(0.16, 1, 0.3, 1)` for entrances of 16px. Only transform and opacity. The dots play one round by themselves, then wait for the reader. With "reduce motion", nothing moves and everything is visible.

## 7. Never
Emojis, gradients in text, glows, purple buttons, Inter, invented numbers, testimonials nobody gave, "seamless", "next-gen", scroll arrows, requests to other servers.
