# Argus: how it looks

One idea runs through the app and the website: **see how far an attack gets.**

## The core

Your project is a solid core, cut into flat slices, one for each layer it really
has. Attacks are streams of dust falling on it. When one gets in, it drills a
bright hole, and the hole is as deep as the proof goes.

- Slices, top to bottom: running app, source code, dependencies, AI models,
  container, pipeline, editor and AI setup. A project with three layers has
  three slices.
- A bright filled hole got in. A hollow ring is suspected. A pale mark lower
  down was found by reading, so nothing drilled it.
- Every mark is a real finding or a real agent. Nothing on the core is
  decoration, and nothing is invented to fill it.
- Live attack turns the core on its side and shows each agent's bore, so you can
  see where each one was stopped.

The scene is live 3D (`gui/src/scene/`), and the website uses the same code
(`gui/site/home.ts`, built with `npm run build:site`). Without WebGL, the
website draws the core flat.

It should never look like an eye. The hundred-eyed Argus is where the name comes
from, not a picture to draw.

## Colour

Two themes. The choice is kept, and the first visit follows the system.

| Token | Vermilion | Night | Use |
|---|---|---|---|
| `--bg` | `#ff4a1c` | `#0a0b1f` | the ground |
| `--ink` | `#160603` | `#f1f3ff` | text |
| `--mute` | `#3a0e04` | `#a9aed2` | quieter text |
| `--dust` | `#160603` | `#93a5ff` | the attack |
| `--hit` | `#ffffff` | `#ff5a2a` | **an attack that got in, and nothing else in the scene** |
| `--l0` to `--l3` | `#8f1c06` `#641204` `#3d0a03` `#1b0502` | `#3a47c4` `#292f93` `#17647f` `#eef1ff` | the slices, top to bottom |
| `--code`, `--codeink` | `#1b0502`, `#ffe3d9` | `#14163a`, `#dfe4ff` | code |

The ground is one flat colour in both themes. Severity is written in words, not
colour-coded. Text keeps a contrast of at least 4.5 to 1.

## Type

- **Anybody**, wide and heavy, for titles, layer names and big numbers.
- **Host Grotesk** for everything you read.
- **Azeret Mono** for code, requests and commands only.

All three are bundled with the app and the site, so nothing is fetched from a
font service. No text is smaller than 13 px at 1440 by 900.

## Layout

- App: a stage 900 units tall that scales with the window. **No screen
  scrolls**, from 1180 by 760 up. Long lists have pages.
- A finding is shown as a stack of panels in the slice colours, each joined to
  its slice on the core.
- Website: one core stays in place while the page scrolls, and it opens, turns
  and closes to fit what the text is saying.

## Motion

Motion shows where something is, or that it is happening: slices part, a bore
deepens, dust falls. It stops when nothing is changing. With reduced motion on,
the core holds still and moves in steps.

## Words

Plain and short. Say what happened: *got in*, *suspected*, *stopped*, *nothing
found*. Buttons say what they do: *Write the change*, *Close the hole*, *Undo*.

## Leave out

Gradient text, glows, glass, card grids, small capitals above headings, coloured
bars down the side of a box, emoji as icons, and any number that didn't come
from the engine.
