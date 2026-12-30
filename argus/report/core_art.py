"""The project drawn as a solid core cut into its layers, as one inline SVG.

One slice per layer the target has, top down, seen from slightly above. Each
proven attack is a hole drilled through as many slices as it is known to have
got through. The fills are plain attributes, so it prints and converts to PDF; the
dark theme only applies on a screen.
"""

from __future__ import annotations

from math import cos, radians, sin, sqrt, tan

_R = 100.0
_SIN, _COS, _TAN = sin(radians(24)), cos(radians(24)), tan(radians(24))
_GAP = 24.0
_DAY = ("#8f1c06", "#641204", "#3d0a03", "#1b0502")
_NIGHT = ("#3a47c4", "#292f93", "#17647f", "#eef1ff")
# Where holes go: spread out, and never two in one place.
_SPOTS = (-34.0, 14.0, -62.0, 44.0, -10.0, 68.0)


def _mix(stops: tuple[str, ...], t: float) -> str:
    at = t * (len(stops) - 1)
    i = min(int(at), len(stops) - 2)
    a, b = (tuple(int(stops[i + n][k:k + 2], 16) for k in (1, 3, 5)) for n in (0, 1))
    return "#" + "".join(f"{round(x + (y - x) * (at - i)):02x}" for x, y in zip(a, b, strict=True))


def _ring(h: float) -> tuple[float, float, float, float]:
    """The circle at height h: its radius, squashed radius, and where the
    sphere's outline touches it."""
    r = sqrt(max(0.0, _R * _R - h * h))
    z = -h * _TAN
    return r, r * _SIN, sqrt(max(0.0, r * r - z * z)), -(h * _COS - z * _SIN)


def core_svg(layers: int, holes: list[int]) -> str:
    """``layers`` slices; ``holes`` lists how many slices each attack got through."""
    n = max(1, layers)
    # Cut heights: even slices, with the top and bottom caps a little deeper.
    cuts = [_R] + [_R * (1 - 2 * (k + 0.25) / (n + 0.5)) for k in range(1, n)] + [-_R]
    spots = list(zip(_SPOTS, sorted(holes, reverse=True), strict=False))
    lift = _GAP * (n - 1) / 2
    out, night = [], []
    for k in range(n - 1, -1, -1):
        top, bottom = cuts[k], cuts[k + 1]
        r, rs, x, y = _ring(top)
        q, qs, u, v = _ring(bottom)
        fill, dark = (_mix(p, k / max(1, n - 1)) for p in (_DAY, _NIGHT))
        night.append(f".s{k}{{fill:{dark}}}.t{k}{{fill:{_mix((dark, '#8fa2ff'), 0.24)}}}")
        if n == 1:
            body = f"M{-_R:.1f} 0A{_R:.1f} {_R:.1f} 0 0 1 {_R:.1f} 0A{_R:.1f} {_R:.1f} 0 0 1 {-_R:.1f} 0Z"
        elif k == 0:
            body = f"M{-u:.1f} {v:.1f}A100 100 0 0 1 {u:.1f} {v:.1f}A{q:.1f} {qs:.1f} 0 0 1 {-u:.1f} {v:.1f}Z"
        elif k == n - 1:
            body = f"M{-x:.1f} {y:.1f}A100 100 0 0 0 {x:.1f} {y:.1f}A{r:.1f} {rs:.1f} 0 0 0 {-x:.1f} {y:.1f}Z"
        else:
            body = (f"M{-x:.1f} {y:.1f}A100 100 0 0 0 {-u:.1f} {v:.1f}A{q:.1f} {qs:.1f} 0 0 0 {u:.1f} {v:.1f}"
                    f"A100 100 0 0 0 {x:.1f} {y:.1f}A{r:.1f} {rs:.1f} 0 0 0 {-x:.1f} {y:.1f}Z")
        shapes = f'<path class="s{k}" fill="{fill}" d="{body}"/>'
        if k:
            shapes += (f'<ellipse class="t{k}" fill="{_mix((fill, "#ff7a4a"), 0.24)}" cy="{-top * _COS:.1f}" '
                       f'rx="{r:.1f}" ry="{rs:.1f}"/>')
        for hx, depth in spots:
            inside = _R if k == 0 else r
            if k >= depth or abs(hx) > inside - 9:
                continue
            at = -(sqrt(_R * _R - hx * hx) if k == 0 else top) * _COS
            # A stream that thins out upwards, and the ring it left in the surface.
            up = 78 if k == 0 else _GAP + 60
            shapes += (f'<path fill="{"url(#stream)" if k == 0 else "#fff"}" class="hit" '
                       f'd="M{hx - 3.4:.1f} {at:.1f}L{hx - (11 if k == 0 else 3.4):.1f} {at - up:.1f}'
                       f'H{hx + (11 if k == 0 else 3.4):.1f}L{hx + 3.4:.1f} {at:.1f}Z"/>'
                       f'<ellipse class="hit" fill="#fff" cx="{hx:.1f}" cy="{at:.1f}" rx="5" ry="2.3"/>'
                       f'<ellipse class="ring" fill="none" stroke="#fff" stroke-width="1.4" '
                       f'cx="{hx:.1f}" cy="{at:.1f}" rx="10" ry="4.4"/>')
        out.append(f'<g transform="translate(0 {k * _GAP - lift:.1f})">{shapes}</g>')
    head = _R + lift + (66 if holes else 4)
    return (f'<svg class="core" viewBox="-102 {-head:.1f} 204 {head + _R + lift + 4:.1f}" '
            'aria-hidden="true"><defs><linearGradient id="stream" x1="0" y1="0" x2="0" y2="1">'
            '<stop class="stop" offset="0" stop-color="#fff" stop-opacity="0"/>'
            '<stop class="stop" offset="1" stop-color="#fff"/></linearGradient></defs>'
            f'<style>@media screen and (prefers-color-scheme:dark){{{"".join(night)}'
            '.stop{stop-color:#ff5a2a}ellipse.hit,path.hit:not([fill^=url]){fill:#ff5a2a}.ring{stroke:#ff5a2a}}</style>'
            f'{"".join(out)}</svg>')
