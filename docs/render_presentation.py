#!/usr/bin/env python3
"""Construct portfolio SVG artwork from authored facts and the renderer palette."""

import argparse
import json
import math
import random
import re
import shutil
from html import escape
from pathlib import Path


def local(value):
    return (
        str(value.get("en") or value.get("zh") or "")
        if isinstance(value, dict)
        else str(value or "")
    )


def wrap_rows(text, width):
    """Wrap without splitting words; long path tokens break at slash boundaries."""
    tokens, space = [], ""
    for part in re.split(r"(\s+)", str(text).strip()):
        if not part:
            continue
        if part.isspace():
            space = part
        else:
            tokens.append((part, space))
            space = ""
    rows, cur = [], ""
    for word, sep_before in tokens:
        chunks = [word]
        if len(word) > width and "/" in word:
            chunks, chunk = [], ""
            for part in re.findall(r"[^/]+/?", word):
                if chunk and len(chunk) + len(part) > width:
                    chunks.append(chunk)
                    chunk = part
                else:
                    chunk += part
            if chunk:
                chunks.append(chunk)
        for i, chunk in enumerate(chunks):
            sep = sep_before if i == 0 and cur else ""
            if cur and len(cur) + len(sep) + len(chunk) > width:
                rows.append(cur)
                cur = chunk
            else:
                cur += sep + chunk
    if cur or not rows:
        rows.append(cur)
    return rows


def render(repo):
    facts = json.loads((repo / "docs/presentation.json").read_text())
    palette = json.loads((repo / "web/palette.json").read_text())
    site = json.loads((repo / "web/site.json").read_text())
    record = json.loads((repo / "docs/demo-results.json").read_text())
    name = facts["name"]
    tagline = facts["tagline"]
    nodes = facts["architecture"]["nodes"]
    edges = facts["architecture"]["edges"]
    assert (
        3 <= len(nodes) <= 6
        and 3 <= len(facts["process"]["steps"]) <= 4
        and 3 <= len(facts["integrations"]["items"]) <= 6
    )
    assert all(0 <= int(e[0]) < len(nodes) and 0 <= int(e[1]) < len(nodes) for e in edges)
    folder = repo / "assets/presentation"
    web = repo / "web/assets/presentation"
    folder.mkdir(parents=True, exist_ok=True)
    web.mkdir(parents=True, exist_ok=True)

    def render_mode(mode):
        p = palette[mode]

        def txt(x, y, s, size=20, color="ink", anchor="start", weight=400):
            return (
                f'<text x="{x}" y="{y}" fill="{p[color]}" font-size="{size}" text-anchor="'
                f'{anchor}" font-weight="{weight}">{escape(local(s))}</text>'
            )

        def para(x, y, s, width, size=18, color="muted", limit=None, anchor="start"):
            rows = wrap_rows(local(s), max(8, int(width / (size * 0.57)))) or [""]
            if limit is not None and len(rows) > limit:
                raise ValueError(
                    f"text needs {len(rows)} lines (limit {limit}): {local(s)!r}"
                )
            return "".join(
                txt(x, y + i * size * 1.4, t, size, color, anchor) for i, t in enumerate(rows)
            )

        def line(d, active=True):
            return (
                f'<path d="{d}" fill="none" stroke="'
                f"{(p['primary'] if active else p['line'])}"
                '" stroke-width="1.5" marker-end="url(#arrow)"/>'
            ) + (
                (
                    f'''<path d="{d}" class="flow" fill="none" stroke="{p["highlight"]}'''
                    '" stroke-width="2"/>'
                )
                if active
                else ""
            )

        def card(x, y, w, title, detail, h=122, detail_limit=None):
            return (
                (
                    f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="12" fill="'
                    f'''{p["panel"]}" stroke="{p["line"]}"/>'''
                )
                + para(x + 18, y + 31, title, w - 36, 21, "ink", 2)
                + para(x + 18, y + 83, detail, w - 36, 17, "muted", detail_limit)
            )

        def particles(cx, cy, rx, ry, count=360):
            rng = random.Random(name)
            s = ""
            for i in range(count):
                a = rng.random() * math.tau
                z = rng.uniform(-1, 1)
                r = math.sqrt(1 - z * z)
                x = cx + rx * r * math.cos(a)
                y = cy + ry * z
                s += (
                    f'<circle cx="{x:.2f}" cy="{y:.2f}" r="{rng.uniform(0.6, 1.7):.2f}" fill="'
                    f'''{(p["primary"] if i % 3 else p["secondary"])}" opacity="'''
                    f'{rng.uniform(0.2, 0.8):.2f}"/>'
                )
            return s

        def save(
            kind,
            w,
            h,
            title,
            description,
            body,
            mobile=False,
            static=False,
            decorated=True,
            extra_css="",
        ):
            slug = f"{kind}{'-mobile' if mobile else ''}-{mode}"
            css = (
                'text{font-family:Arial,"Noto Sans",sans-se'
                "rif}.flow{stroke-dasharray:10 110;animatio"
                "n:flow 6s linear infinite}.pulse{animation"
                ":pulse 5s ease-in-out infinite}.turn{trans"
                "form-box:fill-box;transform-origin:center;"
                "animation:turn 36s linear infinite}@keyfra"
                "mes flow{to{stroke-dashoffset:-360}}@keyfr"
                "ames pulse{0%,100%{opacity:.45}50%{opacity"
                ":1}}@keyframes turn{to{transform:rotate(36"
                "0deg)}}@media(prefers-reduced-motion:reduc"
                "e){*{animation:none!important;transform:none!important}.flow{display:none}}"
            )
            if static:
                css += "*{animation:none!important;transform:none!important}.flow{display:none}"
            css += extra_css
            backdrop = (
                (
                    f'<rect width="{w}" height="{h}" rx="16" fill="{p["bg"]}"/>'
                    f'<rect width="{w}" height="{h}" rx="16" fill="url(#grid)"/>'
                    f'<ellipse cx="{w * 0.63}" cy="{h * 0.43}" rx="{w * 0.5}" '
                    f'ry="{h * 0.7}" fill="url(#halo)"/>'
                )
                if decorated
                else ""
            )
            svg = (
                f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}'
                f'''" viewBox="0 0 {w} {h}" data-palette="{palette["id"]}'''
                f'" role="img" aria-labelledby="{slug}-title {slug}-desc"><title id="{slug}'
                f'-title">{escape(title)}</title><desc id="{slug}-desc">{escape(description)}'
                '</desc><defs><linearGradient id="brand" gradientUnits="userSpaceOnUse" x2="'
                f'''{w}" y2="{h}"><stop stop-color="{p["primary"]}'''
                f'''"/><stop offset=".6" stop-color="{p["secondary"]}'''
                f'''"/><stop offset="1" stop-color="{p["highlight"]}'''
                '"/></linearGradient><radialGradient id="halo"><stop stop-color="'
                f'''{p["primary"]}" stop-opacity=".22"/><stop offset="1" stop-color="'''
                f"""{p["bg"]}" stop-opacity="0"/></radialGradient><filt"""
                'er id="glow"><feGaussianBlur stdDeviation='
                '"5"/></filter><pattern id="grid" width="40'
                '" height="40" patternUnits="userSpaceOnUse'
                f'''"><path d="M40 0H0V40" fill="none" stroke="{p["line"]}'''
                '" stroke-opacity=".35" stroke-width=".6"/>'
                '</pattern><marker id="arrow" viewBox="0 0 '
                '10 10" refX="8" refY="5" markerWidth="5" m'
                'arkerHeight="5" orient="auto"><path d="m1 1 7 4-7 4" fill="none" stroke="'
                f"""{p["primary"]}" stroke-width="1.5"/></marker></defs><style>{css}"""
                f"</style>{backdrop}{body}</svg>"
            )
            out = folder / f"{slug}.svg"
            out.write_text(svg + "\n")
            shutil.copy2(out, web / out.name)

        for mobile in [False, True]:
            w = 400 if mobile else 1000
            h = 510 if mobile else 390
            cx, cy, rx, ry = (250, 362, 190, 140) if mobile else (825, 225, 260, 210)
            b = particles(cx, cy, rx, ry)
            b += txt(
                28 if mobile else 48,
                50 if mobile else 56,
                "PROJECT / OPEN SOURCE",
                13,
                "muted",
            )
            size = min(
                46 if mobile else 74,
                (340 if mobile else 580) / max(1, len(name)) / 0.58,
            )
            b += (
                f'<text x="{(28 if mobile else 48)}" y="{(117 if mobile else 182)}" font-size="'
                f'{size:.1f}" fill="url(#brand)" font-weight="700">{escape(name)}</text>'
            )
            b += para(
                28 if mobile else 50,
                163 if mobile else 242,
                tagline,
                340 if mobile else 530,
                21 if mobile else 24,
                "ink",
                3,
            )
            pts = [
                (cx - rx * 0.65, cy + ry * 0.4),
                (cx - rx * 0.24, cy - ry * 0.15),
                (cx + rx * 0.15, cy + ry * 0.05),
                (cx + rx * 0.58, cy - ry * 0.5),
            ]
            b += line("M" + "L".join(f"{x:.1f} {y:.1f}" for x, y in pts))
            for x, y in pts:
                b += (
                    f'''<circle cx="{x}" cy="{y}" r="12" fill="{p["highlight"]}'''
                    f'" opacity=".5" filter="url(#glow)"/><circle class="pulse" cx="{x}" cy="'
                    f'''{y}" r="3" fill="{p["highlight"]}"/>'''
                )
            save("hero", w, h, name, tagline, b, mobile)
            # Source-backed architecture: different graphs share a readable blueprint.
            h = 150 + len(nodes) * 145 if mobile else 150 + ((len(nodes) + 1) // 2) * 162
            b = txt(28 if mobile else 44, 44, "ARCHITECTURE / DATA FLOW", 13, "muted") + para(
                28 if mobile else 44,
                84,
                facts["architecture"]["title"],
                344 if mobile else 900,
                25 if mobile else 30,
                "ink",
                2,
            )
            coords = (
                [(28, 130 + i * 145, 344) for i in range(len(nodes))]
                if mobile
                else [(58 + (i % 2) * 454, 150 + (i // 2) * 162, 430) for i in range(len(nodes))]
            )
            for k, e in enumerate(edges):
                a, t = map(int, e[:2])
                ax, ay, aw = coords[a]
                bx, by, bw = coords[t]
                if mobile:
                    if t == a + 1:
                        d = f"M{ax + aw / 2} {ay + 122}V{by}"
                    else:
                        d = f"M{ax + aw} {ay + 61}H{380 + k % 2 * 8}V{by + 61}H{bx + bw}"
                elif ay == by and abs(a - t) == 1:
                    d = f"M{ax + aw if bx > ax else ax} {ay + 61}H{bx if bx > ax else bx + bw}"
                else:
                    sy = ay + 122 if by > ay else ay
                    ty = by if by > ay else by + 122
                    lane = (sy + ty) / 2 + k % 3 * 8
                    if by == ay:
                        sy = ay + 122
                        ty = by + 122
                        lane = sy + 24 + k % 3 * 10
                    d = f"M{ax + aw / 2} {sy}V{lane}H{bx + bw / 2}V{ty}"
                b += line(d)
            for n, (x, y, cw) in zip(nodes, coords, strict=True):
                b += card(x, y, cw, n["title"], n["detail"])
            save(
                "architecture",
                w,
                h,
                name + " architecture",
                facts["architecture"]["title"],
                b,
                mobile,
            )
            # Ordered operation, with observed result held in a stable footer.
            steps = facts["process"]["steps"]
            if mobile:
                result_rows = wrap_rows(
                    local(facts["process"]["result"]), max(8, int(344 / (18 * 0.57)))
                )
                result_y = 135 + (len(steps) - 1) * 155 + 122 + 40
                h = int(result_y + (len(result_rows) - 1) * 18 * 1.4 + 40)
            else:
                h = 465
            b = txt(28 if mobile else 44, 44, "PROCESS / FROM INPUT TO RESULT", 13, "muted") + para(
                28 if mobile else 44,
                84,
                facts["process"]["title"],
                344 if mobile else 900,
                25 if mobile else 30,
                "ink",
                2,
            )
            if mobile:
                for i, s in enumerate(steps):
                    y = 135 + i * 155
                    if i < len(steps) - 1:
                        b += line(f"M200 {y + 122}V{y + 155}")
                    b += card(28, y, 344, f"{i + 1:02}  " + s["title"], s["detail"])
                b += para(
                    28,
                    result_y,
                    facts["process"]["result"],
                    344,
                    18,
                    "highlight",
                    len(result_rows),
                )
            else:
                cw = (912 - (len(steps) - 1) * 24) / len(steps)
                for i, s in enumerate(steps):
                    x = 44 + i * (cw + 24)
                    if i < len(steps) - 1:
                        b += line(f"M{x + cw} 237H{x + cw + 24}")
                    b += card(x, 176, cw, f"{i + 1:02}  " + s["title"], s["detail"])
                b += para(44, 379, facts["process"]["result"], 900, 20, "highlight", 2)
            save(
                "process",
                w,
                h,
                name + " process",
                facts["process"]["result"],
                b,
                mobile,
            )
            # Capability orbits are implemented routes, never a live connection claim.
            items = facts["integrations"]["items"]
            h = 270 + len(items) * 125 if mobile else 650
            b = txt(28 if mobile else 44, 44, "CAPABILITIES / CONNECTIONS", 13, "muted") + para(
                28 if mobile else 44,
                84,
                facts["integrations"]["title"],
                344 if mobile else 900,
                25 if mobile else 30,
                "ink",
                2,
            )
            if mobile:
                b += (
                    '<ellipse cx="200" cy="203" rx="132" ry="53" fill="none" stroke="'
                    f'''{p["line"]}"/><circle cx="200" cy="203" r="43" fill="{p["panel"]}'''
                    f'''" stroke="{p["primary"]}"/>'''
                ) + txt(200, 213, name[:2].upper(), 28, "primary", "middle", 700)
                for i, item in enumerate(items):
                    b += card(28, 278 + i * 125, 344, item["title"], item["detail"], 112)
            else:
                b += (
                    '<ellipse cx="500" cy="337" rx="238" ry="176" fill="none" stroke="'
                    f"""{p["line"]}"/><ellipse cx="500" cy="337" rx="193" ry="""
                    f'''"144" fill="none" stroke="{p["line"]}'''
                    '" stroke-dasharray="2 9"/><circle cx="500" cy="337" r="68" fill="'
                    f'''{p["panel"]}" stroke="{p["primary"]}"/>'''
                ) + txt(500, 348, name[:2].upper(), 34, "primary", "middle", 700)
                for i, item in enumerate(items):
                    side = i % 2
                    y = 150 + (i // 2) * 162
                    x = 40 if side == 0 else 724
                    b += line(
                        f"M{(276 if side == 0 else 568)} {(y + 71 if side == 0 else 337)}H"
                        f"{(390 if side == 0 else 662)}V{(337 if side == 0 else y + 71)}H"
                        f"{(432 if side == 0 else 724)}"
                    )
                    b += card(x, y, 236, item["title"], item["detail"], 142, 3)
            save(
                "integrations",
                w,
                h,
                name + " integration routes",
                facts["integrations"]["title"],
                b,
                mobile,
            )
        # Same palette, genuinely static fallback (even without reduced-motion).
        b = particles(500, 380, 470, 275, 1600)
        b += line("M210 415L365 304L520 352L748 240")
        save(
            "scene",
            1000,
            700,
            name + " particle scene",
            "Illustrative project particle field; no live result is represented.",
            b,
            static=True,
        )
        for i, step in enumerate(record["steps"]):
            label = local(site["demo"]["steps"][i]["label"])
            body = local(site["demo"]["steps"][i]["body"])
            command = step["command"]

            def demo_panel(panel_x, panel_w, halo_cx, halo_rx):
                return (
                    f'<rect x="{panel_x}" width="{panel_w}" height="300" rx="16" '
                    f'fill="{p["bg"]}"/>'
                    f'<rect x="{panel_x}" width="{panel_w}" height="300" rx="16" '
                    'fill="url(#grid)"/>'
                    f'<ellipse cx="{halo_cx}" cy="129" rx="{halo_rx}" ry="200" '
                    'fill="url(#halo)"/>'
                )

            wide = demo_panel(0, 490, 308, 240) + (
                txt(24, 36, f"DEMO / STEP {i + 1:02}", 10, "muted")
                + para(24, 72, label, 442, 20, "ink", 2)
                + para(24, 112, body, 442, 14, "muted", 4)
            )
            wide += f'<path d="M24 194H466" stroke="{p["line"]}"/>' + para(
                24, 224, command, 442, 12, "primary", 3
            )
            narrow = demo_panel(3, 310, 158, 140) + (
                txt(21, 36, f"DEMO / STEP {i + 1:02}", 10, "muted")
                + para(21, 70, label, 274, 17, "ink", 2)
                + para(21, 118, body, 274, 11, "muted", 4)
            )
            narrow += f'<path d="M21 192H295" stroke="{p["line"]}"/>' + para(
                21, 220, command, 274, 10, "primary", 3
            )
            b = (
                f'<g class="demo-wide">{wide}</g><g class="demo-narrow">{narrow}</g>'
            )
            save(
                f"demo-{i}",
                490,
                300,
                name + " demo " + str(i + 1),
                body,
                b,
                decorated=False,
                extra_css=(
                    ".demo-narrow{display:none}"
                    "@media (max-width:500px){.demo-wide{display:none}"
                    ".demo-narrow{display:inline}}"
                ),
            )

    for mode in ["dark", "light"]:
        render_mode(mode)
    print(name, palette["id"], "SVG groups generated")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", type=Path, required=True)
    args = ap.parse_args()
    render(args.repo.resolve())
