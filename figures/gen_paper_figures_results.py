#!/usr/bin/env python3
"""Generate publication-grade vector PDF Figures 3 & 4 from Series A/B JSON.

Outputs:
  - paper-elsevier/figures/fig3-series-a-stages-clocks.pdf
  - paper-elsevier/figures/fig4-series-b-latency-throughput.pdf
"""
import json
import math
import statistics
from pathlib import Path
import cairo

ROOT = Path("/home/derry/iiot-monitoring")
SUMMARY = json.loads((ROOT / "reports" / "series-ab-summary-2026-12-03.json").read_text())
OUT_DIR = ROOT / "paper-elsevier" / "figures"
OUT_DIR.mkdir(parents=True, exist_ok=True)

INK = (0.10, 0.14, 0.19)
MUTED = (0.36, 0.42, 0.48)
BORDER = (0.72, 0.76, 0.80)
LIGHT_BG = (0.96, 0.97, 0.98)
WHITE = (1.0, 1.0, 1.0)
BLUE = (0.11, 0.35, 0.62)
TEAL = (0.05, 0.46, 0.42)
AMBER = (0.80, 0.48, 0.05)
RED = (0.76, 0.18, 0.18)
PURPLE = (0.45, 0.25, 0.62)
SLATE = (0.32, 0.38, 0.45)


def draw_text(ctx, x, y, text, size=8.5, color=INK, bold=False, align="left"):
    ctx.select_font_face(
        "DejaVu Sans",
        cairo.FONT_SLANT_NORMAL,
        cairo.FONT_WEIGHT_BOLD if bold else cairo.FONT_WEIGHT_NORMAL,
    )
    ctx.set_font_size(size)
    ext = ctx.text_extents(text)
    if align == "center":
        tx = x - (ext.width / 2.0 + ext.x_bearing)
    elif align == "right":
        tx = x - (ext.width + ext.x_bearing)
    else:
        tx = x
    ctx.set_source_rgb(*color)
    ctx.move_to(tx, y)
    ctx.show_text(text)


def rounded_rect(ctx, x, y, w, h, r=4):
    ctx.new_sub_path()
    ctx.arc(x + w - r, y + r, r, -math.pi / 2, 0)
    ctx.arc(x + w - r, y + h - r, r, 0, math.pi / 2)
    ctx.arc(x + r, y + h - r, r, math.pi / 2, math.pi)
    ctx.arc(x + r, y + r, r, math.pi, 3 * math.pi / 2)
    ctx.close_path()


def make_fig3_series_a():
    W, H = 760, 345
    surf = cairo.PDFSurface(str(OUT_DIR / "fig3-series-a-stages-clocks.pdf"), W, H)
    ctx = cairo.Context(surf)
    ctx.set_source_rgb(*WHITE)
    ctx.rectangle(0, 0, W, H)
    ctx.fill()

    draw_text(ctx, W / 2, 20, "Series A: Per-Control Attack-Stage Outcomes and Decomposed Mitigation Clocks (Suite v2, 5 Reps/Arm)", size=10.5, bold=True, align="center")

    # ==============================================================
    # LEFT PANEL: Stage-Stop Heatmap / Ladder (6 arms x 5 stages)
    # ==============================================================
    lx, ly, lw, lh = 16, 34, 412, 294
    rounded_rect(ctx, lx, ly, lw, lh, 6)
    ctx.set_source_rgb(*LIGHT_BG)
    ctx.fill_preserve()
    ctx.set_source_rgb(*BORDER)
    ctx.set_line_width(1.0)
    ctx.stroke()

    draw_text(ctx, lx + 10, ly + 17, "(a) Attack Stages Reached Across 5 Valid Repetitions (PCAP-Corroborated)", size=8.4, bold=True)

    stage_names = ["S1\nRecon", "S2\nCreds", "S3\nSession", "S4\nRCE", "S5\nData"]
    arms = [
        ("vuln-mitig", "Vulnerable Ref."),
        ("c2", "C2: Hashing"),
        ("c1", "C1: No Shell"),
        ("c3", "C3: Lockout"),
        ("c5", "C5: No Defaults"),
        ("twin", "Hardened Twin"),
    ]

    gx0, gy0 = lx + 108, ly + 52
    cw, ch = 56, 32
    # Column headers
    for j, sname in enumerate(stage_names):
        parts = sname.split("\n")
        cx = gx0 + j * cw + cw / 2
        draw_text(ctx, cx, gy0 - 16, parts[0], size=8.0, bold=True, align="center")
        draw_text(ctx, cx, gy0 - 5, parts[1], size=7.2, color=MUTED, align="center")

    sa = SUMMARY["series_a"]
    for i, (slug, label) in enumerate(arms):
        ry = gy0 + i * (ch + 5)
        draw_text(ctx, gx0 - 8, ry + ch / 2 + 3, label, size=7.9, bold=(slug in ("vuln-mitig", "twin")), align="right")
        runs = sa[slug]["runs"]
        for j in range(5):
            cnt = sum(1 for r in runs if r["stages"][j])
            rx = gx0 + j * cw + 2
            # Color coding
            if slug == "c2" and j == 4:
                fill = (0.98, 0.90, 0.72)  # amber: hashes only, plaintext blocked
                txt_col = AMBER
                cell_txt = "5/5*"
            elif cnt == 5:
                fill = (0.95, 0.76, 0.76)
                txt_col = RED
                cell_txt = "5/5"
            elif cnt == 0:
                fill = (0.83, 0.93, 0.90)
                txt_col = TEAL
                cell_txt = "0/5"
            else:
                fill = (0.98, 0.88, 0.76)
                txt_col = AMBER
                cell_txt = f"{cnt}/5"
            rounded_rect(ctx, rx, ry, cw - 4, ch, 4)
            ctx.set_source_rgb(*fill)
            ctx.fill_preserve()
            ctx.set_source_rgb(*BORDER)
            ctx.set_line_width(0.7)
            ctx.stroke()
            draw_text(ctx, rx + (cw - 4) / 2, ry + ch / 2 + 3, cell_txt, size=8.2, color=txt_col, bold=True, align="center")

    draw_text(ctx, lx + 10, ly + lh - 18, "*C2 returned credential table 5/5 as scrypt hashes (0/5 plaintext disclosed).", size=7.1, color=MUTED)
    draw_text(ctx, lx + 10, ly + lh - 7, "C3 stochastic under v2: blocked 2/5 runs at S2; 3/5 landed valid cred inside window.", size=7.1, color=MUTED)

    # ==============================================================
    # RIGHT PANEL: Decomposed Mitigation & Recovery Clocks
    # ==============================================================
    rx0, ry0, rw, rh = 440, 34, 304, 294
    rounded_rect(ctx, rx0, ry0, rw, rh, 6)
    ctx.set_source_rgb(*LIGHT_BG)
    ctx.fill_preserve()
    ctx.set_source_rgb(*BORDER)
    ctx.set_line_width(1.0)
    ctx.stroke()

    draw_text(ctx, rx0 + 10, ry0 + 17, "(b) Decomposed Clocks (Medians, Seconds)", size=8.4, bold=True)

    # Top sub-chart: Vulnerable Mitigation Timeline Breakdown (total ~17.4 s)
    draw_text(ctx, rx0 + 12, ry0 + 40, "Mitigation Arm (Vulnerable Ref., 5/5 valid):", size=7.8, bold=True, color=INK)
    bx, by, bw_max, bh = rx0 + 14, ry0 + 48, 276, 26
    total_s = 18.0
    segs = [
        ("MTTD\n8.59s", 8.59, BLUE),
        ("Wait\n4.82s", 4.82, AMBER),
        ("Orch", 2.15, SLATE),
        ("Copy", 0.04, PURPLE),
        ("Rest.\n1.78s", 1.78, TEAL),
    ]
    cx = bx
    for s_lbl, val, col in segs:
        sw = max(2.5, (val / total_s) * bw_max)
        ctx.set_source_rgb(*col)
        ctx.rectangle(cx, by, sw, bh)
        ctx.fill()
        if sw > 26:
            lines = s_lbl.split("\n")
            if len(lines) == 2:
                draw_text(ctx, cx + sw / 2, by + 11, lines[0], size=6.7, color=WHITE, bold=True, align="center")
                draw_text(ctx, cx + sw / 2, by + 21, lines[1], size=6.6, color=WHITE, align="center")
            else:
                draw_text(ctx, cx + sw / 2, by + 16, lines[0], size=6.6, color=WHITE, bold=True, align="center")
        cx += sw

    draw_text(ctx, rx0 + 14, by + 40, "Evidence copy = 0.04 s (40 ms); wait-for-suite (4.82 s) +", size=7.2, color=MUTED)
    draw_text(ctx, rx0 + 14, by + 51, "orchestration (~2.15 s) dominate post-alert recovery (8.79 s).", size=7.2, color=MUTED)

    # Bottom sub-chart: Cold-Start Restore Time Comparison (Single Controls vs Hardened Twin)
    draw_text(ctx, rx0 + 12, ry0 + 122, "Cold-Start Restore Duration (Control Interaction):", size=7.8, bold=True, color=INK)
    bar_arms = [
        ("Vuln Ref.", 1.78, BLUE, "1.78 s"),
        ("C1 Fix", 1.78, BLUE, "1.78 s"),
        ("C2 Hash", 1.80, BLUE, "1.80 s"),
        ("C3 Lock", 1.78, BLUE, "1.78 s"),
        ("C5 NoDef", 1.79, BLUE, "1.79 s"),
        ("Hard. Twin", 8.41, RED, "8.41 s (4-18 fails)"),
    ]
    bar_x0 = rx0 + 74
    bar_max_w = 152.0
    max_val = 10.0
    for idx, (lbl, val, col, vtxt) in enumerate(bar_arms):
        y = ry0 + 134 + idx * 23
        draw_text(ctx, bar_x0 - 6, y + 11, lbl, size=7.4, bold=(lbl == "Hard. Twin"), align="right")
        w = (val / max_val) * bar_max_w
        rounded_rect(ctx, bar_x0, y + 1, w, 14, 3)
        ctx.set_source_rgb(*col)
        ctx.fill()
        draw_text(ctx, bar_x0 + w + 5, y + 11, vtxt, size=7.2, color=col if lbl == "Hard. Twin" else INK, bold=(lbl == "Hard. Twin"))

    draw_text(ctx, rx0 + 12, ry0 + rh - 18, "Stacking C2 (scrypt) + C5 (14 startup checks) + Gunicorn", size=7.1, color=MUTED)
    draw_text(ctx, rx0 + 12, ry0 + rh - 7, "adds ~6.6 s cold-start cost on Cortex-A53 (8.29-37.68 s).", size=7.1, color=MUTED)

    surf.finish()


def make_fig4_series_b():
    W, H = 760, 310
    surf = cairo.PDFSurface(str(OUT_DIR / "fig4-series-b-latency-throughput.pdf"), W, H)
    ctx = cairo.Context(surf)
    ctx.set_source_rgb(*WHITE)
    ctx.rectangle(0, 0, W, H)
    ctx.fill()

    draw_text(ctx, W / 2, 20, "Series B: 30 s HTTP Concurrency Burst (24 Threads, 76/76 Probes/Arm = 100% Availability, NRI = 1.000)", size=10.2, bold=True, align="center")

    sb = SUMMARY["series_b"]
    arms = [
        ("vuln", "Vulnerable\n(Flask dev)", RED),
        ("c3", "C3 Alone\n(Lockout)", AMBER),
        ("wsgi", "Gunicorn WSGI\nAlone", TEAL),
        ("twin", "Combined\nHardened Twin", BLUE),
    ]

    # ==============================================================
    # LEFT PANEL: p50 & p95 Health-Probe Latency (ms)
    # ==============================================================
    px, py, pw, ph = 16, 36, 356, 258
    rounded_rect(ctx, px, py, pw, ph, 6)
    ctx.set_source_rgb(*LIGHT_BG)
    ctx.fill_preserve()
    ctx.set_source_rgb(*BORDER)
    ctx.set_line_width(1.0)
    ctx.stroke()

    draw_text(ctx, px + 10, py + 17, "(a) Out-of-Band /health Probe Latency (2 s Cadence)", size=8.4, bold=True)

    ax_l, ax_r = px + 46, px + pw - 16
    ax_b, ax_t = py + ph - 44, py + 36
    max_ms = 260.0

    def ym(v):
        return ax_b - (v / max_ms) * (ax_b - ax_t)

    # Horizontal gridlines
    for gv in (0, 50, 100, 150, 200, 250):
        gy = ym(gv)
        ctx.set_source_rgb(0.86, 0.88, 0.90)
        ctx.set_line_width(0.6)
        ctx.move_to(ax_l, gy)
        ctx.line_to(ax_r, gy)
        ctx.stroke()
        draw_text(ctx, ax_l - 6, gy + 3, f"{gv}", size=7.2, color=MUTED, align="right")

    # Quiet baseline dashed reference line (p95 = 27.45 ms)
    qy = ym(27.45)
    ctx.set_source_rgb(*SLATE)
    ctx.set_line_width(1.0)
    ctx.set_dash([4, 3])
    ctx.move_to(ax_l, qy)
    ctx.line_to(ax_r, qy)
    ctx.stroke()
    ctx.set_dash([])
    draw_text(ctx, ax_r, py + 31, "Dashed line = quiet 2 s baseline p95 (27.5 ms)", size=6.7, color=SLATE, align="right")

    # Grouped bars (p50 lighter, p95 solid)
    slot = (ax_r - ax_l) / len(arms)
    for idx, (slug, lbl, col) in enumerate(arms):
        s = sb[slug]["summary"]
        cx = ax_l + slot * (idx + 0.5)
        bw = 22
        # p50 bar
        y50 = ym(s["median_p50_ms"])
        ctx.set_source_rgba(col[0], col[1], col[2], 0.45)
        ctx.rectangle(cx - bw - 2, y50, bw, ax_b - y50)
        ctx.fill()
        draw_text(ctx, cx - bw / 2 - 2, y50 - 3, f"{s['median_p50_ms']:.0f}", size=6.9, color=INK, align="center")
        # p95 bar
        y95 = ym(s["median_p95_ms"])
        ctx.set_source_rgb(*col)
        ctx.rectangle(cx + 2, y95, bw, ax_b - y95)
        ctx.fill()
        draw_text(ctx, cx + bw / 2 + 2, y95 - 3, f"{s['median_p95_ms']:.0f}", size=6.9, color=col, bold=True, align="center")
        # X-axis label
        parts = lbl.split("\n")
        draw_text(ctx, cx, ax_b + 12, parts[0], size=7.3, bold=True, align="center")
        draw_text(ctx, cx, ax_b + 22, parts[1], size=6.9, color=MUTED, align="center")

    draw_text(ctx, px + 10, py + ph - 8, "Light = p50; dark = p95 (ms). Gunicorn Delta-p95 = -80.1 ms (95% CI [-94.0, -66.7]).", size=6.6, color=MUTED)

    # ==============================================================
    # RIGHT PANEL: Sustained Throughput (req/s) + 95% Bootstrap CI
    # ==============================================================
    qx, qy0, qw, qh = 386, 36, 358, 258
    rounded_rect(ctx, qx, qy0, qw, qh, 6)
    ctx.set_source_rgb(*LIGHT_BG)
    ctx.fill_preserve()
    ctx.set_source_rgb(*BORDER)
    ctx.set_line_width(1.0)
    ctx.stroke()

    draw_text(ctx, qx + 10, qy0 + 17, "(b) Sustained Throughput (req/s, Mean +/- Range Across 5 Reps)", size=8.4, bold=True)

    bx_l, bx_r = qx + 46, qx + qw - 16
    bx_b, bx_t = qy0 + qh - 44, qy0 + 36
    max_rps = 185.0

    def yr(v):
        return bx_b - (v / max_rps) * (bx_b - bx_t)

    for gv in (0, 40, 80, 120, 160):
        gy = yr(gv)
        ctx.set_source_rgb(0.86, 0.88, 0.90)
        ctx.set_line_width(0.6)
        ctx.move_to(bx_l, gy)
        ctx.line_to(bx_r, gy)
        ctx.stroke()
        draw_text(ctx, bx_l - 6, gy + 3, f"{gv}", size=7.2, color=MUTED, align="right")

    slot2 = (bx_r - bx_l) / len(arms)
    for idx, (slug, lbl, col) in enumerate(arms):
        s = sb[slug]["summary"]
        rpss = [r["requests_sent"] / 30.0 for r in sb[slug]["runs"]]
        mean_r = statistics.mean(rpss)
        lo_r, hi_r = min(rpss), max(rpss)
        cx = bx_l + slot2 * (idx + 0.5)
        bw = 38
        ym_r = yr(mean_r)
        rounded_rect(ctx, cx - bw / 2, ym_r, bw, bx_b - ym_r, 3)
        ctx.set_source_rgb(*col)
        ctx.fill()
        # Min-max whisker
        ctx.set_source_rgb(*INK)
        ctx.set_line_width(1.2)
        ctx.move_to(cx, yr(hi_r))
        ctx.line_to(cx, yr(lo_r))
        ctx.stroke()
        ctx.move_to(cx - 5, yr(hi_r))
        ctx.line_to(cx + 5, yr(hi_r))
        ctx.move_to(cx - 5, yr(lo_r))
        ctx.line_to(cx + 5, yr(lo_r))
        ctx.stroke()

        pct_diff = ((mean_r / 98.0) - 1.0) * 100.0
        tag = f"{mean_r:.1f}" if slug == "vuln" else f"{mean_r:.1f} ({pct_diff:+.0f}%)"
        draw_text(ctx, cx, yr(hi_r) - 6, tag, size=7.2, color=col, bold=True, align="center")

        parts = lbl.split("\n")
        draw_text(ctx, cx, bx_b + 12, parts[0], size=7.3, bold=True, align="center")
        draw_text(ctx, cx, bx_b + 22, parts[1], size=6.9, color=MUTED, align="center")

    draw_text(ctx, qx + 10, qy0 + qh - 8, "Gunicorn +64.1% (CI [+62.4, +63.3]); Twin +42.6% (~21 req/s combined-control cost).", size=6.6, color=MUTED)

    surf.finish()


if __name__ == "__main__":
    make_fig3_series_a()
    make_fig4_series_b()
    print("Generated Fig 3 & Fig 4.")
