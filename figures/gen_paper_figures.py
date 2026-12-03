#!/usr/bin/env python3
"""Generate publication-grade vector PDF figures (pycairo) for paper-elsevier/.

Outputs:
  - paper-elsevier/figures/fig1-topology.pdf
  - paper-elsevier/figures/fig2-validity-timeline.pdf
"""
import math
from pathlib import Path
import cairo

OUT_DIR = Path(__file__).resolve().parents[1] / "paper-elsevier" / "figures"
OUT_DIR.mkdir(parents=True, exist_ok=True)

# Clean academic journal palette (colorblind-safe, high contrast in grayscale)
INK = (0.10, 0.14, 0.19)
MUTED = (0.36, 0.42, 0.48)
BORDER = (0.68, 0.73, 0.78)
LIGHT_BG = (0.96, 0.97, 0.98)
WHITE = (1.0, 1.0, 1.0)

BLUE = (0.11, 0.35, 0.62)
BLUE_BG = (0.92, 0.95, 0.99)
TEAL = (0.05, 0.46, 0.42)
TEAL_BG = (0.91, 0.97, 0.96)
AMBER = (0.72, 0.42, 0.04)
AMBER_BG = (0.99, 0.96, 0.90)
RED = (0.73, 0.16, 0.16)
RED_BG = (0.99, 0.93, 0.93)
SLATE = (0.28, 0.34, 0.41)
SLATE_BG = (0.94, 0.95, 0.97)


def rounded_rect(ctx, x, y, w, h, r=6):
    ctx.new_sub_path()
    ctx.arc(x + w - r, y + r, r, -math.pi / 2, 0)
    ctx.arc(x + w - r, y + h - r, r, 0, math.pi / 2)
    ctx.arc(x + r, y + h - r, r, math.pi / 2, math.pi)
    ctx.arc(x + r, y + r, r, math.pi, 3 * math.pi / 2)
    ctx.close_path()


def draw_box(ctx, x, y, w, h, fill=WHITE, stroke=BORDER, lw=1.0, r=6, dash=None):
    rounded_rect(ctx, x, y, w, h, r)
    ctx.set_source_rgb(*fill)
    ctx.fill_preserve()
    ctx.set_source_rgb(*stroke)
    ctx.set_line_width(lw)
    if dash:
        ctx.set_dash(dash)
    ctx.stroke()
    if dash:
        ctx.set_dash([])


# At the manuscript's 172 mm text width, 11.25 PDF points here render above 7 pt.
MIN_LABEL_SIZE = 11.25


def draw_text(ctx, x, y, text, size=MIN_LABEL_SIZE, color=INK, bold=False, align="left", family="Nimbus Sans Narrow"):
    ctx.select_font_face(
        family,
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


def draw_arrow(ctx, x1, y1, x2, y2, color=INK, lw=1.3, dash=None, both=False):
    ctx.save()
    ctx.set_source_rgb(*color)
    ctx.set_line_width(lw)
    if dash:
        ctx.set_dash(dash)
    ctx.move_to(x1, y1)
    ctx.line_to(x2, y2)
    ctx.stroke()
    ctx.set_dash([])

    def head(px, py, ang):
        sz = 6.0
        ctx.move_to(px, py)
        ctx.line_to(px - sz * math.cos(ang - 0.42), py - sz * math.sin(ang - 0.42))
        ctx.line_to(px - sz * math.cos(ang + 0.42), py - sz * math.sin(ang + 0.42))
        ctx.close_path()
        ctx.fill()

    ang = math.atan2(y2 - y1, x2 - x1)
    head(x2, y2, ang)
    if both:
        head(x1, y1, ang + math.pi)
    ctx.restore()


def make_fig1_topology():
    W, H = 760, 415
    surf = cairo.PDFSurface(str(OUT_DIR / "fig1-topology.pdf"), W, H)
    ctx = cairo.Context(surf)
    ctx.set_source_rgb(*WHITE)
    ctx.rectangle(0, 0, W, H)
    ctx.fill()

    # Title bar
    draw_text(ctx, W / 2, 22, "Physical IIoT Testbed and Out-of-Band Measurement Topology", size=11.5, bold=True, align="center")
    draw_text(ctx, W / 2, 36, "Measurement plane (T450 observer + PCAP) is physically separate from the target device (Raspberry Pi 3B+)", color=MUTED, align="center")

    # LEFT PANEL: Observer + Attacker (T450)
    lx, ly, lw, lh = 18, 52, 248, 272
    draw_box(ctx, lx, ly, lw, lh, fill=BLUE_BG, stroke=BLUE, lw=1.3, r=7)
    draw_box(ctx, lx, ly, lw, 26, fill=BLUE, stroke=BLUE, lw=1.0, r=7)
    ctx.rectangle(lx, ly + 18, lw, 8)
    ctx.set_source_rgb(*BLUE)
    ctx.fill()
    draw_text(ctx, lx + lw / 2, ly + 17, "Observer & Attacker (ThinkPad T450)", color=WHITE, bold=True, align="center")
    draw_text(ctx, lx + lw / 2, ly + 40, "192.168.100.123  |  CachyOS, kernel pinned", color=MUTED, align="center")

    # T450 sub-boxes
    draw_box(ctx, lx + 12, ly + 50, lw - 18, 58, fill=WHITE, stroke=BLUE, lw=0.9, r=5)
    draw_text(ctx, lx + 20, ly + 65, "Out-of-Band Availability Observer", color=BLUE, bold=True)
    draw_text(ctx, lx + 20, ly + 79, "• iiot-probe-2s: 2.0 s cadence, tau = 1.5 s (ms UTC)")
    draw_text(ctx, lx + 20, ly + 91, "• iiot-probe (legacy 15 s reference retained)")
    draw_text(ctx, lx + 20, ly + 103, "• Censoring-aware CSV (boot_id, load1/5/15)", color=MUTED)

    draw_box(ctx, lx + 12, ly + 116, lw - 18, 58, fill=WHITE, stroke=RED, lw=0.9, r=5)
    draw_text(ctx, lx + 20, ly + 131, "Frozen Replay Harness", color=RED, bold=True)
    draw_text(ctx, lx + 20, ly + 145, "• Series A: Suite v2 (nmap, hydra 1=, curl; 5 stages)")
    draw_text(ctx, lx + 20, ly + 157, "• Series B: 30 s bounded HTTP burst (24 threads)")
    draw_text(ctx, lx + 20, ly + 169, "• Scope guard: .236 only; SHA-256 frozen", color=MUTED)

    draw_box(ctx, lx + 12, ly + 182, lw - 18, 42, fill=WHITE, stroke=TEAL, lw=0.9, r=5)
    draw_text(ctx, lx + 20, ly + 197, "Network-Side Capture (pcap_capture.py)", color=TEAL, bold=True)
    draw_text(ctx, lx + 20, ly + 210, "• AF_PACKET on wlan0 -> TCP/8080 libpcap (.pcap)")
    draw_text(ctx, lx + 20, ly + 220, "• Independent packet timestamps for stages 1-5", color=MUTED)

    draw_box(ctx, lx + 12, ly + 232, lw - 18, 30, fill=LIGHT_BG, stroke=BORDER, lw=0.8, r=4)
    draw_text(ctx, lx + lw / 2, ly + 245, "Dual-battery UPS  |  Desktop logged out", color=SLATE, bold=True, align="center")
    draw_text(ctx, lx + lw / 2, ly + 256, "NTP synced  |  Sleep masked  |  check.sh gate", color=MUTED, align="center")

    # CENTER: Isolated LAN link + arrows
    cx1, cx2 = lx + lw, 388
    midx = (cx1 + cx2) / 2
    draw_box(ctx, cx1 + 12, ly + 12, (cx2 - cx1) - 24, 248, fill=LIGHT_BG, stroke=BORDER, lw=0.9, r=6, dash=[4, 3])
    draw_text(ctx, midx, ly + 30, "Isolated Lab LAN", color=SLATE, bold=True, align="center")
    draw_text(ctx, midx, ly + 42, "192.168.100.0/24", color=MUTED, align="center")
    draw_text(ctx, midx, ly + 53, "5 GHz WiFi (0% loss)", color=MUTED, align="center")

    # Flow arrows
    draw_arrow(ctx, cx1 + 2, ly + 82, cx2 - 2, ly + 82, color=BLUE, lw=1.5, both=True)
    draw_text(ctx, midx, ly + 76, "GET /health (2 s)", color=BLUE, bold=True, align="center")
    draw_text(ctx, midx, ly + 94, "200 OK + latency", color=BLUE, align="center")

    draw_arrow(ctx, cx1 + 2, ly + 145, cx2 - 2, ly + 145, color=RED, lw=1.5, both=True)
    draw_text(ctx, midx, ly + 139, "Attack Replay", color=RED, bold=True, align="center")
    draw_text(ctx, midx, ly + 157, "TCP/8080 (v2 / burst)", color=RED, align="center")

    draw_arrow(ctx, cx1 + 2, ly + 203, cx2 - 2, ly + 203, color=TEAL, lw=1.2, dash=[3, 2])
    draw_text(ctx, midx, ly + 197, "Passive PCAP", color=TEAL, bold=True, align="center")
    draw_text(ctx, midx, ly + 215, "Packet corroboration", color=TEAL, align="center")

    # RIGHT PANEL: Physical Target Device (Pi 3B+) + Hardware
    rx, ry, rw, rh = 388, 52, 354, 272
    draw_box(ctx, rx, ry, rw, rh, fill=TEAL_BG, stroke=TEAL, lw=1.3, r=7)
    draw_box(ctx, rx, ry, rw, 26, fill=TEAL, stroke=TEAL, lw=1.0, r=7)
    ctx.rectangle(rx, ry + 18, rw, 8)
    ctx.set_source_rgb(*TEAL)
    ctx.fill()
    draw_text(ctx, rx + rw / 2, ry + 17, "Physical Target Device (Raspberry Pi 3B+ Rev 1.4)", color=WHITE, bold=True, align="center")
    draw_text(ctx, rx + rw / 2, ry + 40, "192.168.100.236:8080  |  Debian 13, 4x Cortex-A53, GPIO_ENABLED=1", color=MUTED, align="center")

    # Left half of Pi: Software stack
    sx, sw = rx + 12, 182
    draw_box(ctx, sx, ry + 50, sw, 98, fill=WHITE, stroke=TEAL, lw=0.9, r=5)
    draw_text(ctx, sx + 8, ry + 65, "iot-device.service (User=iotdev)", color=TEAL, bold=True)
    draw_text(ctx, sx + 8, ry + 79, "• Vulnerable Reference (Flask+SQLite)")
    draw_text(ctx, sx + 8, ry + 91, "• Single Controls: C1, C2, C3, C5, WSGI")
    draw_text(ctx, sx + 8, ry + 103, "• Combined Hardened Twin (K3):", bold=True)
    draw_text(ctx, sx + 14, ry + 115, "C1+C2+C3+C4+C5 + cookies +", color=MUTED)
    draw_text(ctx, sx + 14, ry + 125, "gunicorn + systemd sandbox", color=MUTED)
    draw_text(ctx, sx + 8, ry + 139, "• /var/lib/iot-device/iot.db (zeroed/run)", color=MUTED)

    draw_box(ctx, sx, ry + 156, sw, 64, fill=WHITE, stroke=SLATE, lw=0.9, r=5)
    draw_text(ctx, sx + 8, ry + 171, "Mitigation Layer (Read-Only)", color=SLATE, bold=True)
    draw_text(ctx, sx + 8, ry + 185, "• iot-detector.service (1 s SQLite poll)")
    draw_text(ctx, sx + 8, ry + 197, "• Rules R1 (injection), R2 (login burst)")
    draw_text(ctx, sx + 8, ry + 209, "• iot-recover.sh (timed copy + restore)")

    draw_box(ctx, sx, ry + 228, sw, 34, fill=LIGHT_BG, stroke=BORDER, lw=0.8, r=4)
    draw_text(ctx, sx + sw / 2, ry + 242, "Power & Thermal Validity Gate", color=INK, bold=True, align="center")
    draw_text(ctx, sx + sw / 2, ry + 254, "get_throttled=0x0  |  temp < 65 C", color=TEAL, bold=True, align="center")

    # Right half of Pi: Physical GPIO + Isolated PSU
    gx, gw = sx + sw + 10, 138
    draw_box(ctx, gx, ry + 50, gw, 126, fill=AMBER_BG, stroke=AMBER, lw=1.0, r=5)
    draw_text(ctx, gx + gw / 2, ry + 65, "Physical GPIO Hardware", color=AMBER, bold=True, align="center")
    draw_text(ctx, gx + 8, ry + 82, "• SG90 Servo", bold=True)
    draw_text(ctx, gx + 14, ry + 93, "BCM 18 (PWM, 220 Ohm)", color=MUTED)
    draw_text(ctx, gx + 8, ry + 109, "• HC-SR04 Ultrasonic", bold=True)
    draw_text(ctx, gx + 14, ry + 120, "Trig 23, Echo 24 (1k/2k div)", color=MUTED)
    draw_text(ctx, gx + 14, ry + 130, "aimed at static surface", color=MUTED)
    draw_text(ctx, gx + 8, ry + 146, "• Active Buzzer", bold=True)
    draw_text(ctx, gx + 14, ry + 157, "BCM 17 (2N2222 + 1k Ohm)", color=MUTED)
    draw_text(ctx, gx + 8, ry + 170, "Hardware-in-the-loop active", color=AMBER, bold=True)

    draw_box(ctx, gx, ry + 186, gw, 76, fill=WHITE, stroke=AMBER, lw=1.0, r=5)
    draw_text(ctx, gx + gw / 2, ry + 201, "Isolated Actuator PSU", color=AMBER, bold=True, align="center")
    draw_text(ctx, gx + gw / 2, ry + 216, "External 5 V / 2 A supply", align="center")
    draw_text(ctx, gx + gw / 2, ry + 228, "+ 100 uF buffer cap", align="center")
    draw_text(ctx, gx + gw / 2, ry + 240, "Common GND with Pi", align="center")
    draw_text(ctx, gx + gw / 2, ry + 253, "(prevents Pi undervoltage)", color=MUTED, align="center")

    # Small arrows connecting Pi software -> GPIO and PSU -> GPIO
    draw_arrow(ctx, sx + sw, ry + 100, gx, ry + 100, color=AMBER, lw=1.2, both=True)
    draw_arrow(ctx, gx + gw / 2, ry + 186, gx + gw / 2, ry + 176, color=AMBER, lw=1.2)

    # BOTTOM BAR: Off-Host Archival & Evidence Audit (Controller Laptop)
    bx, by, bw, bh = 18, 344, W - 36, 56
    draw_box(ctx, bx, by, bw, bh, fill=SLATE_BG, stroke=SLATE, lw=1.1, r=6)
    draw_text(ctx, bx + bw / 2, by + 18, "Off-Host Control, Archival & Reproducible Evidence Audit (Controller Laptop)", color=SLATE, bold=True, align="center")
    draw_text(ctx, bx + bw / 2, by + 33, "pull.sh (rsync observer CSVs, attack artifacts, PCAPs, logs)   ->   paper-evidence-audit.py (recomputes & asserts every headline figure)", color=INK, align="center")
    draw_text(ctx, bx + bw / 2, by + 46, "Target audit logs are corroboration only (compromised-host threat); stage scoring rests on attacker responses + network PCAPs", color=MUTED, align="center")

    # Arrows from T450 and Pi down to Laptop
    draw_arrow(ctx, lx + lw / 2, ly + lh, lx + lw / 2, by, color=SLATE, lw=1.2, dash=[3, 2])
    draw_text(ctx, lx + lw / 2 + 6, by - 7, "rsync CSV + PCAP + artifacts", color=SLATE)
    draw_arrow(ctx, rx + rw / 2, ry + rh, rx + rw / 2, by, color=SLATE, lw=1.2, dash=[3, 2])
    draw_text(ctx, rx + rw / 2 + 6, by - 7, "events.csv + recovery.log", color=SLATE)

    surf.finish()


def make_fig2_validity_timeline():
    W, H = 760, 420
    surf = cairo.PDFSurface(str(OUT_DIR / "fig2-validity-timeline.pdf"), W, H)
    ctx = cairo.Context(surf)
    ctx.set_source_rgb(*WHITE)
    ctx.rectangle(0, 0, W, H)
    ctx.fill()

    draw_text(ctx, W / 2, 22, "Measurement-Validity Protocol and Probe Cadence Resolution (15 s vs. 2 s)", size=11.5, bold=True, align="center")
    draw_text(ctx, W / 2, 36, "Top: preregistered non-overlapping phases with 300 s guard gaps. Bottom: why 2 s cadence eliminates the 15 s blind spot.", color=MUTED, align="center")

    # ==========================================================
    # PANEL A: End-to-End Preregistered Protocol Timeline
    # ==========================================================
    px, py, pw, ph = 18, 50, W - 36, 126
    draw_box(ctx, px, py, pw, ph, fill=LIGHT_BG, stroke=BORDER, lw=1.0, r=6)
    draw_text(ctx, px + 12, py + 17, "(a) Preregistered Non-Overlapping Evaluation Protocol", color=INK, bold=True)

    stages = [
        ("1. Preregistration", "Dated freeze &\nSHA-256 hashes", SLATE_BG, SLATE, 102),
        ("2. Quiet Baseline", "24-48 h clean\n(GPIO=1, 0 fails)", BLUE_BG, BLUE, 114),
        ("3. Benign Churn", "Restart, backup,\nreboot, apt (4x)", AMBER_BG, AMBER, 112),
        ("Guard Gap", "300 s\ncool-down", WHITE, BORDER, 68),
        ("4. Measured Arms (5x)", "Rep 1 | 300 s | ... | Rep 5\n+ PCAP + liveness + gate", TEAL_BG, TEAL, 158),
        ("5. Audit", "pull.sh &\naudit.py", SLATE_BG, SLATE, 84),
    ]
    cur_x = px + 12
    sy, sh = py + 28, 56
    for idx, (title, sub, bg, col, w) in enumerate(stages):
        draw_box(ctx, cur_x, sy, w, sh, fill=bg, stroke=col, lw=1.1, r=5, dash=[3, 2] if title == "Guard Gap" else None)
        draw_text(ctx, cur_x + w / 2, sy + 18, title, color=col if col != BORDER else SLATE, bold=True, align="center")
        lines = sub.split("\n")
        for li, line in enumerate(lines):
            draw_text(ctx, cur_x + w / 2, sy + 33 + li * 11, line, color=INK if col != BORDER else MUTED, align="center")
        if idx < len(stages) - 1:
            draw_arrow(ctx, cur_x + w + 1, sy + sh / 2, cur_x + w + 11, sy + sh / 2, color=SLATE, lw=1.1)
        cur_x += w + 12

    # Validity gate bar under Panel A
    draw_box(ctx, px + 12, py + 94, pw - 24, 22, fill=WHITE, stroke=BORDER, lw=0.8, r=4)
    draw_text(
        ctx, px + pw / 2, py + 108,
        "Automatic Exclusion Rules (before & after every run):  throttled != 0x0  |  temp >= 65 C  |  NTP unsynced  |  check.sh fail  |  WiFi drop",
        color=SLATE, bold=True, align="center"
    )

    # ==========================================================
    # PANEL B: Zoom-in 15 s Blind Spot vs 2 s Resolution
    # ==========================================================
    qx, qy, qw, qh = 18, 190, W - 36, 214
    draw_box(ctx, qx, qy, qw, qh, fill=WHITE, stroke=BORDER, lw=1.0, r=6)
    draw_text(ctx, qx + 12, qy + 18, "(b) Cadence Resolution Across a 14 s Attack Suite (Exact Geometry of Vulnerable Reps 2 & 4)", color=INK, bold=True)

    # Leave space to the left of the time axis for the two track labels.
    t_min, t_max = -10.0, 24.0
    ax_l, ax_r = 152.0, 720.0

    def tx(t):
        return ax_l + (t - t_min) / (t_max - t_min) * (ax_r - ax_l)

    # Shaded windows across both tracks
    # Suite window: t = 0 .. 14 s (light red)
    # Target-event window: t = 6 .. 11 s (stronger red)
    # Pre-restore + Restore: t = 14 .. 21 s (amber / teal)
    band_top, band_bot = qy + 34, qy + 178

    ctx.set_source_rgba(0.95, 0.78, 0.78, 0.25)
    ctx.rectangle(tx(0), band_top, tx(14) - tx(0), band_bot - band_top)
    ctx.fill()

    ctx.set_source_rgba(0.85, 0.25, 0.25, 0.22)
    ctx.rectangle(tx(6), band_top, tx(11) - tx(6), band_bot - band_top)
    ctx.fill()

    ctx.set_source_rgba(0.95, 0.75, 0.30, 0.22)
    ctx.rectangle(tx(14), band_top, tx(18.5) - tx(14), band_bot - band_top)
    ctx.fill()

    ctx.set_source_rgba(0.10, 0.55, 0.48, 0.22)
    ctx.rectangle(tx(18.5), band_top, tx(20.3) - tx(18.5), band_bot - band_top)
    ctx.fill()

    # Window labels at top
    draw_text(ctx, (tx(0) + tx(6)) / 2, band_top + 11, "Recon / Creds", color=RED, align="center")
    draw_text(ctx, (tx(6) + tx(11)) / 2, band_top + 11, "Target-Event (5 s)", color=RED, bold=True, align="center")
    draw_text(ctx, (tx(11) + tx(14)) / 2, band_top + 11, "Dump", color=RED, align="center")
    draw_text(ctx, (tx(14) + tx(18.5)) / 2, band_top + 11, "Evidence", color=AMBER, bold=True, align="center")
    draw_text(ctx, (tx(14) + tx(18.5)) / 2, band_top + 22, "Copy", color=AMBER, bold=True, align="center")
    draw_text(ctx, (tx(18.5) + tx(20.3)) / 2, band_top + 11, "Restore", color=TEAL, bold=True, align="center")
    draw_text(ctx, (tx(18.5) + tx(20.3)) / 2, band_top + 21, "(1.78 s)", color=TEAL, align="center")

    # Track 1: 15 s cadence (Suite v1 calibration)
    y1 = qy + 82
    draw_text(ctx, qx + 14, y1 - 4, "15 s Cadence", color=RED, bold=True)
    draw_text(ctx, qx + 14, y1 + 8, "(Suite v1, tau=5 s)", color=MUTED)
    ctx.set_source_rgb(*BORDER)
    ctx.set_line_width(1.2)
    ctx.move_to(ax_l, y1)
    ctx.line_to(ax_r, y1)
    ctx.stroke()

    # Probes at t = -2 s (8 s before target-event at t=6) and t = 13 s (2 s after target-event at t=11)
    probes_15s = [-2.0, 13.0]
    for pt in probes_15s:
        x = tx(pt)
        ctx.new_sub_path()
        ctx.set_source_rgb(*BLUE)
        ctx.arc(x, y1, 4.5, 0, 2 * math.pi)
        ctx.fill()
        draw_text(ctx, x, y1 - 9, f"t={pt:+.0f}s", color=BLUE, bold=True, align="center")

    # Highlight the 15 s blind gap spanning the entire 5 s target-event window
    draw_arrow(ctx, tx(-1.5), y1 + 14, tx(12.5), y1 + 14, color=RED, lw=1.1, both=True)
    draw_text(ctx, (tx(-2) + tx(13)) / 2, y1 + 26, "15 s unprobed gap: 0 probes inside 5 s target-event window (Reps 2 & 4)", color=RED, bold=True, align="center")

    # Track 2: 2 s cadence (Series A & B upgrade)
    y2 = qy + 146
    draw_text(ctx, qx + 14, y2 - 4, "2 s Cadence", color=TEAL, bold=True)
    draw_text(ctx, qx + 14, y2 + 8, "(Series A/B, tau=1.5 s)", color=MUTED)
    ctx.set_source_rgb(*BORDER)
    ctx.set_line_width(1.2)
    ctx.move_to(ax_l, y2)
    ctx.line_to(ax_r, y2)
    ctx.stroke()

    t_cur = -10.0
    while t_cur <= 24.01:
        x = tx(t_cur)
        in_restore = 18.5 <= t_cur <= 20.3
        ctx.new_sub_path()
        ctx.set_source_rgb(*(RED if in_restore else TEAL))
        ctx.arc(x, y2, 3.6, 0, 2 * math.pi)
        ctx.fill()
        t_cur += 2.0

    draw_text(ctx, (tx(6) + tx(11)) / 2, y2 + 16, "2-3 probes inside target-event", color=TEAL, bold=True, align="center")
    draw_text(ctx, tx(19.4), y2 + 16, "Resolves restore stop", color=RED, bold=True, align="center")

    # Bottom time axis ticks
    ay = qy + 184
    ctx.set_source_rgb(*INK)
    ctx.set_line_width(0.9)
    ctx.move_to(ax_l, ay)
    ctx.line_to(ax_r, ay)
    ctx.stroke()
    for tick in range(-10, 25, 2):
        x = tx(tick)
        ctx.move_to(x, ay - 3)
        ctx.line_to(x, ay + 3)
        ctx.stroke()
        if tick % 4 == 0 or tick in (-10, 0, 14, 24):
            draw_text(ctx, x, ay + 13, f"{tick}s", color=MUTED, align="center")
    draw_text(ctx, (ax_l + ax_r) / 2, ay + 24, "Elapsed time relative to suite start t0 (seconds)", color=INK, bold=True, align="center")

    surf.finish()


if __name__ == "__main__":
    make_fig1_topology()
    make_fig2_validity_timeline()
    print("Generated:", OUT_DIR / "fig1-topology.pdf", OUT_DIR / "fig2-validity-timeline.pdf")
