#!/usr/bin/env python3
"""
SSH-AI Capstone: Generate Professional Research-Grade Diagrams
==============================================================

Generates 4 outputs:
1. System Architecture Diagram (cybersecurity + AI integrated)
2. Workflow Diagram (CRISP-DM & NIST-based)
3. AI Structure Diagram (ML pipeline architecture)
4. Confusion Matrix (all 3 models, multi-phase)

References:
- NIST SP 800-94: Guide to IDS/IPS (Scarfone & Mell, 2007)
- CRISP-DM: Wirth & Hipp (2000)
- ISO 27001:2022 - Information Security Management
- MITRE ATT&CK Framework - Credential Access (T1110)
- Liu, Ting, Zhou (2008) - Isolation Forest, IEEE ICDM
- Sperotto et al. (2009) - SSH Flow-Based Detection
- Sommer & Paxson (2010) - Outside the Closed World, IEEE S&P
- Lucas & Saccucci (1990) - EWMA Control Schemes
- Josang, Ismail, Boyd (2007) - Trust and Reputation Systems
"""

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch, ArrowStyle
import matplotlib.patheffects as pe
import numpy as np
import json
import os

BASE_DIR = "/opt/ssh-ai/pipeline"
OUT_DIR = "/opt/ssh-ai/pipeline/charts"

# ── Color Palette (Professional Cybersecurity Theme) ──
COLORS = {
    'bg': '#0a0e1a',
    'bg_light': '#111827',
    'panel': '#1a2332',
    'panel_border': '#2d3a4f',
    'accent_blue': '#3b82f6',
    'accent_cyan': '#06b6d4',
    'accent_green': '#10b981',
    'accent_orange': '#f59e0b',
    'accent_red': '#ef4444',
    'accent_purple': '#8b5cf6',
    'accent_pink': '#ec4899',
    'text_primary': '#f1f5f9',
    'text_secondary': '#94a3b8',
    'text_muted': '#64748b',
    'arrow': '#60a5fa',
    'grid': '#1e293b',
    'white': '#ffffff',
}

def setup_dark_figure(figsize, title, subtitle=""):
    fig, ax = plt.subplots(1, 1, figsize=figsize, facecolor=COLORS['bg'])
    ax.set_facecolor(COLORS['bg'])
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 100)
    ax.axis('off')
    ax.text(50, 97, title, ha='center', va='top',
            fontsize=18, fontweight='bold', color=COLORS['white'],
            fontfamily='monospace',
            path_effects=[pe.withStroke(linewidth=2, foreground=COLORS['accent_blue'])])
    if subtitle:
        ax.text(50, 94.5, subtitle, ha='center', va='top',
                fontsize=9, color=COLORS['text_secondary'], fontstyle='italic',
                fontfamily='monospace')
    return fig, ax

def draw_box(ax, x, y, w, h, label, color, sublabel="", fontsize=7, alpha=0.85):
    rect = FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.3",
                          facecolor=color, edgecolor=COLORS['panel_border'],
                          linewidth=1.2, alpha=alpha, zorder=3)
    ax.add_patch(rect)
    if sublabel:
        ax.text(x + w/2, y + h/2 + 0.8, label, ha='center', va='center',
                fontsize=fontsize, fontweight='bold', color=COLORS['white'],
                fontfamily='monospace', zorder=4)
        ax.text(x + w/2, y + h/2 - 1.2, sublabel, ha='center', va='center',
                fontsize=fontsize - 1.5, color=COLORS['text_secondary'],
                fontfamily='monospace', zorder=4)
    else:
        ax.text(x + w/2, y + h/2, label, ha='center', va='center',
                fontsize=fontsize, fontweight='bold', color=COLORS['white'],
                fontfamily='monospace', zorder=4)

def draw_arrow(ax, x1, y1, x2, y2, color=None, style='->', lw=1.2):
    if color is None:
        color = COLORS['arrow']
    ax.annotate('', xy=(x2, y2), xytext=(x1, y1),
                arrowprops=dict(arrowstyle=style, color=color, lw=lw),
                zorder=5)

def draw_section_label(ax, x, y, label, color):
    ax.text(x, y, f"━━ {label} ━━", ha='left', va='center',
            fontsize=7, fontweight='bold', color=color,
            fontfamily='monospace', zorder=4)


# ═══════════════════════════════════════════════════════════════
# 1. SYSTEM ARCHITECTURE DIAGRAM (with AI Structure integrated)
# ═══════════════════════════════════════════════════════════════
def generate_architecture_diagram():
    fig, ax = setup_dark_figure(
        (24, 18),
        "SSH-AI: INTELLIGENT INTRUSION DETECTION SYSTEM — ARCHITECTURE",
        "Ref: NIST SP 800-94 (Scarfone & Mell, 2007) | ISO 27001:2022 | MITRE ATT&CK T1110 | Liu et al. 2008 (Isolation Forest)"
    )

    # ── Layer Labels ──
    ax.text(1, 92.5, "DATA ACQUISITION LAYER", fontsize=8, fontweight='bold',
            color=COLORS['accent_cyan'], fontfamily='monospace', zorder=4)
    ax.text(1, 72, "AI / ML ENGINE LAYER", fontsize=8, fontweight='bold',
            color=COLORS['accent_purple'], fontfamily='monospace', zorder=4)
    ax.text(1, 42, "DECISION & RESPONSE LAYER", fontsize=8, fontweight='bold',
            color=COLORS['accent_orange'], fontfamily='monospace', zorder=4)
    ax.text(1, 22, "VISUALIZATION & MONITORING LAYER (ELK Stack)", fontsize=8, fontweight='bold',
            color=COLORS['accent_green'], fontfamily='monospace', zorder=4)
    ax.text(1, 7, "ACCESS LAYER", fontsize=8, fontweight='bold',
            color=COLORS['accent_pink'], fontfamily='monospace', zorder=4)

    # Horizontal dividers
    for yy in [93, 73, 43, 23, 8]:
        ax.axhline(y=yy, color=COLORS['grid'], linewidth=0.5, linestyle='--', zorder=1)

    # ── DATA ACQUISITION LAYER ──
    draw_box(ax, 2, 82, 14, 9, "SSH Server\n(OpenSSH 9.6)", COLORS['panel'],
             "Port 22 | Ubuntu 24.04\nKernel 6.8.0-90", fontsize=7)
    draw_box(ax, 19, 82, 14, 9, "auth.log\n(/var/log/)", COLORS['panel'],
             "Syslog + ISO 8601\nReal-time Stream", fontsize=7)
    draw_box(ax, 36, 82, 14, 9, "Honeypot Data\n(Training)", COLORS['panel'],
             "14.4 MB | Real attacks\nRef: Sperotto 2009", fontsize=7)
    draw_box(ax, 53, 82, 14, 9, "Simulation Data\n(Training)", COLORS['panel'],
             "5.8 MB | Normal+Attack\nControlled patterns", fontsize=7)
    draw_box(ax, 70, 82, 14, 9, "Attacker / User\n(SSH Client)", COLORS['panel'],
             "Brute-force T1110\nCredential Access", fontsize=7)
    draw_box(ax, 87, 82, 11, 9, "Fail2Ban\nLogs", COLORS['panel'],
             "Ban records\niptables", fontsize=7)

    # Arrows in acquisition layer
    draw_arrow(ax, 84, 86.5, 33, 86.5, COLORS['accent_cyan'])  # attacker -> SSH
    draw_arrow(ax, 16, 86.5, 19, 86.5, COLORS['accent_cyan'])  # SSH -> auth.log
    ax.text(17.5, 87.5, "write", fontsize=5.5, color=COLORS['text_muted'],
            fontfamily='monospace', ha='center')

    # ── AI / ML ENGINE LAYER ──
    # Feature Engineering
    draw_box(ax, 2, 62, 18, 9, "Feature Extractor", '#1a2944',
             "19 Features | 2-min Window\nRef: Sperotto 2009\nRef: Hofstede 2014\nRef: Lakhina 2005", fontsize=7)

    # Scaler
    draw_box(ax, 23, 62, 13, 9, "StandardScaler", '#1a2944',
             "Z-score Norm.\nRef: Pedregosa\net al. 2011", fontsize=7)

    # Primary Model
    draw_box(ax, 39, 64, 18, 7, "Isolation Forest", '#2d1a44',
             "contamination=0.02\nAUC-ROC: 0.9832\nRef: Liu et al. 2008", fontsize=7)

    # Comparison Models
    draw_box(ax, 60, 67, 14, 4.5, "One-Class SVM", '#1a2944',
             "AUC-ROC: 0.9989", fontsize=6)
    draw_box(ax, 60, 62, 14, 4.5, "LOF", '#1a2944',
             "AUC-ROC: 0.9963", fontsize=6)

    # EWMA
    draw_box(ax, 77, 62, 14, 9, "EWMA Smoothing", '#1a3322',
             "α = 0.5\nTemporal filter\nRef: Lucas &\nSaccucci 1990", fontsize=7)

    # Model Selection indicator
    ax.annotate('', xy=(57, 67.5), xytext=(60, 69),
                arrowprops=dict(arrowstyle='->', color=COLORS['text_muted'], lw=0.8, linestyle='--'))
    ax.annotate('', xy=(57, 67.5), xytext=(60, 64),
                arrowprops=dict(arrowstyle='->', color=COLORS['text_muted'], lw=0.8, linestyle='--'))
    ax.text(58, 68, "compared", fontsize=5, color=COLORS['text_muted'],
            fontfamily='monospace', rotation=90, ha='center')

    # Arrows: auth.log -> Feature Extractor -> Scaler -> IF -> EWMA
    draw_arrow(ax, 26, 82, 11, 71, COLORS['accent_purple'])
    ax.text(14, 77, "tail -f", fontsize=5.5, color=COLORS['text_muted'],
            fontfamily='monospace')
    draw_arrow(ax, 20, 66.5, 23, 66.5, COLORS['accent_purple'])
    draw_arrow(ax, 36, 66.5, 39, 67.5, COLORS['accent_purple'])
    draw_arrow(ax, 57, 67.5, 77, 66.5, COLORS['accent_purple'])

    # Training data arrows
    draw_arrow(ax, 43, 82, 11, 71, COLORS['text_muted'], style='->', lw=0.8)
    draw_arrow(ax, 60, 82, 48, 71, COLORS['text_muted'], style='->', lw=0.8)
    ax.text(30, 77, "train", fontsize=5.5, color=COLORS['text_muted'],
            fontfamily='monospace', fontstyle='italic')

    # AI Structure detail box
    ai_box = FancyBboxPatch((2, 52, ), 89, 2.5, boxstyle="round,pad=0.2",
                             facecolor='#0d1117', edgecolor=COLORS['accent_purple'],
                             linewidth=0.8, alpha=0.7, linestyle='--', zorder=2)
    ax.add_patch(ai_box)
    ax.text(46.5, 53.2, "AI STRUCTURE: Feature Extraction (19D) → StandardScaler → Isolation Forest (O(n) scoring) → EWMA(α=0.5) → Graduated Dynamic Threshold → Trust-Adjusted Decision",
            ha='center', va='center', fontsize=5.5, color=COLORS['accent_purple'],
            fontfamily='monospace', zorder=4)

    # ── DECISION & RESPONSE LAYER ──
    draw_box(ax, 2, 46, 18, 7, "Graduated Dynamic\nThreshold", '#332b1a',
             "Quantile-based\nRef: Sommer & Paxson 2010\nRef: Siris & Papagalou 2004", fontsize=7)

    draw_box(ax, 23, 46, 14, 7, "Trust Score\nEngine", '#332b1a',
             "Adaptive reputation\nRef: Josang et al.\n2007", fontsize=7)

    draw_box(ax, 40, 46, 12, 7, "Decision\nLogic", '#332b1a',
             "NORMAL\nWARNING\nCRITICAL", fontsize=7)

    draw_box(ax, 55, 46, 14, 7, "Fail2Ban\nResponse", '#331a1a',
             "Jail: sshd-ai\nbantime: 7200s\niptables DROP", fontsize=7)

    draw_box(ax, 72, 46, 19, 7, "JSONL Logger", '#1a3322',
             "alerts.jsonl\nes_events.jsonl\nmonitor_state.json", fontsize=7)

    # Arrows in decision layer
    draw_arrow(ax, 11, 62, 11, 53, COLORS['accent_orange'])
    draw_arrow(ax, 91, 62, 81, 53, COLORS['accent_orange'])
    draw_arrow(ax, 20, 49.5, 23, 49.5, COLORS['accent_orange'])
    draw_arrow(ax, 37, 49.5, 40, 49.5, COLORS['accent_orange'])
    draw_arrow(ax, 52, 49.5, 55, 49.5, COLORS['accent_red'])
    draw_arrow(ax, 52, 48, 72, 48, COLORS['accent_green'])
    ax.text(53, 50.5, "CRITICAL", fontsize=5, color=COLORS['accent_red'],
            fontfamily='monospace', fontweight='bold')
    ax.text(62, 48.8, "ALL EVENTS", fontsize=5, color=COLORS['accent_green'],
            fontfamily='monospace')

    # Fail2Ban -> iptables
    draw_arrow(ax, 62, 46, 92.5, 86, COLORS['accent_red'], lw=0.8)
    ax.text(80, 65, "ban IP", fontsize=5, color=COLORS['accent_red'],
            fontfamily='monospace', rotation=50)

    # ── VISUALIZATION LAYER (ELK) ──
    draw_box(ax, 2, 10, 14, 11, "Logstash 8.12", '#1a3322',
             "File input\nJSON codec\nGeoIP filter\nType routing", fontsize=7)
    draw_box(ax, 19, 10, 17, 11, "Elasticsearch\n8.12", '#1a3322',
             "Single node\nIndices:\nssh-ai-alerts-*\nssh-ai-detections-*", fontsize=7)
    draw_box(ax, 39, 10, 17, 11, "Kibana 8.12", '#1a3322',
             "4 Dashboards:\n• IP Summary\n• Charts & Metrics\n• Real-time Monitor\n• System Overview", fontsize=7)
    draw_box(ax, 59, 10, 14, 11, "Nginx\nReverse Proxy", '#1a2944',
             "Port 8443\nBasic Auth\nSSL/TLS", fontsize=7)
    draw_box(ax, 76, 10, 14, 11, "Admin\nDashboard", '#2d1a44',
             "Browser Access\nhttps://:8443\nVisualization", fontsize=7)

    # ELK arrows
    draw_arrow(ax, 81, 46, 9, 21, COLORS['accent_green'])
    ax.text(45, 33, "JSONL files", fontsize=5, color=COLORS['text_muted'],
            fontfamily='monospace', rotation=20)
    draw_arrow(ax, 16, 15.5, 19, 15.5, COLORS['accent_green'])
    draw_arrow(ax, 36, 15.5, 39, 15.5, COLORS['accent_green'])
    draw_arrow(ax, 56, 15.5, 59, 15.5, COLORS['accent_green'])
    draw_arrow(ax, 73, 15.5, 76, 15.5, COLORS['accent_green'])

    # ── References Box ──
    ref_box = FancyBboxPatch((0, 0), 100, 5, boxstyle="round,pad=0.3",
                              facecolor='#0d1117', edgecolor=COLORS['panel_border'],
                              linewidth=0.5, alpha=0.9, zorder=2)
    ax.add_patch(ref_box)
    refs = (
        "References: [1] NIST SP 800-94 (Scarfone & Mell, 2007)  [2] ISO 27001:2022  [3] MITRE ATT&CK T1110  "
        "[4] Liu, Ting, Zhou, IEEE ICDM 2008  [5] Sperotto et al., Springer 2009  "
        "[6] Sommer & Paxson, IEEE S&P 2010\n"
        "[7] Lucas & Saccucci, Technometrics 1990  [8] Josang et al., Elsevier 2007  "
        "[9] Hofstede et al., Springer 2014  [10] Lakhina et al., ACM SIGCOMM 2005  "
        "[11] Pedregosa et al., JMLR 2011  [12] Patcha & Park, Elsevier 2007"
    )
    ax.text(50, 2.5, refs, ha='center', va='center', fontsize=5, color=COLORS['text_muted'],
            fontfamily='monospace', zorder=4, linespacing=1.6)

    plt.tight_layout(pad=0.5)
    path = os.path.join(OUT_DIR, "11_system_architecture_v2.png")
    fig.savefig(path, dpi=200, bbox_inches='tight', facecolor=COLORS['bg'])
    plt.close()
    print(f"[1/4] Architecture Diagram saved: {path}")


# ═══════════════════════════════════════════════════════════════
# 2. WORKFLOW DIAGRAM (CRISP-DM + NIST SP 800-94)
# ═══════════════════════════════════════════════════════════════
def generate_workflow_diagram():
    fig, ax = setup_dark_figure(
        (22, 20),
        "SSH-AI: SYSTEM WORKFLOW — CRISP-DM & NIST SP 800-94",
        "Ref: Wirth & Hipp (2000) CRISP-DM | NIST SP 800-94 (Scarfone & Mell, 2007) | ISO 27001:2022 A.12.4"
    )

    phase_colors = [
        COLORS['accent_cyan'],
        COLORS['accent_blue'],
        COLORS['accent_purple'],
        COLORS['accent_orange'],
        COLORS['accent_green'],
        COLORS['accent_red'],
        COLORS['accent_pink'],
    ]

    phases = [
        {
            'title': 'PHASE 1: DATA COLLECTION & UNDERSTANDING',
            'ref': 'CRISP-DM Phase 1-2 | NIST SP 800-94 §4.1',
            'steps': [
                'Honeypot SSH log collection (14.4 MB real attacks)',
                'Simulation log generation (5.8 MB controlled)',
                'Exploratory data analysis & event profiling',
                'Attack pattern taxonomy (MITRE T1110)',
            ],
            'y': 88,
        },
        {
            'title': 'PHASE 2: DATA PREPARATION & LABELING',
            'ref': 'CRISP-DM Phase 3 | Sperotto et al. 2009',
            'steps': [
                'Parse syslog + ISO 8601 timestamps',
                'Event classification (accepted/failed/invalid_user/...)',
                'Label: normal vs. attack (rule-based + honeypot)',
                'Script: 01_parse_and_label.py',
            ],
            'y': 76,
        },
        {
            'title': 'PHASE 3: FEATURE ENGINEERING',
            'ref': 'Sperotto 2009 | Hofstede 2014 | Lakhina 2005',
            'steps': [
                '19 features per IP (2-min sliding window)',
                'Statistical: fail_count, fail_rate, entropy',
                'Temporal: avg_time, min_time, event_density',
                'Behavioral: unique_usernames, unique_ports, has_accepted',
                'Cumulative: cumulative_fails, fail_acceleration, session_count',
                'Script: 02_feature_engineering.py',
            ],
            'y': 63,
        },
        {
            'title': 'PHASE 4: MODEL TRAINING & EVALUATION',
            'ref': 'Liu 2008 | Scholkopf 2001 | Breunig 2000',
            'steps': [
                'Time-based split: 70% train / 15% val / 15% test',
                'Train 3 anomaly detectors: IF, OC-SVM, LOF',
                '5-phase multi-ratio evaluation (1:1 → 20:1)',
                'Metrics: AUC-ROC, AUC-PR, F1, Precision, Recall',
                'Selected: Isolation Forest (O(n) real-time scoring)',
                'Script: 03_train_and_evaluate.py',
            ],
            'y': 49,
        },
        {
            'title': 'PHASE 5: THRESHOLD CALIBRATION',
            'ref': 'Siris & Papagalou 2004 | Lucas & Saccucci 1990',
            'steps': [
                'Quantile-based thresholds from training scores',
                'warning_threshold = Q(0.03) | attack_threshold = Q(0.005)',
                'EWMA smoothing (alpha=0.5) for temporal stability',
                'Graduated dynamic adjustment by cumulative fails',
                'Script: 05_dynamic_threshold.py',
            ],
            'y': 36,
        },
        {
            'title': 'PHASE 6: REAL-TIME DEPLOYMENT',
            'ref': 'NIST SP 800-94 §5 | Sommer & Paxson 2010',
            'steps': [
                'Systemd service: ssh-ai-monitor.service',
                'Real-time auth.log monitoring (tail -f)',
                'Feature → Score → EWMA → Threshold → Decision',
                'Trust score integration (Josang et al. 2007)',
                'Auto-blocking via Fail2Ban (bantime: 2h)',
                'Script: 06_realtime_monitor.py',
            ],
            'y': 22,
        },
        {
            'title': 'PHASE 7: VISUALIZATION & FEEDBACK',
            'ref': 'CRISP-DM Phase 6 | ELK Stack Architecture',
            'steps': [
                'ELK Stack: Logstash → Elasticsearch → Kibana',
                'GeoIP enrichment for attack source mapping',
                '4 interactive dashboards (IP, Charts, RT, System)',
                'Nginx reverse proxy (port 8443, Basic Auth)',
                'Continuous model retraining pipeline',
            ],
            'y': 9,
        },
    ]

    for i, phase in enumerate(phases):
        color = phase_colors[i]
        y = phase['y']

        # Phase title bar
        title_bar = FancyBboxPatch((2, y + 1), 96, 3.5, boxstyle="round,pad=0.2",
                                    facecolor=color, edgecolor=color,
                                    linewidth=1, alpha=0.25, zorder=2)
        ax.add_patch(title_bar)
        ax.text(4, y + 3, phase['title'], fontsize=8, fontweight='bold',
                color=color, fontfamily='monospace', zorder=4)
        ax.text(96, y + 3, phase['ref'], fontsize=5.5, color=COLORS['text_muted'],
                fontfamily='monospace', ha='right', zorder=4)

        # Steps
        for j, step in enumerate(phase['steps']):
            step_y = y - j * 1.5
            ax.text(6, step_y, f"▸ {step}", fontsize=6.5, color=COLORS['text_primary'],
                    fontfamily='monospace', zorder=4)

        # Arrow to next phase
        if i < len(phases) - 1:
            next_y = phases[i + 1]['y'] + 4.5
            curr_bottom = y - len(phase['steps']) * 1.5 + 0.5
            ax.annotate('', xy=(50, next_y + 0.5), xytext=(50, curr_bottom),
                        arrowprops=dict(arrowstyle='->', color=phase_colors[i + 1],
                                        lw=1.5, connectionstyle='arc3,rad=0'),
                        zorder=5)

    # Reference box at bottom
    ref_box = FancyBboxPatch((0, 0), 100, 4, boxstyle="round,pad=0.3",
                              facecolor='#0d1117', edgecolor=COLORS['panel_border'],
                              linewidth=0.5, alpha=0.9, zorder=2)
    ax.add_patch(ref_box)
    refs = (
        "Standards & References: CRISP-DM (Wirth & Hipp, 2000) | NIST SP 800-94 (Scarfone & Mell, 2007) | ISO 27001:2022 A.12.4 | "
        "MITRE ATT&CK T1110 | Liu et al. IEEE ICDM 2008 | Sperotto et al. Springer 2009 | "
        "Sommer & Paxson IEEE S&P 2010 | Josang et al. Elsevier 2007"
    )
    ax.text(50, 2, refs, ha='center', va='center', fontsize=5, color=COLORS['text_muted'],
            fontfamily='monospace', zorder=4)

    plt.tight_layout(pad=0.5)
    path = os.path.join(OUT_DIR, "12_workflow_diagram.png")
    fig.savefig(path, dpi=200, bbox_inches='tight', facecolor=COLORS['bg'])
    plt.close()
    print(f"[2/4] Workflow Diagram saved: {path}")


# ═══════════════════════════════════════════════════════════════
# 3. AI STRUCTURE DIAGRAM
# ═══════════════════════════════════════════════════════════════
def generate_ai_structure_diagram():
    fig, ax = setup_dark_figure(
        (24, 16),
        "SSH-AI: AI/ML STRUCTURE — ANOMALY DETECTION PIPELINE",
        "Ref: Liu et al. (2008) Isolation Forest | CRISP-DM Modeling Phase | Pedregosa et al. (2011) scikit-learn"
    )

    # ── INPUT LAYER ──
    draw_section_label(ax, 2, 92, "INPUT LAYER", COLORS['accent_cyan'])

    draw_box(ax, 2, 82, 20, 8, "Raw SSH Log Events", '#0d2137',
             "/var/log/auth.log\ntail -f real-time stream\n7 event types", fontsize=8)

    draw_box(ax, 25, 82, 20, 8, "Training Data", '#0d2137',
             "Honeypot: 14.4 MB\nSimulation: 5.8 MB\nTime-based split", fontsize=8)

    # ── FEATURE EXTRACTION LAYER ──
    draw_section_label(ax, 2, 78, "FEATURE EXTRACTION LAYER", COLORS['accent_blue'])

    features_left = [
        ("fail_count", "Primary attack indicator"),
        ("unique_usernames", "Credential enumeration"),
        ("fail_rate", "Failure ratio metric"),
        ("invalid_user_count", "Invalid user attempts"),
        ("pam_fail_count", "PAM auth failures"),
        ("max_retries_flag", "PAM config indicator"),
        ("has_accepted", "Session outcome"),
    ]
    features_mid = [
        ("avg_time_between", "Inter-event timing"),
        ("min_time_between", "Burst detection"),
        ("event_density", "Rate metric"),
        ("username_entropy", "Distribution analysis"),
        ("unique_ports", "Port diversity"),
        ("disconnect_count", "Connection behavior"),
        ("total_events", "Volume metric"),
    ]
    features_right = [
        ("cumulative_fails", "Cumulative counter"),
        ("cumulative_fail_rate", "Running failure ratio"),
        ("time_since_first", "Session duration"),
        ("fail_acceleration", "Fail rate change"),
        ("session_count", "Session counter"),
    ]

    # Feature group boxes
    feat_y = 57
    feat_h = 19

    fb1 = FancyBboxPatch((2, feat_y), 30, feat_h, boxstyle="round,pad=0.3",
                          facecolor='#0d1f37', edgecolor=COLORS['accent_blue'],
                          linewidth=0.8, alpha=0.6, zorder=2)
    ax.add_patch(fb1)
    ax.text(17, feat_y + feat_h - 1.5, "Statistical Features (7)", ha='center',
            fontsize=7, fontweight='bold', color=COLORS['accent_blue'],
            fontfamily='monospace', zorder=4)
    ax.text(4, feat_y + feat_h - 2.5, "Ref: Sperotto et al. 2009", fontsize=5,
            color=COLORS['text_muted'], fontfamily='monospace', zorder=4)

    for j, (feat, desc) in enumerate(features_left):
        fy = feat_y + feat_h - 4.5 - j * 2.2
        ax.text(4, fy, f"● {feat}", fontsize=5.5, fontweight='bold',
                color=COLORS['text_primary'], fontfamily='monospace', zorder=4)
        ax.text(20, fy, desc, fontsize=5, color=COLORS['text_muted'],
                fontfamily='monospace', zorder=4)

    fb2 = FancyBboxPatch((34, feat_y), 30, feat_h, boxstyle="round,pad=0.3",
                          facecolor='#0d1f37', edgecolor=COLORS['accent_cyan'],
                          linewidth=0.8, alpha=0.6, zorder=2)
    ax.add_patch(fb2)
    ax.text(49, feat_y + feat_h - 1.5, "Temporal Features (7)", ha='center',
            fontsize=7, fontweight='bold', color=COLORS['accent_cyan'],
            fontfamily='monospace', zorder=4)
    ax.text(36, feat_y + feat_h - 2.5, "Ref: Hofstede 2014, Lakhina 2005", fontsize=5,
            color=COLORS['text_muted'], fontfamily='monospace', zorder=4)

    for j, (feat, desc) in enumerate(features_mid):
        fy = feat_y + feat_h - 4.5 - j * 2.2
        ax.text(36, fy, f"● {feat}", fontsize=5.5, fontweight='bold',
                color=COLORS['text_primary'], fontfamily='monospace', zorder=4)
        ax.text(52, fy, desc, fontsize=5, color=COLORS['text_muted'],
                fontfamily='monospace', zorder=4)

    fb3 = FancyBboxPatch((66, feat_y), 32, feat_h, boxstyle="round,pad=0.3",
                          facecolor='#0d1f37', edgecolor=COLORS['accent_purple'],
                          linewidth=0.8, alpha=0.6, zorder=2)
    ax.add_patch(fb3)
    ax.text(82, feat_y + feat_h - 1.5, "Cumulative Features (5)", ha='center',
            fontsize=7, fontweight='bold', color=COLORS['accent_purple'],
            fontfamily='monospace', zorder=4)
    ax.text(68, feat_y + feat_h - 2.5, "Extended behavioral context", fontsize=5,
            color=COLORS['text_muted'], fontfamily='monospace', zorder=4)

    for j, (feat, desc) in enumerate(features_right):
        fy = feat_y + feat_h - 4.5 - j * 2.2
        ax.text(68, fy, f"● {feat}", fontsize=5.5, fontweight='bold',
                color=COLORS['text_primary'], fontfamily='monospace', zorder=4)
        ax.text(86, fy, desc, fontsize=5, color=COLORS['text_muted'],
                fontfamily='monospace', zorder=4)

    # Arrows from input to features
    draw_arrow(ax, 12, 82, 17, 76, COLORS['accent_blue'])
    draw_arrow(ax, 35, 82, 49, 76, COLORS['accent_blue'])

    # ── NORMALIZATION LAYER ──
    draw_section_label(ax, 2, 54, "NORMALIZATION", COLORS['accent_green'])
    draw_box(ax, 2, 47, 96, 5, "StandardScaler — Z-score Normalization (μ=0, σ=1)",
             '#0d2d1a', "19D feature vector → Scaled 19D vector | Ref: Pedregosa et al. JMLR 2011", fontsize=8)

    # Arrow from features to scaler
    draw_arrow(ax, 50, 57, 50, 52, COLORS['accent_green'])

    # ── MODEL LAYER ──
    draw_section_label(ax, 2, 44, "ANOMALY DETECTION MODELS", COLORS['accent_orange'])

    # Primary model
    pm_box = FancyBboxPatch((2, 28), 35, 14, boxstyle="round,pad=0.3",
                             facecolor='#2d1a44', edgecolor=COLORS['accent_purple'],
                             linewidth=1.5, alpha=0.7, zorder=2)
    ax.add_patch(pm_box)
    ax.text(19.5, 40, "★ PRIMARY: Isolation Forest", ha='center',
            fontsize=9, fontweight='bold', color=COLORS['accent_purple'],
            fontfamily='monospace', zorder=4)
    ax.text(19.5, 38, "Liu, Ting, Zhou — IEEE ICDM 2008", ha='center',
            fontsize=6, color=COLORS['text_muted'], fontfamily='monospace', zorder=4)

    metrics_if = [
        "contamination = 0.02",
        "AUC-ROC: 0.9832 | F1: 0.9239",
        "Precision: 0.8693 | Recall: 0.9979",
        "Complexity: O(n) — Real-time capable",
        "No neighbor computation needed",
    ]
    for j, m in enumerate(metrics_if):
        ax.text(5, 36 - j * 1.7, f"  {m}", fontsize=5.5, color=COLORS['text_primary'],
                fontfamily='monospace', zorder=4)

    # Comparison models
    draw_box(ax, 40, 34, 27, 8, "One-Class SVM", '#1a2944',
             "Scholkopf et al. 2001\nAUC-ROC: 0.9989 | F1: 0.9540\nHigher accuracy, O(n²) scoring", fontsize=7)

    draw_box(ax, 70, 34, 27, 8, "Local Outlier Factor", '#1a2944',
             "Breunig et al. 2000\nAUC-ROC: 0.9963 | F1: 0.9592\nDensity-based, O(n·k) scoring", fontsize=7)

    draw_box(ax, 40, 28, 57, 5, "Model Selection Rationale", '#1a2d22',
             "IF chosen for real-time: O(n) scoring, no neighbor cache, stable contamination param | "
             "Ref: Sommer & Paxson 2010 (practical IDS)", fontsize=6)

    # Arrow scaler -> models
    draw_arrow(ax, 50, 47, 19.5, 42, COLORS['accent_orange'])
    draw_arrow(ax, 50, 47, 53, 42, COLORS['accent_orange'], style='->', lw=0.8)
    draw_arrow(ax, 50, 47, 83, 42, COLORS['accent_orange'], style='->', lw=0.8)

    # ── POST-PROCESSING LAYER ──
    draw_section_label(ax, 2, 25, "POST-PROCESSING & DECISION LAYER", COLORS['accent_red'])

    draw_box(ax, 2, 14, 22, 9, "EWMA Smoothing", '#1a3322',
             "ewma(t) = α·score(t)\n       + (1-α)·ewma(t-1)\nα = 0.5\nRef: Lucas & Saccucci 1990", fontsize=7)

    draw_box(ax, 27, 14, 22, 9, "Graduated Dynamic\nThreshold", '#332b1a',
             "base = Q(0.005) + fails×0.01\ntrust_factor = 1 + trust×1.5\nRef: Sommer & Paxson 2010\nRef: Siris & Papagalou 2004", fontsize=7)

    draw_box(ax, 52, 14, 20, 9, "Adaptive Trust\nScore", '#332b1a',
             "trust ∈ [0, 1]\n+0.25 per success\nreset at 5 fails\ndecay: -0.05/10min\nRef: Josang et al. 2007", fontsize=7)

    draw_box(ax, 75, 14, 23, 9, "Decision Engine", '#331a1a',
             "3-tier classification:\n• NORMAL (safe)\n• WARNING (monitor)\n• CRITICAL (block via Fail2Ban)\nRef: Patcha & Park 2007", fontsize=7)

    # Arrows in post-processing
    draw_arrow(ax, 19.5, 28, 13, 23, COLORS['accent_red'])
    draw_arrow(ax, 24, 18.5, 27, 18.5, COLORS['accent_red'])
    draw_arrow(ax, 49, 18.5, 52, 18.5, COLORS['accent_red'])
    draw_arrow(ax, 72, 18.5, 75, 18.5, COLORS['accent_red'])

    # ── OUTPUT ──
    draw_box(ax, 2, 4, 30, 7, "OUTPUT: Anomaly Score + Classification", '#0d1117',
             "score ∈ ℝ | class ∈ {NORMAL, WARNING, CRITICAL}\n"
             "Automated response: Fail2Ban iptables DROP", fontsize=7)

    draw_box(ax, 35, 4, 30, 7, "LOGGING: Structured Events", '#0d1117',
             "alerts.jsonl → ELK Stack\n"
             "es_events.jsonl → Kibana Dashboards", fontsize=7)

    draw_box(ax, 68, 4, 30, 7, "FEEDBACK: Model Retraining", '#0d1117',
             "New labeled data → Pipeline re-run\n"
             "CRISP-DM iterative cycle", fontsize=7)

    draw_arrow(ax, 86, 14, 86, 11, COLORS['accent_red'])
    draw_arrow(ax, 86, 14, 50, 11, COLORS['accent_green'])
    draw_arrow(ax, 86, 14, 17, 11, COLORS['accent_red'])

    plt.tight_layout(pad=0.5)
    path = os.path.join(OUT_DIR, "13_ai_structure.png")
    fig.savefig(path, dpi=200, bbox_inches='tight', facecolor=COLORS['bg'])
    plt.close()
    print(f"[3/4] AI Structure Diagram saved: {path}")


# ═══════════════════════════════════════════════════════════════
# 4. CONFUSION MATRIX (All 3 Models, Multiple Phases)
# ═══════════════════════════════════════════════════════════════
def generate_confusion_matrices():
    # Load phase results
    with open(os.path.join(BASE_DIR, 'data', 'phase_results.json'), 'r') as f:
        phase_results = json.load(f)

    models = ["Isolation Forest", "One-Class SVM", "LOF"]
    phases = list(phase_results.keys())

    fig, axes = plt.subplots(3, 5, figsize=(28, 16), facecolor=COLORS['bg'])
    fig.suptitle("SSH-AI: CONFUSION MATRICES — 3 Models × 5 Evaluation Phases",
                 fontsize=16, fontweight='bold', color=COLORS['white'],
                 fontfamily='monospace', y=0.98)
    fig.text(0.5, 0.955,
             "Ref: Liu et al. 2008 (IF) | Scholkopf et al. 2001 (OC-SVM) | Breunig et al. 2000 (LOF) | "
             "Multi-phase: Sommer & Paxson 2010 (realistic evaluation)",
             ha='center', fontsize=8, color=COLORS['text_secondary'],
             fontfamily='monospace', fontstyle='italic')

    model_colors = [
        plt.cm.Purples,    # IF
        plt.cm.Blues,       # OC-SVM
        plt.cm.Greens,     # LOF
    ]

    for row, model in enumerate(models):
        for col, phase in enumerate(phases):
            ax = axes[row, col]
            ax.set_facecolor(COLORS['bg_light'])

            data = phase_results[phase][model]
            tp, tn, fp, fn = data['TP'], data['TN'], data['FP'], data['FN']
            cm = np.array([[tn, fp], [fn, tp]])

            total = tn + fp + fn + tp
            cm_pct = cm / total * 100

            # Plot heatmap
            cmap = model_colors[row]
            im = ax.imshow(cm_pct, cmap=cmap, alpha=0.7, vmin=0, vmax=100)

            # Text annotations
            labels_map = [['TN', 'FP'], ['FN', 'TP']]
            for i in range(2):
                for j in range(2):
                    val = cm[i, j]
                    pct = cm_pct[i, j]
                    label = labels_map[i][j]
                    text_color = COLORS['white'] if pct > 30 else COLORS['text_primary']
                    ax.text(j, i, f"{label}\n{val}\n({pct:.1f}%)",
                            ha='center', va='center', fontsize=9,
                            fontweight='bold', color=text_color,
                            fontfamily='monospace')

            # Labels
            ax.set_xticks([0, 1])
            ax.set_yticks([0, 1])
            ax.set_xticklabels(['Predicted\nNormal', 'Predicted\nAttack'],
                               fontsize=7, color=COLORS['text_secondary'],
                               fontfamily='monospace')
            ax.set_yticklabels(['Actual\nNormal', 'Actual\nAttack'],
                               fontsize=7, color=COLORS['text_secondary'],
                               fontfamily='monospace')

            # Title
            f1 = data['F1-Score']
            auc = data['AUC-ROC']
            phase_short = phase.split('(')[1].rstrip(')')
            if col == 0:
                ax.set_ylabel(model, fontsize=10, fontweight='bold',
                              color=COLORS['white'], fontfamily='monospace',
                              labelpad=10)

            ax.set_title(f"{phase_short}\nF1={f1:.4f} | AUC={auc:.4f}",
                         fontsize=7, fontweight='bold',
                         color=COLORS['text_primary'], fontfamily='monospace',
                         pad=8)

            # Border
            for spine in ax.spines.values():
                spine.set_color(COLORS['panel_border'])
                spine.set_linewidth(0.8)

    # Summary table at bottom
    fig.text(0.5, 0.02,
             "Evaluation Protocol: Time-based 70/15/15 split (no temporal leakage) | "
             "Normal-only training (unsupervised anomaly detection) | "
             "Multi-ratio testing for robustness assessment\n"
             "References: Liu, Ting, Zhou (IEEE ICDM 2008) | Scholkopf et al. (Neural Computation 2001) | "
             "Breunig et al. (ACM SIGMOD 2000) | Sommer & Paxson (IEEE S&P 2010)",
             ha='center', fontsize=7, color=COLORS['text_muted'],
             fontfamily='monospace', fontstyle='italic', linespacing=1.8)

    plt.tight_layout(rect=[0, 0.05, 1, 0.94])
    path = os.path.join(OUT_DIR, "14_confusion_matrices_full.png")
    fig.savefig(path, dpi=200, bbox_inches='tight', facecolor=COLORS['bg'])
    plt.close()
    print(f"[4/4] Confusion Matrices saved: {path}")


if __name__ == "__main__":
    os.makedirs(OUT_DIR, exist_ok=True)
    print("=" * 60)
    print("SSH-AI Capstone: Generating Research-Grade Diagrams")
    print("=" * 60)
    generate_architecture_diagram()
    generate_workflow_diagram()
    generate_ai_structure_diagram()
    generate_confusion_matrices()
    print("=" * 60)
    print("All 4 diagrams generated successfully!")
    print(f"Output directory: {OUT_DIR}")
    print("=" * 60)
