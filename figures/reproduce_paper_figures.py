import os, json
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
OUT_DIR = os.path.join(BASE_DIR, 'out_figures')
DATA_DIR = os.path.join(os.path.dirname(BASE_DIR), 'data')
os.makedirs(OUT_DIR, exist_ok=True)
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches

plt.rcParams['font.family'] = 'serif'
plt.rcParams['font.serif'] = ['Times New Roman', 'DejaVu Serif']
plt.rcParams['mathtext.fontset'] = 'stix'

# --- FIG 3: fig09_entropy_composition.jpeg (remove research_suite.py label, keep exact values) ---
fig, ax = plt.subplots(figsize=(7.6, 5.0), dpi=300)
fig.patch.set_facecolor('white')
ax.set_facecolor('white')

labels = [
    "SHA-256 Digest Width\n(Representation Only ≠ Entropy)",
    "Platform & Screen Metrics\n(Nominal Physical Bound)",
    "Parametric Beta Sim.\n(8.0 GPU + 1.0 WASM + 2.6 BWTS)",
    "BWTS Workload Bins\n(Max ≤ log₂(50 × 100))",
    "WASM Cache / Clock Jitter\n(Nominal Physical Bound)",
    "WebGL GPU Shader\n(Nominal Physical Bound)"
]
y_pos = [0, 1.35, 2.35, 3.35, 4.35, 5.35]

# Bar 0: 256-bit digest width (hatched grey)
ax.barh(y_pos[0], 256, height=0.58, color='#e5e7eb', edgecolor='#475569', hatch='///', linewidth=1.1)
ax.text(132, y_pos[0], "256 bits (Output width only; NOT unpredictability)", va='center', ha='left',
        fontsize=9.2, fontweight='bold', color='#1e293b',
        bbox=dict(boxstyle='round,pad=0.22', facecolor='white', edgecolor='none', alpha=0.88))

# Bars 1..5
# Platform & Screen: 5-10
ax.barh(y_pos[1], 5, height=0.55, color='#334155', edgecolor='#0f172a', linewidth=1.0)
ax.barh(y_pos[1], 5, left=5, height=0.55, color='#cbd5e1', edgecolor='#0f172a', hatch='..', linewidth=1.0)
ax.text(13, y_pos[1], "5–10 bits", va='center', ha='left', fontsize=9.5, fontweight='bold', color='#1e293b')

# Parametric Beta Sim: 8.0 + 1.0 + 2.6 = 11.6
ax.barh(y_pos[2], 8.0, height=0.55, color='#0f766e', edgecolor='#0f172a', linewidth=1.0)
ax.barh(y_pos[2], 1.0, left=8.0, height=0.55, color='#14b8a6', edgecolor='#0f172a', linewidth=1.0)
ax.barh(y_pos[2], 2.6, left=9.0, height=0.55, color='#f59e0b', edgecolor='#0f172a', linewidth=1.0)
ax.text(14.6, y_pos[2], "11.6 bits (8.0 + 1.0 + 2.6)", va='center', ha='left', fontsize=9.5, fontweight='bold', color='#0f766e')

# GBSR Thermal Bins: 12.29
ax.barh(y_pos[3], 12.29, height=0.55, color='#7c3aed', edgecolor='#0f172a', linewidth=1.0)
ax.text(15.5, y_pos[3], "≤ 12.29 bits", va='center', ha='left', fontsize=9.5, fontweight='bold', color='#6d28d9')

# WASM Cache: 20-30
ax.barh(y_pos[4], 20, height=0.55, color='#0284c7', edgecolor='#0f172a', linewidth=1.0)
ax.barh(y_pos[4], 10, left=20, height=0.55, color='#7dd3fc', edgecolor='#0f172a', hatch='..', linewidth=1.0)
ax.text(33, y_pos[4], "20–30 bits", va='center', ha='left', fontsize=9.5, fontweight='bold', color='#0f172a')

# WebGL GPU Shader: 32-48
ax.barh(y_pos[5], 32, height=0.55, color='#1d4ed8', edgecolor='#0f172a', linewidth=1.0)
ax.barh(y_pos[5], 16, left=32, height=0.55, color='#93c5fd', edgecolor='#0f172a', hatch='..', linewidth=1.0)
ax.text(51, y_pos[5], "32–48 bits", va='center', ha='left', fontsize=9.5, fontweight='bold', color='#0f172a')

# DPI divider line
ax.axhline(0.68, color='#dc2626', linestyle='--', linewidth=1.4)
ax.text(138, 0.85, "Data Processing Inequality: H(f(X)) ≤ H(X) — Digest Width ≠ Entropy",
        ha='center', va='bottom', fontsize=9.0, fontweight='bold', color='#b91c1c')

ax.set_yticks(y_pos)
ax.set_yticklabels(labels, fontsize=9.2)
ax.set_xlim(0, 275)
ax.set_ylim(-0.6, 6.0)
ax.set_xlabel("Bits (Physical Source Entropy vs. Fixed Digest Representation Width)", fontsize=10.5, fontweight='bold')
ax.set_title("Physical Source Entropy Bounds vs. SHA-256 Digest Width", fontsize=12.0, fontweight='bold', pad=10)
ax.grid(axis='x', linestyle='--', alpha=0.45)
ax.spines['top'].set_visible(False)
ax.spines['right'].set_visible(False)

leg_handles = [
    mpatches.Patch(facecolor='#1d4ed8', edgecolor='#0f172a', label='Lower Nominal Bound'),
    mpatches.Patch(facecolor='#93c5fd', edgecolor='#0f172a', hatch='..', label='Upper Nominal Range'),
    mpatches.Patch(facecolor='#e5e7eb', edgecolor='#475569', hatch='///', label='Digest Width (Not Entropy)')
]
ax.legend(handles=leg_handles, loc='upper right', fontsize=8.8, frameon=True, facecolor='white', edgecolor='#cbd5e1')

plt.tight_layout()
plt.savefig(os.path.join(OUT_DIR, 'fig09_entropy_composition.jpeg'), dpi=300, bbox_inches='tight', format='jpeg')
plt.close(fig)

# --- FIG 4: fig10_collision_probability.jpeg (upright -log10(P), clean scientific convention) ---
fig2, ax2 = plt.subplots(figsize=(7.6, 5.2), dpi=300)
fig2.patch.set_facecolor('white')
ax2.set_facecolor('white')

x = [0, 1, 2]
xlabels = [
    "Parametric Beta\nSynthetic Model\n(11.6 bits)",
    "BWTS Uniform\nBin Floor\n(No 2⁻³² hash factor)",
    "Composite Bound*\n(Theoretical Independence\nIllustration)"
]

# Upright bars: -log10(P) (higher = rarer collision / stronger bound)
heights_base = [3.49, 3.70, 20.9]
colors = ['#d97706', '#7c3aed', '#1e3a8a']

bars = ax2.bar(x, heights_base, width=0.48, color=colors, edgecolor='#0f172a', linewidth=1.1, zorder=3)
# Stacked upper hatched band for Composite Bound (20.9 -> 30.2)
ax2.bar([2], [30.2 - 20.9], bottom=[20.9], width=0.48, color='#93c5fd', edgecolor='#0f172a', hatch='///', linewidth=1.1, zorder=3)

annots = [
    (0, 3.49 + 0.9, "P = 3.23 × 10⁻⁴\n(−log₁₀ P = 3.49)"),
    (1, 3.70 + 0.9, "P = 2.00 × 10⁻⁴ (1/5,000)\n(−log₁₀ P = 3.70)"),
    (2, 30.2 + 0.9, "2⁻⁶⁹·³ to 2⁻¹⁰⁰·³\n(−log₁₀ P = 20.9 to 30.2)")
]
for xi, yi, txt in annots:
    ax2.text(xi, yi, txt, ha='center', va='bottom', fontsize=8.8, fontweight='bold', color='#0f172a',
             bbox=dict(boxstyle='round,pad=0.24', facecolor='white', edgecolor='#e2e8f0', alpha=0.95), zorder=4)

ax2.set_xticks(x)
ax2.set_xticklabels(xlabels, fontsize=9.0)
ax2.set_ylim(0, 37.5)
ax2.set_yticks([0, 5, 10, 15, 20, 25, 30, 35])
ax2.set_ylabel("Collision Resistance, −log₁₀(P)  [Higher = Rarer]", fontsize=10.2, fontweight='bold')
ax2.set_title("Corrected Analytical Collision Probability Bounds (−log₁₀ P)", fontsize=11.8, fontweight='bold', pad=10)
ax2.axhline(0, color='#0f172a', linewidth=1.1)
ax2.grid(axis='y', linestyle='--', alpha=0.45, zorder=0)
ax2.spines['top'].set_visible(False)
ax2.spines['right'].set_visible(False)

fig2.text(0.5, -0.02,
          "*Theoretical Independence Illustration only; assumes uncorrelated WebGL (32–48b), WASM (20–30b),\n"
          "Platform (5–10b), & BWTS (≤ 12.29b). Invalid 10⁻⁷⁷/10⁻¹⁵⁴ and unverified M=25 claims retired.",
          ha='center', va='top', fontsize=8.2, color='#475569')

plt.tight_layout()
plt.savefig(os.path.join(OUT_DIR, 'fig10_collision_probability.jpeg'), dpi=300, bbox_inches='tight', format='jpeg')
plt.close(fig2)
print("SUCCESS: Regenerated fig09 and upright fig10!")

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import matplotlib.patches as patches
import numpy as np

plt.rcParams['font.family'] = 'serif'
plt.rcParams['font.serif'] = ['Times New Roman', 'DejaVu Serif']
plt.rcParams['mathtext.fontset'] = 'stix'

def draw_box(ax, x, y, w, h, text, fc, ec, lw=1.2, fs=9.0, bold=False, ha='center'):
    box = patches.FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.08,rounding_size=0.12",
                                 facecolor=fc, edgecolor=ec, linewidth=lw, zorder=3)
    ax.add_patch(box)
    ax.text(x + w/2 if ha=='center' else x + 0.18, y + h/2, text,
            ha=ha, va='center', fontsize=fs, fontweight='bold' if bold else 'normal',
            color='#0f172a', zorder=4, linespacing=1.25)

def draw_arrow(ax, x1, y1, x2, y2, label="", style='-', color='#0f172a', fs=8.8, lpos=(0.5, 0.12)):
    ax.annotate("", xy=(x2, y2), xytext=(x1, y1),
                arrowprops=dict(arrowstyle="-|>", color=color, lw=1.35, ls=style, mutation_scale=13),
                zorder=3)
    if label:
        mx = x1 + (x2 - x1) * lpos[0]
        my = y1 + (y2 - y1) * lpos[0] + lpos[1]
        ax.text(mx, my, label, ha='center', va='bottom', fontsize=fs, fontweight='bold',
                color='#0f172a', bbox=dict(boxstyle='round,pad=0.12', facecolor='white', edgecolor='none', alpha=0.9), zorder=5)

# ==============================================================================
# FIG 1: Registration Flow (Compact figsize so fonts stay large in 2-col)
# ==============================================================================
fig, ax = plt.subplots(figsize=(5.6, 6.2), dpi=300)
fig.patch.set_facecolor('white')
ax.set_facecolor('white')
ax.set_xlim(0, 10)
ax.set_ylim(0, 10.6)
ax.axis('off')

ax.text(5, 10.35, "Target Hardened Registration Architecture (Post-Audit Spec)", ha='center', va='center', fontsize=11.5, fontweight='bold')

# Lifelines
lx = [1.5, 5.0, 8.5]
for x in lx:
    ax.plot([x, x], [0.95, 9.25], linestyle='--', color='#64748b', lw=1.1, zorder=1)

draw_box(ax, 0.35, 9.3, 2.3, 0.72, "User", '#f5f3ff', '#7c3aed', fs=10, bold=True)
draw_box(ax, 3.35, 9.3, 3.3, 0.72, "Client Browser\n(WASM / Web Worker)", '#ecfeff', '#0891b2', fs=9.2, bold=True)
draw_box(ax, 7.25, 9.3, 2.5, 0.72, "Auth Server\n(Verifier + DB)", '#fff7ed', '#ea580c', fs=9.5, bold=True)

draw_arrow(ax, 1.5, 8.85, 5.0, 8.85, "1. Submit {username, w}", fs=8.8)

draw_box(ax, 1.65, 6.9, 6.7, 1.55,
         "Layer 1 (Spec): One-Way Davies-Meyer Tag\n"
         "• Sample 128-bit salt$_u$; derive $s = H(\\mathrm{salt}_u \\parallel w)\\ \\mathrm{mod}\\ p$\n"
         "• $y_{\\mathrm{pub}} = \\mathrm{MiMC17}^{31}(s) + s\\ \\mathrm{mod}\\ p$ (Java ref only)",
         '#fef9c3', '#ca8a04', fs=8.4)

draw_box(ax, 1.65, 5.0, 6.7, 1.55,
         "Layers 2 & 3: Hardware DNA & BWTS Baseline\n"
         "• Hash WebGL shader + WASM jitter + platform → $H_{\\mathrm{DNA}}$\n"
         "• Run 30-sample warm-up + 120 ms compute burst → $v_{\\mathrm{base}}$",
         '#e0f2fe', '#0284c7', fs=8.5)

draw_box(ax, 1.65, 3.65, 6.7, 1.0,
         "Implemented in Proto: 600k PBKDF2 → AES-256-GCM\n"
         "(Credentials sealed in IndexedDB; session token in localStorage)",
         '#f1f5f9', '#475569', fs=8.0)

draw_box(ax, 1.85, 2.85, 6.3, 0.48, "TLS 1.3 Channel", '#dcfce7', '#16a34a', fs=9.2, bold=True)

draw_arrow(ax, 5.0, 2.45, 8.5, 2.45, "2. Enroll {user, salt$_u$, $y_{\\mathrm{pub}}$, $H_{\\mathrm{DNA}}$, $v_{\\mathrm{base}}$}", fs=8.2)
draw_box(ax, 6.55, 1.25, 3.2, 0.92,
         "Target Pinning Policy\n• Persist public tuple\n• Reject on GPU change",
         '#fff7ed', '#ea580c', fs=8.2)
draw_arrow(ax, 8.5, 0.92, 5.0, 0.92, "3. Registered ACK", style='--', color='#16a34a', fs=8.6)
draw_arrow(ax, 5.0, 0.48, 1.5, 0.48, "4. Complete", style='--', color='#16a34a', fs=8.6)

plt.tight_layout(pad=0.3)
plt.savefig(os.path.join(OUT_DIR, 'fig01_registration_flow.jpeg'), dpi=300, bbox_inches='tight', format='jpeg')
plt.close(fig)

# ==============================================================================
# FIG 2: Authentication + Heartbeat Flow (Compact figsize + big readable font)
# ==============================================================================
fig, ax = plt.subplots(figsize=(5.6, 6.6), dpi=300)
fig.patch.set_facecolor('white')
ax.set_facecolor('white')
ax.set_xlim(0, 10)
ax.set_ylim(0, 11.2)
ax.axis('off')

ax.text(5, 10.95, "Target Login & Heartbeat Architecture (Post-Audit Spec)", ha='center', va='center', fontsize=11.2, fontweight='bold')

for x in lx:
    ax.plot([x, x], [0.5, 9.85], linestyle='--', color='#64748b', lw=1.1, zorder=1)

draw_box(ax, 0.35, 9.9, 2.3, 0.72, "User", '#f5f3ff', '#7c3aed', fs=10, bold=True)
draw_box(ax, 3.35, 9.9, 3.3, 0.72, "Client Browser\n(WASM / Web Worker)", '#ecfeff', '#0891b2', fs=9.0, bold=True)
draw_box(ax, 7.25, 9.9, 2.5, 0.72, "Auth Server\n(Verifier + Session)", '#fff7ed', '#ea580c', fs=9.2, bold=True)

draw_arrow(ax, 1.5, 9.48, 5.0, 9.48, "1. {username, w}", fs=8.6)
draw_arrow(ax, 5.0, 8.95, 8.5, 8.95, "2. AuthInit(username)", fs=8.6)
draw_arrow(ax, 8.5, 8.38, 5.0, 8.38, "3. {salt$_u$, 128-bit challenge α, 30 s TTL}", style='--', color='#0284c7', fs=8.3)

draw_box(ax, 1.5, 6.18, 7.0, 1.85,
         "Layer 1 (Java Ref.): Blinded ZK-STARK Prover\n"
         "• MiMC-17 + Davies-Meyer trace $(W_x, W_y, W_s)$ on $H$\n"
         "• Blind with $Z_H \\cdot B_*(X)$ ($\\deg B \\geq 4q+2$; bind α in FS)\n"
         "• Merkle (16 B salt) + DEEP-ALI + FRI → $\\pi_{\\mathrm{STARK}}$",
         '#fef9c3', '#ca8a04', fs=8.2)

draw_box(ax, 1.5, 5.02, 7.0, 0.88,
         "Layers 2 & 3: Live Telemetry Measurement\n"
         "• Capture live GPU/WASM hash $H'_{\\mathrm{DNA}}$ + 120 ms BWTS $v_{\\mathrm{live}}$",
         '#e0f2fe', '#0284c7', fs=8.3)

draw_arrow(ax, 5.0, 4.55, 8.5, 4.55, "4. LoginProof {α, $\\pi_{\\mathrm{STARK}}$, $H'_{\\mathrm{DNA}}$, $v_{\\mathrm{live}}$}", fs=8.1)

draw_box(ax, 6.1, 2.95, 3.65, 1.32,
         "Target Strict Verification\n"
         "• Verify α-bound $\\pi_{\\mathrm{STARK}}$ (Java)\n"
         "• Reject if $H'_{\\mathrm{DNA}} \\neq H_{\\mathrm{DNA}}$\n"
         "• Check $d(v_{\\mathrm{live}}, v_{\\mathrm{base}}) \\leq \\varepsilon_{\\mathrm{th}}$",
         '#fff7ed', '#ea580c', fs=8.0)

draw_arrow(ax, 8.5, 2.48, 5.0, 2.48, "5. Target {ID, $K_{\\mathrm{sess}}$} → Worker RAM (HKDF)", style='--', color='#16a34a', fs=7.9)

hb_outer = patches.FancyBboxPatch((2.15, 0.65), 7.55, 1.58, boxstyle="round,pad=0.06,rounding_size=0.1",
                                  facecolor='#f8fafc', edgecolor='#0f766e', linewidth=1.3, zorder=2)
ax.add_patch(hb_outer)
ax.text(5.9, 2.08, "Target Heartbeat Spec (Prototype Unkeyed SHA-256; GBSR Disabled)", ha='center', va='center', fontsize=8.0, fontweight='bold', color='#0f766e')
draw_arrow(ax, 8.5, 1.62, 5.0, 1.62, "6a. Fresh single-use Nonce$_i$", style='--', color='#0f766e', fs=8.0)
draw_arrow(ax, 5.0, 1.05, 8.5, 1.05, "6b. HMAC$_{K_{\\mathrm{sess}}}$(SessionID $\\parallel$ Nonce$_i$ $\\parallel$ $Q(v_{\\mathrm{live}})$)", fs=7.9)
draw_arrow(ax, 5.0, 0.42, 1.5, 0.42, "7. Session active (revoke on fail/timeout)", style='--', color='#16a34a', fs=8.0)

plt.tight_layout(pad=0.3)
plt.savefig(os.path.join(OUT_DIR, 'fig02_authentication_flow.jpeg'), dpi=300, bbox_inches='tight', format='jpeg')
plt.close(fig)

# ==============================================================================
# FIG 11 (fig08_security_matrix.jpeg): 7 Systems x 6 Features (with DPoP & mTLS + PARTIAL PQ)
# ==============================================================================
systems = [
    "Proposed\n(Measured / Ref.)",
    "OAuth 2.0\n+ mTLS",
    "OAuth 2.0\n+ DPoP",
    "TPM\nBinding",
    "WebAuthn\nFIDO2",
    "OAuth 2.0\n(Bearer)",
    "Standard\nbcrypt"
]
features = [
    "Post-Quantum",
    "Device Binding",
    "Cookie Replay Immune",
    "Per-Req / Heartbeat",
    "Zero-Knowledge",
    "Session Non-Export"
]

# Values: 1.0 = YES, 0.5 = PARTIAL, 0.0 = NO (aligned with spec Section 3: ratings = demonstrated, not designed; dagger = Java reference only)
# NOTE: comparator latencies in fig11 below are illustrative and must be cited or removed in the manuscript.
# Columns = systems[0..6], Rows = features[0..5]
matrix = np.array([
    [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],  # Post-Quantum (Proposed = NO* at p=2^61-1: 2^30.5 Grover)
    [0.0, 1.0, 0.5, 1.0, 0.5, 0.0, 0.0],  # Device Binding (Proposed = NO: prototype overwrote profiles; strict rule rejects 5/5 genuine)
    [0.5, 1.0, 1.0, 0.0, 0.0, 0.0, 0.0],  # Replay (Proposed = PART.: alpha-bound login proof in Java ref only)
    [0.5, 0.5, 1.0, 0.0, 0.0, 0.0, 0.0],  # Per-Req / Heartbeat (Proposed=PART*: 30 s periodic + unlogged HTTP load)
    [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],  # Zero-Knowledge (YES-dagger: masked trace + R + salted leaves, Java ref)
    [0.0, 0.5, 0.5, 0.5, 0.0, 0.0, 0.0],  # Session Non-Export (Proposed = NO: tokens in localStorage; HKDF design not built)
])
labels_grid = [
    ["NO*",   "NO",    "NO",    "NO",    "NO",    "NO", "NO"],
    ["NO",    "YES",   "PART.", "YES",   "PART.", "NO", "NO"],
    ["PART.†", "YES",  "YES",   "NO",    "NO",    "NO", "NO"],
    ["PART.*", "PART.", "YES",  "NO",    "NO",    "NO", "NO"],
    ["YES†",  "NO",    "NO",    "NO",    "NO",    "NO", "NO"],
    ["NO",    "PART.", "PART.", "PART.", "NO",    "NO", "NO"],
]

fig, ax = plt.subplots(figsize=(8.4, 4.4), dpi=300)
fig.patch.set_facecolor('white')
cmap = matplotlib.colors.ListedColormap(['#991b1b', '#fef08a', '#065f46'])
bounds = [-0.25, 0.25, 0.75, 1.25]
norm = matplotlib.colors.BoundaryNorm(bounds, cmap.N)

im = ax.imshow(matrix, cmap=cmap, norm=norm, aspect='auto')
ax.set_xticks(range(len(systems)))
ax.set_xticklabels(systems, fontsize=8.8, fontweight='bold')
ax.set_yticks(range(len(features)))
ax.set_yticklabels(features, fontsize=9.2, fontweight='bold')

for r in range(len(features)):
    for c in range(len(systems)):
        val = matrix[r, c]
        txt_col = '#0f172a' if val == 0.5 else 'white'
        ax.text(c, r, labels_grid[r][c], ha='center', va='center', fontsize=8.8, fontweight='bold', color=txt_col)

# White cell borders
ax.set_xticks(np.arange(-0.5, len(systems), 1), minor=True)
ax.set_yticks(np.arange(-0.5, len(features), 1), minor=True)
ax.grid(which='minor', color='white', linestyle='-', linewidth=1.8)
ax.tick_params(which='minor', bottom=False, left=False)

# Discrete legend instead of continuous colorbar
leg_patches = [
    patches.Patch(facecolor='#065f46', edgecolor='#0f172a', label='YES / YES† (Demonstrated; †Java ref only)'),
    patches.Patch(facecolor='#fef08a', edgecolor='#0f172a', label='PART. / PART.† / PART.* (Qualified)'),
    patches.Patch(facecolor='#991b1b', edgecolor='#0f172a', label='NO / NO* (Absent / Not PQ at 61-bit)')
]
ax.legend(handles=leg_patches, loc='upper center', bbox_to_anchor=(0.5, -0.18), ncol=3, frameon=True, fontsize=8.0)
ax.set_title("Demonstrated Security Property Matrix (Matches PROTOCOL_AND_WORKLOAD_SPEC §3)", fontsize=11.0, fontweight='bold', pad=10)

plt.tight_layout()
plt.savefig(os.path.join(OUT_DIR, 'fig08_security_matrix.jpeg'), dpi=300, bbox_inches='tight', format='jpeg')
plt.close(fig)

# ==============================================================================
# FIG 10 (fig11_latency_vs_security.jpeg): Measured Latency vs. Demonstrated Table VII YES Count (0..6)
# Comparator latencies omitted (unmeasured in this work); plots only logged JDK 17 / Node / Browser runs!
# ==============================================================================
fig, ax = plt.subplots(figsize=(7.0, 4.6), dpi=300)
fig.patch.set_facecolor('white')
ax.set_facecolor('#f8fafc')

# (name, lat_ms, full_yes_count_out_of_6, color, offset_xy, ha_align)
pts = [
    ("Node Deg-7 Prover\n(N=250; no ZK/FRI: 27.1 ms; 0 YES)", 27.1, 0, '#64748b', (14, 18), 'left'),
    ("JDK 17 Fp2 Blinded-FRI Ref\n(Win11: 109.2 ms [Arch: 72.3]; 1 YES†)", 109.2, 1, '#0891b2', (14, 72), 'left'),
    ("JDK 17 Fp4 Blinded-FRI Target\n(Win11: 1,603.5 ms [Arch: 1,118.8]; 1 YES†)", 1603.5, 1, '#0284c7', (-16, 72), 'right'),
    ("Earlier Deg-7 Browser Prototype\n(N=12 client reg+burst: 1,659.9 ms; 0 YES)", 1659.9, 0, '#059669', (-16, 18), 'right'),
]

for name, lat, cnt, col, (dx, dy), ha_al in pts:
    sz = 200 if "JDK 17" in name else 145
    ax.scatter(lat, cnt, s=sz, color=col, edgecolor='#0f172a', linewidth=1.4, zorder=4)
    ax.annotate(name, (lat, cnt), xytext=(dx, dy), textcoords='offset points',
                ha=ha_al, fontsize=8.0, fontweight='bold' if "JDK 17" in name else 'normal',
                color='#0f172a', arrowprops=dict(arrowstyle='-', color='#64748b', lw=0.8),
                bbox=dict(boxstyle='round,pad=0.20', facecolor='white', edgecolor='#cbd5e1', alpha=0.95), zorder=5)

ax.set_xlim(-60, 1920)
ax.set_ylim(-0.5, 6.2)
ax.set_yticks([0, 1, 2, 3, 4, 5, 6])
ax.set_xlabel("Measured Prove / Client Execution Latency (ms; Win11 Ryzen 5 7535HS / Browser)", fontsize=9.2, fontweight='bold')
ax.set_ylabel("Demonstrated Properties (Table VII YES Count / 6)", fontsize=9.2, fontweight='bold')
ax.set_title("Measured Latency vs. Demonstrated Property Count (Comparator Latencies Omitted)", fontsize=10.3, fontweight='bold', pad=8)
ax.text(0.5, 0.88, "Note: External comparators (DPoP, mTLS, FIDO2, TPM, bcrypt) were not benchmarked on this testbed and are omitted.\n†ZK property demonstrated in pure JDK 17 MinimalBlindStarkRef.java (commit 63b0a41); 0 YES in audited JS/WASM prototype.",
        transform=ax.transAxes, ha='center', va='top', fontsize=7.6, color='#334155',
        bbox=dict(boxstyle='round,pad=0.3', facecolor='#f1f5f9', edgecolor='#cbd5e1'))
ax.grid(True, linestyle='--', alpha=0.45, zorder=0)
ax.spines['top'].set_visible(False)
ax.spines['right'].set_visible(False)

plt.tight_layout()
plt.savefig(os.path.join(OUT_DIR, 'fig11_latency_vs_security.jpeg'), dpi=300, bbox_inches='tight', format='jpeg')
plt.close(fig)

# ==============================================================================
# FIGS 5-9 (fig03, fig04, fig05, fig06, fig07): Load directly from data/test_suite_summary.json
# ==============================================================================
with open(os.path.join(DATA_DIR, 'test_suite_summary.json'), 'r', encoding='utf-8') as f_ts:
    ts_data = json.load(f_ts)
with open(os.path.join(DATA_DIR, 'browser_12runs_anonymized.json'), 'r', encoding='utf-8') as f_br:
    br_data = json.load(f_br)
with open(os.path.join(DATA_DIR, 'node_250_timings.json'), 'r', encoding='utf-8') as f_nd:
    nd_data = json.load(f_nd)

# FIG 5 (fig03_far_frr_distributions.png): Empirical 12-Run Browser Phase Decomposition
sess_labels = [f"S{i+1}\n({r['device'][:3]}/{r['os'][:3]})" for i, r in enumerate(br_data)]
bwts_ms = np.array([r['performance']['gbsr_phase_ms'] for r in br_data])
zk_prep_ms = np.array([r['performance']['zk_phase_ms'] - r['performance']['gbsr_phase_ms'] for r in br_data])
hw_ms = np.array([r['performance']['hardware_phase_ms'] for r in br_data])
tot_ms = np.array([r['performance']['total_ms'] for r in br_data])

fig, ax = plt.subplots(figsize=(7.8, 4.9), dpi=300)
fig.patch.set_facecolor('white')
ax.set_facecolor('white')
x_s = np.arange(len(br_data))
ax.bar(x_s, bwts_ms, width=0.62, color='#0284c7', edgecolor='#0f172a', lw=0.8, label='Nested BWTS Burst (mean 1,401.0 ms)', zorder=3)
ax.bar(x_s, zk_prep_ms, bottom=bwts_ms, width=0.62, color='#f59e0b', edgecolor='#0f172a', lw=0.8, label='ZK Poly/Merkle Prep (mean 99.6 ms)', zorder=3)
ax.bar(x_s, hw_ms, bottom=bwts_ms + zk_prep_ms, width=0.62, color='#0d9488', edgecolor='#0f172a', lw=0.8, label='Sequential HW DNA Phase (mean 159.3 ms)', zorder=3)
ax.axhline(np.mean(tot_ms), color='#dc2626', linestyle='--', lw=1.4, label=f'Mean Total Login ({np.mean(tot_ms):,.1f} ms)')
ax.set_xticks(x_s)
ax.set_xticklabels(sess_labels, fontsize=7.6)
ax.set_ylim(0, 3950)
ax.set_ylabel('Elapsed Wall-Clock Time (ms)', fontsize=10.2, fontweight='bold')
fig.suptitle('Empirical 12-Run Browser Latency Decomposition (Additive Phases)', fontsize=11.8, fontweight='bold', y=0.98)
ax.set_title('BWTS Burst (1,401.0 ms) is Nested Inside ZK Phase (1,500.6 ms); Total = ZK Phase + HW DNA (159.3 ms)', fontsize=8.4, color='#334155', pad=9)
ax.legend(loc='upper right', fontsize=8.0, frameon=True, facecolor='white', edgecolor='#cbd5e1')
ax.grid(axis='y', linestyle='--', alpha=0.45, zorder=0)
ax.spines['top'].set_visible(False)
ax.spines['right'].set_visible(False)
plt.tight_layout(rect=[0, 0, 1, 0.94])
plt.savefig(os.path.join(OUT_DIR, 'fig03_far_frr_distributions.png'), dpi=300, bbox_inches='tight', format='png')
plt.close(fig)

# FIG 6 (fig04_roc_curve.jpeg): Intra-Device Repeatability vs Timing Drift (5 Repeat GPU Pairs)
by_gpu = {}
for idx, r in enumerate(br_data):
    gh = r['hardware_dna']['gpu_hash']
    by_gpu.setdefault(gh, []).append((idx + 1, r))
repeat_pairs = [(k, v) for k, v in by_gpu.items() if len(v) >= 2]
pair_labels = [f"Pair {i+1}\n({grp[0][1]['hardware_dna']['gpu_hash'][:6]}..)" for i, (_, grp) in enumerate(repeat_pairs)]
wasm_ratios = []
bwts_deltas = []
for _, grp in repeat_pairs:
    w1, w2 = grp[0][1]['hardware_dna']['wasm_timing_ms'], grp[1][1]['hardware_dna']['wasm_timing_ms']
    wasm_ratios.append(max(w1, w2) / min(w1, w2))
    b1, b2 = grp[0][1]['gbsr']['resonance_index'], grp[1][1]['gbsr']['resonance_index']
    bwts_deltas.append(abs(b2 - b1))

fig, (axL, axR) = plt.subplots(1, 2, figsize=(7.6, 3.8), dpi=300)
fig.patch.set_facecolor('white')
xp = np.arange(len(repeat_pairs))
axL.bar(xp, wasm_ratios, width=0.52, color='#d97706', edgecolor='#0f172a', lw=0.9, zorder=3)
axL.axhline(1.30, color='#dc2626', linestyle='--', lw=1.3, label='1.30x (±30% Gate Limit)')
axL.set_xticks(xp)
axL.set_xticklabels(pair_labels, fontsize=7.6)
axL.set_ylim(0, 2.75)
axL.set_ylabel('Max / Min WASM Time Ratio', fontsize=9.2, fontweight='bold')
axL.set_title('WASM Timing Drift (5/5 Exceed 1.30x)', fontsize=9.8, fontweight='bold')
axL.legend(loc='upper right', fontsize=7.6)
axL.grid(axis='y', linestyle='--', alpha=0.45, zorder=0)
axL.spines['top'].set_visible(False)
axL.spines['right'].set_visible(False)

axR.bar(xp, bwts_deltas, width=0.52, color='#7c3aed', edgecolor='#0f172a', lw=0.9, zorder=3)
axR.set_xticks(xp)
axR.set_xticklabels(pair_labels, fontsize=7.6)
axR.set_ylim(0, 720)
axR.set_ylabel('|Δ Index| (100-Iter Steps)', fontsize=9.2, fontweight='bold')
axR.set_title('BWTS Index Shifts (1/5 Matches; 5/5 Reject Under Policy)', fontsize=9.0, fontweight='bold')
axR.grid(axis='y', linestyle='--', alpha=0.45, zorder=0)
axR.spines['top'].set_visible(False)
axR.spines['right'].set_visible(False)
fig.suptitle('Same-GPU Repeatability Groups (Grouped by gpu_hash; Physical Identity Unverified)', fontsize=10.5, fontweight='bold', y=1.01)
plt.tight_layout()
plt.savefig(os.path.join(OUT_DIR, 'fig04_roc_curve.jpeg'), dpi=300, bbox_inches='tight', format='jpeg')
plt.close(fig)

# FIG 7 (fig05_far_frr_thresholds.jpeg): Measured Prover & Verifier Scaling Across Real Environments
node_zk_mean = float(nd_data['statistics']['zk_proof_ms']['mean'])
node_zk_sd = float(nd_data['statistics']['zk_proof_ms']['std'])
node_burst_mean = float(nd_data['statistics']['gbsr_search_ms']['mean'])
node_burst_sd = float(nd_data['statistics']['gbsr_search_ms']['std'])
br_zk_mean = float(np.mean(bwts_ms + zk_prep_ms))
br_zk_sd = float(np.std(bwts_ms + zk_prep_ms, ddof=1))

env_names = ['Node Deg-7 Prover\n(N=250)', 'JDK17 F_p² Verify\n(Win11, N=10)', 'JDK17 F_p² Prove\n(Win11, N=10)', 'JDK17 F_p⁴ Verify\n(Win11, N=10)', 'Node Burst\n(N=250)', 'JDK17 F_p⁴ Prove\n(Win11, N=10)', 'Deg-7 Browser\nZK+BWTS (N=12)']
env_means = [node_zk_mean, 4.42, 109.18, 6.15, node_burst_mean, 1603.45, br_zk_mean]
env_sds = [node_zk_sd, 0.77, 12.42, 1.03, node_burst_sd, 40.24, br_zk_sd]
env_cols = ['#64748b', '#059669', '#0284c7', '#059669', '#94a3b8', '#1d4ed8', '#d97706']

fig, ax = plt.subplots(figsize=(7.6, 4.2), dpi=300)
fig.patch.set_facecolor('white')
ax.set_facecolor('white')
xe = np.arange(len(env_names))
ax.bar(xe, env_means, yerr=env_sds, capsize=3.5, width=0.56, color=env_cols, edgecolor='#0f172a', lw=0.9, zorder=3)
for xi, m, sd in zip(xe, env_means, env_sds):
    ax.text(xi, m + sd + 45, f"{m:,.1f}", ha='center', va='bottom', fontsize=8.2, fontweight='bold', color='#0f172a')
ax.set_xticks(xe)
ax.set_xticklabels(env_names, fontsize=7.4)
ax.set_ylim(0, 2750)
ax.set_ylabel('Mean Latency ± SD (ms)', fontsize=9.8, fontweight='bold')
ax.set_title('Measured Latencies (JDK 17 at 63b0a41 on Win11 Ryzen 5 7535HS vs. Deg-7 Prototype)', fontsize=9.8, fontweight='bold', pad=8)
ax.grid(axis='y', linestyle='--', alpha=0.45, zorder=0)
ax.spines['top'].set_visible(False)
ax.spines['right'].set_visible(False)
plt.tight_layout()
plt.savefig(os.path.join(OUT_DIR, 'fig05_far_frr_thresholds.jpeg'), dpi=300, bbox_inches='tight', format='jpeg')
plt.close(fig)

# FIG 8 (fig06_attack_success_rates.jpeg): Prototype Suite vs Java Policy Unit Test (N = 7,050)
cats = ['Wrong Password\n(N = 3,000)', 'Replay Attack\n(N = 1,000)', 'Query Forgery\n(N = 1,000)', 'Token Theft\n(N = 2,000)', 'Emulator Drift\n(N = 50)']
n_counts = [3000, 1000, 1000, 2000, 50]
base_hits = [0, 0, 0, 2000, 50]
base_pct = [0.0, 0.0, 0.0, 100.0, 100.0]
strict_pct = [0.0, 0.0, 0.0, 0.0, 0.0]
y_idx = np.arange(len(cats))[::-1]
fig, ax = plt.subplots(figsize=(7.0, 4.7), dpi=300)
fig.patch.set_facecolor('white')
ax.set_facecolor('white')
ax.barh(y_idx + 0.17, base_pct, height=0.32, color='#dc2626', edgecolor='#0f172a', lw=1.0, label='Audited Prototype Fallback (real_test_suite.js)')
ax.barh(y_idx - 0.17, strict_pct, height=0.32, color='#0d9488', edgecolor='#0f172a', lw=1.0, label='Java Strict Policy Unit Test (Fixed by Construction)')
for yi, hits, tot, bp in zip(y_idx, base_hits, n_counts, base_pct):
    if bp > 50:
        ax.text(97.5, yi + 0.17, f"100.0% [{hits:,}/{tot:,}]", ha='right', va='center', fontsize=8.4, fontweight='bold', color='white')
    else:
        ax.text(1.8, yi + 0.17, f"0.0% [{hits:,}/{tot:,}]", ha='left', va='center', fontsize=8.4, fontweight='bold', color='#334155')
    ax.text(1.8, yi - 0.17, f"0.0% [0/{tot:,} unit test]", ha='left', va='center', fontsize=8.4, fontweight='bold', color='#0f766e')
ax.set_yticks(y_idx)
ax.set_yticklabels(cats, fontsize=9.2, fontweight='bold')
ax.set_xlim(0, 106)
ax.set_xlabel('Acceptance / Bypass Rate (%)', fontsize=10.2, fontweight='bold')
ax.set_title('Policy Unit Test vs. Prototype Fallback (N = 7,050 Deterministic Cases)', fontsize=10.6, fontweight='bold', pad=10)
ax.legend(loc='upper right', fontsize=8.0, frameon=True, facecolor='white', edgecolor='#cbd5e1')
ax.text(0.5, -0.17, "Caution: Same strict rule rejects 5/5 real same-GPU pairs in browser_12runs (tolerance uncalibrated; FRR unestablished).",
        transform=ax.transAxes, ha='center', va='top', fontsize=7.8, color='#991b1b', fontweight='bold')
ax.grid(axis='x', linestyle='--', alpha=0.45)
ax.spines['top'].set_visible(False)
ax.spines['right'].set_visible(False)
plt.tight_layout()
plt.savefig(os.path.join(OUT_DIR, 'fig06_attack_success_rates.jpeg'), dpi=300, bbox_inches='tight', format='jpeg')
plt.close(fig)

# FIG 9 (fig07_adversarial_trials.jpeg): Trial Counts Across Attack Categories (from test_suite_summary.json)
atk_sim = ts_data['test_results_by_category']['Attack Simulations']
atk_names = [a['test_name'].replace(' / Commitment Mismatch', '') for a in atk_sim]
atk_attempts = [a['attempts'] for a in atk_sim]
fig, ax = plt.subplots(figsize=(5.4, 4.4), dpi=300)
fig.patch.set_facecolor('white')
ax.set_facecolor('#f1f5f9')
x_a = np.arange(len(atk_names))
ax.bar(x_a - 0.18, atk_attempts, width=0.36, color='#2563eb', edgecolor='#0f172a', lw=1.0, label='Unit Test Cases')
ax.bar(x_a + 0.18, [0] * len(atk_names), width=0.36, color='#dc2626', edgecolor='#0f172a', lw=1.0, label='Java Policy Unit Failures (0)')
ax.set_xticks(x_a)
ax.set_xticklabels(atk_names, rotation=32, ha='right', fontsize=8.5)
ax.set_ylim(0, 3450)
ax.set_ylabel('Case Count', fontsize=10.0, fontweight='bold')
ax.set_title('Deterministic Unit-Test Case Counts (Fixed by Construction)', fontsize=10.2, fontweight='bold')
ax.legend(loc='upper right', fontsize=8.5, frameon=True, facecolor='white', edgecolor='#cbd5e1')
ax.grid(True, color='white', linestyle='-', linewidth=0.9)
ax.spines['top'].set_visible(False)
ax.spines['right'].set_visible(False)
plt.tight_layout()
plt.savefig(os.path.join(OUT_DIR, 'fig07_adversarial_trials.jpeg'), dpi=300, bbox_inches='tight', format='jpeg')
plt.close(fig)

print("SUCCESS: Regenerated all 11 figures (fig01..fig11) into", OUT_DIR)
