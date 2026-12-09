# ZK-STARK Hardware-Bound Authentication — Reproducibility & Pure Java Verification Package

Companion verification repository for the revised **Frontiers in Computer Science** (*Section: Mobile and Ubiquitous Computing*) manuscript (*"ZK-STARK Hardware-Bound Authentication System"*).

## Scope, IP Boundaries & What Can Be Independently Reproduced

To protect proprietary client/server web application code under institutional IP guidelines, the full browser UI (`zkstark-web`), production server database bindings, and production Rust/WASM bundle (`gbsr-wasm`) are **kept private**. Consequently, **end-to-end live browser execution cannot be re-run from this repository alone**. Instead, all cryptographic, mathematical, statistical, dataset-audit, and policy-ablation claims run independently in **100% Pure JDK 17 Java** (zero external libraries):

1. **Full Blinded-AIR + DEEP + FRI Cryptographic Engine ([verification/MinimalBlindStarkRef.java](verification/MinimalBlindStarkRef.java)):** Executes **both** $\mathbb{F}_{p^2}$ (`K=1,024, N=4,096, q=36`, `52.49 ± 4.14 ms` prove / `3.41 ± 0.64 ms` verify) and target $\mathbb{F}_{p^4}$ (`K=1,024, N=16,384, q=43`, `2^-82.24` classical FRI soundness, `1,301.64 ± 53.59 ms` prove / `9.57 ± 1.68 ms` verify) end-to-end over `p = 2^61 - 1` (Davies-Meyer MiMC-17, 3-column AIR `C1..C5`, `Q(X)`, `deg B = 4q + 4`, domain-separated SHA-256 Merkle trees, DEEP OOD `z`, `r = 10` FRI folds). *Note: at 61-bit prototype elements (`2^30.5` Grover preimage bound), this prototype is NOT post-quantum at 128-bit PQ strength.*
2. **Mathematical, Statistical, Soundness & Telemetry Auditor ([verification/MathCryptoVerifier.java](verification/MathCryptoVerifier.java)):** Reproduces intermediate Haböck (2022) / BCIKS20 soundness values (`sum|D_i|^2`, `theta_m`, `eps_commit`, `eps_ood`, `eps_query`), deg-7 Lagrange attack (`P(0) = s`), Clopper-Pearson UCBs, Kish `M = 25` clustering, BWTS (formerly GBSR) collision floor (`2.0e-4`), DPI bounds, nested 12-run browser latency decomposition (`total = 1,659.91 ms = zk_phase 1,500.64 ms [wrapping 1,401.01 ms BWTS] + hw_phase 159.27 ms`), and 5-pair same-day GPU repeatability vs. timing drift.
3. **Policy Ablation, Euclidean `Eq. (4)` & Heartbeat Verifier ([verification/StrictPinningAblation.java](verification/StrictPinningAblation.java)):** Reproduces all `N = 7,050` attack vectors (`2,050/7,050` permissive baseline bypasses vs. `0/7,050` strict-pinning bypasses), `Eq. (4)` Euclidean `L2` tolerance checking, and `HMAC-SHA256` single-use nonce heartbeat enforcement.
4. **Telemetry Datasets (`data/`):**
   - `browser_12runs_anonymized.json`: Raw phase timings & same-day repeat GPU data across 12 live browser sessions.
   - `node_250_timings.json`: 250 single-host Worker runs (`27.07 ± 5.54 ms` sample SD ZK, `556.85 ± 76.84 ms` CPU burst).
   - `test_suite_summary.json`: Archived JS test-suite counts (`N = 7,050` attack suite; legacy hardcoded `5.00% EER` and `0.9681 AUC` placeholders are explicitly marked **withdrawn from empirical claims**).
5. **Protocol Pseudocode & Reproducibility Ledger ([spec/PROTOCOL_AND_WORKLOAD_SPEC.md](spec/PROTOCOL_AND_WORKLOAD_SPEC.md)).**
6. **Optional Figure Regeneration ([figures/reproduce_paper_figures.py](figures/reproduce_paper_figures.py)):** Renders all 11 publication figures (`matplotlib`/`numpy`) strictly from verified data and Java benchmarks (`fig03`–`fig05` show measured 12-run overlap, 5-pair GPU repeatability/drift, and runtime scaling—replacing retired unverified EER/ROC plots).

## Quick Verification Commands (Pure JDK 17+)

Requires **Java JDK 17+** (`java -version`; zero external JARs or packages needed). Run from the repository root:

```bash
# 1. Execute full Blinded-AIR + DEEP + Radix-2 FRI (both F_{p^2} PoC and F_{p^4} Target) + JIT benchmark
java verification/MinimalBlindStarkRef.java

# 2. Verify Clopper-Pearson CIs, Kish M=25 bounds, Lagrange exploit, GBSR collisions & Table I JSON stats
java verification/MathCryptoVerifier.java

# 3. Verify Strict-Pinning vs Baseline Ablation (N = 7,050), Eq. (4) Euclidean L2 & HMAC Heartbeat
java verification/StrictPinningAblation.java
```
