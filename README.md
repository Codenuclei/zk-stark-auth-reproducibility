# ZK-STARK Hardware-Bound Authentication — Reproducibility & Pure Java Verification Package

Companion verification repository for the revised **Frontiers in Computer Science** (*Section: Mobile and Ubiquitous Computing*) manuscript (*"ZK-STARK Hardware-Bound Authentication System"*).

## Scope & Intellectual Property Notice

To protect proprietary client/server web application code under institutional guidelines, the full web UI, server database bindings, and production Rust/WASM bundle are **kept private**. Instead, this public repository supplies everything required for independent cryptographic, mathematical, statistical, and empirical verification in **100% Pure JDK 17 Java** (zero third-party libraries, zero Python or Node.js required for verification):

1. **Executable Full Blinded-AIR + DEEP + FRI Cryptographic Engine ([verification/MinimalBlindStarkRef.java](verification/MinimalBlindStarkRef.java)):** Standalone **Pure JDK 17 Java** implementation executing both parameter sets end-to-end:
   - **32-round Davies-Meyer MiMC-17** password tag (`y_pub = MiMC17(s) + s mod p`, `p = 2^61 - 1`),
   - Three-column **Blinded-AIR** `(W_x, W_y, W_s)` over subgroup `H` (`|H| = 32`), masked with `Z_H(X) * B_*(X)` (`deg(B) = 4q + 4 > 4q + 2` opened points, uniform CSPRNG rejection sampling), AIR constraints `C1..C5`, quotient `Q(X)`, domain-separated SHA-256 Merkle trees (`0x00`/`0x01`), Fiat-Shamir `Transcript`, DEEP OOD challenge `z`, 6-term `F_0(X)`, and `r = 10` radix-2 FRI folds,
   - **Live PoC (`F_{p^2}`, `K = 1,024`, `N = 4,096`, `rho = 1/4`, `q = 36`):** Completeness, multi-login zero-knowledge unlinkability, wrong-password/OOD/FRI tamper rejection, and warmed JIT timings (`52.49 ± 4.14 ms` prove, `3.41 ± 0.64 ms` verify, `N = 10`),
   - **Live Target (`F_{p^4}`, `K = 1,024`, `N = 16,384`, `rho = 1/16`, `q = 43`):** Full live execution achieving `2^-82.24` (`< 2^-80`) classical Johnson soundness (`1,301.64 ± 53.59 ms` prove, `9.57 ± 1.68 ms` verify, `N = 10`) alongside exact Haböck (2022) breakdowns.
2. **Mathematical, Statistical & Telemetry Proofs ([verification/MathCryptoVerifier.java](verification/MathCryptoVerifier.java)):** Reproduces the unmasked degree-7 Lagrange secret-recovery attack (`P(0) = s`), `F_p` vs `F_{p^2}`/`F_{p^4}` 2-adicity, Clopper-Pearson 95% upper confidence bounds, Kish `M = 25` clustering sensitivity (`ICC = 0.05..1.00`), GBSR uniform-bin collision math (`2.0e-4` floor), DPI entropy bounds, and live JSON `Mean ± SD` audit of `data/`.
3. **Policy Ablation, Euclidean Fuzzy Match & Heartbeat Verification ([verification/StrictPinningAblation.java](verification/StrictPinningAblation.java)):** Reproduces the `N = 7,050` server attack ablation (eliminating all `2,050/7,050` permissive-fallback bypasses under strict pinning), multi-dimensional `Eq. (4)` Euclidean `L2` GBSR tolerance checking, and single-use nonce `HMAC-SHA256` heartbeat enforcement.
4. **Anonymized Telemetry Datasets (`data/`):**
   - `browser_12runs_anonymized.json`: Raw timing and anonymized hardware/GBSR metrics across 12 live browser sessions (`1,659.91 ± 993.61 ms` total; Chrome/Firefox on Windows & Linux).
   - `node_250_timings.json`: Aggregated statistics and 250 single-host Worker runs (`ZK mean = 27.07 ms`, `SD = 5.53 ms pop / 5.54 ms sample`; `CPU burst mean = 556.85 ms`, `SD = 76.69 ms pop / 76.84 ms sample`).
   - `test_suite_summary.json`: Summary test-suite output (`AUC = 0.9681`, `5%` EER threshold metrics).
5. **Formal Protocol Pseudocode & Table VIII Rubric ([spec/PROTOCOL_AND_WORKLOAD_SPEC.md](spec/PROTOCOL_AND_WORKLOAD_SPEC.md)):** Complete specification separating implemented Java PoC/Target execution from future WebAssembly browser bundling, plus exact `Yes / Part. / No` definitions.
6. **Optional Figure Plotting Helper ([figures/reproduce_paper_figures.py](figures/reproduce_paper_figures.py)):** Optional Python (`matplotlib`/`numpy`) script used solely to render the 11 vector-quality publication charts matching `fig01`–`fig11` byte-for-byte.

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
