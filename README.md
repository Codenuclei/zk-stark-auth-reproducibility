# ZK-STARK Hardware-Bound Authentication — Reproducibility & Pure Java Verification Package

Companion repository for the revised **Frontiers in Computer Science** (*Mobile and Ubiquitous Computing*)
manuscript *"ZK-STARK Hardware-Bound Authentication System"*.

## What this repository does and does not show

The browser prototype (`zkstark-web`, `gbsr-wasm`) is kept private under institutional IP rules, so
**end-to-end browser execution cannot be re-run from this repository**. What can be re-run is listed
below, together with what each artifact actually supports.

| Artifact | What it supports | What it does **not** support |
|---|---|---|
| `verification/MinimalBlindStarkRef.java` | A blinded DEEP-ALI + radix-2 FRI proof of knowledge of a Davies-Meyer MiMC-17 password tag over F_{p^2} (PoC) and F_{p^4} (target), p = 2^61 − 1. The proof is **bound to the server login challenge α**, uses salted Merkle leaves and a committed random masking polynomial R (deg R < K). Completeness, rejection of a replayed proof under a new challenge, wrong-password rejection, and rejection of cheating provers (false OOD value, false final constant) by the FRI checks. | Post-quantum security (61-bit elements: ≈2^61 classical / ≈2^30.5 Grover preimage bound on y_pub). Overall authentication strength above ≈2^61. Browser performance of this protocol: it has **not** been ported to the browser. |
| `verification/MathCryptoVerifier.java` | Haböck (2022) / BCIKS20 soundness terms (F_{p^4}: 2^−82.24, query-dominated), the degree-7 Lagrange break of the earlier prototype, Clopper-Pearson / Kish arithmetic, the BWTS bin-collision floor (2.0×10⁻⁴), entropy upper bounds, and summary statistics of the JSON data. | That the entropy bounds were measured (they are theoretical). Device identity: the 5 "repeat" groups are formed **by** identical `gpu_hash`. |
| `verification/StrictPinningAblation.java` | A **deterministic unit test** of the proposed strict-pinning policy function (7,050 hand-specified cases; outcomes fixed by construction) and a design-level HMAC heartbeat check. **Part B** applies the same policy to the real browser data: it rejects **5/5** genuine same-GPU re-logins. | Any attack-resistance rate or confidence interval (the cases are not a random sample). Behaviour of the prototype server, which did not enforce pinning. |
| `data/browser_12runs_anonymized.json` | 12 client-side runs (1 May 2026) of the **earlier degree-7 prototype**: local registration + workload burst + fingerprint capture, with no server verification. Numeric fields are identical to the original export; only usernames were anonymised and descriptive labels changed. `baseline_time_us` (35.7) was a constant in the collection script, not a measurement. | Login latency of the blinded protocol. Long-term stability. FAR/FRR. |
| `data/node_250_timings.json` | 250 single-machine Node runs of the earlier degree-7 prover and workload search (proof generation only; not verified by a server). | Device diversity (one physical machine). |
| `data/test_suite_summary.json` | Archived output of the prototype's JS test suite. Its attack section shows the prototype library **accepted** 2000/2000 cross-device and 50/50 emulator attempts. EER/FAR/FRR/AUC, entropy and latency entries were placeholders in the script and are **withdrawn**. | Any biometric or latency claim. |
| `spec/PROTOCOL_AND_WORKLOAD_SPEC.md` | Protocol pseudocode, workload description, and the Table VIII rubric. | — |

### Timing note
JDK timings depend on hardware and OS. On a single AMD Ryzen 5 7535HS laptop, the same code varied
2–3× between Windows 11 and Arch Linux. Always report the CPU and OS with any timing.
`MinimalBlindStarkRef.java` prints the host OS, core count and Java version.

## Run (JDK 17+, no external libraries)

```bash
java verification/MinimalBlindStarkRef.java   # blinded, challenge-bound DEEP/FRI over F_{p^2} and F_{p^4}
java verification/MathCryptoVerifier.java     # soundness terms, Lagrange break, statistics, JSON audit
java verification/StrictPinningAblation.java  # policy unit test + Part B on real browser data
```

Run from the repository root. `figures/reproduce_paper_figures.py` (matplotlib/numpy) re-renders figures.

## Revision history
- **Dec 2026 (this revision):** bound α into the Fiat-Shamir transcript (a replayed proof previously
  verified); FRI verifier now derives opened positions and checks the fold at the exact position;
  added salted leaves and a random masking polynomial for zero-knowledge; tamper tests now use
  cheating provers with consistent transcripts; the policy test is relabelled as a unit test and
  extended with a real-data check; README/spec scope statements corrected.
