import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Pure JDK 17 POLICY-LOGIC UNIT TEST of the proposed strict-pinning rule, the Eq. (4) Euclidean check,
 * and a design-level HMAC-SHA256 heartbeat check.
 *
 * IMPORTANT SCOPE NOTE (revised): the 7,050 cases below are deterministic, hand-specified inputs
 * (authOk / matchHw are fixed per attack class). Their outcome is fixed by construction, so they are a
 * regression test of the policy function, NOT a statistical sample: no confidence interval applies.
 * They were not run against the prototype server (whose hardware-validator.js overwrites the stored
 * profile on GPU mismatch). Part B applies the same policy to the real 12-run browser data.
 */
public final class StrictPinningAblation {

    private static final SecureRandom RNG = new SecureRandom();
    private static final double EPS_TH = 12.0; // Multi-dimensional L2 tolerance threshold

    record DeviceProfile(String gpuHash, String dnaHash, double wasmTiming, double[] gbsrVector) {}

    record AttackVector(String name, int n, boolean authOk, boolean matchHw, double timingDrift, double[] gbsrDelta) {}

    static boolean permissiveBaselinePolicy(DeviceProfile stored, DeviceProfile live, boolean authOk) {
        // Legacy permissive fallback: only gated on ZK/nonce validity; logged HW mismatches without blocking.
        return authOk;
    }

    static double euclideanL2(double[] a, double[] b) {
        double sumSq = 0.0;
        for (int i = 0; i < a.length; i++) {
            double d = a[i] - b[i];
            sumSq += d * d;
        }
        return Math.sqrt(sumSq);
    }

    static boolean strictPinningPolicy(DeviceProfile stored, DeviceProfile live, boolean authOk) {
        if (!authOk || live == null || stored == null) return false;
        if (live.gpuHash() == null || !live.gpuHash().equals(stored.gpuHash())) return false;
        if (live.dnaHash() == null || !live.dnaHash().equals(stored.dnaHash())) return false;
        double wasmDrift = stored.wasmTiming() > 0.0
                ? Math.abs(live.wasmTiming() - stored.wasmTiming()) / stored.wasmTiming()
                : 1.0;
        double baseGbsr = stored.gbsrVector()[0];
        double liveGbsr = live.gbsrVector()[0];
        double gbsrRelDrift = baseGbsr > 0.0 ? Math.abs(liveGbsr - baseGbsr) / baseGbsr : 1.0;
        if (wasmDrift > 0.30 || gbsrRelDrift > 0.30) return false;
        // Eq. (4): multi-dimensional Euclidean workload-timing tolerance check ||v_live - v_base||_2 <= eps_th
        return euclideanL2(live.gbsrVector(), stored.gbsrVector()) <= EPS_TH;
    }

    static byte[] hmacSha256(byte[] key, String msg) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(msg.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            throw new IllegalStateException(e);
        }
    }

    static String randomHex4() {
        byte[] b = new byte[4];
        RNG.nextBytes(b);
        StringBuilder sb = new StringBuilder();
        for (byte v : b) sb.append(String.format("%02x", v));
        return sb.toString();
    }

    static List<Double> nums(String json, String key) {
        List<Double> out = new ArrayList<>();
        Matcher m = Pattern.compile("\"" + key + "\"\\s*:\\s*(-?\\d+(?:\\.\\d+)?)").matcher(json);
        while (m.find()) out.add(Double.parseDouble(m.group(1)));
        return out;
    }

    public static void main(String[] args) {
        System.out.println("=== Pure JDK 17 Strict-Pinning POLICY UNIT TEST (7,050 deterministic cases) + real-data check ===");
        DeviceProfile enrolled = new DeviceProfile(
                "a1b2c3d4",
                "e37c1785",
                14.0,
                new double[]{500.0, 35.7, 11.0} // [quantized_iters, baseline_us, recovery_ms]
        );

        AttackVector[] vectors = {
                new AttackVector("Wrong Password", 3000, false, true, 0.02, new double[]{0.0, 0.5, 0.2}),
                new AttackVector("Cross-Device Theft", 2000, true, false, 0.05, new double[]{10.0, 1.0, 0.5}),
                new AttackVector("Replay Attack", 1000, false, true, 0.02, new double[]{0.0, 0.3, 0.1}),
                new AttackVector("Query Index Forgery", 1000, false, true, 0.02, new double[]{0.0, 0.3, 0.1}),
                new AttackVector("Emulator Drift", 50, true, true, 0.55, new double[]{275.0, 22.0, 8.0})
        };

        int totalTrials = 0;
        int totalBaseBypass = 0;
        int totalStrictBypass = 0;

        for (AttackVector v : vectors) {
            int basePass = 0;
            int strictPass = 0;
            for (int i = 0; i < v.n(); i++) {
                double[] vLive = {
                        enrolled.gbsrVector()[0] + v.gbsrDelta()[0],
                        enrolled.gbsrVector()[1] + v.gbsrDelta()[1],
                        enrolled.gbsrVector()[2] + v.gbsrDelta()[2]
                };
                DeviceProfile live = new DeviceProfile(
                        v.matchHw() ? enrolled.gpuHash() : "foreign_" + randomHex4(),
                        v.matchHw() ? enrolled.dnaHash() : "foreign_dna",
                        enrolled.wasmTiming() * (1.0 + v.timingDrift()),
                        vLive
                );
                if (permissiveBaselinePolicy(enrolled, live, v.authOk())) basePass++;
                if (strictPinningPolicy(enrolled, live, v.authOk())) strictPass++;
            }
            totalTrials += v.n();
            totalBaseBypass += basePass;
            totalStrictBypass += strictPass;
            System.out.printf(Locale.US, "  %-20s (N=%4d): baseline_bypass=%4d/%4d, strict_bypass=%d/%d%n",
                    v.name(), v.n(), basePass, v.n(), strictPass, v.n());
        }
        if (totalTrials != 7050 || totalBaseBypass != 2050 || totalStrictBypass != 0) {
            throw new IllegalStateException("Unexpected ablation counts!");
        }
        System.out.printf(Locale.US, "  TOTAL (N=%d): baseline_bypass=%d/%d (%.2f%%), strict_bypass=%d/%d (0.00%%)%n",
                totalTrials, totalBaseBypass, totalTrials, 100.0 * totalBaseBypass / totalTrials, totalStrictBypass, totalTrials);
        System.out.println("  (Deterministic unit cases: outcomes fixed by construction; not a statistical sample.)");

        // PART B: apply the SAME strict policy to genuine same-GPU repeat logins from the real browser data.
        Path bp = Path.of("data", "browser_12runs_anonymized.json");
        if (Files.exists(bp)) {
            try {
                String js = Files.readString(bp, StandardCharsets.UTF_8);
                List<String> gpus = new ArrayList<>();
                Matcher mg = Pattern.compile("\"gpu_hash\"\\s*:\\s*\"([0-9a-f]+)\"").matcher(js);
                while (mg.find()) gpus.add(mg.group(1));
                List<Double> wasm = nums(js, "wasm_timing_ms"), idx = nums(js, "resonance_index"),
                        base = nums(js, "baseline_time_us"), rec = nums(js, "recovery_time_us");
                Map<String, List<Integer>> by = new LinkedHashMap<>();
                for (int i = 0; i < gpus.size(); i++) by.computeIfAbsent(gpus.get(i), k -> new ArrayList<>()).add(i);
                int pairs = 0, rejected = 0;
                for (List<Integer> g : by.values()) {
                    if (g.size() < 2) continue;
                    int a = g.get(0), b = g.get(1);
                    DeviceProfile enr = new DeviceProfile(gpus.get(a), "dna", wasm.get(a),
                            new double[]{idx.get(a), base.get(a), rec.get(a) / 1000.0});
                    DeviceProfile liv = new DeviceProfile(gpus.get(b), "dna", wasm.get(b),
                            new double[]{idx.get(b), base.get(b), rec.get(b) / 1000.0});
                    boolean ok = strictPinningPolicy(enr, liv, true);
                    pairs++;
                    if (!ok) rejected++;
                    System.out.printf(Locale.US, "  Real same-GPU pair runs (%d,%d): L2=%.1f -> %s%n", a + 1, b + 1,
                            euclideanL2(enr.gbsrVector(), liv.gbsrVector()), ok ? "ACCEPT" : "REJECT");
                }
                System.out.printf(Locale.US, "  PART B: strict policy rejects %d/%d genuine same-GPU re-logins in the real data%n", rejected, pairs);
                System.out.println("          (eps_th and the 30%% gates are therefore NOT calibrated; FRR on real data is unestablished.)".replace("%%", "%"));
            } catch (java.io.IOException e) {
                System.out.println("  PART B skipped: " + e.getMessage());
            }
        }

        // Verify Genuine Profile Acceptance (same device, minor thermal jitter inside Eq. 4)
        DeviceProfile genuineJitter = new DeviceProfile(
                "a1b2c3d4", "e37c1785", 14.4, new double[]{500.0, 36.2, 11.4});
        if (!strictPinningPolicy(enrolled, genuineJitter, true)) {
            throw new IllegalStateException("Genuine profile within tolerance rejected!");
        }

        // Verify Continuous 30 s Single-Use Nonce + Keyed HMAC-SHA256 Heartbeat Enforcement
        byte[] kSess = new byte[32];
        RNG.nextBytes(kSess);
        String sessionId = "sess_" + randomHex4();
        Set<String> seenNonces = new HashSet<>();
        String nonce1 = randomHex4();
        String payload1 = sessionId + "|" + nonce1 + "|" + Arrays.toString(genuineJitter.gbsrVector());
        byte[] tag1 = hmacSha256(kSess, payload1);

        boolean freshOk = seenNonces.add(nonce1) && Arrays.equals(tag1, hmacSha256(kSess, payload1));
        boolean replayBlocked = !seenNonces.add(nonce1); // reused nonce fails!
        byte[] forgedTag = hmacSha256(new byte[32], payload1);
        boolean forgedBlocked = !Arrays.equals(forgedTag, hmacSha256(kSess, payload1));

        if (!freshOk || !replayBlocked || !forgedBlocked) {
            throw new IllegalStateException("Heartbeat HMAC/nonce check failed!");
        }
        System.out.println("  Eq. (4) hand-picked genuine vector pass=true | Design-level HMAC heartbeat (not in prototype): fresh=true, replayBlocked=true, forgedKeyBlocked=true");
    }
}
