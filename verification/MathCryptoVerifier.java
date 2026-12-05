import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pure JDK 17 Mathematical, Statistical, and Empirical Telemetry Verifier.
 * Zero external dependencies. Reproduces cleanly:
 *   Part 1: Exact Clopper-Pearson UCBs, Rule-of-Three, and Kish M=25 clustering (N_eff).
 *   Part 2: Prototype degree-7 Lagrange interpolation breach (P(0) = s) & Habock (2022) soundness.
 *   Part 3: GBSR deterministic SHA-256 collision math & Data Processing Inequality entropy bounds.
 *   Part 4: Independent Mean +/- SD audit directly from data/browser_12runs_anonymized.json (N=12)
 *           and data/node_250_timings.json (N=250) matching Table I of the Frontiers manuscript.
 */
public final class MathCryptoVerifier {

    private static final long P = (1L << 61) - 1L;
    private static final BigInteger BIG_P = BigInteger.valueOf(P);
    private static final double LOG2 = Math.log(2.0);
    private static final double LOG10 = Math.log(10.0);

    static double clopperPearsonZeroUpper(double n, double conf, boolean twoSided) {
        double alpha = 1.0 - conf;
        double tail = twoSided ? (alpha / 2.0) : alpha;
        return 1.0 - Math.pow(tail, 1.0 / n);
    }

    static int twoAdicity(BigInteger n) {
        int k = 0;
        while (!n.testBit(0)) {
            n = n.shiftRight(1);
            k++;
        }
        return k;
    }

    static long hashToField(String input) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(input.getBytes(StandardCharsets.UTF_8));
            return new BigInteger(1, d).mod(BIG_P).longValue();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    static long evalPoly(long[] coeffs, long x) {
        BigInteger acc = BigInteger.ZERO;
        BigInteger xp = BigInteger.ONE;
        BigInteger bx = BigInteger.valueOf(x);
        for (long c : coeffs) {
            acc = acc.add(BigInteger.valueOf(c).multiply(xp)).mod(BIG_P);
            xp = xp.multiply(bx).mod(BIG_P);
        }
        return acc.longValue();
    }

    static long lagrangeEvalAtZero(long[] xs, long[] ys) {
        BigInteger sRec = BigInteger.ZERO;
        int k = xs.length;
        for (int i = 0; i < k; i++) {
            BigInteger xi = BigInteger.valueOf(xs[i]);
            BigInteger yi = BigInteger.valueOf(ys[i]);
            BigInteger num = BigInteger.ONE;
            BigInteger den = BigInteger.ONE;
            for (int j = 0; j < k; j++) {
                if (i == j) continue;
                BigInteger xj = BigInteger.valueOf(xs[j]);
                num = num.multiply(BIG_P.subtract(xj)).mod(BIG_P);
                den = den.multiply(xi.subtract(xj).mod(BIG_P)).mod(BIG_P);
            }
            BigInteger lam = num.multiply(den.modInverse(BIG_P)).mod(BIG_P);
            sRec = sRec.add(yi.multiply(lam)).mod(BIG_P);
        }
        return sRec.longValue();
    }

    static double[] meanSd(List<Double> vals) {
        double sum = 0.0;
        for (double v : vals) sum += v;
        double mean = sum / vals.size();
        double var = 0.0;
        for (double v : vals) var += (v - mean) * (v - mean);
        double sd = Math.sqrt(var / (vals.size() - 1));
        return new double[]{mean, sd};
    }

    static List<Double> extractJsonNumbers(String json, String keyRegex) {
        List<Double> out = new ArrayList<>();
        Matcher m = Pattern.compile("\"" + keyRegex + "\"\\s*:\\s*(-?\\d+(?:\\.\\d+)?)").matcher(json);
        while (m.find()) {
            out.add(Double.parseDouble(m.group(1)));
        }
        return out;
    }

    public static void main(String[] args) throws IOException {
        System.out.println("========================================================================");
        System.out.println("PART 1: EXACT CLOPPER-PEARSON, RULE-OF-THREE, AND CLUSTERING (M=25)");
        System.out.println("========================================================================");
        int[] trialCounts = {10000, 10350, 7050, 3000, 2000, 1000, 300, 50, 25};
        System.out.printf(Locale.US, "%10s | %14s | %14s | %15s | %14s%n",
                "k/N", "2-sided 95% CP", "1-sided 95% CP", "Rule of 3 (3/N)", "2-sided 99% CP");
        System.out.println("-".repeat(78));
        for (int n : trialCounts) {
            double cp2 = clopperPearsonZeroUpper(n, 0.95, true) * 100.0;
            double cp1 = clopperPearsonZeroUpper(n, 0.95, false) * 100.0;
            double r3 = (3.0 / n) * 100.0;
            double cp99 = clopperPearsonZeroUpper(n, 0.99, true) * 100.0;
            System.out.printf(Locale.US, "0/%-8d | %13.5f%% | %13.5f%% | %14.5f%% | %13.5f%%%n",
                    n, cp2, cp1, r3, cp99);
        }

        double pClaim = 0.0001;
        double confAt001 = (1.0 - Math.pow(1.0 - pClaim, 10000)) * 100.0;
        System.out.printf(Locale.US, "%nConfidence that true FAR < 0.01%% given 0/10,000 i.i.d.: %.4f%% (NOT >99.99%%)%n", confAt001);

        int mDevices = 25;
        int nTotal = 10000;
        double mCluster = (double) nTotal / mDevices;
        System.out.println("\nEffective Sample Size N_eff under clustering across M=25 devices (N=10,000, m=400):");
        for (double icc : new double[]{0.0, 0.01, 0.05, 0.10, 0.25, 0.50, 1.0}) {
            double deff = 1.0 + (mCluster - 1.0) * icc;
            double nEff = nTotal / deff;
            double cp2 = clopperPearsonZeroUpper(nEff, 0.95, true) * 100.0;
            double cp1 = clopperPearsonZeroUpper(nEff, 0.95, false) * 100.0;
            System.out.printf(Locale.US, "  ICC=%5.3f | DEFF=%7.2f | N_eff=%8.2f | 2-sided 95%% UB=%6.3f%% | 1-sided 95%% UB=%6.3f%%%n",
                    icc, deff, nEff, cp2, cp1);
        }
        int unorderedPairs = mDevices * (mDevices - 1) / 2;
        System.out.printf(Locale.US, "%nDistinct unordered pairs C(25,2)=%d: 2-sided 95%% CP UB=%.4f%%, 1-sided=%.4f%%%n",
                unorderedPairs,
                clopperPearsonZeroUpper(unorderedPairs, 0.95, true) * 100.0,
                clopperPearsonZeroUpper(unorderedPairs, 0.95, false) * 100.0);

        System.out.println("\n========================================================================");
        System.out.println("PART 2: PROTOTYPE ZK BREACH (LAGRANGE) & 2-ADICITY / FRI SOUNDNESS");
        System.out.println("========================================================================");
        System.out.println("2-adicity of |F_p^*|     = p - 1   : " + twoAdicity(BIG_P.subtract(BigInteger.ONE)));
        System.out.println("2-adicity of |F_{p^2}^*| = p^2 - 1 : " + twoAdicity(BIG_P.multiply(BIG_P).subtract(BigInteger.ONE)));
        System.out.println("2-adicity of |F_{p^4}^*| = p^4 - 1 : " + twoAdicity(BIG_P.pow(4).subtract(BigInteger.ONE)));

        String pw = "CorrectHorseBatteryStaple!";
        long sTrue = hashToField(pw);
        long[] coeffs = new long[8];
        coeffs[0] = sTrue;
        for (int i = 1; i < 8; i++) coeffs[i] = hashToField(pw + "_coef_" + i);
        long[] domain = new long[256];
        long[] evals = new long[256];
        for (int i = 0; i < 256; i++) {
            domain[i] = i + 1L;
            evals[i] = evalPoly(coeffs, domain[i]);
        }
        long challengeVal = new BigInteger("a1b2c3d4e5f60718293a4b5c6d7e8f90", 16).mod(BIG_P).longValue();
        long[] qx = new long[8];
        long[] qy = new long[8];
        for (int i = 0; i < 8; i++) {
            int idx = (int) ((challengeVal + i) % 256);
            qx[i] = domain[idx];
            qy[i] = evals[idx];
        }
        long sRecovered = lagrangeEvalAtZero(qx, qy);
        if (sRecovered != sTrue) throw new IllegalStateException("Lagrange exploit check failed!");
        System.out.println("Unmasked deg-7 Lagrange attack: true s = " + sTrue + ", recovered P(0) = " + sRecovered + ", exactMatch = true");

        System.out.println("\n========================================================================");
        System.out.println("PART 3: GBSR COLLISION FLOOR & DATA PROCESSING INEQUALITY (DPI)");
        System.out.println("========================================================================");
        double pOld = 1.0 / (50.0 * Math.pow(2.0, 32) * 100.0);
        double pTrueFloor = 1.0 / (50.0 * 100.0);
        System.out.printf(Locale.US, "Invalid deterministic factor product: %.6e (2^32 overstatement: %.2f orders)%n",
                pOld, 32.0 * LOG2 / LOG10);
        System.out.printf(Locale.US, "Corrected uniform 50x100 bin floor  : %.6e%n", pTrueFloor);
        for (int mDev : new int[]{25, 30, 100, 1000}) {
            double pairs = mDev * (mDev - 1) / 2.0;
            double expColl = pairs * pTrueFloor;
            double pOne = (1.0 - Math.exp(-expColl)) * 100.0;
            System.out.printf(Locale.US, "  %4d devices (%7.0f pairs): E[coll]=%.4f, P(>=1 collision)=%6.2f%%%n",
                    mDev, pairs, expColl, pOne);
        }
        double hGbsr = Math.log(50.0) / LOG2 + Math.log(100.0) / LOG2;
        System.out.printf(Locale.US, "DPI Sum Upper Bound (32-48 GPU + 20-30 WASM + 5-10 Plat + %.2f GBSR) = %.2f to %.2f bits%n",
                hGbsr, 32.0 + 20.0 + 5.0 + hGbsr, 48.0 + 30.0 + 10.0 + hGbsr);

        System.out.println("\n========================================================================");
        System.out.println("PART 4: LIVE JSON TELEMETRY VERIFICATION (N=12 BROWSER & N=250 NODE)");
        System.out.println("========================================================================");
        Path browserPath = Path.of("data", "browser_12runs_anonymized.json");
        Path nodePath = Path.of("data", "node_250_timings.json");
        if (Files.exists(browserPath) && Files.exists(nodePath)) {
            String bJson = Files.readString(browserPath, StandardCharsets.UTF_8);
            List<Double> bTotal = extractJsonNumbers(bJson, "total_ms");
            List<Double> bZk = extractJsonNumbers(bJson, "zk_phase_ms");
            List<Double> bGbsr = extractJsonNumbers(bJson, "gbsr_phase_ms");
            double[] stTotal = meanSd(bTotal);
            double[] stZk = meanSd(bZk);
            double[] stGbsr = meanSd(bGbsr);
            System.out.printf(Locale.US, "Browser N=%d: Total=%.2f +/- %.2f ms | ZK=%.2f +/- %.2f ms | GBSR=%.2f +/- %.2f ms%n",
                    bTotal.size(), stTotal[0], stTotal[1], stZk[0], stZk[1], stGbsr[0], stGbsr[1]);

            String nJson = Files.readString(nodePath, StandardCharsets.UTF_8);
            List<Double> nZk = extractJsonNumbers(nJson, "zk_proof_ms");
            List<Double> nGbsr = extractJsonNumbers(nJson, "gbsr_search_ms");
            double[] stNZk = meanSd(nZk);
            double[] stNGbsr = meanSd(nGbsr);
            double scalePop = Math.sqrt((nZk.size() - 1.0) / nZk.size());
            System.out.printf(Locale.US, "Node    N=%d (ddof=1): ZK=%.2f +/- %.2f ms | CPU Burst=%.2f +/- %.2f ms%n",
                    nZk.size(), stNZk[0], stNZk[1], stNGbsr[0], stNGbsr[1]);
            System.out.printf(Locale.US, "Node    N=%d (ddof=0): ZK=%.2f +/- %.2f ms | CPU Burst=%.2f +/- %.2f ms%n",
                    nZk.size(), stNZk[0], stNZk[1] * scalePop, stNGbsr[0], stNGbsr[1] * scalePop);
        } else {
            System.out.println("Dataset files not found relative to CWD; run from repo root.");
        }
    }
}
