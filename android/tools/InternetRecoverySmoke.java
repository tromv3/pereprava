package org.pereprava.mobile;

/** Run with InternetRecovery.java on a desktop JDK, without Android or network access. */
public final class InternetRecoverySmoke {
    public static void main(String[] args) {
        InternetRecovery recovery = new InternetRecovery();
        for (int passed : new int[]{1, 2, -1}) {
            if (recovery.record(0) || recovery.record(0) || recovery.record(passed)
                    || recovery.failures() != 0) throw new AssertionError("interrupted series");
        }
        if (recovery.record(0) || recovery.record(0)) throw new AssertionError("early retry");
        recovery.resetSeries(); // Network changed or monitoring stopped.
        if (recovery.record(0) || recovery.record(0) || !recovery.record(0))
            throw new AssertionError("third consecutive failure");
        recovery.resetSeries(); // Rebinding Xray keeps the same TUN.
        for (int passed : new int[]{0, 0, 0, 2, 0, 0, 0}) {
            if (recovery.record(passed)) throw new AssertionError("repeated restart");
        }
        if (!recovery.used() || new InternetRecovery().used()) throw new AssertionError("session budget");
        System.out.println("PASS: consecutive failures and one restart per tunnel");
    }
}
