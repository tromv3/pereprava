package org.pereprava.mobile;

/** Owned by the VPN worker. Only a new TUN session gets a new restart budget. */
final class InternetRecovery {
    private int failures;
    private boolean used;

    void resetSeries() { failures = 0; }
    int failures() { return failures; }
    boolean used() { return used; }

    boolean record(int passed) {
        if (passed != 0) {
            resetSeries();
            return false;
        }
        if (used || ++failures < 3) return false;
        used = true;
        return true;
    }
}
