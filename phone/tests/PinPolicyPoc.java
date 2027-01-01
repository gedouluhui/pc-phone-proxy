package com.luhui.phoneproxy;

import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;

/** Pure-JVM proof for sticky AI pin invariants (no Android SDK required). */
public final class PinPolicyPoc {
    private static int cases = 0;
    private static int failed = 0;

    public static void main(String[] args) {
        check("ok-resets-fails", PinPolicy.nextFails(7, "ok") == 0);
        check("err-adds-1", PinPolicy.nextFails(0, "err") == 1 && PinPolicy.nextFails(1, "err") == 2);
        check("bad-adds-2", PinPolicy.nextFails(0, "bad") == 2);
        check("single-err-no-switch", !PinPolicy.shouldSwitch(PinPolicy.nextFails(0, "err")));
        check("two-err-no-switch", !PinPolicy.shouldSwitch(PinPolicy.nextFails(1, "err")));
        check("three-err-switch", PinPolicy.shouldSwitch(PinPolicy.nextFails(2, "err")));
        check("one-bad-not-yet", !PinPolicy.shouldSwitch(PinPolicy.nextFails(0, "bad")));
        check("two-bad-switch", PinPolicy.shouldSwitch(PinPolicy.nextFails(2, "bad")));
        check("bad-then-err-switch", PinPolicy.shouldSwitch(PinPolicy.nextFails(2, "err")));

        check("err-never-revokes-whitelist", !PinPolicy.revokesWhitelist("err"));
        check("bad-revokes-whitelist", PinPolicy.revokesWhitelist("bad"));
        check("ok-grants-whitelist", PinPolicy.grantsWhitelist("ok") && !PinPolicy.grantsWhitelist("err"));

        check("firstAvailable-deterministic-order",
                "b".equals(PinPolicy.firstAvailable(Arrays.asList("z", "b", "a"),
                        new HashSet<>(Arrays.asList("a", "b")))));
        check("firstAvailable-null-when-none",
                PinPolicy.firstAvailable(Arrays.asList("x"), new HashSet<>(Arrays.asList("y"))) == null);

        List<String> mixed = PinPolicy.interleaveGateCandidates(
                Arrays.asList("pin1", "pin2"), Arrays.asList("ok1", "ok2", "pin1"),
                Arrays.asList("new1", "new2", "new3"), 6);
        check("gate-pins-first", mixed.get(0).equals("pin1") && mixed.get(1).equals("pin2"));
        check("gate-dedupes-pins-in-ok", count(mixed, "pin1") == 1);
        check("gate-interleaves-new-and-ok", mixed.contains("new1") && mixed.contains("ok1"));
        check("gate-respects-max", mixed.size() == 6);

        Map<String, String> r = new HashMap<>();
        r.put("google", "t1");
        Map<String, String> same = new HashMap<>();
        same.put("google", "t1");
        Map<String, String> diff = new HashMap<>();
        diff.put("google", "t2");
        check("pins-unchanged-equal", PinPolicy.pinsUnchanged(r, same));
        check("pins-changed-not-equal", !PinPolicy.pinsUnchanged(r, diff));

        System.out.println("{\"cases\":" + cases + ",\"failed\":" + failed + "}");
        if (failed > 0) System.exit(1);
    }

    private static int count(List<String> list, String x) {
        int n = 0;
        for (String s : list) if (x.equals(s)) n++;
        return n;
    }

    private static void check(String name, boolean ok) {
        cases++;
        if (!ok) failed++;
        System.out.println((ok ? "PASS " : "FAIL ") + name);
    }
}
