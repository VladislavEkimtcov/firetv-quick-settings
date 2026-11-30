package io.github.vladislavekimtcov.firetvquick;

import java.util.List;

/** Host test for WatchCore: snapshot round trip and the findings a diff reads as. */
public final class WatchTest {
    private static void check(boolean ok, String name) {
        if (!ok) throw new AssertionError(name);
    }

    private static WatchCore.Snapshot base() {
        WatchCore.Snapshot s = new WatchCore.Snapshot();
        s.put("pkg.com.amazon.tv.launcher", "aaaa");
        s.put("pkg.tv.dumbtv.home", "bbbb");
        s.put("set.global.http_proxy", null);
        s.put("set.secure.default_input_method", "com.amazon.tv.ime/.FireTVIME");
        s.putList("a11y.", "tv.dumbtv.home/tv.dumbtv.home.Guard");
        s.putList("ime.", "com.amazon.tv.ime/.FireTVIME;123");
        s.put("admin.com.amazon.tv.parentalcontrols/.PCONAdminReceiver", "1");
        return s;
    }

    public static void main(String[] args) {
        WatchCore.Snapshot b = base();
        check(b.packages() == 2, "two packages");
        check(b.facts.containsKey("ime.com.amazon.tv.ime/.FireTVIME"), "ime subtype stripped");

        // Round trip; notes are not stored.
        b.notes.put("pkg.tv.dumbtv.home", "via adb");
        WatchCore.Snapshot rt = WatchCore.read(WatchCore.write(b));
        check(rt.facts.equals(b.facts), "round trip");
        check(rt.notes.isEmpty(), "notes not stored");

        // Nothing changed.
        check(WatchCore.diff(b, base()).isEmpty(), "same state, no findings");

        // A drive-by install: hidden app via adb, an accessibility service, a proxy.
        WatchCore.Snapshot now = base();
        now.put("pkg.com.ufo.miner", "cccc");
        now.notes.put("pkg.com.ufo.miner", "via adb, no icon, starts at boot");
        now.putList("a11y.", "tv.dumbtv.home/tv.dumbtv.home.Guard:com.ufo.miner/.Svc");
        now.put("set.global.http_proxy", "10.0.0.66:8080");
        List<WatchCore.Finding> f = WatchCore.diff(b, now);
        check(f.size() == 4, "four findings: " + f);
        check(f.get(0).text.equals("App count up: 2 → 3"), "count first: " + f.get(0));
        check(f.get(1).text.equals("New accessibility service: com.ufo.miner/.Svc"), "a11y: " + f.get(1));
        check(f.get(2).text.equals("New app: com.ufo.miner · via adb, no icon, starts at boot"), "app: " + f.get(2));
        check(f.get(3).text.equals("Setting global.http_proxy = 10.0.0.66:8080 (was unset)"), "proxy: " + f.get(3));
        // Keys are stable from scan to scan.
        check(WatchCore.keys(f).equals(WatchCore.keys(WatchCore.diff(b, now))), "stable keys");

        // Re-signed app and a removal; count did not go up.
        WatchCore.Snapshot swap = base();
        swap.put("pkg.tv.dumbtv.home", "ffff");
        swap.facts.remove("pkg.com.amazon.tv.launcher");
        List<WatchCore.Finding> g = WatchCore.diff(b, swap);
        check(g.size() == 2, "two findings: " + g);
        check(g.get(0).text.equals("App re-signed with another key: tv.dumbtv.home"), "resign: " + g.get(0));
        check(g.get(1).text.equals("App removed: com.amazon.tv.launcher"), "removed: " + g.get(1));

        // A setting the baseline never saw (newer watch list) is not a finding.
        WatchCore.Snapshot newer = base();
        newer.put("set.global.private_dns_mode", "hostname");
        check(WatchCore.diff(b, newer).isEmpty(), "unknown setting ignored");

        // Amazon's kind: an app turned back on, an app updated, a Fire OS update.
        WatchCore.Snapshot b2 = base();
        b2.put("pkg.com.amazon.device.telemetry.emitter", "dddd" + WatchCore.OFF);
        b2.put("ver.com.amazon.tv.launcher", "100");
        b2.put("sys.build", "RS8185.3885N");
        WatchCore.Snapshot amz = base();
        amz.put("pkg.com.amazon.device.telemetry.emitter", "dddd");
        amz.put("ver.com.amazon.tv.launcher", "101");
        amz.put("sys.build", "RS8190.1N");
        List<WatchCore.Finding> h = WatchCore.diff(b2, amz);
        check(h.size() == 3, "three findings: " + h);
        check(h.get(0).text.equals("App turned back on: com.amazon.device.telemetry.emitter"), "on: " + h.get(0));
        check(h.get(1).text.equals("Fire OS changed: RS8190.1N (was RS8185.3885N)"), "build: " + h.get(1));
        check(h.get(2).text.equals("App updated: com.amazon.tv.launcher (100 → 101)"), "update: " + h.get(2));
        // Turned off is reported too; a new app's version is not a separate finding.
        WatchCore.Snapshot off = base();
        off.put("pkg.tv.dumbtv.home", "bbbb" + WatchCore.OFF);
        off.put("pkg.x.new", "eeee" + WatchCore.OFF);
        off.put("ver.x.new", "1");
        List<WatchCore.Finding> o = WatchCore.diff(b, off);
        check(o.size() == 3, "count, new, off: " + o);
        check(o.get(1).text.equals("New app (off): x.new"), "new off: " + o.get(1));
        check(o.get(2).text.equals("App turned off: tv.dumbtv.home"), "off: " + o.get(2));

        System.out.println("WatchTest ok");
    }
}
