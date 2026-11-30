package io.github.vladislavekimtcov.firetvquick;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.StringReader;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Security watch, the pure half: a snapshot of what an intruder with adb would change, the diff
 * of a snapshot against the accepted baseline, and the findings it reads as. {@link Watch} takes
 * the snapshots on the TV; quick/tests/WatchTest.java runs this on a computer.
 *
 * Snapshot keys, one fact each:
 *   pkg.&lt;name&gt;        signing certificate digest of an installed app, + " off" while disabled
 *   ver.&lt;name&gt;        its version code (an update, which is how a vendor's tracker comes back)
 *   sys.build / sys.adb_secure / sys.adb_port / sys.home   Fire OS build, adb key check, adb port, HOME app
 *   perm.&lt;pkg&gt;/&lt;perm&gt;   a powerful permission granted to a non-system app (pm grant over adb)
 *   op.&lt;pkg&gt;/&lt;op&gt;       a powerful app-op allowed for a non-system app
 *   doze.&lt;pkg&gt;        a non-system app exempt from battery limits (free to run in the background)
 *   bt.&lt;address&gt;      a paired Bluetooth device (its name)
 *   ca.&lt;alias&gt;        a user-installed CA certificate (its subject)
 *   net.dns / net.vpn  the router's DNS servers; whether a VPN (the DNS filter) is up
 *   set.&lt;ns&gt;.&lt;name&gt;  a watched setting's value ("" when unset)
 *   a11y.&lt;component&gt;   an enabled accessibility service
 *   notif.&lt;component&gt;  an enabled notification listener
 *   ime.&lt;id&gt;          an enabled input method (keyboard)
 *   admin.&lt;component&gt;  an active device admin
 * A snapshot also carries notes (installer, launcher icon, boot start) for apps it saw; notes
 * explain a finding but are not compared.
 */
public final class WatchCore {
    private WatchCore() {}

    public static final String PERM = "perm.", OP = "op.", DOZE = "doze.", BT = "bt.", CA = "ca.", NET = "net.";
    public static final String PKG = "pkg.", VER = "ver.", SYS = "sys.", META = "watch.", SET = "set.", A11Y = "a11y.", NOTIF = "notif.", IME = "ime.", ADMIN = "admin.";
    public static final String COUNT = "count", OFF = " off";
    /** Snapshot format; a baseline of another version is recorded again. */
    public static final String VERSION_KEY = META + "v", VERSION = "3";

    public static final class Snapshot {
        public final Map<String, String> facts = new TreeMap<>();
        public final Map<String, String> notes = new TreeMap<>();

        public int packages() {
            int n = 0;
            for (String k : facts.keySet()) if (k.startsWith(PKG)) n++;
            return n;
        }

        public void put(String key, String value) {
            facts.put(clean(key), clean(value == null ? "" : value));
        }

        /** Adds each entry of a colon-separated settings list ("a/b:c/d") under prefix. */
        public void putList(String prefix, String list) {
            if (list == null) return;
            for (String item : list.split(":")) {
                int semi = item.indexOf(';'); // input methods: "id;subtype"
                if (semi >= 0) item = item.substring(0, semi);
                item = item.trim();
                if (!item.isEmpty()) put(prefix + item, "1");
            }
        }
    }

    public static final class Finding {
        /** Stable id: the same change gives the same key on every scan. */
        public final String key;
        public final String text;

        Finding(String key, String text) {
            this.key = key;
            this.text = text;
        }

        @Override
        public String toString() {
            return text;
        }
    }

    /** Findings of current against baseline, most alarming first. */
    public static List<Finding> diff(Snapshot baseline, Snapshot current) {
        List<Finding> out = new ArrayList<>();
        int was = baseline.packages(), now = current.packages();
        if (now > was) out.add(new Finding(COUNT + "+" + now, "App count up: " + was + " → " + now));

        List<Finding> added = new ArrayList<>(), changed = new ArrayList<>(), removed = new ArrayList<>();
        for (Map.Entry<String, String> e : current.facts.entrySet()) {
            String k = e.getKey(), v = e.getValue();
            String old = baseline.facts.get(k);
            if (k.startsWith(META)) continue;
            if (old == null) {
                // A setting the baseline never recorded (a newer watch list) is not a change;
                // a new app's version is part of "New app".
                if (k.startsWith(SET) || k.startsWith(VER) || k.startsWith(SYS) || k.startsWith(NET)) continue;
                added.add(new Finding(k + "+", addedText(k, v, current.notes.get(k))));
            } else if (!old.equals(v)) {
                changed.add(new Finding(k + "=" + v, changedText(k, old, v)));
            }
        }
        for (String k : baseline.facts.keySet()) {
            // Grants vanish with their app (reported as "App removed"); a revoked grant is no threat.
            if (k.startsWith(SET) || k.startsWith(VER) || k.startsWith(SYS) || k.startsWith(META) || k.startsWith(NET)
                    || k.startsWith(PERM) || k.startsWith(OP) || k.startsWith(DOZE)
                    || current.facts.containsKey(k)) continue;
            removed.add(new Finding(k + "-", removedText(k)));
        }
        out.addAll(added);
        out.addAll(changed);
        out.addAll(removed);
        return out;
    }

    private static String addedText(String k, String v, String note) {
        String tail = note == null || note.isEmpty() ? "" : " · " + note;
        if (k.startsWith(PKG)) return (v.endsWith(OFF) ? "New app (off): " : "New app: ") + name(k, PKG) + tail;
        if (k.startsWith(PERM)) {
            String[] pp = name(k, PERM).split("/", 2);
            return "App granted " + shortPerm(pp.length > 1 ? pp[1] : "?") + ": " + pp[0];
        }
        if (k.startsWith(OP)) {
            String[] pp = name(k, OP).split("/", 2);
            return "App allowed to " + opLabel(pp.length > 1 ? pp[1] : "?") + ": " + pp[0];
        }
        if (k.startsWith(DOZE)) return "App exempt from battery limits (runs in background): " + name(k, DOZE);
        if (k.startsWith(BT)) return "New Bluetooth device paired: " + shown(v);
        if (k.startsWith(CA)) return "User CA certificate added (can read encrypted traffic): " + shown(v);
        if (k.startsWith(A11Y)) return "New accessibility service: " + name(k, A11Y);
        if (k.startsWith(NOTIF)) return "New notification reader: " + name(k, NOTIF);
        if (k.startsWith(IME)) return "New keyboard: " + name(k, IME);
        if (k.startsWith(ADMIN)) return "New device admin: " + name(k, ADMIN);
        return "New: " + k;
    }

    private static String changedText(String k, String old, String now) {
        if (k.startsWith(PKG)) {
            String a = old.replace(OFF, ""), b = now.replace(OFF, "");
            if (!a.equals(b)) return "App re-signed with another key: " + name(k, PKG);
            return now.endsWith(OFF) ? "App turned off: " + name(k, PKG) : "App turned back on: " + name(k, PKG);
        }
        if (k.startsWith(VER)) return "App updated: " + name(k, VER) + " (" + old + " → " + now + ")";
        if (k.equals(SYS + "build")) return "Fire OS changed: " + shown(now) + " (was " + shown(old) + ")";
        if (k.equals(SYS + "adb_secure")) return "1".equals(now) ? "ADB key check back on"
                : "ADB key check OFF: any computer can connect (ro.adb.secure=" + shown(now) + ")";
        if (k.equals(SYS + "adb_port")) return "ADB port changed: " + shown(now) + " (was " + shown(old) + ")";
        if (k.equals(SYS + "home")) return "HOME app changed: " + shown(now) + " (was " + shown(old) + ")";
        if (k.equals(NET + "dns")) return "Router DNS changed: " + shown(now) + " (was " + shown(old) + ")";
        if (k.equals(NET + "vpn")) return "down".equals(now) ? "DNS filter (VPN) is down: trackers aren't blocked" : "A VPN came up";
        if (k.startsWith(BT)) return "Bluetooth device renamed: " + shown(now) + " (was " + shown(old) + ")";
        if (k.startsWith(SET)) return "Setting " + name(k, SET) + " = " + shown(now) + " (was " + shown(old) + ")";
        return "Changed: " + k;
    }

    private static String removedText(String k) {
        if (k.startsWith(PKG)) return "App removed: " + name(k, PKG);
        if (k.startsWith(BT)) return "Bluetooth device unpaired: " + name(k, BT);
        if (k.startsWith(CA)) return "User CA certificate removed: " + name(k, CA);
        if (k.startsWith(A11Y)) return "Accessibility service off: " + name(k, A11Y);
        if (k.startsWith(NOTIF)) return "Notification reader off: " + name(k, NOTIF);
        if (k.startsWith(IME)) return "Keyboard removed: " + name(k, IME);
        if (k.startsWith(ADMIN)) return "Device admin removed: " + name(k, ADMIN);
        return "Gone: " + k;
    }

    private static String shortPerm(String p) {
        return p.startsWith("android.permission.") ? p.substring("android.permission.".length()) : p;
    }

    private static String opLabel(String op) {
        switch (op) {
            case "system_alert_window": return "draw over other apps";
            case "write_settings": return "change system settings";
            case "request_install_packages": return "install apps";
            case "get_usage_stats": return "see which apps you use";
            case "project_media": return "capture the screen";
            case "manage_external_storage": return "read all files";
            default: return op;
        }
    }

    private static String name(String k, String prefix) {
        return k.substring(prefix.length());
    }

    private static String shown(String v) {
        return v == null || v.isEmpty() ? "unset" : v;
    }

    private static String clean(String s) {
        return s.replace('\t', ' ').replace('\n', ' ').replace('\r', ' ');
    }

    /** One fact per line, "key\tvalue"; notes are not kept. */
    public static String write(Snapshot s) {
        StringBuilder b = new StringBuilder();
        for (Map.Entry<String, String> e : s.facts.entrySet()) {
            b.append(e.getKey()).append('\t').append(e.getValue()).append('\n');
        }
        return b.toString();
    }

    public static Snapshot read(String text) {
        Snapshot s = new Snapshot();
        if (text == null) return s;
        try (BufferedReader r = new BufferedReader(new StringReader(text))) {
            String line;
            while ((line = r.readLine()) != null) {
                int tab = line.indexOf('\t');
                if (tab <= 0) continue;
                s.facts.put(line.substring(0, tab), line.substring(tab + 1));
            }
        } catch (IOException e) {
            return s;
        }
        return s;
    }

    /** Keys of findings, for remembering which ones were already announced. */
    public static List<String> keys(List<Finding> findings) {
        if (findings.isEmpty()) return Collections.emptyList();
        List<String> out = new ArrayList<>();
        for (Finding f : findings) out.add(f.key);
        return out;
    }
}
