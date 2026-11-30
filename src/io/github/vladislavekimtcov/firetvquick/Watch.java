package io.github.vladislavekimtcov.firetvquick;

import android.app.admin.DevicePolicyManager;
import android.content.BroadcastReceiver;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.database.ContentObserver;
import android.graphics.PixelFormat;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.PowerManager;
import android.provider.Settings;
import android.util.Log;
import android.view.Gravity;
import android.view.View;
import android.view.WindowManager;
import android.widget.TextView;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Security watch: a light intrusion alarm for a TV that keeps network adb open. Off until
 * install.sh --watch turns it on. While on, it runs inside {@link Tint} and compares the TV with
 * the state the owner last accepted:
 * - apps installed, removed, updated, turned on or off, or re-signed with another key (the app
 *   count going up first), and the Fire OS build: a vendor's tracker is spyware too;
 * - the TV health check ({@link Health}, expected.conf: debloated apps back on, settings reset);
 * - accessibility services, notification readers, keyboards and device admins added;
 * - proxy, private DNS, always-on VPN, install-verifier and wireless-debugging settings.
 * It rescans when a package changes, when a watched setting changes, and every 5 minutes (it
 * lives in memory anyway; a scan costs about 0.35 s of CPU). A new finding pops up a card in the
 * panel's style over whatever is on screen (or at the next screen-on) and is written to
 * /sdcard/Android/media/io.github.vladislavekimtcov.firetvquick/watch.log. The cog panel's
 * TV health row lists the findings and the health issues; pressing OK past the last one accepts
 * the findings (health issues stay until the TV matches expected.conf again).
 *
 * Limits: anyone holding adb can switch this off or uninstall it. It catches the drive-by kind
 * (worms that install a hidden app over port 5555), not someone who knows it is here.
 */
final class Watch {
    static final String ON = "watch_on", SINCE = "watch_since", SHOWN = "watch_shown", EVENTS = "watch_events";
    /** Findings a computer adds (quick/tools or the HQ's adb audit), one per line; read each scan. */
    static final String EXTERNAL = "external-findings.txt", EXTERNAL_ACCEPT = "external-accept.txt";
    private static final String BASELINE = "watch-baseline.txt";
    private static final long PERIOD_MS = 5 * 60 * 1000L, SETTLE_MS = 3000;
    private static final int TYPE_APPLICATION_OVERLAY = 2038;

    /** Watched settings: "namespace.name". */
    static final String[] SETTINGS = {
            "global.http_proxy", "global.global_http_proxy_host", "global.global_http_proxy_port",
            "global.global_http_proxy_pac", "global.private_dns_mode", "global.private_dns_specifier",
            "global.adb_wifi_enabled", "global.package_verifier_enable", "global.verifier_verify_adb_installs",
            "secure.install_non_market_apps", "secure.default_input_method", "secure.always_on_vpn_app",
            "secure.always_on_vpn_lockdown",
    };
    private static final String[] LISTS = {
            "secure.enabled_accessibility_services", "secure.enabled_notification_listeners",
            "secure.enabled_input_methods",
    };

    private static volatile List<WatchCore.Finding> findings = Collections.emptyList();
    private static volatile List<String> health = Collections.emptyList();
    private static volatile int packages;
    private static volatile Runnable listener;

    private final Context context;
    private final Handler ui;
    private HandlerThread thread;
    private Handler work;
    private final Alert alert;
    private boolean pendingBanner;
    private final Runnable scan = this::scan;
    private final Runnable periodic = new Runnable() {
        @Override
        public void run() {
            scan();
            work.postDelayed(this, PERIOD_MS);
        }
    };
    private final BroadcastReceiver packagesChanged = new BroadcastReceiver() {
        @Override
        public void onReceive(Context c, Intent intent) {
            soon();
        }
    };
    private final BroadcastReceiver screenOn = new BroadcastReceiver() {
        @Override
        public void onReceive(Context c, Intent intent) {
            if (pendingBanner) showBanner();
        }
    };
    private ContentObserver settingsChanged;

    Watch(Context context, Handler ui) {
        this.context = context;
        this.ui = ui;
        this.alert = new Alert(context, ui);
    }

    static boolean enabled(Context c) {
        return Tint.prefs(c).getBoolean(ON, false);
    }

    static List<WatchCore.Finding> findings() {
        return findings;
    }

    /** expected.conf drift from the last scan (see {@link Health}). */
    static List<String> health() {
        return health;
    }

    static int packageCount() {
        return packages;
    }

    /** Called on the main thread after every scan while set; the panel sets it while open. */
    static void setListener(Runnable r) {
        listener = r;
    }

    void start() {
        if (!enabled(context) || work != null) return;
        thread = new HandlerThread("watch");
        thread.start();
        work = new Handler(thread.getLooper());
        IntentFilter pf = new IntentFilter();
        pf.addAction(Intent.ACTION_PACKAGE_ADDED);
        pf.addAction(Intent.ACTION_PACKAGE_REMOVED);
        pf.addAction(Intent.ACTION_PACKAGE_REPLACED);
        pf.addAction(Intent.ACTION_PACKAGE_CHANGED);
        pf.addDataScheme("package");
        context.registerReceiver(packagesChanged, pf, null, work);
        context.registerReceiver(screenOn, new IntentFilter(Intent.ACTION_SCREEN_ON), null, ui);
        settingsChanged = new ContentObserver(work) {
            @Override
            public void onChange(boolean selfChange) {
                soon();
            }
        };
        for (String s : SETTINGS) observe(s);
        for (String s : LISTS) observe(s);
        // The health check's settings too, so Amazon resetting one alerts within seconds.
        Health.Expected exp = Health.loadExpected(new File(Health.CONF_FILE));
        if (exp != null) for (String k : exp.settings.keySet()) observe(k.replace(':', '.'));
        observe("secure." + Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);
        // Right after boot the DNS filter and Wi-Fi are still coming up: give them 3 minutes.
        long sinceBoot = android.os.SystemClock.elapsedRealtime();
        work.postDelayed(periodic, sinceBoot < 10 * 60 * 1000L ? 3 * 60 * 1000L : 0);
        Log.i(Tint.TAG, "watch: on");
    }

    void stop() {
        if (work == null) return;
        try {
            context.unregisterReceiver(packagesChanged);
            context.unregisterReceiver(screenOn);
        } catch (IllegalArgumentException ignored) {}
        context.getContentResolver().unregisterContentObserver(settingsChanged);
        work.removeCallbacksAndMessages(null);
        thread.quitSafely();
        work = null;
        ui.post(this::hideBanner);
    }

    /** Scans now on the watch thread (the panel calls it when it opens). */
    void rescan() {
        if (work != null) work.post(scan);
    }

    /** Takes the current state as normal: it becomes the baseline and the findings clear. */
    void accept() {
        if (work == null) return;
        work.post(() -> {
            WatchCore.Snapshot now = snapshot();
            List<WatchCore.Finding> was = findings;
            saveBaseline(now);
            Set<String> shown = new HashSet<>();
            for (String d : health) shown.add("health:" + d);
            Tint.prefs(context).edit().putStringSet(SHOWN, shown).remove(EVENTS).apply();
            acceptExternal();
            log("accepted " + was.size() + " finding(s); baseline " + now.packages() + " apps");
            publish(Collections.<WatchCore.Finding>emptyList(), now.packages());
            ui.post(() -> {
                popItems = null;
                hideBanner();
            });
        });
    }

    private void soon() {
        work.removeCallbacks(scan);
        work.postDelayed(scan, SETTLE_MS);
    }

    private void observe(String key) {
        int dot = key.indexOf('.');
        String ns = dot < 0 ? "" : key.substring(0, dot), name = key.substring(dot + 1);
        if (dot < 0) {
            ns = "secure";
            name = key;
        }
        Uri uri = "global".equals(ns) ? Settings.Global.getUriFor(name)
                : "system".equals(ns) ? Settings.System.getUriFor(name) : Settings.Secure.getUriFor(name);
        context.getContentResolver().registerContentObserver(uri, false, settingsChanged);
    }

    private void scan() {
        long t0 = android.os.SystemClock.currentThreadTimeMillis();
        scanOnce();
        Log.i(Tint.TAG, "watch: scan " + packages + " apps, " + (findings.size() + health.size())
                + " standing, " + (android.os.SystemClock.currentThreadTimeMillis() - t0) + " ms CPU");
    }

    private void scanOnce() {
        WatchCore.Snapshot now = snapshot();
        WatchCore.Snapshot base = loadBaseline();
        if (base == null) {
            saveBaseline(now);
            log("baseline recorded: " + now.packages() + " apps");
            health = Collections.unmodifiableList(new ArrayList<>(healthIssues(context)));
            publish(Collections.<WatchCore.Finding>emptyList(), now.packages());
            return;
        }
        if (!WatchCore.VERSION.equals(base.facts.get(WatchCore.VERSION_KEY))) {
            saveBaseline(now);
            log("baseline recorded again for watch format " + WatchCore.VERSION + ": " + now.packages() + " apps");
            base = now;
        }
        List<String> drift = healthIssues(context);
        List<WatchCore.Finding> found = new ArrayList<>();
        for (WatchCore.Finding f : WatchCore.diff(base, now)) {
            // A debloated app turned back on is already a health issue ("Package enabled: ...").
            if (f.text.startsWith("App turned back on: ")
                    && drift.contains("Package enabled: " + f.text.substring("App turned back on: ".length()))) continue;
            found.add(f);
        }
        List<String> standing = new ArrayList<>(drift);
        // A computer's findings (the AirPlay Fixer's ADB audit) can be accepted here too.
        for (String x : external()) found.add(new WatchCore.Finding("ext:" + x, x));
        for (String ev : events()) found.add(0, new WatchCore.Finding("event:" + ev, eventText(ev)));
        List<WatchCore.Finding> alarms = new ArrayList<>(found);
        for (String d : standing) alarms.add(new WatchCore.Finding("health:" + d, d));
        SharedPreferences p = Tint.prefs(context);
        Set<String> shown = new HashSet<>(p.getStringSet(SHOWN, Collections.<String>emptySet()));
        List<WatchCore.Finding> fresh = new ArrayList<>();
        Set<String> keep = new HashSet<>();
        for (WatchCore.Finding f : alarms) {
            keep.add(f.key);
            if (!shown.contains(f.key)) fresh.add(f);
        }
        shown.retainAll(keep);
        for (WatchCore.Finding f : fresh) {
            shown.add(f.key);
            log("ALERT " + f.text);
        }
        p.edit().putStringSet(SHOWN, shown).apply();
        if (alarms.isEmpty() && !(findings.isEmpty() && health.isEmpty())) log("back to the accepted state");
        health = Collections.unmodifiableList(standing);
        publish(found, now.packages());
        if (fresh.isEmpty()) {
            // Keep a pop-up waiting for screen-on in step with what still stands.
            final List<String> items = popItems(fresh, alarms);
            final int total = alarms.size();
            ui.post(() -> {
                if (total == 0) {
                    popItems = null;
                    hideBanner();
                } else if (pendingBanner) {
                    popItems = items;
                    popTotal = total;
                }
            });
        } else {
            final List<String> items = popItems(fresh, alarms);
            final int total = alarms.size();
            ui.post(() -> {
                popItems = items;
                popTotal = total;
                showBanner();
            });
        }
    }

    private void publish(List<WatchCore.Finding> found, int count) {
        findings = Collections.unmodifiableList(new ArrayList<>(found));
        packages = count;
        Runnable l = listener;
        if (l != null) ui.post(l);
    }

    /** The TV health check against expected.conf; empty when there is no such file. */
    static List<String> healthIssues(Context c) {
        File conf = new File(Health.CONF_FILE);
        if (!conf.exists()) return Collections.emptyList();
        Health.Expected exp = Health.loadExpected(conf);
        if (exp == null) return Collections.singletonList("Could not parse expected.conf");
        Health.Actual act = new Health.Actual();
        act.build = Build.DISPLAY != null ? Build.DISPLAY : Build.ID;
        act.accessibility = Settings.Secure.getString(c.getContentResolver(), Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);
        PackageManager pm = c.getPackageManager();
        for (String pkg : exp.disabledPackages) {
            try {
                ApplicationInfo info = pm.getApplicationInfo(pkg, 0);
                if (info.enabled) act.enabledPackages.add(pkg);
                else act.disabledPackages.add(pkg);
            } catch (PackageManager.NameNotFoundException e) {
                act.disabledPackages.add(pkg);
            }
        }
        for (String key : exp.settings.keySet()) {
            String val = readSetting(c, key);
            if (val != null) act.settings.put(key, val);
        }
        return Health.check(exp, act);
    }

    /** "secure.name", "global:name", "system.name"; a bare name is secure. */
    private static String readSetting(Context c, String key) {
        String ns = "secure", name = key;
        int sep = key.indexOf(':') >= 0 ? key.indexOf(':') : key.indexOf('.');
        if (sep > 0) {
            ns = key.substring(0, sep).toLowerCase(Locale.US);
            name = key.substring(sep + 1);
        }
        switch (ns) {
            case "global": return Settings.Global.getString(c.getContentResolver(), name);
            case "system": return Settings.System.getString(c.getContentResolver(), name);
            default: return Settings.Secure.getString(c.getContentResolver(), name);
        }
    }

    @SuppressWarnings("deprecation")
    private WatchCore.Snapshot snapshot() {
        WatchCore.Snapshot s = new WatchCore.Snapshot();
        PackageManager pm = context.getPackageManager();
        List<PackageInfo> all = pm.getInstalledPackages(PackageManager.GET_SIGNATURES | PackageManager.GET_PERMISSIONS);
        for (PackageInfo pi : all) {
            String key = WatchCore.PKG + pi.packageName;
            boolean off = pi.applicationInfo != null && !pi.applicationInfo.enabled;
            s.put(key, digest(pi.signatures) + (off ? WatchCore.OFF : ""));
            s.notes.put(key, note(pm, pi));
            if (!context.getPackageName().equals(pi.packageName)) {
                s.put(WatchCore.VER + pi.packageName, String.valueOf(pi.versionCode));
            }
        }
        s.put(WatchCore.SYS + "build", Build.DISPLAY);
        s.put(WatchCore.SYS + "adb_secure", prop("ro.adb.secure"));
        String port = prop("service.adb.tcp.port");
        s.put(WatchCore.SYS + "adb_port", port.isEmpty() ? prop("persist.adb.tcp.port") : port);
        android.content.pm.ResolveInfo home = pm.resolveActivity(
                new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME), PackageManager.MATCH_DEFAULT_ONLY);
        s.put(WatchCore.SYS + "home", home == null || home.activityInfo == null ? "" : home.activityInfo.packageName);
        grants(s, pm, all);
        bluetooth(s);
        certificates(s);
        network(s);
        s.put(WatchCore.VERSION_KEY, WatchCore.VERSION);
        for (String k : SETTINGS) s.put(WatchCore.SET + k, read(k));
        s.putList(WatchCore.A11Y, read(LISTS[0]));
        s.putList(WatchCore.NOTIF, read(LISTS[1]));
        s.putList(WatchCore.IME, read(LISTS[2]));
        DevicePolicyManager dpm = (DevicePolicyManager) context.getSystemService(Context.DEVICE_POLICY_SERVICE);
        List<ComponentName> admins = dpm == null ? null : dpm.getActiveAdmins();
        if (admins != null) for (ComponentName c : admins) s.put(WatchCore.ADMIN + c.flattenToShortString(), "1");
        return s;
    }

    /** Powerful permissions; granting one to an app over adb (pm grant) is how a foothold sticks. */
    private static final String[] POWER_PERMS = {
            "android.permission.READ_LOGS", "android.permission.WRITE_SECURE_SETTINGS", "android.permission.DUMP",
            "android.permission.PACKAGE_USAGE_STATS", "android.permission.RECORD_AUDIO", "android.permission.CAMERA",
            "android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_COARSE_LOCATION",
            "android.permission.READ_CONTACTS", "android.permission.INSTALL_PACKAGES", "android.permission.INTERACT_ACROSS_USERS",
    };
    private static final String[] POWER_OPS = {
            "system_alert_window", "write_settings", "request_install_packages", "get_usage_stats", "project_media",
            "manage_external_storage",
    };

    /** Grants, app-ops and battery exemptions of apps that are not part of Fire OS. */
    private void grants(WatchCore.Snapshot s, PackageManager pm, List<PackageInfo> all) {
        android.app.AppOpsManager ops = (android.app.AppOpsManager) context.getSystemService(Context.APP_OPS_SERVICE);
        PowerManager power = (PowerManager) context.getSystemService(Context.POWER_SERVICE);
        for (PackageInfo pi : all) {
            ApplicationInfo ai = pi.applicationInfo;
            if (ai == null || (ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0) continue;
            if (pi.requestedPermissions != null && pi.requestedPermissionsFlags != null) {
                for (int i = 0; i < pi.requestedPermissions.length; i++) {
                    if ((pi.requestedPermissionsFlags[i] & PackageInfo.REQUESTED_PERMISSION_GRANTED) == 0) continue;
                    for (String perm : POWER_PERMS) {
                        if (perm.equals(pi.requestedPermissions[i])) s.put(WatchCore.PERM + pi.packageName + "/" + perm, "1");
                    }
                }
            }
            if (ops != null) {
                for (String op : POWER_OPS) {
                    try {
                        if (ops.checkOpNoThrow("android:" + op, ai.uid, pi.packageName) == android.app.AppOpsManager.MODE_ALLOWED) {
                            s.put(WatchCore.OP + pi.packageName + "/" + op, "1");
                        }
                    } catch (RuntimeException ignored) {
                        // an op this Android doesn't have
                    }
                }
            }
            if (power != null && power.isIgnoringBatteryOptimizations(pi.packageName)) s.put(WatchCore.DOZE + pi.packageName, "1");
        }
    }

    private static void bluetooth(WatchCore.Snapshot s) {
        try {
            android.bluetooth.BluetoothAdapter a = android.bluetooth.BluetoothAdapter.getDefaultAdapter();
            if (a == null) return;
            for (android.bluetooth.BluetoothDevice d : a.getBondedDevices()) {
                s.put(WatchCore.BT + d.getAddress(), d.getName() == null ? d.getAddress() : d.getName());
            }
        } catch (RuntimeException ignored) {
            // Bluetooth off or not allowed: nothing to compare
        }
    }

    /** User-installed CA certificates: with one, a man in the middle can read HTTPS. */
    private static void certificates(WatchCore.Snapshot s) {
        try {
            java.security.KeyStore ks = java.security.KeyStore.getInstance("AndroidCAStore");
            ks.load(null);
            for (java.util.Enumeration<String> e = ks.aliases(); e.hasMoreElements(); ) {
                String alias = e.nextElement();
                if (!alias.startsWith("user:")) continue;
                java.security.cert.Certificate c = ks.getCertificate(alias);
                String subject = c instanceof java.security.cert.X509Certificate
                        ? ((java.security.cert.X509Certificate) c).getSubjectX500Principal().getName() : alias;
                s.put(WatchCore.CA + alias, subject);
            }
        } catch (Exception ignored) {
            // no CA store
        }
    }

    /** DNS servers of the real networks (the router's), and whether a VPN (the DNS filter) is up. */
    private void network(WatchCore.Snapshot s) {
        android.net.ConnectivityManager cm = (android.net.ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);
        if (cm == null) return;
        java.util.TreeSet<String> dns = new java.util.TreeSet<>();
        boolean vpn = false, any = false;
        for (android.net.Network n : cm.getAllNetworks()) {
            android.net.NetworkCapabilities nc = cm.getNetworkCapabilities(n);
            android.net.LinkProperties lp = cm.getLinkProperties(n);
            if (nc == null || lp == null) continue;
            if (nc.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)) {
                vpn = true;
                continue;
            }
            any = true;
            for (java.net.InetAddress a : lp.getDnsServers()) dns.add(a.getHostAddress());
        }
        if (!any) return; // offline: nothing to say about DNS
        s.put(WatchCore.NET + "dns", android.text.TextUtils.join(" ", dns));
        s.put(WatchCore.NET + "vpn", vpn ? "up" : "down");
    }

    private static String prop(String name) {
        try {
            Class<?> sp = Class.forName("android.os.SystemProperties");
            Object v = sp.getMethod("get", String.class).invoke(null, name);
            return v == null ? "" : v.toString();
        } catch (ReflectiveOperationException e) {
            return "";
        }
    }

    /** What explains a new app: who installed it, no launcher icon, starts at boot, overlays. */
    private static String note(PackageManager pm, PackageInfo pi) {
        List<String> bits = new ArrayList<>();
        ApplicationInfo ai = pi.applicationInfo;
        if (ai != null && (ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0) bits.add("system");
        String installer;
        try {
            installer = pm.getInstallerPackageName(pi.packageName);
        } catch (IllegalArgumentException e) {
            installer = null;
        }
        if (ai != null && (ai.flags & ApplicationInfo.FLAG_SYSTEM) == 0) {
            bits.add(installer == null ? "via adb" : "via " + installer);
        }
        if (ai != null && (ai.flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0) bits.add("debuggable");
        if (pm.getLeanbackLaunchIntentForPackage(pi.packageName) == null
                && pm.getLaunchIntentForPackage(pi.packageName) == null) {
            bits.add("no icon");
        }
        if (pi.requestedPermissions != null) {
            for (String perm : pi.requestedPermissions) {
                if ("android.permission.RECEIVE_BOOT_COMPLETED".equals(perm)) bits.add("starts at boot");
                else if ("android.permission.SYSTEM_ALERT_WINDOW".equals(perm)) bits.add("draws over apps");
                else if ("android.permission.REQUEST_INSTALL_PACKAGES".equals(perm)) bits.add("installs apps");
            }
        }
        StringBuilder b = new StringBuilder();
        for (String bit : bits) {
            if (b.length() > 0) b.append(", ");
            b.append(bit);
        }
        return b.toString();
    }

    private static String digest(Signature[] sigs) {
        if (sigs == null || sigs.length == 0) return "unsigned";
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            for (Signature sig : sigs) md.update(sig.toByteArray());
            byte[] d = md.digest();
            StringBuilder b = new StringBuilder();
            for (int i = 0; i < 12; i++) b.append(String.format(Locale.US, "%02x", d[i]));
            return b.toString();
        } catch (NoSuchAlgorithmException e) {
            return "?";
        }
    }

    private String read(String key) {
        int dot = key.indexOf('.');
        String ns = key.substring(0, dot), name = key.substring(dot + 1);
        try {
            return "global".equals(ns)
                    ? Settings.Global.getString(context.getContentResolver(), name)
                    : Settings.Secure.getString(context.getContentResolver(), name);
        } catch (RuntimeException e) {
            return null;
        }
    }

    // ADB knocks, from adbd's log (Tint's reader passes adbd lines here; any thread).

    private static final long ALLOWED_WINDOW_MS = 10 * 60 * 1000L;
    private String adbHost;
    private final java.util.Map<String, Long> prompted = new java.util.HashMap<>();

    /**
     * adbd says "host-N: read thread spawning" for each connection, "prompting user to authorize
     * key" when a computer with an unknown key knocks, and "adb client authorized" once a key is
     * accepted. A prompt and then "authorized" on the same connection means someone pressed Allow:
     * a new ADB identity.
     */
    void onAdbdLine(String line) {
        if (work == null) return;
        work.post(() -> {
            java.util.regex.Matcher m = java.util.regex.Pattern.compile("(host-\\d+): read thread spawning").matcher(line);
            if (m.find()) {
                adbHost = m.group(1);
                return;
            }
            long now = System.currentTimeMillis();
            if (line.contains("prompting user to authorize key")) {
                if (adbHost != null) prompted.put(adbHost, now);
                addEvent("knock", now);
            } else if (line.contains("adb client authorized")) {
                Long at = adbHost == null ? null : prompted.remove(adbHost);
                if (at != null && now - at < ALLOWED_WINDOW_MS) addEvent("allowed", now);
            }
        });
    }

    private void addEvent(String kind, long at) {
        SharedPreferences p = Tint.prefs(context);
        Set<String> ev = new HashSet<>(p.getStringSet(EVENTS, Collections.<String>emptySet()));
        ev.add(kind + "|" + at);
        p.edit().putStringSet(EVENTS, ev).apply();
        scan();
    }

    private List<String> events() {
        List<String> ev = new ArrayList<>(Tint.prefs(context).getStringSet(EVENTS, Collections.<String>emptySet()));
        Collections.sort(ev);
        return ev;
    }

    private static String eventText(String ev) {
        int bar = ev.indexOf('|');
        String kind = bar < 0 ? ev : ev.substring(0, bar);
        String when = "";
        try {
            when = " · " + new SimpleDateFormat("MMM d HH:mm", Locale.US).format(new Date(Long.parseLong(ev.substring(bar + 1))));
        } catch (RuntimeException ignored) {}
        return "allowed".equals(kind)
                ? "New ADB identity: a computer was allowed in after the prompt" + when
                : "Unknown computer asked for ADB access" + when;
    }

    /**
     * Accepting covers a computer's findings too: empties EXTERNAL and leaves EXTERNAL_ACCEPT,
     * which the ADB audit takes as "accept the current state" on its next run. Nothing happens
     * when no audit ever wrote here, so neither side needs the other.
     */
    private void acceptExternal() {
        File[] dirs = context.getExternalMediaDirs();
        if (dirs == null || dirs.length == 0 || dirs[0] == null) return;
        File f = new File(dirs[0], EXTERNAL);
        if (!f.exists()) return;
        try (Writer w = new OutputStreamWriter(new FileOutputStream(new File(dirs[0], EXTERNAL_ACCEPT)), StandardCharsets.UTF_8)) {
            w.write(System.currentTimeMillis() + "\n");
        } catch (IOException e) {
            Log.w(Tint.TAG, "watch: audit accept not written", e);
            return;
        }
        try (Writer w = new OutputStreamWriter(new FileOutputStream(f), StandardCharsets.UTF_8)) {
            w.write("# Accepted on the TV; the ADB audit records it on its next run.\n");
        } catch (IOException e) {
            Log.w(Tint.TAG, "watch: audit findings not cleared", e);
        }
    }

    /** Lines a computer pushed to EXTERNAL (the AirPlay Fixer's ADB audit): what the app can't see itself. */
    private List<String> external() {
        File[] dirs = context.getExternalMediaDirs();
        if (dirs == null || dirs.length == 0 || dirs[0] == null) return Collections.emptyList();
        File f = new File(dirs[0], EXTERNAL);
        if (!f.exists()) return Collections.emptyList();
        List<String> out = new ArrayList<>();
        try (java.io.BufferedReader r = new java.io.BufferedReader(new java.io.InputStreamReader(new FileInputStream(f), StandardCharsets.UTF_8))) {
            String line;
            while ((line = r.readLine()) != null && out.size() < 20) {
                line = line.trim();
                if (!line.isEmpty() && !line.startsWith("#")) out.add(line.length() > 160 ? line.substring(0, 160) : line);
            }
        } catch (IOException e) {
            return Collections.emptyList();
        }
        return out;
    }

    // Baseline: app-private storage, out of reach of adb's shell on a release build.

    private WatchCore.Snapshot loadBaseline() {
        File f = new File(context.getFilesDir(), BASELINE);
        if (!f.exists()) return null;
        try (FileInputStream in = new FileInputStream(f)) {
            byte[] buf = new byte[(int) f.length()];
            int off = 0, n;
            while (off < buf.length && (n = in.read(buf, off, buf.length - off)) > 0) off += n;
            return WatchCore.read(new String(buf, 0, off, StandardCharsets.UTF_8));
        } catch (IOException e) {
            Log.w(Tint.TAG, "watch: baseline unreadable", e);
            return null;
        }
    }

    private void saveBaseline(WatchCore.Snapshot s) {
        File f = new File(context.getFilesDir(), BASELINE);
        File tmp = new File(context.getFilesDir(), BASELINE + ".tmp");
        try (Writer w = new OutputStreamWriter(new FileOutputStream(tmp), StandardCharsets.UTF_8)) {
            w.write(WatchCore.write(s));
        } catch (IOException e) {
            Log.w(Tint.TAG, "watch: baseline not saved", e);
            return;
        }
        if (!tmp.renameTo(f)) Log.w(Tint.TAG, "watch: baseline not saved");
        Tint.prefs(context).edit().putLong(SINCE, System.currentTimeMillis()).apply();
    }

    /** Appends to watch.log in the app's media folder, readable over adb from a computer. */
    private void log(String line) {
        Log.i(Tint.TAG, "watch: " + line);
        File[] dirs = context.getExternalMediaDirs();
        if (dirs == null || dirs.length == 0 || dirs[0] == null) return;
        File dir = dirs[0];
        if (!dir.isDirectory() && !dir.mkdirs()) return;
        File f = new File(dir, "watch.log");
        if (f.length() > 256 * 1024) {
            File old = new File(dir, "watch.log.1");
            if (!f.renameTo(old)) Log.w(Tint.TAG, "watch: log not rotated");
        }
        String at = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(new Date());
        try (Writer w = new OutputStreamWriter(new FileOutputStream(f, true), StandardCharsets.UTF_8)) {
            w.write(at + " " + line + "\n");
        } catch (IOException e) {
            Log.w(Tint.TAG, "watch: log not written", e);
        }
    }

    // Pop-up ({@link Alert}): waits for the screen when it is off.

    private List<String> popItems;
    private int popTotal;

    /** Fresh findings first, then the rest still standing. */
    private static List<String> popItems(List<WatchCore.Finding> fresh, List<WatchCore.Finding> all) {
        List<String> out = new ArrayList<>();
        for (WatchCore.Finding f : fresh) out.add(f.text);
        for (WatchCore.Finding f : all) if (!fresh.contains(f)) out.add(f.text);
        return out;
    }

    private void showBanner() {
        if (popItems == null) return;
        PowerManager pmgr = (PowerManager) context.getSystemService(Context.POWER_SERVICE);
        if (pmgr != null && !pmgr.isInteractive()) {
            pendingBanner = true;
            return;
        }
        pendingBanner = false;
        alert.show(popItems, popTotal);
    }

    private void hideBanner() {
        pendingBanner = false;
        alert.hide();
    }
}
