package io.github.vladislavekimtcov.firetvquick;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/**
 * Turns the security watch on or off (or draws a preview of its pop-up), from quick/install.sh --watch / --no-watch:
 *   adb shell am broadcast -n io.github.vladislavekimtcov.firetvquick/.WatchSwitch --ez on true
 * Like {@link Undo}, the manifest requires android.permission.DUMP, so only adb's shell reaches it.
 * Turning it off forgets the baseline; the next turn-on records a fresh one.
 */
public final class WatchSwitch extends BroadcastReceiver {
    @Override
    public void onReceive(Context c, Intent intent) {
        if (intent.getBooleanExtra("rescan", false)) {
            // A computer pushed external-findings.txt (livingroom-tv tools/adb-audit.py): read it now.
            Watch w = Tint.watch();
            if (w != null) w.rescan();
            setResultCode(5);
            return;
        }
        if (intent.getBooleanExtra("preview", false)) {
            preview(c);
            return;
        }
        boolean on = intent.getBooleanExtra("on", true);
        Tint.prefs(c).edit().putBoolean(Watch.ON, on).remove(Watch.SHOWN).apply();
        if (!on) {
            //noinspection ResultOfMethodCallIgnored
            new java.io.File(c.getFilesDir(), "watch-baseline.txt").delete();
        }
        Tint.watchChanged(c);
        setResultCode(on ? 1 : 2);
    }

    /**
     * Draws the pop-up with sample findings into watch-preview.png in the media folder, to check
     * its look with the screen off: am broadcast -n .../.WatchSwitch --ez preview true
     */
    private void preview(Context c) {
        java.util.List<String> items = java.util.Arrays.asList(
                "App count up: 273 → 274",
                "New app: com.example.miner · via adb, no icon, starts at boot",
                "Setting global.http_proxy = 10.0.0.66:8080 (was unset)",
                "Package enabled: com.amazon.device.telemetry.emitter");
        java.io.File[] dirs = c.getExternalMediaDirs();
        try {
            Alert.render(c, items, items.size(), new java.io.File(dirs[0], "watch-preview.png"));
            setResultCode(3);
        } catch (java.io.IOException | RuntimeException e) {
            android.util.Log.w(Tint.TAG, "watch: preview failed", e);
            setResultCode(4);
        }
    }
}
