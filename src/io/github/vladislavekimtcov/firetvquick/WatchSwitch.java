package io.github.vladislavekimtcov.firetvquick;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/**
 * Turns the security watch on or off, from quick/install.sh --watch / --no-watch:
 *   adb shell am broadcast -n io.github.vladislavekimtcov.firetvquick/.WatchSwitch --ez on true
 * Like {@link Undo}, the manifest requires android.permission.DUMP, so only adb's shell reaches it.
 * Turning it off forgets the baseline; the next turn-on records a fresh one.
 */
public final class WatchSwitch extends BroadcastReceiver {
    @Override
    public void onReceive(Context c, Intent intent) {
        boolean on = intent.getBooleanExtra("on", true);
        Tint.prefs(c).edit().putBoolean(Watch.ON, on).remove(Watch.SHOWN).apply();
        if (!on) {
            //noinspection ResultOfMethodCallIgnored
            new java.io.File(c.getFilesDir(), "watch-baseline.txt").delete();
        }
        Tint.watchChanged(c);
        setResultCode(on ? 1 : 2);
    }
}
