package io.github.vladislavekimtcov.firetvquick;

import android.animation.Animator;
import android.animation.AnimatorListenerAdapter;
import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.PixelFormat;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.os.Handler;
import android.text.TextUtils;
import android.util.Log;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.WindowManager;
import android.view.animation.AccelerateInterpolator;
import android.view.animation.DecelerateInterpolator;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.List;

/**
 * The security watch's pop-up: a card in the panel's style (the sheet's surface tinted with the
 * accent, a row-like header and one chip per finding) that slides in at the top right, where the
 * panel lives. It can't be focused or touched, so whatever is playing keeps every key press.
 */
final class Alert {
    static final int WARN = 0xFFFF6B5E;
    private static final int SHOWN_ITEMS = 3;
    private static final long SHOW_MS = 30000;
    private static final int TYPE_APPLICATION_OVERLAY = 2038;

    private final Context context;
    private final Handler ui;
    private View card;
    private final Runnable hide = this::hide;

    Alert(Context context, Handler ui) {
        this.context = context;
        this.ui = ui;
    }

    /** Shows items (newest first) out of total findings; replaces a card already up. */
    void show(List<String> items, int total) {
        remove();
        View v = build(context, items, total);
        WindowManager.LayoutParams lp = new WindowManager.LayoutParams(
                dp(context, Panel.WIDTH_DP), WindowManager.LayoutParams.WRAP_CONTENT,
                Build.VERSION.SDK_INT >= 26 ? TYPE_APPLICATION_OVERLAY : WindowManager.LayoutParams.TYPE_PHONE,
                WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE | WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE
                        | WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
                PixelFormat.TRANSLUCENT);
        lp.gravity = Gravity.TOP | Gravity.END;
        lp.x = dp(context, 28);
        lp.y = dp(context, 28);
        lp.setTitle("quick security watch");
        try {
            ((WindowManager) context.getSystemService(Context.WINDOW_SERVICE)).addView(v, lp);
        } catch (RuntimeException e) {
            Log.w(Tint.TAG, "watch: pop-up not shown", e);
            return;
        }
        card = v;
        float w = dp(context, Panel.WIDTH_DP + 28);
        v.setTranslationX(w);
        v.setAlpha(0f);
        v.animate().translationX(0).alpha(1f).setDuration(180).setInterpolator(new DecelerateInterpolator(2.5f)).start();
        ui.postDelayed(hide, SHOW_MS);
    }

    void hide() {
        ui.removeCallbacks(hide);
        final View v = card;
        if (v == null) return;
        card = null;
        v.animate().translationX(dp(context, Panel.WIDTH_DP + 28)).alpha(0f).setDuration(140)
                .setInterpolator(new AccelerateInterpolator(2f))
                .setListener(new AnimatorListenerAdapter() {
                    @Override
                    public void onAnimationEnd(Animator a) {
                        detach(v);
                    }
                }).start();
    }

    private void remove() {
        ui.removeCallbacks(hide);
        if (card != null) detach(card);
        card = null;
    }

    private void detach(View v) {
        try {
            ((WindowManager) context.getSystemService(Context.WINDOW_SERVICE)).removeView(v);
        } catch (RuntimeException ignored) {}
    }

    /** Draws the card off screen into a PNG, to check its look while the screen is off. */
    static void render(Context c, List<String> items, int total, File png) throws IOException {
        View v = build(c, items, total);
        int pad = dp(c, 28);
        int w = View.MeasureSpec.makeMeasureSpec(dp(c, Panel.WIDTH_DP), View.MeasureSpec.EXACTLY);
        v.measure(w, View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED));
        v.layout(0, 0, v.getMeasuredWidth(), v.getMeasuredHeight());
        Bitmap b = Bitmap.createBitmap(v.getMeasuredWidth() + 2 * pad, v.getMeasuredHeight() + 2 * pad, Bitmap.Config.ARGB_8888);
        Canvas cv = new Canvas(b);
        cv.drawColor(0xFF101114); // stand-in for the picture behind it
        cv.translate(pad, pad);
        v.draw(cv);
        try (FileOutputStream out = new FileOutputStream(png)) {
            b.compress(Bitmap.CompressFormat.PNG, 100, out);
        }
        b.recycle();
    }

    private static View build(Context c, List<String> items, int total) {
        int accent = Tint.prefs(c).getInt(Panel.ACCENT, Panel.DEFAULT_ACCENT) | 0xFF000000;
        LinearLayout sheet = new LinearLayout(c);
        sheet.setOrientation(LinearLayout.VERTICAL);
        sheet.setPadding(dp(c, 14), dp(c, 14), dp(c, 14), dp(c, 14));
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(Panel.blend(Panel.SURFACE, accent, 0.14f));
        bg.setCornerRadius(dp(c, 26));
        bg.setStroke(dp(c, 1), (WARN & 0x00FFFFFF) | 0x80000000);
        sheet.setBackground(bg);

        // Header, like a panel row: icon, label, value.
        LinearLayout head = new LinearLayout(c);
        head.setGravity(Gravity.CENTER_VERTICAL);
        head.setPadding(dp(c, 6), dp(c, 2), dp(c, 2), dp(c, 10));
        ImageView icon = new ImageView(c);
        icon.setImageResource(R.drawable.ic_alert);
        icon.setImageTintList(ColorStateList.valueOf(WARN));
        head.addView(icon, new LinearLayout.LayoutParams(dp(c, 20), dp(c, 20)));
        LinearLayout titles = new LinearLayout(c);
        titles.setOrientation(LinearLayout.VERTICAL);
        titles.addView(text(c, c.getString(R.string.health), 15, Panel.TEXT, true));
        titles.addView(text(c, c.getString(R.string.watch_alert), 12, Panel.MUTED, false));
        LinearLayout.LayoutParams tl = new LinearLayout.LayoutParams(0, -2, 1f);
        tl.leftMargin = dp(c, 12);
        head.addView(titles, tl);
        TextView pill = text(c, total == 1 ? "!" : "! " + total, 14, Panel.ink(WARN), true);
        pill.setGravity(Gravity.CENTER);
        pill.setPadding(dp(c, 10), dp(c, 3), dp(c, 10), dp(c, 3));
        pill.setBackground(Panel.round(WARN, dp(c, 12)));
        head.addView(pill, new LinearLayout.LayoutParams(-2, -2));
        sheet.addView(head, new LinearLayout.LayoutParams(-1, -2));

        // One chip per finding, like the panel's idle rows.
        int n = Math.min(items.size(), SHOWN_ITEMS);
        for (int i = 0; i < n; i++) {
            TextView t = text(c, items.get(i), 13, Panel.TEXT, false);
            t.setMaxLines(2);
            t.setEllipsize(TextUtils.TruncateAt.END);
            t.setPadding(dp(c, 14), dp(c, 10), dp(c, 14), dp(c, 10));
            t.setBackground(Panel.round(Panel.IDLE, dp(c, 16)));
            LinearLayout.LayoutParams il = new LinearLayout.LayoutParams(-1, -2);
            il.bottomMargin = dp(c, 6);
            sheet.addView(t, il);
        }
        String foot = total > n ? c.getString(R.string.watch_more, total - n) + " · " : "";
        TextView footer = text(c, foot + c.getString(R.string.watch_review), 12, Panel.MUTED, false);
        footer.setPadding(dp(c, 6), dp(c, 4), dp(c, 6), 0);
        sheet.addView(footer, new LinearLayout.LayoutParams(-1, -2));
        return sheet;
    }

    private static TextView text(Context c, String s, int sp, int color, boolean medium) {
        TextView t = new TextView(c);
        t.setText(s);
        t.setTextSize(TypedValue.COMPLEX_UNIT_SP, sp);
        t.setTextColor(color);
        t.setTypeface(medium ? Panel.MEDIUM : android.graphics.Typeface.DEFAULT);
        t.setIncludeFontPadding(true);
        return t;
    }

    private static int dp(Context c, float v) {
        return Math.round(v * c.getResources().getDisplayMetrics().density);
    }
}
