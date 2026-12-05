package sentinel.org;

import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import android.text.TextUtils;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.animation.AccelerateInterpolator;
import android.view.animation.DecelerateInterpolator;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.TextView;

/**
 * Custom Fastfade notification banner for Sentinel:
 *  - Pulls in smoothly from the top-left (slide + fade in ~180ms)
 *  - Holds cleanly for ~3 seconds
 *  - Slides + fades out to the right (~220ms)
 * Replaces stock Android bottom Toasts across the app.
 */
public final class FastfadeBannerView extends LinearLayout {

    public static final int TONE_ACCENT = 0;
    public static final int TONE_SUCCESS = 1;
    public static final int TONE_WARNING = 2;
    public static final int TONE_DANGER = 3;

    private static final long DISPLAY_DURATION_MS = 2900L;

    private final View indicatorBar;
    private final TextView titleView;
    private final TextView detailView;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private ThemePalette palette;
    private Runnable hideTask;

    public FastfadeBannerView(Context ctx, ThemePalette theme) {
        super(ctx);
        this.palette = theme;
        setOrientation(HORIZONTAL);
        setGravity(Gravity.CENTER_VERTICAL);
        setPadding(dp(11), dp(9), dp(14), dp(9));
        setElevation(dp(8));
        setVisibility(GONE);

        indicatorBar = new View(ctx);
        LinearLayout.LayoutParams barLp = new LinearLayout.LayoutParams(dp(3), dp(22));
        barLp.rightMargin = dp(10);
        addView(indicatorBar, barLp);

        LinearLayout textCol = new LinearLayout(ctx);
        textCol.setOrientation(VERTICAL);

        titleView = new TextView(ctx);
        titleView.setTextSize(12.5f);
        titleView.setTypeface(ThemePalette.fontBold());
        titleView.setSingleLine(true);
        titleView.setEllipsize(TextUtils.TruncateAt.END);
        textCol.addView(titleView);

        detailView = new TextView(ctx);
        detailView.setTextSize(11f);
        detailView.setTypeface(ThemePalette.fontRegular());
        detailView.setMaxLines(2);
        detailView.setEllipsize(TextUtils.TruncateAt.END);
        detailView.setVisibility(GONE);
        textCol.addView(detailView);

        addView(textCol, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        applyTheme(theme);

        setOnClickListener(new OnClickListener() {
            @Override
            public void onClick(View v) {
                dismissNow();
            }
        });
    }

    public void applyTheme(ThemePalette theme) {
        this.palette = theme;
        setBackground(ThemePalette.cardDrawable(getContext(), theme.surfaceElevated, theme.border, 11));
        titleView.setTextColor(theme.textPrimary);
        detailView.setTextColor(theme.textSecondary);
        indicatorBar.setBackground(ThemePalette.roundedRect(getContext(), theme.accent, 2));
    }

    public FrameLayout.LayoutParams createHostLayoutParams() {
        FrameLayout.LayoutParams lp = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.TOP | Gravity.START);
        lp.leftMargin = dp(12);
        lp.topMargin = dp(54);
        lp.rightMargin = dp(24);
        return lp;
    }

    public void show(String title, String detail, int tone) {
        if (title == null || title.trim().isEmpty()) return;
        if (hideTask != null) {
            handler.removeCallbacks(hideTask);
            hideTask = null;
        }
        animate().cancel();

        int barColor = palette.accent;
        if (tone == TONE_SUCCESS) barColor = palette.success;
        else if (tone == TONE_WARNING) barColor = palette.warning;
        else if (tone == TONE_DANGER) barColor = palette.danger;

        indicatorBar.setBackground(ThemePalette.roundedRect(getContext(), barColor, 2));
        setBackground(ThemePalette.cardDrawable(getContext(), palette.surfaceElevated, palette.border, 11));
        titleView.setText(title.trim());

        if (detail != null && !detail.trim().isEmpty()) {
            detailView.setText(detail.trim());
            detailView.setVisibility(VISIBLE);
        } else {
            detailView.setVisibility(GONE);
        }

        setVisibility(VISIBLE);
        setAlpha(0f);
        setTranslationX(-dp(110));
        animate()
                .translationX(0f)
                .alpha(1f)
                .setDuration(180)
                .setInterpolator(new DecelerateInterpolator(1.6f))
                .withEndAction(null)
                .start();

        hideTask = new Runnable() {
            @Override
            public void run() {
                dismissNow();
            }
        };
        handler.postDelayed(hideTask, DISPLAY_DURATION_MS);
    }

    public void dismissNow() {
        if (hideTask != null) {
            handler.removeCallbacks(hideTask);
            hideTask = null;
        }
        if (getVisibility() != VISIBLE) return;
        animate().cancel();
        animate()
                .translationX(dp(160))
                .alpha(0f)
                .setDuration(220)
                .setInterpolator(new AccelerateInterpolator(1.4f))
                .withEndAction(new Runnable() {
                    @Override
                    public void run() {
                        setVisibility(GONE);
                        setTranslationX(0f);
                        setAlpha(1f);
                    }
                })
                .start();
    }

    private int dp(int v) {
        return ThemePalette.dp(getContext(), v);
    }
}
