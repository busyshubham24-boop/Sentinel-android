package sentinel.org;

import android.content.Context;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.view.MotionEvent;
import android.view.View;
import android.view.animation.DecelerateInterpolator;
import android.view.animation.OvershootInterpolator;

/**
 * Professional neutral carbon/paper color system with 10 curated accent presets,
 * DM Sans typography loader, crisp hairline drawables, and tactile feedback.
 */
public final class ThemePalette {

    public static final class AccentPreset {
        public final String id;
        public final String name;
        public final int darkPrimary;
        public final int darkSecondary;
        public final int darkSoft;
        public final int darkOnAccent;
        public final int lightPrimary;
        public final int lightSecondary;
        public final int lightSoft;
        public final int lightOnAccent;

        AccentPreset(String id, String name,
                     String darkPrimary, String darkSecondary, String darkSoft, String darkOnAccent,
                     String lightPrimary, String lightSecondary, String lightSoft, String lightOnAccent) {
            this.id = id;
            this.name = name;
            this.darkPrimary = Color.parseColor(darkPrimary);
            this.darkSecondary = Color.parseColor(darkSecondary);
            this.darkSoft = Color.parseColor(darkSoft);
            this.darkOnAccent = Color.parseColor(darkOnAccent);
            this.lightPrimary = Color.parseColor(lightPrimary);
            this.lightSecondary = Color.parseColor(lightSecondary);
            this.lightSoft = Color.parseColor(lightSoft);
            this.lightOnAccent = Color.parseColor(lightOnAccent);
        }

        public int swatchColor(boolean dark) {
            return dark ? darkPrimary : lightPrimary;
        }
    }

    public static final AccentPreset[] ACCENTS = new AccentPreset[] {
            new AccentPreset("steel",   "Steel Blue", "#3B82F6", "#60A5FA", "#14223B", "#FFFFFF", "#2563EB", "#3B82F6", "#DBEAFE", "#FFFFFF"),
            new AccentPreset("emerald", "Emerald",    "#10B981", "#34D399", "#0D2B22", "#061611", "#059669", "#10B981", "#D1FAE5", "#FFFFFF"),
            new AccentPreset("slate",   "Graphite",   "#E4E4E7", "#A1A1AA", "#27272A", "#09090B", "#27272A", "#52525B", "#E4E4E7", "#FFFFFF"),
            new AccentPreset("teal",    "Teal",       "#14B8A6", "#2DD4BF", "#0E2B2A", "#041615", "#0D9488", "#14B8A6", "#CCFBF1", "#FFFFFF"),
            new AccentPreset("indigo",  "Cobalt",     "#6366F1", "#818CF8", "#1A1C3A", "#FFFFFF", "#4F46E5", "#6366F1", "#E0E7FF", "#FFFFFF"),
            new AccentPreset("amber",   "Amber",      "#F59E0B", "#FBBF24", "#33250B", "#140E02", "#D97706", "#F59E0B", "#FEF3C7", "#FFFFFF"),
            new AccentPreset("copper",  "Copper",     "#F97316", "#FB923C", "#331D0E", "#140902", "#EA580C", "#F97316", "#FFEDD5", "#FFFFFF"),
            new AccentPreset("crimson", "Crimson",    "#EF4444", "#F87171", "#331416", "#FFFFFF", "#DC2626", "#EF4444", "#FEE2E2", "#FFFFFF"),
            new AccentPreset("rose",    "Burgundy",   "#F43F5E", "#FB7185", "#33131B", "#FFFFFF", "#E11D48", "#F43F5E", "#FFE4E6", "#FFFFFF"),
            new AccentPreset("sage",    "Olive",      "#84CC16", "#A3E635", "#1F2E0B", "#0B1203", "#65A30D", "#84CC16", "#ECFCCB", "#FFFFFF")
    };

    private static Typeface dmRegular;
    private static Typeface dmMedium;
    private static Typeface dmBold;

    public final boolean dark;
    public final int accentIndex;
    public final AccentPreset accentPreset;

    // Neutral Carbon (Dark) & Neutral Paper (Light) surfaces
    public final int bg;
    public final int bgSoftBlend;
    public final int surface;
    public final int surfaceElevated;
    public final int surfaceTint;
    public final int border;
    public final int borderSubtle;
    public final int navBarBg;
    public final int inputBg;

    // Crisp High-Contrast Typography
    public final int textPrimary;
    public final int textSecondary;
    public final int textMuted;

    // Active Accent & Semantic Status Tokens
    public final int accent;
    public final int accentSecondary;
    public final int accentSoft;
    public final int accentOnPrimary;
    public final int success;
    public final int successSoft;
    public final int warning;
    public final int warningSoft;
    public final int danger;
    public final int dangerSoft;
    public final int purple;
    public final int purpleSoft;

    private ThemePalette(boolean dark, int accentIdx) {
        this.dark = dark;
        this.accentIndex = (accentIdx >= 0 && accentIdx < ACCENTS.length) ? accentIdx : 0;
        this.accentPreset = ACCENTS[this.accentIndex];

        if (dark) {
            bg = Color.parseColor("#09090B");
            bgSoftBlend = Color.parseColor("#111114");
            surface = Color.parseColor("#121215");
            surfaceElevated = Color.parseColor("#1A1A1F");
            surfaceTint = Color.parseColor("#151519");
            border = Color.parseColor("#2A2A31");
            borderSubtle = Color.parseColor("#202026");
            navBarBg = Color.parseColor("#0C0C0F");
            inputBg = Color.parseColor("#0F0F12");

            textPrimary = Color.parseColor("#F4F4F5");
            textSecondary = Color.parseColor("#A1A1AA");
            textMuted = Color.parseColor("#71717A");

            accent = accentPreset.darkPrimary;
            accentSecondary = accentPreset.darkSecondary;
            accentSoft = accentPreset.darkSoft;
            accentOnPrimary = accentPreset.darkOnAccent;

            success = Color.parseColor("#10B981");
            successSoft = Color.parseColor("#0D2B22");
            warning = Color.parseColor("#F59E0B");
            warningSoft = Color.parseColor("#30220A");
            danger = Color.parseColor("#EF4444");
            dangerSoft = Color.parseColor("#301315");
            purple = accentPreset.darkSecondary;
            purpleSoft = accentPreset.darkSoft;
        } else {
            bg = Color.parseColor("#F7F7F8");
            bgSoftBlend = Color.parseColor("#EFEFF2");
            surface = Color.parseColor("#FFFFFF");
            surfaceElevated = Color.parseColor("#F2F2F5");
            surfaceTint = Color.parseColor("#FAFAFB");
            border = Color.parseColor("#DCDCE2");
            borderSubtle = Color.parseColor("#E6E6EB");
            navBarBg = Color.parseColor("#FFFFFF");
            inputBg = Color.parseColor("#F4F4F6");

            textPrimary = Color.parseColor("#111113");
            textSecondary = Color.parseColor("#52525B");
            textMuted = Color.parseColor("#71717A");

            accent = accentPreset.lightPrimary;
            accentSecondary = accentPreset.lightSecondary;
            accentSoft = accentPreset.lightSoft;
            accentOnPrimary = accentPreset.lightOnAccent;

            success = Color.parseColor("#059669");
            successSoft = Color.parseColor("#D1FAE5");
            warning = Color.parseColor("#D97706");
            warningSoft = Color.parseColor("#FEF3C7");
            danger = Color.parseColor("#DC2626");
            dangerSoft = Color.parseColor("#FEE2E2");
            purple = accentPreset.lightSecondary;
            purpleSoft = accentPreset.lightSoft;
        }
    }

    public static ThemePalette of(boolean dark) {
        return new ThemePalette(dark, 0);
    }

    public static ThemePalette of(boolean dark, int accentIndex) {
        return new ThemePalette(dark, accentIndex);
    }

    public static void initFonts(Context ctx) {
        if (dmRegular != null) return;
        try {
            dmRegular = Typeface.createFromAsset(ctx.getAssets(), "fonts/DMSans-Regular.ttf");
            dmMedium = Typeface.createFromAsset(ctx.getAssets(), "fonts/DMSans-Medium.ttf");
            dmBold = Typeface.createFromAsset(ctx.getAssets(), "fonts/DMSans-Bold.ttf");
        } catch (Exception e) {
            dmRegular = Typeface.SANS_SERIF;
            dmMedium = Typeface.SANS_SERIF;
            dmBold = Typeface.DEFAULT_BOLD;
        }
    }

    public static Typeface fontRegular() {
        return dmRegular != null ? dmRegular : Typeface.SANS_SERIF;
    }

    public static Typeface fontMedium() {
        return dmMedium != null ? dmMedium : Typeface.SANS_SERIF;
    }

    public static Typeface fontBold() {
        return dmBold != null ? dmBold : Typeface.DEFAULT_BOLD;
    }

    public static int dp(Context ctx, int value) {
        return Math.round(value * ctx.getResources().getDisplayMetrics().density);
    }

    public static int dp(Context ctx, float value) {
        return Math.round(value * ctx.getResources().getDisplayMetrics().density);
    }

    public static GradientDrawable cardDrawable(Context ctx, int fillColor, int strokeColor, float radiusDp) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(fillColor);
        d.setCornerRadius(dp(ctx, radiusDp));
        d.setStroke(dp(ctx, 1f), strokeColor);
        return d;
    }

    public static GradientDrawable roundedRect(Context ctx, int fillColor, float radiusDp) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(fillColor);
        d.setCornerRadius(dp(ctx, radiusDp));
        return d;
    }

    public static GradientDrawable pill(Context ctx, int fillColor) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(fillColor);
        d.setCornerRadius(dp(ctx, 999f));
        return d;
    }

    public static GradientDrawable circleDot(int color) {
        GradientDrawable d = new GradientDrawable();
        d.setShape(GradientDrawable.OVAL);
        d.setColor(color);
        return d;
    }

    public static GradientDrawable softBlendedHero(Context ctx, int topColor, int bottomColor, int borderColor, float radiusDp) {
        GradientDrawable d = new GradientDrawable(
                GradientDrawable.Orientation.TOP_BOTTOM,
                new int[]{topColor, bottomColor});
        d.setCornerRadius(dp(ctx, radiusDp));
        d.setStroke(dp(ctx, 1f), borderColor);
        return d;
    }

    public static void addSpringTouch(final View view) {
        if (view == null) return;
        view.setOnTouchListener(new View.OnTouchListener() {
            @Override
            public boolean onTouch(View v, MotionEvent event) {
                int action = event.getActionMasked();
                if (action == MotionEvent.ACTION_DOWN) {
                    v.animate().scaleX(0.97f).scaleY(0.97f).alpha(0.90f)
                            .setDuration(75).setInterpolator(new DecelerateInterpolator()).start();
                } else if (action == MotionEvent.ACTION_UP || action == MotionEvent.ACTION_CANCEL) {
                    v.animate().scaleX(1f).scaleY(1f).alpha(1f)
                            .setDuration(150).setInterpolator(new OvershootInterpolator(1.2f)).start();
                }
                return false;
            }
        });
    }
}
