package sentinel.org;

import android.animation.ValueAnimator;
import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.RectF;
import android.graphics.SweepGradient;
import android.view.View;
import android.view.animation.DecelerateInterpolator;
import android.view.animation.LinearInterpolator;

/**
 * Custom animated Sentinel radar / breathing shield / score-arc widget using DM Sans typography.
 * Hardened against HWUI native crashes and background CPU/GPU drain:
 *  - Caches SweepGradient instead of allocating native Skia shaders on every onDraw() frame
 *  - Automatically pauses animators whenever hidden, off-tab, or backgrounded
 */
public class RadarShieldView extends View {

    private final Paint ringPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint arcPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint pulsePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint sweepPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint shieldFillPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint shieldStrokePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint textPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint subTextPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final RectF arcRect = new RectF();
    private final Path shieldPath = new Path();

    private SweepGradient cachedSweepGradient;
    private int cachedSweepW = -1;
    private int cachedSweepH = -1;
    private int cachedSweepColor = 0;

    private float sweepAngle = 0f;
    private float pulsePhase = 0f;
    private float breathPhase = 0f;
    private float displayedScore = 0f;
    private int targetScore = -1;
    private boolean activeAnimation = false;
    private boolean attached = false;
    private int primaryColor = Color.parseColor("#38BDF8");
    private int secondaryColor = Color.parseColor("#818CF8");
    private int trackColor = Color.parseColor("#1F2B47");
    private int centerBgColor = Color.parseColor("#131C31");
    private int textColor = Color.parseColor("#F1F5F9");
    private String centerSubLabel = "READY";

    private ValueAnimator radarAnimator;
    private ValueAnimator breathAnimator;
    private ValueAnimator scoreAnimator;

    public RadarShieldView(Context context) {
        super(context);
        ringPaint.setStyle(Paint.Style.STROKE);
        arcPaint.setStyle(Paint.Style.STROKE);
        arcPaint.setStrokeCap(Paint.Cap.ROUND);
        pulsePaint.setStyle(Paint.Style.STROKE);
        sweepPaint.setStyle(Paint.Style.FILL);
        shieldFillPaint.setStyle(Paint.Style.FILL);
        shieldStrokePaint.setStyle(Paint.Style.STROKE);
        shieldStrokePaint.setStrokeJoin(Paint.Join.ROUND);

        textPaint.setTextAlign(Paint.Align.CENTER);
        textPaint.setTypeface(ThemePalette.fontBold());
        subTextPaint.setTextAlign(Paint.Align.CENTER);
        subTextPaint.setTypeface(ThemePalette.fontBold());
    }

    private void syncAnimatorsToVisibility() {
        boolean visible = attached && getWindowVisibility() == View.VISIBLE && isShown();
        if (!visible) {
            stopAllLoopAnimators();
            return;
        }
        if (activeAnimation) {
            stopBreathLoop();
            if (radarAnimator == null || !radarAnimator.isRunning()) {
                startRadarLoop();
            }
        } else {
            stopRadarLoop();
            if (breathAnimator == null || !breathAnimator.isRunning()) {
                startGentleBreath();
            }
        }
    }

    private void startGentleBreath() {
        stopBreathLoop();
        breathAnimator = ValueAnimator.ofFloat(0f, 1f, 0f);
        breathAnimator.setDuration(3200);
        breathAnimator.setRepeatCount(ValueAnimator.INFINITE);
        breathAnimator.setInterpolator(new LinearInterpolator());
        breathAnimator.addUpdateListener(new ValueAnimator.AnimatorUpdateListener() {
            @Override
            public void onAnimationUpdate(ValueAnimator animation) {
                breathPhase = (Float) animation.getAnimatedValue();
                if (!activeAnimation && isShown()) invalidate();
            }
        });
        breathAnimator.start();
    }

    private void stopBreathLoop() {
        if (breathAnimator != null) {
            breathAnimator.cancel();
            breathAnimator = null;
        }
    }

    public void applyTheme(ThemePalette p) {
        this.primaryColor = p.accent;
        this.secondaryColor = p.accentSecondary;
        this.trackColor = p.border;
        this.centerBgColor = p.surfaceElevated;
        this.textColor = p.textPrimary;
        cachedSweepGradient = null;
        textPaint.setTypeface(ThemePalette.fontBold());
        subTextPaint.setTypeface(ThemePalette.fontBold());
        invalidate();
    }

    public void setAccentColors(int primary, int secondary) {
        if (this.primaryColor != primary) {
            cachedSweepGradient = null;
        }
        this.primaryColor = primary;
        this.secondaryColor = secondary;
        invalidate();
    }

    public void setScore(int score, String label) {
        this.targetScore = Math.max(0, Math.min(100, score));
        this.centerSubLabel = label == null ? "SCORE" : label;
        if (scoreAnimator != null) scoreAnimator.cancel();
        scoreAnimator = ValueAnimator.ofFloat(displayedScore, this.targetScore);
        scoreAnimator.setDuration(800);
        scoreAnimator.setInterpolator(new DecelerateInterpolator());
        scoreAnimator.addUpdateListener(new ValueAnimator.AnimatorUpdateListener() {
            @Override
            public void onAnimationUpdate(ValueAnimator animation) {
                displayedScore = (Float) animation.getAnimatedValue();
                invalidate();
            }
        });
        scoreAnimator.start();
    }

    public void showShieldMode(String label) {
        this.targetScore = -1;
        this.displayedScore = 0f;
        this.centerSubLabel = label == null ? "READY" : label;
        invalidate();
    }

    public void setActiveAnimation(boolean active) {
        if (this.activeAnimation == active) return;
        this.activeAnimation = active;
        syncAnimatorsToVisibility();
        invalidate();
    }

    private void startRadarLoop() {
        stopRadarLoop();
        radarAnimator = ValueAnimator.ofFloat(0f, 360f);
        radarAnimator.setDuration(2100);
        radarAnimator.setRepeatCount(ValueAnimator.INFINITE);
        radarAnimator.setInterpolator(new LinearInterpolator());
        radarAnimator.addUpdateListener(new ValueAnimator.AnimatorUpdateListener() {
            @Override
            public void onAnimationUpdate(ValueAnimator animation) {
                sweepAngle = (Float) animation.getAnimatedValue();
                pulsePhase = (sweepAngle / 360f);
                if (isShown()) invalidate();
            }
        });
        radarAnimator.start();
    }

    private void stopRadarLoop() {
        if (radarAnimator != null) {
            radarAnimator.cancel();
            radarAnimator = null;
        }
    }

    private void stopAllLoopAnimators() {
        stopRadarLoop();
        stopBreathLoop();
    }

    @Override
    protected void onAttachedToWindow() {
        super.onAttachedToWindow();
        attached = true;
        syncAnimatorsToVisibility();
    }

    @Override
    protected void onDetachedFromWindow() {
        attached = false;
        stopAllLoopAnimators();
        if (scoreAnimator != null) {
            scoreAnimator.cancel();
            scoreAnimator = null;
        }
        cachedSweepGradient = null;
        super.onDetachedFromWindow();
    }

    @Override
    protected void onWindowVisibilityChanged(int visibility) {
        super.onWindowVisibilityChanged(visibility);
        syncAnimatorsToVisibility();
    }

    @Override
    protected void onVisibilityChanged(View changedView, int visibility) {
        super.onVisibilityChanged(changedView, visibility);
        syncAnimatorsToVisibility();
    }

    @Override
    protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        int w = getWidth();
        int h = getHeight();
        if (w <= 0 || h <= 0) return;

        float cx = w / 2f;
        float cy = h / 2f;
        float maxR = Math.min(w, h) / 2f - 14f;
        if (maxR <= 4f) return;
        float strokeW = Math.max(7f, maxR * 0.105f);

        if (activeAnimation) {
            for (int i = 0; i < 2; i++) {
                float phase = (pulsePhase + i * 0.5f) % 1.0f;
                float pr = maxR * (0.64f + 0.36f * phase);
                int alpha = Math.max(0, Math.min(255, Math.round((1f - phase) * 115f)));
                pulsePaint.setColor(Color.argb(alpha, Color.red(primaryColor), Color.green(primaryColor), Color.blue(primaryColor)));
                pulsePaint.setStrokeWidth(strokeW * 0.42f);
                canvas.drawCircle(cx, cy, pr, pulsePaint);
            }
            if (cachedSweepGradient == null || cachedSweepW != w || cachedSweepH != h || cachedSweepColor != primaryColor) {
                int c0 = Color.argb(0, Color.red(primaryColor), Color.green(primaryColor), Color.blue(primaryColor));
                int c1 = Color.argb(90, Color.red(primaryColor), Color.green(primaryColor), Color.blue(primaryColor));
                cachedSweepGradient = new SweepGradient(cx, cy, new int[]{c0, c0, c1, c0}, new float[]{0f, 0.72f, 0.98f, 1f});
                cachedSweepW = w;
                cachedSweepH = h;
                cachedSweepColor = primaryColor;
            }
            sweepPaint.setShader(cachedSweepGradient);
            canvas.save();
            canvas.rotate(sweepAngle, cx, cy);
            canvas.drawCircle(cx, cy, maxR * 0.88f, sweepPaint);
            canvas.restore();
            sweepPaint.setShader(null);
        } else {
            float haloR = maxR * (0.85f + 0.08f * breathPhase);
            int haloAlpha = Math.round(28 + 34 * breathPhase);
            pulsePaint.setColor(Color.argb(haloAlpha, Color.red(primaryColor), Color.green(primaryColor), Color.blue(primaryColor)));
            pulsePaint.setStrokeWidth(strokeW * 0.45f);
            canvas.drawCircle(cx, cy, haloR, pulsePaint);
        }

        float ringR = maxR * 0.80f;
        ringPaint.setColor(trackColor);
        ringPaint.setStrokeWidth(strokeW);
        canvas.drawCircle(cx, cy, ringR, ringPaint);

        shieldFillPaint.setColor(centerBgColor);
        canvas.drawCircle(cx, cy, ringR - strokeW * 0.56f, shieldFillPaint);

        arcRect.set(cx - ringR, cy - ringR, cx + ringR, cy + ringR);
        arcPaint.setStrokeWidth(strokeW);
        arcPaint.setColor(primaryColor);
        if (targetScore >= 0) {
            float sweep = (displayedScore / 100f) * 360f;
            canvas.drawArc(arcRect, -90f, sweep, false, arcPaint);
        } else if (activeAnimation) {
            canvas.drawArc(arcRect, sweepAngle - 90f, 115f, false, arcPaint);
        } else {
            arcPaint.setColor(Color.argb(115, Color.red(secondaryColor), Color.green(secondaryColor), Color.blue(secondaryColor)));
            canvas.drawArc(arcRect, -90f, 360f, false, arcPaint);
        }

        if (targetScore >= 0) {
            textPaint.setColor(textColor);
            textPaint.setTextSize(ringR * 0.60f);
            canvas.drawText(String.valueOf(Math.round(displayedScore)), cx, cy + ringR * 0.14f, textPaint);

            subTextPaint.setColor(primaryColor);
            subTextPaint.setTextSize(ringR * 0.19f);
            canvas.drawText(centerSubLabel, cx, cy + ringR * 0.44f, subTextPaint);
        } else {
            float s = ringR * 0.44f;
            float sy = cy - ringR * 0.08f;
            shieldPath.reset();
            shieldPath.moveTo(cx, sy - s);
            shieldPath.lineTo(cx + s * 0.78f, sy - s * 0.64f);
            shieldPath.lineTo(cx + s * 0.72f, sy + s * 0.16f);
            shieldPath.lineTo(cx, sy + s * 0.92f);
            shieldPath.lineTo(cx - s * 0.72f, sy + s * 0.16f);
            shieldPath.lineTo(cx - s * 0.78f, sy - s * 0.64f);
            shieldPath.close();

            shieldFillPaint.setColor(Color.argb(42, Color.red(primaryColor), Color.green(primaryColor), Color.blue(primaryColor)));
            canvas.drawPath(shieldPath, shieldFillPaint);
            shieldStrokePaint.setColor(primaryColor);
            shieldStrokePaint.setStrokeWidth(Math.max(4f, ringR * 0.058f));
            canvas.drawPath(shieldPath, shieldStrokePaint);

            subTextPaint.setColor(textColor);
            subTextPaint.setTextSize(ringR * 0.19f);
            canvas.drawText(centerSubLabel, cx, cy + ringR * 0.56f, subTextPaint);
        }
    }
}
