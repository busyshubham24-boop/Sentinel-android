package sentinel.org;

import android.animation.ValueAnimator;
import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.RectF;
import android.view.View;
import android.view.animation.LinearInterpolator;

/**
 * Minimalist custom Canvas loading indicator styled in the active Sentinel accent color.
 */
public final class SentinelSpinnerView extends View {

    private final Paint trackPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint arcPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final RectF bounds = new RectF();
    private float angle = 0f;
    private ValueAnimator animator;

    public SentinelSpinnerView(Context ctx, ThemePalette theme) {
        super(ctx);
        float stroke = ThemePalette.dp(ctx, 2.2f);
        trackPaint.setStyle(Paint.Style.STROKE);
        trackPaint.setStrokeWidth(stroke);
        arcPaint.setStyle(Paint.Style.STROKE);
        arcPaint.setStrokeWidth(stroke);
        arcPaint.setStrokeCap(Paint.Cap.ROUND);
        applyTheme(theme);
    }

    public void applyTheme(ThemePalette theme) {
        trackPaint.setColor(theme.borderSubtle);
        arcPaint.setColor(theme.accent);
        invalidate();
    }

    public void setSpinning(boolean active) {
        if (active) {
            if (animator == null) {
                animator = ValueAnimator.ofFloat(0f, 360f);
                animator.setDuration(900);
                animator.setRepeatCount(ValueAnimator.INFINITE);
                animator.setInterpolator(new LinearInterpolator());
                animator.addUpdateListener(new ValueAnimator.AnimatorUpdateListener() {
                    @Override
                    public void onAnimationUpdate(ValueAnimator animation) {
                        angle = (Float) animation.getAnimatedValue();
                        invalidate();
                    }
                });
            }
            if (!animator.isStarted()) animator.start();
            setVisibility(VISIBLE);
        } else {
            if (animator != null) animator.cancel();
            setVisibility(GONE);
        }
    }

    @Override
    protected void onDetachedFromWindow() {
        if (animator != null) animator.cancel();
        super.onDetachedFromWindow();
    }

    @Override
    protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        float pad = arcPaint.getStrokeWidth() + 2f;
        bounds.set(pad, pad, getWidth() - pad, getHeight() - pad);
        canvas.drawOval(bounds, trackPaint);
        canvas.drawArc(bounds, angle, 95f, false, arcPaint);
    }
}
