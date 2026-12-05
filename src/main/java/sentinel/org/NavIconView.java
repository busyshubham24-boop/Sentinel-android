package sentinel.org;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.RectF;
import android.view.View;
import android.view.animation.OvershootInterpolator;

/**
 * Custom minimalist geometric vector icons drawn cleanly on Canvas for the bottom hotbar.
 * Replaces emojis with crisp, soft-rounded custom icons.
 */
public class NavIconView extends View {

    public enum Kind { SHIELD, SAFE_WEB, BLOCK_REACH, APK_DECOMPILER }

    private final Kind kind;
    private final Paint strokePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint fillPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Path path = new Path();
    private final RectF rect = new RectF();
    private int iconColor = Color.WHITE;
    private boolean active = false;

    public NavIconView(Context context, Kind kind) {
        super(context);
        this.kind = kind;
        strokePaint.setStyle(Paint.Style.STROKE);
        strokePaint.setStrokeCap(Paint.Cap.ROUND);
        strokePaint.setStrokeJoin(Paint.Join.ROUND);
        fillPaint.setStyle(Paint.Style.FILL);
    }

    public void setIconState(int color, boolean isActive, boolean animate) {
        this.iconColor = color;
        boolean changed = (this.active != isActive);
        this.active = isActive;
        invalidate();
        if (animate && changed && isActive) {
            setScaleX(0.84f);
            setScaleY(0.84f);
            animate().scaleX(1.06f).scaleY(1.06f).setDuration(180)
                    .setInterpolator(new OvershootInterpolator(2.0f))
                    .withEndAction(new Runnable() {
                        @Override
                        public void run() {
                            animate().scaleX(1f).scaleY(1f).setDuration(110).start();
                        }
                    }).start();
        }
    }

    @Override
    protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        int w = getWidth();
        int h = getHeight();
        if (w == 0 || h == 0) return;

        float s = Math.min(w, h);
        float cx = w / 2f;
        float cy = h / 2f;
        float sw = Math.max(3.2f, s * (active ? 0.095f : 0.078f));

        strokePaint.setColor(iconColor);
        strokePaint.setStrokeWidth(sw);
        fillPaint.setColor(Color.argb(active ? 38 : 0, Color.red(iconColor), Color.green(iconColor), Color.blue(iconColor)));

        float r = s * 0.36f;

        switch (kind) {
            case SHIELD:
                path.reset();
                path.moveTo(cx, cy - r);
                path.lineTo(cx + r * 0.85f, cy - r * 0.62f);
                path.lineTo(cx + r * 0.78f, cy + r * 0.14f);
                path.quadTo(cx + r * 0.55f, cy + r * 0.72f, cx, cy + r * 0.98f);
                path.quadTo(cx - r * 0.55f, cy + r * 0.72f, cx - r * 0.78f, cy + r * 0.14f);
                path.lineTo(cx - r * 0.85f, cy - r * 0.62f);
                path.close();
                if (active) canvas.drawPath(path, fillPaint);
                canvas.drawPath(path, strokePaint);

                // Inner check mark
                path.reset();
                path.moveTo(cx - r * 0.30f, cy + r * 0.02f);
                path.lineTo(cx - r * 0.06f, cy + r * 0.26f);
                path.lineTo(cx + r * 0.34f, cy - r * 0.20f);
                canvas.drawPath(path, strokePaint);
                break;

            case SAFE_WEB:
                if (active) canvas.drawCircle(cx, cy, r, fillPaint);
                canvas.drawCircle(cx, cy, r, strokePaint);
                // Equator & meridian curves
                canvas.drawLine(cx - r * 0.96f, cy, cx + r * 0.96f, cy, strokePaint);
                rect.set(cx - r * 0.46f, cy - r, cx + r * 0.46f, cy + r);
                canvas.drawOval(rect, strokePaint);
                break;

            case BLOCK_REACH:
                if (active) canvas.drawCircle(cx, cy, r, fillPaint);
                canvas.drawCircle(cx, cy, r, strokePaint);
                float d = r * 0.68f;
                canvas.drawLine(cx - d, cy - d, cx + d, cy + d, strokePaint);
                break;

            case APK_DECOMPILER:
                rect.set(cx - r * 0.96f, cy - r * 0.82f, cx + r * 0.96f, cy + r * 0.82f);
                if (active) canvas.drawRoundRect(rect, r * 0.28f, r * 0.28f, fillPaint);
                canvas.drawRoundRect(rect, r * 0.28f, r * 0.28f, strokePaint);
                // Left '<'
                path.reset();
                path.moveTo(cx - r * 0.24f, cy - r * 0.28f);
                path.lineTo(cx - r * 0.56f, cy);
                path.lineTo(cx - r * 0.24f, cy + r * 0.28f);
                canvas.drawPath(path, strokePaint);
                // Right '>'
                path.reset();
                path.moveTo(cx + r * 0.24f, cy - r * 0.28f);
                path.lineTo(cx + r * 0.56f, cy);
                path.lineTo(cx + r * 0.24f, cy + r * 0.28f);
                canvas.drawPath(path, strokePaint);
                // Center '/'
                canvas.drawLine(cx + r * 0.08f, cy - r * 0.30f, cx - r * 0.08f, cy + r * 0.30f, strokePaint);
                break;
        }
    }
}
