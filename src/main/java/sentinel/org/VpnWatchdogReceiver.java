package sentinel.org;

import android.app.AlarmManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;
import android.os.Build;
import android.os.SystemClock;

/**
 * Lightweight self-healing watchdog & boot recovery receiver for BlockReachVpnService.
 * Runs in the :vpn process so periodic checks never wake the UI process.
 */
public class VpnWatchdogReceiver extends BroadcastReceiver {

    public static final String ACTION_WATCHDOG = "sentinel.org.ACTION_VPN_WATCHDOG";
    private static final int WATCHDOG_REQ_CODE = 20261;
    private static final long WATCHDOG_INTERVAL_MS = 5L * 60L * 1000L; // 5 minutes

    @Override
    public void onReceive(Context context, Intent intent) {
        if (context == null) return;
        Context appCtx = context.getApplicationContext();
        String action = intent != null ? intent.getAction() : "";

        BlockStore.reloadConfigFromDisk(appCtx);
        if (!BlockStore.isVpnDesired(appCtx)) {
            cancelWatchdog(appCtx);
            return;
        }

        if (VpnService.prepare(appCtx) != null) {
            return;
        }

        if (BlockReachVpnService.isLocallyRunning()) {
            BlockStore.publishTelemetry(appCtx, true);
            scheduleWatchdog(appCtx, WATCHDOG_INTERVAL_MS);
            return;
        }

        CrashReporter.logBreadcrumb(appCtx, "Watchdog reviving VPN (" + action + ")");
        try {
            Intent svc = new Intent(appCtx, BlockReachVpnService.class);
            svc.setAction(BlockReachVpnService.ACTION_START);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                appCtx.startForegroundService(svc);
            } else {
                appCtx.startService(svc);
            }
        } catch (Throwable t) {
            CrashReporter.logBreadcrumb(appCtx, "Watchdog revive failed: " + t.getClass().getSimpleName());
        }
        scheduleWatchdog(appCtx, WATCHDOG_INTERVAL_MS);
    }

    public static void scheduleWatchdog(Context ctx, long delayMs) {
        if (ctx == null) return;
        try {
            AlarmManager am = (AlarmManager) ctx.getSystemService(Context.ALARM_SERVICE);
            if (am == null) return;
            PendingIntent pi = buildPendingIntent(ctx);
            long triggerAt = SystemClock.elapsedRealtime() + Math.max(5_000L, delayMs);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                am.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, pi);
            } else {
                am.set(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, pi);
            }
        } catch (Throwable ignored) {}
    }

    public static void cancelWatchdog(Context ctx) {
        if (ctx == null) return;
        try {
            AlarmManager am = (AlarmManager) ctx.getSystemService(Context.ALARM_SERVICE);
            if (am != null) {
                am.cancel(buildPendingIntent(ctx));
            }
        } catch (Throwable ignored) {}
    }

    private static PendingIntent buildPendingIntent(Context ctx) {
        Intent i = new Intent(ctx.getApplicationContext(), VpnWatchdogReceiver.class);
        i.setAction(ACTION_WATCHDOG);
        int flags = PendingIntent.FLAG_UPDATE_CURRENT
                | (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M ? PendingIntent.FLAG_IMMUTABLE : 0);
        return PendingIntent.getBroadcast(ctx.getApplicationContext(), WATCHDOG_REQ_CODE, i, flags);
    }
}
