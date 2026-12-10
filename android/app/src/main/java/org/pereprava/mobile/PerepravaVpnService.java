package org.pereprava.mobile;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

/** Experimental mobile service. Never establishes the adapter without a compatible core. */
public final class PerepravaVpnService extends VpnService {
    static final String START = "org.pereprava.mobile.START";
    static final String STOP = "org.pereprava.mobile.STOP";
    private static volatile String status = "VPN не запущен";
    static String status() { return status; }
    // libXray is process-global. Keep teardown and restart on the same queue,
    // including when Android replaces the Service instance.
    private static final ScheduledExecutorService worker = Executors.newSingleThreadScheduledExecutor();
    private volatile boolean destroyed;
    private ParcelFileDescriptor tun;
    private AndroidCore core;
    private ScheduledFuture<?> healthCheck;
    private Profile activeProfile;
    private SplitRules activeSplit;
    private int recoveryAttempts;
    private long nextRecoveryAt;
    private static final String CHANNEL = "vpn";

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent == null || destroyed) { stopSelf(); return START_NOT_STICKY; }
        String action = intent.getAction();
        if (STOP.equals(action)) { worker.execute(() -> { closeTunnel(); if (stopSelfResult(startId)) stopForeground(STOP_FOREGROUND_REMOVE); }); return START_NOT_STICKY; }
        if (!START.equals(action)) { stopSelf(); return START_NOT_STICKY; }
        NotificationManager manager = getSystemService(NotificationManager.class);
        manager.createNotificationChannel(new NotificationChannel(CHANNEL, "VPN", NotificationManager.IMPORTANCE_LOW));
        PendingIntent stop = PendingIntent.getService(this, 1, new Intent(this, PerepravaVpnService.class).setAction(STOP), PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Notification notification = new Notification.Builder(this, CHANNEL).setContentTitle("Переправа Mobile")
            .setContentText("Экспериментальная VPN-сессия").setSmallIcon(android.R.drawable.stat_sys_warning)
            .addAction(new Notification.Action.Builder(null, "Отключить", stop).build()).setOngoing(true).build();
        startForeground(1, notification);
        worker.execute(this::connectTunnel);
        return START_NOT_STICKY;
    }

    private void connectTunnel() {
        if (destroyed || tun != null) return;
        try {
            status = "Подготовка VPN";
            String raw = new ProfileStore(this).load();
            Profile profile = Profile.parse(raw);
            SplitRules split = new SplitStore(this).load();
            // Until bootstrap DNS is implemented, use an explicit IPv4 endpoint.
            if (!Profile.isIPv4(profile.host)) throw new IllegalArgumentException("Numeric endpoint required");
            if (VpnService.prepare(this) != null) throw new IllegalStateException("VPN permission missing");
            AndroidCore candidate = new AndroidCore();
            candidate.protectSockets(this);
            if (destroyed) return;
            Builder builder = new Builder().setSession("Переправа").setMtu(1500).addAddress("172.19.0.1", 30)
                .addRoute("0.0.0.0", 0).addDnsServer("1.1.1.1").addDnsServer("8.8.8.8");
            for (String pkg : split.packages) builder.addDisallowedApplication(pkg);
            tun = builder.establish();
            if (tun == null) throw new IllegalStateException("TUN unavailable");
            core = candidate;
            core.start(profile, tun.getFd(), split);
            activeProfile = profile;
            activeSplit = split;
            recoveryAttempts = 0;
            nextRecoveryAt = 0;
            status = "Ядро запущено; доступность VPN не проверена";
            healthCheck = worker.scheduleWithFixedDelay(this::checkCore, 2, 2, TimeUnit.SECONDS);
        } catch (Exception | LinkageError e) {
            closeTunnel(); status = "VPN не запущен: проверьте AAR, разрешение и IPv4 профиля"; stopSelf();
        }
    }

    private void checkCore() {
        if (destroyed || tun == null || core == null) return;
        try {
            if (core.running()) {
                if (recoveryAttempts > 0) status = "Ядро восстановлено; проверьте связь";
                recoveryAttempts = 0; nextRecoveryAt = 0; return;
            }
        } catch (Exception | LinkageError ignored) {
            // An unknown state must not trigger a second native instance.
            status = "Не удалось проверить состояние ядра; туннель оставлен";
            return;
        }
        if (recoveryAttempts >= 3 || activeProfile == null || activeSplit == null) {
            status = "Сбой ядра VPN. Туннель оставлен до отключения; связь не гарантирована";
            cancelHealthCheck(); return;
        }
        long now = android.os.SystemClock.elapsedRealtime();
        if (now < nextRecoveryAt) return;
        recoveryAttempts++;
        nextRecoveryAt = now + (2000L << recoveryAttempts);
        status = "Восстановление ядра VPN: " + recoveryAttempts + "/3";
        try {
            // Reuse the existing TUN and its exclusions; do not tear down routes.
            core.start(activeProfile, tun.getFd(), activeSplit);
            status = "Ядро восстановлено; проверьте связь";
        } catch (Exception | LinkageError ignored) {
            status = "Попытка восстановления не удалась; туннель оставлен";
        }
    }

    private void cancelHealthCheck() {
        if (healthCheck != null) { healthCheck.cancel(false); healthCheck = null; }
    }

    private void closeTunnel() {
        cancelHealthCheck();
        activeProfile = null; activeSplit = null; recoveryAttempts = 0; nextRecoveryAt = 0;
        if (core == null && tun == null && status.startsWith("VPN не запущен:")) return;
        boolean failed = false;
        if (core != null) { try { core.stop(); } catch (Exception | LinkageError e) { failed = true; } finally { core = null; } }
        if (tun != null) { try { tun.close(); } catch (Exception e) { failed = true; } finally { tun = null; } }
        status = failed ? "Ошибка остановки ядра; защита VPN не подтверждена" : "VPN не запущен";
    }

    @Override public void onRevoke() { if (!destroyed) worker.execute(() -> { closeTunnel(); stopSelf(); }); }
    @Override public void onDestroy() {
        destroyed = true;
        worker.execute(this::closeTunnel);
        super.onDestroy();
    }
}
