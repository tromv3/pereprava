package org.pereprava.mobile;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.ComponentName;
import android.content.Intent;
import android.content.ServiceConnection;
import android.net.VpnService;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.os.PowerManager;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.IBinder;
import android.os.Message;
import android.os.Messenger;
import android.os.ParcelFileDescriptor;
import android.os.RemoteException;
import android.os.SystemClock;

/** Experimental mobile service. Never establishes the adapter without a compatible core. */
public final class PerepravaVpnService extends VpnService {
    static final String START = "org.pereprava.mobile.START";
    static final String STOP = "org.pereprava.mobile.STOP";
    static final String COMPARE = "org.pereprava.mobile.COMPARE_MTU";
    static final String CANCEL = "org.pereprava.mobile.CANCEL_MTU";
    static int savedMtu(android.content.Context context) {
        return context.getSharedPreferences("diagnostics", MODE_PRIVATE).getInt("mtu", MobileCoreConfig.MTU);
    }
    static volatile String comparison = "";
    static volatile boolean comparing;
    static final String TUN_ADDRESS = "172.19.0.1";
    private static volatile String status = "VPN не запущен";
    static String status() { return status; }
    // Identity changes on every new tunnel. Never expose the profile to diagnostics.
    static final class Tunnel {
        final SplitRules rules;
        final String host;
        final int port;
        final int mtu;
        Tunnel(SplitRules rules, Profile profile, int mtu) {
            this.mtu = mtu;
            this.rules = rules;
            host = profile.host;
            port = profile.port;
        }
    }
    private static volatile Tunnel active;
    static Tunnel tunnel() { return active; }
    static SplitRules tunnelRules() {
        Tunnel snapshot = active;
        return snapshot == null ? null : snapshot.rules;
    }
    private static final HandlerThread thread = new HandlerThread("vpn-owner");
    static { thread.start(); }
    private final Handler worker = new Handler(thread.getLooper());
    private volatile boolean destroyed;
    private ParcelFileDescriptor tun;
    private Binding current;
    private String raw;
    private long startedAt;
    private String sessionName = "Профиль VPN";
    private boolean coreLost, internetLost;

    private void event(String kind) {
        new ProfileStore(this).event(kind, sessionName, startedAt);
    }
    private SplitRules split;
    private int attempts;
    private int mtu;
    private Trial trial;
    private InternetRecovery recovery;
    private final Runnable retry = this::bindCore;
    private static final String CHANNEL = "vpn";

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        if (destroyed) { stopSelf(); return START_NOT_STICKY; }
        // A sticky restart has no intent. Reload the saved profile and recheck consent.
        String action = intent == null ? START : intent.getAction();
        if (COMPARE.equals(action) || CANCEL.equals(action)) {
            worker.post(() -> {
                if (destroyed) return;
                if (tun == null) { if (raw == null) stopSelfResult(startId); return; }
                if (CANCEL.equals(action)) {
                    if (trial != null && !trial.restoring) trial.cancel("Проверка отменена.");
                } else if (trial == null) {
                    if (current == null || !current.running) {
                        comparison = "Дождитесь запуска ядра.";
                    } else if (split.ips.length != 0 || split.domains.length != 0) {
                        comparison = "Для сравнения отключите исключения сайтов и IP и переподключитесь.";
                    } else {
                        trial = new Trial();
                        comparing = true;
                        trial.next();
                    }
                }
            });
            return START_STICKY;
        }
        if (STOP.equals(action)) { worker.post(() -> { closeTunnel(); if (stopSelfResult(startId)) stopForeground(STOP_FOREGROUND_REMOVE); }); return START_NOT_STICKY; }
        // Android starts an always-on VPN with a package-scoped VpnService intent.
        if (!START.equals(action) && !SERVICE_INTERFACE.equals(action)) { stopSelf(); return START_NOT_STICKY; }
        NotificationManager manager = getSystemService(NotificationManager.class);
        manager.createNotificationChannel(new NotificationChannel(CHANNEL, "VPN", NotificationManager.IMPORTANCE_LOW));
        startForeground(1, vpnNotification("Подготовка VPN"));
        worker.post(this::connectTunnel);
        return START_STICKY;
    }

    private Notification vpnNotification(String text) {
        PendingIntent open = PendingIntent.getActivity(this, 2, new Intent(this, MainActivity.class)
            .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP), PendingIntent.FLAG_IMMUTABLE);
        PendingIntent stop = PendingIntent.getService(this, 1, new Intent(this, PerepravaVpnService.class).setAction(STOP), PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Notification.Builder builder = new Notification.Builder(this, CHANNEL)
            .setCategory(Notification.CATEGORY_SERVICE)
            .setContentTitle(active == null ? "Переправа · VPN" : "Переправа · Туннель открыт")
            .setContentIntent(open).setOnlyAlertOnce(true).setContentText(text)
            .setStyle(new Notification.BigTextStyle().bigText(text))
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .addAction(new Notification.Action.Builder(null, "Отключить", stop).build()).setOngoing(true);
        if (android.os.Build.VERSION.SDK_INT >= 31)
            builder.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE);
        return builder.build();
    }

    private void updateStatus(String text) {
        status = text;
        if (destroyed) return;
        try {
            getSystemService(NotificationManager.class).notify(1, vpnNotification(text));
        } catch (SecurityException ignored) {
            // Notification permission is optional for the VPN.
        }
    }

    private void connectTunnel() {
        if (destroyed || raw != null) return;
        try {
            updateStatus("Подготовка VPN");
            ProfileStore store = new ProfileStore(this);
            raw = store.load();
            sessionName = "Профиль VPN";
            try {
                String title = store.alias(store.selected());
                if (title == null) title = java.net.URI.create(raw).getFragment();
                if (title != null && !title.trim().isEmpty() && !title.contains("://") && !title.contains("pp1="))
                    sessionName = title.replaceAll("\\p{Cntrl}", " ").substring(0, Math.min(42,title.length()));
            } catch (Exception ignored) {}
            mtu = MobileCoreConfig.checkedMtu(savedMtu(this));
            comparison = "";
            split = new SplitStore(this).load();
            if (!Profile.isIPv4(Profile.parse(raw).host) || VpnService.prepare(this) != null)
                throw new IllegalStateException("Profile or VPN permission missing");
            if (store.source() == null) bindCore();
            else checkSource(true);
        } catch (Exception e) { failStart(); }
    }

    static volatile String syncMessage = "";
    private long session;
    private final Runnable sync = () -> checkSource(false);

    private void checkSource(boolean initial) {
        if (destroyed || raw == null) return;
        long token = ++session;
        Runnable deadline = () -> {
            if (session != token || destroyed) return;
            session++;
            syncMessage = "Источник не ответил. Сохранён прежний профиль";
            finishSync(initial);
        };
        worker.postDelayed(deadline, 10000);
        String old = raw;
        ProfileStore store = new ProfileStore(this);
        new Thread(() -> {
            try {
                String id = store.selected(), url = store.source();
                boolean feed = Subscription.isFeed(url);
                Subscription fresh = feed ? Subscription.fetch(url) : new Subscription(SniSource.fetch(old,url),0);
                String updated = fresh.link;
                worker.post(() -> {
                    worker.removeCallbacks(deadline);
                    if (destroyed || session != token) return;
                    try {
                        boolean changed = !updated.equals(old);
                        if (trial != null || !old.equals(raw) || !store.update(id, old, url, updated, fresh.revision)) {
                            syncMessage = "Обновление отложено";
                        } else if (changed) {
                            raw = updated;
                            syncMessage = feed ? "Подписка обновлена" : "SNI обновлён";
                            if (!initial) {
                                worker.removeCallbacks(retry);
                                if (current != null) current.detach();
                                if (tun != null) active = new Tunnel(split, Profile.parse(raw), mtu);
                                updateStatus("Перезапуск ядра после обновления профиля");
                                worker.postDelayed(retry, 500);
                            }
                        } else syncMessage = feed ? "Подписка актуальна" : "SNI актуален";
                    } catch (Exception e) { syncMessage = "Обновление отклонено. Сохранён прежний профиль"; }
                    finishSync(initial);
                });
            } catch (Exception e) {
                worker.post(() -> {
                    worker.removeCallbacks(deadline);
                    if (destroyed || session != token) return;
                    syncMessage = "Источник недоступен или некорректен. Сохранён прежний профиль";
                    finishSync(initial);
                });
            }
        }, "profile-sync").start();
    }

    private void finishSync(boolean initial) {
        if (initial) bindCore();
        worker.postDelayed(sync, 300000);
    }

    private void failStart() {
        event("Не удалось подключиться");
        closeTunnel();
        updateStatus("VPN не запущен: проверьте AAR, разрешение и IPv4 профиля");
        stopSelf();
    }

    private void bindCore() {
        if (destroyed || raw == null || current != null) return;
        Binding b = new Binding();
        current = b;
        try {
            // Cleanup runs on the owner queue and can finish after onDestroy.
            b.bound = getApplicationContext().bindService(new Intent(this, XrayService.class), b, BIND_AUTO_CREATE);
            if (!b.bound) { b.failed(); return; }
            b.armTimeout();
        } catch (RuntimeException e) { b.failed(); }
    }

    private void establishTunnel() throws Exception {
        if (tun != null) return;
        replaceTunnel(mtu);
        recovery = new InternetRecovery();
    }

    private void replaceTunnel(int value) throws Exception {
        Tunnel snapshot = new Tunnel(split, Profile.parse(raw), value);
        Builder builder = new Builder().setSession("Переправа").setMtu(value).addAddress(TUN_ADDRESS, 30)
            .addRoute("0.0.0.0", 0).addDnsServer("1.1.1.1").addDnsServer("8.8.8.8");
        for (String pkg : split.packages) builder.addDisallowedApplication(pkg);
        ParcelFileDescriptor replacement = builder.establish();
        if (replacement == null) throw new IllegalStateException("TUN unavailable");
        ParcelFileDescriptor previous = tun;
        tun = replacement;
        mtu = value;
        active = snapshot;
        if (previous != null) try { previous.close(); } catch (java.io.IOException ignored) {}
    }

    // The preference never changes during a trial. A sticky restart reloads it.
    private final class Trial {
        final int original = mtu;
        final int[] order = MobileCoreConfig.mtuOptions();
        final StringBuilder results = new StringBuilder();
        int index;
        boolean restoring;
        java.util.concurrent.FutureTask<NetworkProbe.Report> probe;
        final Runnable measure = this::measure;
        final Runnable deadline = () -> cancel("Превышено время проверки.");

        Trial() {
            int i = 0;
            for (int value : MobileCoreConfig.mtuOptions()) if (value != original) order[i++] = value;
            order[i] = original;
        }

        void next() {
            comparison = results + "Проверка " + (index + 1) + "/4 · MTU " + order[index];
            switchTo(order[index]);
        }

        void switchTo(int value) {
            worker.removeCallbacks(deadline);
            worker.postDelayed(deadline, 30000);
            try { replaceTunnel(value); }
            catch (Exception e) { cancel("Не удалось создать туннель MTU " + value + "."); return; }
            if (current != null) current.detach();
            worker.removeCallbacks(retry);
            updateStatus("Запуск VPN с MTU " + value);
            worker.postDelayed(retry, 500);
        }

        void ready() {
            if (restoring) { finish("Восстановлен MTU " + original + "."); return; }
            if (probe == null) worker.postDelayed(measure, 2000);
        }

        void measure() {
            if (trial != this || destroyed || restoring) return;
            if (current == null || !current.running) { cancel("Ядро не готово."); return; }
            Tunnel snapshot = active;
            probe = new java.util.concurrent.FutureTask<NetworkProbe.Report>(
                    () -> NetworkProbe.compareMtu(getApplicationContext(), snapshot)) {
                @Override protected void done() {
                    worker.post(() -> {
                        if (destroyed || trial != Trial.this || probe != this) return;
                        probe = null;
                        NetworkProbe.Report report;
                        try { report = get(); }
                        catch (Exception e) { Trial.this.cancel("Проверка прервана."); return; }
                        results.append("MTU ").append(mtu).append(" · ").append(report.text).append("\n\n");
                        if (++index == order.length) finish("Восстановлен MTU " + original + ".");
                        else next();
                    });
                }
            };
            new Thread(probe, "mtu-check").start();
        }

        void cancel(String reason) {
            clear();
            if (restoring) {
                finish("Проверьте подключение и MTU. " + reason);
                return;
            }
            results.append(reason).append("\n");
            if (mtu == original) { finish("MTU " + original + "."); return; }
            restoring = true;
            comparison = results + "Возврат к MTU " + original;
            switchTo(original);
        }

        void clear() {
            worker.removeCallbacks(deadline);
            worker.removeCallbacks(measure);
            if (probe != null) { probe.cancel(true); probe = null; }
        }

        void finish(String message) {
            clear();
            comparison = results + message;
            trial = null;
            comparing = false;
        }
    }

    // One binding per attempt. Late callbacks from a previous connection cannot
    // restart a stopped tunnel or consume another session's recovery budget.
    private final class Binding implements ServiceConnection {
        boolean bound, running;
        long runningSince;
        Messenger remote;
        int childPid;
        Network physical;
        long nextCheck;
        boolean monitoring;
        ConnectivityManager.NetworkCallback listener;
        final java.util.Set<Network> networks = new java.util.LinkedHashSet<>();
        java.util.concurrent.FutureTask<NetworkProbe.Report> pending;
        final Runnable timeout = this::timedOut;
        final Messenger replies = new Messenger(new Handler(thread.getLooper(), this::receive));

        void armTimeout() {
            worker.removeCallbacks(timeout);
            worker.postDelayed(timeout, 15000);
        }

        void timedOut() {
            if (destroyed || current != this) return;
            // A stopped process cannot run its own onUnbind or shutdown timer.
            // Only target the private peer of this still-live Binder connection.
            if (childPid > 0 && childPid != android.os.Process.myPid()
                    && remote != null && remote.getBinder().isBinderAlive()) {
                android.os.Process.killProcess(childPid);
            }
            failed();
        }

        @Override public void onServiceConnected(ComponentName name, IBinder binder) {
            worker.post(() -> {
                if (destroyed || current != this || remote != null) return;
                remote = new Messenger(binder);
                Message prepare = Message.obtain(null, XrayService.PREPARE);
                prepare.replyTo = replies;
                try { remote.send(prepare); }
                catch (RemoteException e) { failed(); }
            });
        }
        @Override public void onServiceDisconnected(ComponentName name) { worker.post(this::failed); }
        @Override public void onBindingDied(ComponentName name) { worker.post(this::failed); }
        @Override public void onNullBinding(ComponentName name) { worker.post(this::failed); }

        boolean receive(Message m) {
            if (destroyed || current != this || m.sendingUid != android.os.Process.myUid()) return true;
            if (m.what == XrayService.ATTACHED && childPid == 0) childPid = m.arg1;
            if (childPid <= 0 || m.arg1 != childPid) return true;
            armTimeout();
            switch (m.what) {
                case XrayService.READY:
                    try {
                        establishTunnel();
                        Message start = Message.obtain(null, XrayService.START, tun);
                        start.getData().putString("profile", raw);
                        start.getData().putInt("mtu", mtu);
                        start.getData().putString("sites", split.sitesText());
                        start.getData().putString("apps", split.appsText());
                        remote.send(start);
                    } catch (Exception e) { failed(); }
                    break;
                case XrayService.RUNNING:
                    if (!running) {
                        running = true;
                        runningSince = SystemClock.uptimeMillis();
                        if (startedAt == 0) {
                            startedAt = System.currentTimeMillis();
                            event("Подключено");
                        } else if (coreLost) event("Ядро восстановлено");
                        coreLost = false;
                        if (trial != null) trial.ready();
                        updateStatus(attempts > 0 ? "Ядро восстановлено; проверьте связь"
                            : "Ядро запущено. Доступ в интернет проверяется отдельно.");
                    } else if (SystemClock.uptimeMillis() - runningSince >= 60000) {
                        // Require a fresh positive check, even if the worker froze
                        // just before the minute elapsed.
                        attempts = 0;
                    }
                    if (trial == null) checkInternet();
                    break;
                case XrayService.UNKNOWN:
                    cancelCheck();
                    running = false;
                    updateStatus("Не удалось проверить состояние ядра; туннель оставлен");
                    if (trial != null) trial.cancel("Состояние ядра неизвестно.");
                    break;
                case XrayService.FAILED: failed(); break;
            }
            return true;
        }

        boolean enabled() {
            return getSharedPreferences("diagnostics", MODE_PRIVATE).getBoolean("auto", false);
        }

        // The VPN itself may stay VALIDATED while offline. Observe physical
        // networks without requesting one or polling ConnectivityManager.
        void observeNetworks() {
            NetworkRequest request = new NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED).build();
            ConnectivityManager.NetworkCallback callback = new ConnectivityManager.NetworkCallback() {
                @Override public void onAvailable(Network n) {
                    if (listener == this && networks.add(n)) resetCheck();
                }
                @Override public void onLost(Network n) {
                    if (listener == this && networks.remove(n)) resetCheck();
                }
            };
            getSystemService(ConnectivityManager.class).registerNetworkCallback(request, callback, worker);
            listener = callback;
        }

        Network availableNetwork() {
            if (networks.isEmpty() || getSystemService(PowerManager.class).isDeviceIdleMode()) return null;
            return networks.iterator().next();
        }

        void checkInternet() {
            if (!enabled()) {
                if (monitoring) {
                    cancelCheck();
                    updateStatus("Ядро запущено. Автопроверка выключена.");
                }
                return;
            }
            monitoring = true;
            if (split.ips.length != 0 || split.domains.length != 0) {
                updateStatus("Ядро запущено. Автопроверка приостановлена из-за исключений сайтов или IP.");
                return;
            }
            if (listener == null) {
                try { observeNetworks(); }
                catch (RuntimeException e) {
                    updateStatus("Автопроверка недоступна. Проверьте связь вручную.");
                    return;
                }
            }
            Network network = availableNetwork();
            if (network == null || !network.equals(physical)) {
                resetCheck();
                physical = network;
                updateStatus(network == null ? "Ядро запущено. Ожидание сети или выхода из Doze."
                        : "Сеть доступна. Подготовка проверки HTTPS…");
                nextCheck = SystemClock.uptimeMillis() + 4000;
                return;
            }
            if (pending != null || SystemClock.uptimeMillis() < nextCheck) return;
            updateStatus("Ядро запущено. Проверка HTTPS…");
            pending = new java.util.concurrent.FutureTask<NetworkProbe.Report>(
                    () -> NetworkProbe.internet(getApplicationContext())) {
                @Override protected void done() {
                    worker.post(() -> {
                        if (current != Binding.this || pending != this || destroyed) return;
                        pending = null;
                        if (!enabled() || !network.equals(availableNetwork())) {
                            checkInternet();
                            return;
                        }
                        try { applyResult(get().passed); }
                        catch (java.util.concurrent.ExecutionException | InterruptedException e) { applyResult(-1); }
                    });
                }
            };
            new Thread(pending, "vpn-auto-check").start();
        }

        void applyResult(int passed) {
            if (passed == 0 && !internetLost) { internetLost = true; event("Нет ответа по HTTPS"); }
            if (passed > 0 && internetLost) { internetLost = false; event("Связь восстановлена"); }
            if (recovery.record(passed) && attempts < 3) {
                failed();
                return;
            }
            boolean retrySoon = passed == 0 && !recovery.used();
            nextCheck = SystemClock.uptimeMillis() + (retrySoon ? 15000 : 60000);
            if (passed == 2) updateStatus("Интернет через VPN доступен (HTTPS 2/2).");
            else if (passed == 1) updateStatus("Через VPN доступен один из двух адресов.");
            else if (passed < 0) updateStatus("Автопроверка пропущена. Ядро запущено.");
            else updateStatus(retrySoon ? "Нет ответа по HTTPS. Проверка " + recovery.failures() + "/3."
                    : "Нет ответа по HTTPS. Лимит восстановления исчерпан. Проверьте подключение.");
        }

        void cancelCheck() {
            if (listener != null) {
                getSystemService(ConnectivityManager.class).unregisterNetworkCallback(listener);
                listener = null;
                networks.clear();
            }
            monitoring = false;
            resetCheck();
        }

        void resetCheck() {
            if (pending != null) { pending.cancel(true); pending = null; }
            physical = null;
            if (recovery != null) recovery.resetSeries();
        }

        void failed() {
            if (destroyed || current != this) return;
            if (tun == null) { failStart(); return; }
            if (startedAt > 0 && !coreLost) { coreLost = true; event("Сбой ядра"); }
            detach();
            if (trial != null) {
                trial.cancel("Сбой ядра при MTU " + mtu + ".");
                if (trial != null) return;
            }
            if (attempts >= 3) {
                updateStatus("Сбой ядра VPN. Туннель оставлен до отключения; связь не гарантирована");
                return;
            }
            updateStatus("Восстановление ядра VPN: " + (++attempts) + "/3");
            worker.postDelayed(retry, 1000L << (attempts - 1));
        }

        void detach() {
            cancelCheck();
            current = null;
            worker.removeCallbacks(timeout);
            if (bound) getApplicationContext().unbindService(this);
        }
    }

    private void closeTunnel() {
        if (startedAt > 0) event("Отключено");
        startedAt = 0;
        coreLost = internetLost = false;
        session++;
        worker.removeCallbacks(sync);
        syncMessage = "";
        if (trial != null) trial.finish("VPN отключён. Настройка MTU сохранена.");
        if (tunnelRules() == split) active = null;
        worker.removeCallbacks(retry);
        if (current != null) current.detach();
        raw = null;
        split = null;
        attempts = 0;
        if (tun == null && status.startsWith("VPN не запущен:")) return;
        status = "VPN не запущен";
        if (tun != null) {
            try { tun.close(); }
            catch (java.io.IOException e) { status = "Ошибка закрытия VPN"; }
            tun = null;
        }
    }

    @Override public void onRevoke() { if (!destroyed) worker.post(() -> { closeTunnel(); stopSelf(); }); }
    @Override public void onDestroy() {
        destroyed = true;
        worker.post(this::closeTunnel);
        super.onDestroy();
    }
}
