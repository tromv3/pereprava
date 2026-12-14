package org.pereprava.mobile;

import android.content.Intent;
import android.net.VpnService;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.IBinder;
import android.os.Message;
import android.os.Messenger;
import android.os.ParcelFileDescriptor;
import android.os.RemoteException;

// Private bound service. VpnService.protect must run where the socket fd lives.
public final class XrayService extends VpnService {
    static final int PREPARE = 1, READY = 2, START = 3, RUNNING = 4, FAILED = 5, UNKNOWN = 6;
    static final int ATTACHED = 7;
    // Serialize native calls even if Android replaces the Service instance.
    private static final HandlerThread thread = new HandlerThread("xray-worker");
    static { thread.start(); }
    private final Handler main = new Handler(android.os.Looper.getMainLooper());
    private Session session;

    @Override public IBinder onBind(Intent intent) {
        session = new Session();
        return new Messenger(session.worker).getBinder();
    }

    private void release() {
        if (session != null) {
            session.closed = true;
            // A hung native call must not retain a duplicate TUN indefinitely.
            main.postDelayed(session.stopTimeout, 5000);
            session.worker.post(session::close);
            session = null;
        }
    }

    @Override public boolean onUnbind(Intent intent) { release(); return false; }
    @Override public void onDestroy() { release(); super.onDestroy(); }

    private final class Session {
        final Handler worker = new Handler(thread.getLooper(), this::receive);
        final Runnable stopTimeout = () -> android.os.Process.killProcess(android.os.Process.myPid());
        volatile boolean closed;
        AndroidCore core;
        ParcelFileDescriptor fd;
        Messenger owner;

        boolean receive(Message m) {
            ParcelFileDescriptor incoming = m.obj instanceof ParcelFileDescriptor ? (ParcelFileDescriptor)m.obj : null;
            try {
                if (closed || m.sendingUid != android.os.Process.myUid()) return true;
                if (m.what == PREPARE && core == null) {
                    owner = m.replyTo;
                    reply(ATTACHED);
                    core = new AndroidCore();
                    core.protectSockets(XrayService.this);
                    reply(READY);
                } else if (m.what == START && core != null && fd == null && incoming != null) {
                    fd = incoming;
                    Profile profile = Profile.parse(m.getData().getString("profile"));
                    SplitRules rules = SplitRules.parse(m.getData().getString("sites"), m.getData().getString("apps"));
                    core.start(profile, fd.getFd(), rules, m.getData().getInt("mtu"));
                    reply(RUNNING);
                    worker.postDelayed(this::check, 2000);
                }
            } catch (Exception | LinkageError e) { reply(FAILED); }
            finally {
                if (incoming != null && incoming != fd) {
                    try { incoming.close(); } catch (java.io.IOException ignored) {}
                }
            }
            return true;
        }

        void check() {
            if (closed) return;
            try {
                if (!core.running()) { reply(FAILED); return; }
                reply(RUNNING);
            } catch (Exception | LinkageError e) { reply(UNKNOWN); }
            worker.postDelayed(this::check, 2000);
        }

        void reply(int state) {
            if (closed || owner == null) return;
            try { owner.send(Message.obtain(null, state, android.os.Process.myPid(), 0)); }
            catch (RemoteException ignored) { /* Android will unbind the dead owner. */ }
        }

        void close() {
            // Leave queued IPC messages to receive() so it closes stale descriptors.
            try { if (fd != null) core.stop(); }
            catch (Exception | LinkageError e) {
                // A failed native stop must never leave a second instance running.
                android.os.Process.killProcess(android.os.Process.myPid());
            } finally {
                if (fd != null) {
                    try { fd.close(); } catch (java.io.IOException ignored) {}
                }
                main.removeCallbacks(stopTimeout);
            }
        }
    }
}
