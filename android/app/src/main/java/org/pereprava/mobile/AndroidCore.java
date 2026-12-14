package org.pereprava.mobile;

import android.net.VpnService;
import org.json.JSONObject;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;

/** Optional locally supplied libXray AAR; fail before creating a TUN if API is absent. */
final class AndroidCore {
    private final Method invoke;
    private final Method register;
    private Object controller;

    AndroidCore() throws Exception {
        Class<?> type;
        try { type = Class.forName("libXray.LibXray"); }
        catch (ClassNotFoundException e) { type = Class.forName("libxray.LibXray"); }
        invoke = type.getMethod("invoke", String.class);
        Method found = null;
        for (Method method : type.getMethods()) {
            if (method.getName().equals("registerDialerController") && method.getParameterCount() == 1 && method.getParameterTypes()[0].isInterface()) found = method;
        }
        if (found == null) throw new IllegalStateException("Socket protection API unavailable");
        boolean protection = false;
        for (Method method : found.getParameterTypes()[0].getMethods()) {
            if (method.getName().equalsIgnoreCase("protectFd") && method.getParameterCount() == 1 && method.getReturnType() == boolean.class) {
                Class<?> fd = method.getParameterTypes()[0];
                protection = fd == int.class || fd == long.class;
            }
        }
        if (!protection) throw new IllegalStateException("Unsupported socket protection signature");
        register = found;
        // Verify the actual native bridge speaks Invoke v3, not just the Java signature.
        if (request(MobileCoreConfig.versionRequest()).optString("version").isEmpty()) {
            throw new IllegalStateException("Mobile core version unavailable");
        }
    }

    // UI hint only. Loading the native library and checking its API belong in :xray.
    static boolean packaged() {
        for (String name : new String[]{"libXray.LibXray", "libxray.LibXray"}) {
            try { Class.forName(name, false, AndroidCore.class.getClassLoader()); return true; }
            catch (ClassNotFoundException | LinkageError ignored) {}
        }
        return false;
    }

    void protectSockets(VpnService service) throws Exception {
        Class<?> callback = register.getParameterTypes()[0];
        controller = Proxy.newProxyInstance(callback.getClassLoader(), new Class<?>[]{callback}, (proxy, method, args) -> {
            if (method.getName().equalsIgnoreCase("protectFd") && args != null && args.length == 1 && args[0] instanceof Number) {
                long fd = ((Number)args[0]).longValue();
                return fd >= 0 && fd <= Integer.MAX_VALUE && service.protect((int)fd);
            }
            if (method.getName().equals("toString")) return "Pereprava socket protector";
            if (method.getName().equals("hashCode")) return System.identityHashCode(proxy);
            if (method.getName().equals("equals")) return proxy == args[0];
            throw new UnsupportedOperationException("Unknown core callback");
        });
        register.invoke(null, controller);
    }

    private JSONObject request(String json) throws Exception {
        Object response = invoke.invoke(null, json);
        if (!(response instanceof String)) throw new IllegalStateException("Invalid mobile core response");
        JSONObject envelope = new JSONObject((String) response);
        if (!envelope.optBoolean("success", false)) throw new IllegalStateException("Mobile core rejected request");
        JSONObject data = envelope.optJSONObject("data");
        return data == null ? new JSONObject() : data;
    }

    boolean running() throws Exception {
        JSONObject state = request(MobileCoreConfig.stateRequest());
        if (!(state.opt("running") instanceof Boolean)) throw new IllegalStateException("Mobile core state unavailable");
        return state.getBoolean("running");
    }

    void start(Profile profile, int fd, SplitRules split, int mtu) throws Exception {
        request(MobileCoreConfig.startRequest(profile, fd, split, mtu));
        if (!running()) throw new IllegalStateException("Mobile core did not start");
    }
    void stop() throws Exception { request(MobileCoreConfig.stopRequest()); }
}
