package org.pereprava.mobile;

import java.net.URI;
import java.net.URLDecoder;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

final class Profile {
    static boolean isIPv4(String host) {
        if (host == null || !host.matches("(?:[0-9]{1,3}\\.){3}[0-9]{1,3}")) return false;
        for (String part : host.split("\\.")) if (Integer.parseInt(part) > 255 || (part.length() > 1 && part.startsWith("0"))) return false;
        return !host.equals("0.0.0.0");
    }
    final String host;
    final int port;
    final String sni;
    final String uuid, publicKey, shortId, fingerprint, flow;

    private Profile(String host, int port, String sni, String uuid, String publicKey, String shortId, String fingerprint, String flow) {
        this.host = host; this.port = port; this.sni = sni;
        this.uuid = uuid; this.publicKey = publicKey; this.shortId = shortId; this.fingerprint = fingerprint; this.flow = flow;
    }

    static Profile parse(String raw) {
        if (raw == null || raw.length() > 8192) throw new IllegalArgumentException("Некорректная ссылка");
        try {
            URI uri = URI.create(raw.trim());
            if (!"vless".equals(uri.getScheme()) || uri.getHost() == null || uri.getPort() < 1 || uri.getPort() > 65535) throw new IllegalArgumentException();
            String id = uri.getUserInfo();
            if (id == null || !UUID.fromString(id).toString().equalsIgnoreCase(id)) throw new IllegalArgumentException();
            Map<String, String> q = new HashMap<>();
            if (uri.getRawQuery() == null) throw new IllegalArgumentException();
            for (String pair : uri.getRawQuery().split("&")) {
                String[] parts = pair.split("=", 2);
                if (parts.length != 2 || q.put(URLDecoder.decode(parts[0], "UTF-8"), URLDecoder.decode(parts[1], "UTF-8")) != null) throw new IllegalArgumentException();
            }
            if (!"reality".equals(q.get("security")) || !"tcp".equals(q.getOrDefault("type", "tcp"))) throw new IllegalArgumentException();
            String sni = q.getOrDefault("sni", "");
            if (!sni.matches("[A-Za-z0-9-]+(?:\\.[A-Za-z0-9-]+)+") || !q.getOrDefault("pbk", "").matches("[A-Za-z0-9_-]{43}")) throw new IllegalArgumentException();
            String sid = q.getOrDefault("sid", "");
            if (!sid.matches("[0-9a-fA-F]{0,16}") || sid.length() % 2 != 0) throw new IllegalArgumentException();
            String flow = q.getOrDefault("flow", "");
            if (!flow.isEmpty() && !"xtls-rprx-vision".equals(flow)) throw new IllegalArgumentException();
            String fingerprint = q.getOrDefault("fp", "chrome");
            if (!fingerprint.matches("[A-Za-z0-9_-]{1,32}")) throw new IllegalArgumentException();
            return new Profile(uri.getHost(), uri.getPort(), sni, id, q.get("pbk"), sid, fingerprint, flow);
        } catch (Exception e) { throw new IllegalArgumentException("Поддерживается корректная ссылка VLESS + Reality (TCP)"); }
    }
}
