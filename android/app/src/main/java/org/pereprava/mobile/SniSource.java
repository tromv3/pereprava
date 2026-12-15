package org.pereprava.mobile;

import java.net.URI;
import javax.net.ssl.HttpsURLConnection;
import java.nio.charset.StandardCharsets;

final class SniSource {
    static URI validate(String value) {
        URI uri = URI.create(value);
        if (value.length() > 2048 || !"https".equals(uri.getScheme()) || uri.getHost() == null ||
            uri.getUserInfo() != null || uri.getFragment() != null) throw new IllegalArgumentException();
        return uri;
    }

    static String replace(String raw, String domain) {
        if (domain.length() > 253 || !domain.matches("[a-zA-Z0-9-]+(?:\\.[a-zA-Z0-9-]+)+"))
            throw new IllegalArgumentException();
        for (String part : domain.split("\\."))
            if (part.length() > 63 || part.startsWith("-") || part.endsWith("-")) throw new IllegalArgumentException();
        String next = raw.replaceFirst("([?&]sni=)[^&#]*", "$1" + domain);
        if (!Profile.parse(next).sni.equals(domain)) throw new IllegalArgumentException();
        return next;
    }

    static String fetch(String raw, String url) throws Exception {
        HttpsURLConnection c = (HttpsURLConnection)validate(url).toURL().openConnection();
        c.setConnectTimeout(4000);
        c.setReadTimeout(4000);
        c.setInstanceFollowRedirects(false);
        c.setUseCaches(false);
        try {
            if (c.getResponseCode() != 200) throw new java.io.IOException();
            try (java.io.InputStream in = c.getInputStream()) {
                byte[] data = new byte[256];
                int n = 0;
                while (n < data.length) {
                    int count = in.read(data, n, data.length - n);
                    if (count < 0) return replace(raw, new String(data, 0, n, StandardCharsets.US_ASCII).trim());
                    n += count;
                }
                throw new java.io.IOException();
            }
        } finally { c.disconnect(); }
    }
}
