package org.pereprava.mobile;

import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.HttpsURLConnection;

/** PP1 is a single authenticated profile. The fragment never enters HTTP. */
final class Subscription {
    private static final int LIMIT = 8192 + 36;
    final String link;
    final long revision;

    Subscription(String link, long revision) {
        this.link = link;
        this.revision = revision;
    }

    static boolean isFeed(String url) {
        return url != null && url.startsWith("https://") && url.contains("#pp1=");
    }

    static byte[] key(String url) {
        if (!isFeed(url) || url.length() > 2048) throw new IllegalArgumentException();
        URI uri = URI.create(url);
        if (uri.getHost() == null || uri.getRawUserInfo() != null || uri.getRawQuery() != null ||
            !uri.getRawFragment().matches("pp1=[a-zA-Z0-9_-]{43}")) throw new IllegalArgumentException();
        String encoded = uri.getRawFragment().substring(4);
        byte[] bytes = Base64.getUrlDecoder().decode(encoded);
        if (!Base64.getUrlEncoder().withoutPadding().encodeToString(bytes).equals(encoded))
            throw new IllegalArgumentException();
        return bytes;
    }

    static Subscription open(String url, byte[] data) throws Exception {
        if (data.length <= 36 || data.length > LIMIT) throw new IllegalArgumentException();
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key(url), "AES"), new GCMParameterSpec(128, data, 0, 12));
        c.updateAAD("PP1".getBytes(StandardCharsets.US_ASCII));
        ByteBuffer plain = ByteBuffer.wrap(c.doFinal(data, 12, data.length - 12));
        long revision = plain.getLong();
        String raw = StandardCharsets.UTF_8.newDecoder().decode(plain).toString();
        if (revision <= 0 || !Profile.isIPv4(Profile.parse(raw).host)) throw new IllegalArgumentException();
        return new Subscription(raw, revision);
    }

    static Subscription fetch(String url) throws Exception {
        key(url);
        HttpsURLConnection c = (HttpsURLConnection) URI.create(url.substring(0,url.indexOf('#'))).toURL().openConnection();
        c.setConnectTimeout(4000);
        c.setReadTimeout(4000);
        c.setUseCaches(false);
        c.setInstanceFollowRedirects(false);
        c.setRequestProperty("Cache-Control", "no-cache");
        try {
            if (c.getResponseCode() != 200) throw new java.io.IOException();
            try (java.io.InputStream in = c.getInputStream()) {
                byte[] data = new byte[LIMIT + 1];
                int n = 0;
                long start = System.nanoTime();
                while (n < data.length && System.nanoTime()-start < 8_000_000_000L) {
                    int count = in.read(data, n, data.length - n);
                    if (count < 0) return open(url, java.util.Arrays.copyOf(data,n));
                    n += count;
                }
                throw new java.io.IOException();
            }
        } finally { c.disconnect(); }
    }
}
