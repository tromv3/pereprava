package org.pereprava.mobile;

import java.io.ByteArrayInputStream;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.util.Base64;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

/** Standalone test process only. The temporary CA is never installed on the device. */
public class SubscriptionSmoke {
    public static void main(String[] args) throws Exception {
        KeyStore keys = KeyStore.getInstance(KeyStore.getDefaultType());
        keys.load(null, null);
        keys.setCertificateEntry("fixture", CertificateFactory.getInstance("X.509").generateCertificate(
            new ByteArrayInputStream(Base64.getDecoder().decode(args[0]))));
        TrustManagerFactory tm = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tm.init(keys);
        SSLContext tls = SSLContext.getInstance("TLS");
        tls.init(null, tm.getTrustManagers(), null);
        HttpsURLConnection.setDefaultSSLSocketFactory(tls.getSocketFactory());
        Subscription first = Subscription.fetch(args[1]);
        Subscription next = Subscription.fetch(args[1]);
        Profile a = Profile.parse(first.link), b = Profile.parse(next.link);
        if (first.revision != 1 || next.revision != 2 || !a.host.equals("192.0.2.1") ||
            !b.host.equals("192.0.2.9") || b.port != 8443 || !b.sni.equals("new.example") ||
            a.uuid.equals(b.uuid) || a.publicKey.equals(b.publicKey) || !"1234".equals(b.shortId) ||
            !"firefox".equals(b.fingerprint) || !"xtls-rprx-vision".equals(b.flow)) throw new AssertionError();
        try { Subscription.fetch(args[1]); throw new AssertionError("tamper accepted"); }
        catch (java.security.GeneralSecurityException expected) {}
        System.out.println("PASS: PP1 TLS rotation and authentication");
    }
}
