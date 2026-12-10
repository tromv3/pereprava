package org.pereprava.mobile;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import javax.net.ssl.HttpsURLConnection;
import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.RouteInfo;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;

/** Explicitly requested, bounded HTTPS connectivity check from the app UID. */
final class NetworkProbe {
    private NetworkProbe() {}

    static String activeTransport(Context context) {
        ConnectivityManager manager = context.getSystemService(ConnectivityManager.class);
        Network network = manager.getActiveNetwork();
        NetworkCapabilities capabilities = network == null ? null : manager.getNetworkCapabilities(network);
        if (capabilities == null) return "unknown";
        return capabilities.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN) ? "VPN" : "direct";
    }

    /** Local snapshot only: configured routes/resolvers are not a DNS leak test. */
    static String describe(Context context) {
        ConnectivityManager manager = context.getSystemService(ConnectivityManager.class);
        Network network = manager.getActiveNetwork();
        LinkProperties links = network == null ? null : manager.getLinkProperties(network);
        if (links == null) return "Нет сведений об активной сети";
        StringBuilder out = new StringBuilder("Сеть Android: ").append(activeTransport(context));
        out.append("\nИнтерфейс: ").append(links.getInterfaceName());
        out.append("\nDNS:");
        for (InetAddress dns : links.getDnsServers()) out.append(' ').append(dns.getHostAddress());
        out.append("\nPrivate DNS: ").append(android.os.Build.VERSION.SDK_INT < 28 ? "не поддерживается" : links.isPrivateDnsActive() ? "активен" : "неактивен");
        String ipv4 = "нет", ipv6 = "нет";
        for (RouteInfo route : links.getRoutes()) {
            if (route.getDestination().getPrefixLength() != 0) continue;
            String type = android.os.Build.VERSION.SDK_INT < 33 ? "тип не проверен" : route.getType() == RouteInfo.RTN_UNICAST ? "маршрут" : "не unicast (" + route.getType() + ")";
            if (route.getDestination().getAddress() instanceof Inet4Address) ipv4 = type;
            if (route.getDestination().getAddress() instanceof Inet6Address) ipv6 = type;
        }
        out.append("\nIPv4 default: ").append(ipv4).append("\nIPv6 default: ").append(ipv6);
        return out.append("\nЭто настройки, а не подтверждение отсутствия утечек.").toString();
    }

    static String publicIp() throws Exception {
        HttpsURLConnection connection = (HttpsURLConnection) new URL("https://api.ipify.org/").openConnection();
        connection.setConnectTimeout(7000);
        connection.setReadTimeout(7000);
        connection.setInstanceFollowRedirects(false);
        connection.setUseCaches(false);
        try {
            if (connection.getResponseCode() != 200) throw new IllegalStateException("HTTP status");
            try (InputStream in = connection.getInputStream()) {
                ByteArrayOutputStream data = new ByteArrayOutputStream();
                int b;
                while ((b = in.read()) != -1) {
                    if (data.size() >= 64) throw new IllegalStateException("Oversized response");
                    data.write(b);
                }
                String ip = new String(data.toByteArray(), StandardCharsets.US_ASCII).trim();
                if (!ip.matches("[0-9a-fA-F:.]{3,45}")) throw new IllegalStateException("Invalid response");
                return ip;
            }
        } finally { connection.disconnect(); }
    }
}
