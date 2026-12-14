package org.pereprava.mobile;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.URL;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import javax.net.ssl.SSLException;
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
import java.util.concurrent.*;

/** Explicitly requested, bounded HTTPS connectivity check from the app UID. */
final class NetworkProbe {
    private NetworkProbe() {}
    // Platform DNS can outlive a connect timeout. Bound both the UI wait and
    // the number of outstanding calls, including after activity recreation.
    private static final ExecutorService checks = new ThreadPoolExecutor(0, 2, 20, TimeUnit.SECONDS,
        new SynchronousQueue<>(), task -> new Thread(task, "vpn-https"));

    private static boolean sameVpn(ConnectivityManager cm, Network network, PerepravaVpnService.Tunnel tunnel) {
        if (tunnel == null || tunnel != PerepravaVpnService.tunnel()
                || network == null || !network.equals(cm.getActiveNetwork())) return false;
        NetworkCapabilities caps = cm.getNetworkCapabilities(network);
        LinkProperties links = cm.getLinkProperties(network);
        if (caps == null || !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) || links == null) return false;
        for (android.net.LinkAddress address : links.getLinkAddresses()) {
            if (PerepravaVpnService.TUN_ADDRESS.equals(address.getAddress().getHostAddress())) return true;
        }
        return false;
    }

    private static final class Result {
        final boolean passed;
        final boolean dnsFailure;
        final String detail;
        Result(boolean passed, String detail) { this(passed, detail, false); }
        Result(boolean passed, String detail, boolean dnsFailure) {
            this.passed = passed; this.detail = detail; this.dnsFailure = dnsFailure;
        }
    }

    // Pin DNS and sockets to the selected VPN. Never retry on the default network.
    private static Result https(Network network, String url, int expected) {
        return https(network, url, expected, 0);
    }

    private static Result https(Network network, String url, int expected, int bytes) {
        HttpsURLConnection c = null;
        long start = android.os.SystemClock.elapsedRealtime();
        try {
            c = (HttpsURLConnection) network.openConnection(new URL(url));
            c.setConnectTimeout(5000);
            c.setReadTimeout(5000);
            c.setInstanceFollowRedirects(false);
            c.setUseCaches(false);
            c.setRequestProperty("Connection", "close");
            if (bytes > 0) c.setRequestProperty("Accept-Encoding", "identity");
            int code = c.getResponseCode();
            if (code != expected) return new Result(false, "неожиданный HTTP " + code);
            if (bytes > 0) {
                try (InputStream stream = c.getInputStream()) {
                    byte[] buffer = new byte[8192];
                    for (int left = bytes; left > 0;) {
                        if (Thread.currentThread().isInterrupted() || android.os.SystemClock.elapsedRealtime() - start > 10000)
                            return new Result(false, "тайм-аут");
                        int count = stream.read(buffer, 0, Math.min(buffer.length, left));
                        if (count < 0) return new Result(false, "неполный ответ");
                        left -= count;
                    }
                }
            }
            return new Result(true, "HTTP " + code + ", " + (android.os.SystemClock.elapsedRealtime() - start) + " мс");
        } catch (UnknownHostException e) { return new Result(false, "ошибка DNS", true); }
        catch (SocketTimeoutException e) { return new Result(false, "тайм-аут"); }
        catch (SSLException e) { return new Result(false, "не удалось установить TLS"); }
        catch (java.io.IOException e) { return new Result(false, "ошибка соединения"); }
        finally { if (c != null) c.disconnect(); }
    }

    private static Result await(Future<Result> check, long deadline) throws InterruptedException {
        try { return check.get(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS); }
        catch (TimeoutException e) { return new Result(false, "тайм-аут"); }
        catch (ExecutionException e) { return new Result(false, "ошибка проверки"); }
    }

    static final class Report {
        final int passed;
        final String text;
        Report(int passed, String text) { this.passed = passed; this.text = text; }
        static Report skipped(String reason) { return new Report(-1, reason); }
    }

    static Report internet(Context context) {
        ConnectivityManager cm = context.getSystemService(ConnectivityManager.class);
        Network network = cm.getActiveNetwork();
        PerepravaVpnService.Tunnel tunnel = PerepravaVpnService.tunnel();
        if (!sameVpn(cm, network, tunnel)) return Report.skipped("Нет активного VPN «Переправы». Запросы не отправлены.");
        SplitRules rules = tunnel.rules;
        String changed = "VPN изменился во время проверки. Повторите проверку.";
        Result ip, host;
        Future<Result> byIp = null, byName = null;
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        try {
            byIp = checks.submit(() -> https(network, "https://1.1.1.1/cdn-cgi/trace", 200));
            byName = checks.submit(() -> https(network, "https://www.gstatic.com/generate_204", 204));
            ip = await(byIp, deadline);
            host = await(byName, deadline);
        } catch (RejectedExecutionException e) {
            return Report.skipped("Предыдущая проверка ещё завершается. Повторите позже.");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Report.skipped("Проверка прервана.");
        } finally {
            if (byIp != null) byIp.cancel(true);
            if (byName != null) byName.cancel(true);
        }
        if (!sameVpn(cm, network, tunnel)) return Report.skipped(changed);
        int passed = (ip.passed ? 1 : 0) + (host.passed ? 1 : 0);
        String summary = passed == 2 ? "Обе HTTPS-проверки прошли."
            : passed == 1 ? "Доступен один из двух адресов." : "Доступ в интернет не подтверждён.";
        return new Report(passed, summary + "\n1.1.1.1 — " + ip.detail + "\nwww.gstatic.com — " + host.detail
            + (ip.passed && host.dnsFailure ? "\nПо IP связь есть. Проверьте DNS и Private DNS." : "")
            + (rules.ips.length + rules.domains.length == 0 ? ""
                : "\nЕсть исключения маршрутизации. Ответ мог прийти напрямую."));
    }

    static Report compareMtu(Context context, PerepravaVpnService.Tunnel trial) {
        ConnectivityManager cm = context.getSystemService(ConnectivityManager.class);
        Network network = cm.getActiveNetwork();
        if (!sameVpn(cm, network, trial)) return Report.skipped("Сеть VPN недоступна.");
        Report basic = internet(context);
        if (basic.passed < 0 || !sameVpn(cm, network, trial)) return Report.skipped("Повторите проверку сети.");
        Future<Result> transfer = null;
        try {
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
            transfer = checks.submit(() -> https(network,
                "https://speed.cloudflare.com/__down?bytes=65536", 200, 65536));
            Result result = await(transfer, deadline);
            if (!sameVpn(cm, network, trial)) return Report.skipped("Сеть VPN изменилась.");
            return new Report(basic.passed, basic.text + "\n64 КиБ — " + result.detail);
        } catch (RejectedExecutionException e) {
            return new Report(basic.passed, basic.text + "\n64 КиБ — проверка занята");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Report.skipped("Проверка прервана.");
        } finally {
            if (transfer != null) transfer.cancel(true);
        }
    }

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
            String type = "тип не проверен";
            if (android.os.Build.VERSION.SDK_INT >= 33) {
                type = switch (route.getType()) {
                    case RouteInfo.RTN_UNICAST -> "маршрут";
                    case RouteInfo.RTN_UNREACHABLE -> "недоступен";
                    case RouteInfo.RTN_THROW -> "поиск продолжается в другой таблице";
                    default -> "тип " + route.getType();
                };
            }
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
