package org.pereprava.mobile;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Build;
import android.os.SystemClock;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructTimeval;
import java.io.FileDescriptor;
import java.io.IOException;
import java.net.*;
import java.util.ArrayList;

/** Only the endpoint of the current session (or saved profile) is probed directly. */
final class BridgeProbe {
    private final Network network;
    private final String label;
    private final String host;
    private final int port;
    private final PerepravaVpnService.Tunnel tunnel;

    private BridgeProbe(Network network, String label, String host, int port, PerepravaVpnService.Tunnel tunnel) {
        this.network = network;
        this.label = label;
        this.host = host;
        this.port = port;
        this.tunnel = tunnel;
    }

    String title() { return label + " → " + host + ":" + port; }

    @SuppressWarnings("deprecation") // One-shot snapshot for an explicit network picker.
    static ArrayList<BridgeProbe> choices(Context context) throws Exception {
        PerepravaVpnService.Tunnel tunnel = PerepravaVpnService.tunnel();
        String host;
        int port;
        if (tunnel == null) {
            Profile saved = Profile.parse(new ProfileStore(context).load());
            host = saved.host;
            port = saved.port;
        } else {
            host = tunnel.host;
            port = tunnel.port;
        }
        if (!Profile.isIPv4(host)) throw new IllegalArgumentException();
        ConnectivityManager cm = context.getSystemService(ConnectivityManager.class);
        ArrayList<BridgeProbe> options = new ArrayList<>();
        for (Network n : cm.getAllNetworks()) {
            NetworkCapabilities caps = cm.getNetworkCapabilities(n);
            LinkProperties links = cm.getLinkProperties(n);
            if (caps == null || links == null || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue;
            String name = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ? "Wi-Fi"
                    : caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) ? "Мобильная сеть" : "Сеть";
            options.add(new BridgeProbe(n, name + " (" + links.getInterfaceName() + ")", host, port, tunnel));
        }
        return options;
    }

    private static int mtu(LinkProperties links) {
        if (Build.VERSION.SDK_INT >= 29 && links.getMtu() > 0) return links.getMtu();
        try {
            NetworkInterface nic = NetworkInterface.getByName(links.getInterfaceName());
            if (nic != null) return nic.getMTU();
        } catch (SocketException | RuntimeException ignored) {}
        return 0;
    }

    // Linux UAPI include/uapi/linux/in.h. Android's public SDK omits these constants.
    private static final int IP_MTU_DISCOVER = 10, IP_PMTUDISC_DO = 2;
    private enum Echo { OK, TOO_BIG, SILENT, UNAVAILABLE }

    private Echo echo(InetAddress address, int size) {
        FileDescriptor fd = null;
        try {
            fd = Os.socket(OsConstants.AF_INET, OsConstants.SOCK_DGRAM, OsConstants.IPPROTO_ICMP);
            network.bindSocket(fd);
            Os.setsockoptInt(fd, OsConstants.IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DO);
            Os.setsockoptTimeval(fd, OsConstants.SOL_SOCKET, OsConstants.SO_RCVTIMEO, StructTimeval.fromMillis(1200));
            Os.connect(fd, address, 0);
            byte[] data = new byte[size - 20]; // ICMP header included, IPv4 header added by kernel.
            data[0] = (byte) OsConstants.ICMP_ECHO;
            data[6] = (byte)(size >>> 8);
            data[7] = (byte)size;
            Os.write(fd, data, 0, data.length);
            int count = Os.read(fd, data, 0, data.length);
            return count == data.length && data[0] == OsConstants.ICMP_ECHOREPLY && data[1] == 0
                    && data[6] == (byte)(size >>> 8) && data[7] == (byte)size ? Echo.OK : Echo.SILENT;
        } catch (ErrnoException e) {
            if (e.errno == OsConstants.EMSGSIZE) return Echo.TOO_BIG;
            return e.errno == OsConstants.EAGAIN ? Echo.SILENT : Echo.UNAVAILABLE;
        } catch (IOException | SecurityException e) { return Echo.UNAVAILABLE; }
        finally { if (fd != null) try { Os.close(fd); } catch (ErrnoException ignored) {} }
    }

    private String sizes(InetAddress address) {
        StringBuilder text = new StringBuilder("IPv4 без фрагментации, байт");
        int largest = 0;
        boolean tooBig = false;
        for (int size : new int[]{64, 1200, 1400, 1472, 1492, 1500}) {
            if (size > 1400 && largest == 0) break;
            Echo result = echo(address, size);
            if (result == Echo.SILENT && largest != 0 && size >= 1472) result = echo(address, size);
            text.append("\n").append(size).append(" — ");
            switch (result) {
                case OK: largest = size; text.append("ответ"); break;
                case TOO_BIG: tooBig = true; text.append("слишком велик (EMSGSIZE)"); break;
                case SILENT: text.append("нет ответа"); break;
                case UNAVAILABLE: text.append("ICMP недоступен"); break;
            }
        }
        if (largest != 0) text.append("\nМаксимум среди ответов — ").append(largest).append(" байт.");
        if (tooBig) text.append("\nСистема отклонила размер пакета. Проверьте MTU маршрута.");
        else if (largest == 0) text.append("\nMTU пути не определён. ICMP может фильтроваться.");
        else if (largest < 1500) text.append("\nВозможны потери или ограничение MTU. Сравните с другой сетью.");
        text.append("\nICMP не определяет оптимальный MTU туннеля.");
        return text.toString();
    }

    String run(Context context) {
        ConnectivityManager cm = context.getSystemService(ConnectivityManager.class);
        LinkProperties links = cm.getLinkProperties(network);
        String changed = "Сеть или VPN изменились. Повторите проверку.";
        if (links == null || tunnel != PerepravaVpnService.tunnel()) return changed;
        int mtu = mtu(links);
        StringBuilder out = new StringBuilder(title()).append("\nMTU сети — ").append(mtu > 0 ? mtu : "неизвестен")
                .append(", TUN — ").append(tunnel == null ? "выключен" : tunnel.mtu).append("\n");
        InetAddress address;
        try { address = InetAddress.getByName(host); }
        catch (UnknownHostException e) { return "Проверьте IPv4-адрес моста."; }
        boolean connected = false, bound = false;
        try (Socket socket = new Socket()) {
            network.bindSocket(socket);
            bound = true;
            long start = SystemClock.elapsedRealtime();
            socket.connect(new InetSocketAddress(address, port), 4000);
            connected = true;
            out.append("TCP подключён за ").append(SystemClock.elapsedRealtime() - start).append(" мс.");
        } catch (SocketTimeoutException e) { out.append("Тайм-аут TCP. Проверьте маршрут и доступность порта."); }
        catch (NoRouteToHostException e) { out.append("Нет маршрута к мосту."); }
        catch (ConnectException e) {
            if (e.getCause() instanceof ErrnoException && ((ErrnoException)e.getCause()).errno == OsConstants.ECONNREFUSED)
                out.append("Подключение отклонено. Проверьте порт и службу на мосту.");
            else out.append("Соединение не установлено. Проверьте порт и ограничения сети.");
        }
        catch (IOException | SecurityException e) {
            out.append(bound ? "Проверка TCP недоступна." :
                "Android не разрешил привязку к этой сети. Сделайте её основной и повторите.");
        }
        if (bound) out.append("\n\n").append(sizes(address));
        if (tunnel == null) out.append("\n\nПодключите VPN для проверки выхода.");
        else if (tunnel == PerepravaVpnService.tunnel()) {
            NetworkProbe.Report report = NetworkProbe.internet(context);
            out.append("\n\nVPN (может использовать другую сеть)\n").append(report.text);
            if (connected && report.passed == 0)
                out.append("\nTCP до моста есть. Проверьте профиль Reality, доступность выхода и DNS.");
            if (!connected && report.passed > 0)
                out.append("\nVPN работает для контрольного адреса. Проверьте выбранную сеть отдельно.");
        }
        if (cm.getLinkProperties(network) == null || tunnel != PerepravaVpnService.tunnel()) return changed;
        return out.toString();
    }
}
