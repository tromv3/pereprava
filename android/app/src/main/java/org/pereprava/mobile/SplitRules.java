package org.pereprava.mobile;

import java.util.LinkedHashSet;
import java.util.Locale;

/** Literal exclusions only; no raw Xray expressions. */
final class SplitRules {
    final String[] domains;
    final String[] ips;
    final String[] packages;
    private SplitRules(String[] domains, String[] ips, String[] packages) { this.domains = domains; this.ips = ips; this.packages = packages; }

    static SplitRules parse(String sites, String apps) {
        if (sites.length() + apps.length() > 32768) throw new IllegalArgumentException("Слишком длинный список");
        LinkedHashSet<String> domains = new LinkedHashSet<>(), ips = new LinkedHashSet<>(), packages = new LinkedHashSet<>();
        for (String raw : sites.split("[,;\\s]+")) {
            if (raw.isEmpty()) continue;
            if (raw.contains("/") || raw.matches("[0-9.]+")) { ips.add(ipRule(raw)); continue; }
            String host = raw.toLowerCase(Locale.ROOT).replaceFirst("\\.$", "");
            if (host.length() > 253 || !host.contains(".")) throw new IllegalArgumentException("Укажите домен: " + raw);
            for (String part : host.split("\\.", -1)) if (!part.matches("[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")) throw new IllegalArgumentException("Некорректный домен: " + raw);
            domains.add(host);
        }
        for (String pkg : apps.split("[,;\\s]+")) {
            if (pkg.isEmpty()) continue;
            if (!pkg.matches("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+")) throw new IllegalArgumentException("Некорректный пакет: " + pkg);
            if (pkg.equals("org.pereprava.mobile")) throw new IllegalArgumentException("Нельзя исключить саму Переправу");
            packages.add(pkg);
        }
        return new SplitRules(domains.toArray(new String[0]), ips.toArray(new String[0]), packages.toArray(new String[0]));
    }

    private static String ipRule(String raw) {
        String[] pair = raw.split("/", -1);
        if (pair.length > 2 || !pair[0].matches("(?:[0-9]{1,3}\\.){3}[0-9]{1,3}")) throw new IllegalArgumentException("Укажите IPv4 или IPv4/CIDR: " + raw);
        long address = 0;
        for (String part : pair[0].split("\\.")) {
            int value = Integer.parseInt(part);
            if (value > 255 || (part.length()>1 && part.startsWith("0"))) throw new IllegalArgumentException("Некорректный IPv4: " + raw);
            address = (address << 8) | value;
        }
        int bits = 32;
        if (pair.length == 2) {
            if (!pair[1].matches("[0-9]{1,2}")) throw new IllegalArgumentException("Некорректная подсеть: " + raw);
            bits = Integer.parseInt(pair[1]);
            if (bits < 1 || bits > 32) throw new IllegalArgumentException("Префикс должен быть от 1 до 32: " + raw);
        }
        address &= (0xffffffffL << (32-bits));
        String ip = ((address>>>24)&255)+"."+((address>>>16)&255)+"."+((address>>>8)&255)+"."+(address&255);
        return ip + (pair.length==2 ? "/"+bits : "");
    }

    String sitesText() { String d=String.join("\n",domains), i=String.join("\n",ips); return d.isEmpty()?i:i.isEmpty()?d:d+"\n"+i; }
    String appsText() { return String.join("\n", packages); }
}
