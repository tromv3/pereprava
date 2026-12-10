package org.pereprava.mobile;

/** Builds the mobile core contract. Does not start a VPN or use desktop TUN options. */
final class MobileCoreConfig {
    private MobileCoreConfig() {}

    private static String quote(String value) {
        StringBuilder out = new StringBuilder("\"");
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '"' || c == '\\') out.append('\\').append(c);
            else if (c < 32) out.append(String.format("\\u%04x", (int)c));
            else out.append(c);
        }
        return out.append('"').toString();
    }

    static String config(Profile p, int tunFd) {
        return config(p, tunFd, SplitRules.parse("", ""));
    }

    static String config(Profile p, int tunFd, SplitRules split) {
        if (tunFd < 0) throw new IllegalArgumentException("invalid TUN fd");
        // Android owns routes and DNS through VpnService; no autoSystemRoutingTable.
        String user = "{\"id\":" + quote(p.uuid) + ",\"encryption\":\"none\"" + (p.flow.isEmpty() ? "" : ",\"flow\":" + quote(p.flow)) + "}";
        StringBuilder exceptions = new StringBuilder();
        for (String domain : split.domains) { if (exceptions.length() > 0) exceptions.append(','); exceptions.append(quote("domain:" + domain)); }
        String directRule = exceptions.length() == 0 ? "" : ",{\"inboundTag\":[\"tun\"],\"domain\":[" + exceptions + "],\"outboundTag\":\"direct\"}";
        StringBuilder ipExceptions = new StringBuilder();
        for (String ip : split.ips) { if (ipExceptions.length()>0) ipExceptions.append(','); ipExceptions.append(quote(ip)); }
        if (ipExceptions.length()>0) directRule += ",{\"inboundTag\":[\"tun\"],\"ip\":[" + ipExceptions + "],\"outboundTag\":\"direct\"}";
        return "{\"env\":{\"xray.tun.fd\":" + quote(Integer.toString(tunFd)) + "},"
            + "\"log\":{\"loglevel\":\"warning\",\"access\":\"none\"},"
            + "\"inbounds\":[{\"tag\":\"tun\",\"protocol\":\"tun\",\"settings\":{\"name\":\"pereprava\",\"mtu\":1500},\"sniffing\":{\"enabled\":true,\"destOverride\":[\"http\",\"tls\",\"quic\"],\"routeOnly\":true}}],"
            + "\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":" + quote(p.host) + ",\"port\":" + p.port + ",\"users\":[" + user + "]}]},"
            + "\"streamSettings\":{\"network\":\"tcp\",\"security\":\"reality\",\"realitySettings\":{\"serverName\":" + quote(p.sni) + ",\"publicKey\":" + quote(p.publicKey) + ",\"shortId\":" + quote(p.shortId) + ",\"fingerprint\":" + quote(p.fingerprint) + "}}},"
            + "{\"tag\":\"dns\",\"protocol\":\"dns\"},{\"tag\":\"direct\",\"protocol\":\"freedom\",\"settings\":{\"domainStrategy\":\"UseIP\"}}],"
            + "\"dns\":{\"tag\":\"dns-upstream\",\"servers\":[\"1.1.1.1\",\"8.8.8.8\"],\"queryStrategy\":\"UseIPv4\"},"
            + "\"routing\":{\"domainStrategy\":\"AsIs\",\"rules\":[{\"inboundTag\":[\"dns-upstream\"],\"outboundTag\":\"proxy\"},{\"inboundTag\":[\"tun\"],\"port\":\"53\",\"outboundTag\":\"dns\"}" + directRule + "]}}";
    }

    static String startRequest(Profile p, int tunFd) {
        return startRequest(p,tunFd,SplitRules.parse("", ""));
    }
    static String startRequest(Profile p, int tunFd, SplitRules split) { return "{\"apiVersion\":3,\"method\":\"runXray\",\"payload\":{\"xrayJson\":" + quote(config(p,tunFd,split)) + "}}"; }

    static String stopRequest() { return "{\"apiVersion\":3,\"method\":\"stopXray\",\"payload\":{}}"; }
    static String versionRequest() { return "{\"apiVersion\":3,\"method\":\"xrayVersion\",\"payload\":{}}"; }
    static String stateRequest() { return "{\"apiVersion\":3,\"method\":\"getXrayState\",\"payload\":{}}"; }
}
