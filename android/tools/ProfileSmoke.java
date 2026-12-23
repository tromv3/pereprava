package org.pereprava.mobile;

/** Standalone parser smoke test, no Android SDK or test dependencies needed. */
public final class ProfileSmoke {
    public static void main(String... args) {
        String link = "vless://aaaaaaaa-0000-0000-0000-000000000000@vpn.example:443?security=reality&type=tcp&sni=site.example&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=ab12&flow=xtls-rprx-vision";
        Profile p = Profile.parse(link);
        if (!p.host.equals("vpn.example") || p.port != 443 || !p.sni.equals("site.example")) throw new AssertionError("profile fields");
        for (String bad : new String[]{link.replace("reality", "tls"), link.replace("ab12", "abc"), link.replace(":443", ":65536"), link + "&security=tls", "https://example.com"}) {
            try { Profile.parse(bad); throw new AssertionError("invalid profile accepted"); } catch (IllegalArgumentException expected) { }
        }
        System.out.println("PASS: valid profile and five rejection cases");
        if (!Profile.isIPv4("192.0.2.10") || Profile.isIPv4("vpn.example") || Profile.isIPv4("999.0.0.1") || Profile.isIPv4("0.0.0.0")) throw new AssertionError("numeric endpoint validation");
        SplitRules split = SplitRules.parse("EXAMPLE.org, example.org", "com.example.test");
        if (split.domains.length != 1 || split.packages.length != 1) throw new AssertionError("split dedup");
        String cfg = MobileCoreConfig.config(p, 42, split);
        if (cfg.contains("\"vnext\"") || !cfg.contains("\"address\":\"vpn.example\",\"port\":443,\"id\":\"" + p.uuid + "\""))
            throw new AssertionError("flat VLESS settings");
        if (!cfg.contains("\"mtu\":" + MobileCoreConfig.MTU + "}"))
            throw new AssertionError("TUN MTU differs from the Android adapter setting");
        for (int mtu : new int[]{1500,1420,1380,1280}) {
            if (!MobileCoreConfig.config(p,42,split,mtu).contains("\"mtu\":" + mtu + "}"))
                throw new AssertionError("MTU not applied");
        }
        for (int mtu : new int[]{0,1279,1499,1501}) {
            try { MobileCoreConfig.config(p,42,split,mtu); throw new AssertionError("invalid MTU accepted"); }
            catch (IllegalArgumentException expected) {}
        }
        if (!cfg.contains("domain:example.org") || cfg.indexOf("dns-upstream") > cfg.indexOf("domain:example.org")) throw new AssertionError("split routing");
        try { SplitRules.parse("regexp:.*", ""); throw new AssertionError("raw rule accepted"); } catch (IllegalArgumentException expected) { }
        SplitRules withIPs = SplitRules.parse("192.168.1.99/24, 192.168.1.0/24, 192.0.2.1", "");
        if (withIPs.ips.length != 2 || !withIPs.ips[0].equals("192.168.1.0/24") || !MobileCoreConfig.config(p,42,withIPs).contains("\"ip\":[\"192.168.1.0/24\"")) throw new AssertionError("IPv4 exclusions");
        String dnsConfig = MobileCoreConfig.config(p, 42, SplitRules.parse("one.one.one.one, 1.1.1.1", ""));
        int privateDns = dnsConfig.indexOf("\"port\":\"853\",\"outboundTag\":\"proxy\"");
        if (privateDns < 0 || privateDns > dnsConfig.indexOf("\"domain\":[\"domain:one.one.one.one\"]")
                || privateDns > dnsConfig.indexOf("\"ip\":[\"1.1.1.1\"]")) {
            throw new AssertionError("Private DNS must use the proxy before direct exceptions");
        }
        for(String bad:new String[]{"0.0.0.0/0","999.1.2.3","192.168.1.1/33"}) { try { SplitRules.parse(bad, ""); throw new AssertionError("invalid IP accepted"); } catch(IllegalArgumentException expected) {} }
        if (args.length > 0 && args[0].equals("--config")) System.out.println(MobileCoreConfig.startRequest(p, 42));
    }
}
