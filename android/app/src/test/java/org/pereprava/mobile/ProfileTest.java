package org.pereprava.mobile;

import org.junit.Test;
import static org.junit.Assert.*;

public class ProfileTest {
    private static final String LINK = "vless://aaaaaaaa-0000-0000-0000-000000000000@vpn.example:443?security=reality&type=tcp&sni=site.example&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=ab12&flow=xtls-rprx-vision";
    @Test public void acceptsProfile() {
        Profile p = Profile.parse(LINK);
        assertEquals("vpn.example", p.host); assertEquals(443,p.port); assertEquals("site.example",p.sni);
    }
    @Test public void rejectsInvalid() {
        for (String s : new String[]{LINK.replace("reality","tls"), LINK.replace("type=tcp","type=ws"), LINK.replace("ab12","abc"), LINK.replace(":443",":65536"), LINK + "&security=tls"}) {
            try { Profile.parse(s); fail("invalid profile accepted"); } catch (IllegalArgumentException expected) { }
        }
    }
}
