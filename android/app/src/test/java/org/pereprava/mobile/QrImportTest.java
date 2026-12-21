package org.pereprava.mobile;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;
import org.junit.Test;
import static org.junit.Assert.*;

public class QrImportTest {
    private static String roundTrip(String text) throws Exception {
        BitMatrix image = new QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 320, 320);
        int[] pixels = new int[320*320];
        for (int y=0;y<320;y++)
            for (int x=0;x<320;x++)
                pixels[y*320+x] = image.get(x,y) ? 0xff000000 : 0xffffffff;
        return QrImport.decode(320,320,pixels);
    }

    @Test public void acceptsProfileAndSubscription() throws Exception {
        String key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        String profile = "vless://aaaaaaaa-0000-0000-0000-000000000000@192.0.2.1:443?security=reality&type=tcp&sni=site.example&pbk="+key+"&sid=ab12#Family";
        String feed = "https://profiles.example/test.pp#pp1="+key;
        assertEquals(profile,roundTrip(profile));
        assertEquals(feed,roundTrip(feed));
    }

    @Test public void rejectsOtherImagesAndIncompleteLinks() {
        assertThrows(IllegalArgumentException.class,()->roundTrip("https://example.org/"));
        assertThrows(IllegalArgumentException.class,()->roundTrip("https://example.org/#pp1=short"));
        assertThrows(com.google.zxing.NotFoundException.class,()->QrImport.decode(320,320,new int[320*320]));
    }
}
