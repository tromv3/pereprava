package org.pereprava.mobile;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.qrcode.QRCodeWriter;

public class SyncSmoke {
    public static void main(String[] args) throws Exception {
        String raw = "vless://00000000-0000-4000-8000-000000000001@192.0.2.1:443?security=reality&sni=old.example&pbk=" + "a".repeat(43) + "#Test";
        if (!SniSource.replace(raw, "next.example").equals(raw.replace("old.example", "next.example"))) throw new AssertionError();
        for (String bad : new String[]{"bad", "a.example&sid=aa", "a.example\nb.example", "-test.org"}) {
            try { SniSource.replace(raw,bad); throw new AssertionError(); }
            catch (IllegalArgumentException expected) {}
        }
        for (String bad : new String[]{"http://example.org", "https://user@example.org", "file:///test"}) {
            try { SniSource.validate(bad); throw new AssertionError(); }
            catch (IllegalArgumentException expected) {}
        }
        int side = 640;
        var bits = new QRCodeWriter().encode(raw, BarcodeFormat.QR_CODE, side, side);
        int[] pixels = new int[side*side];
        for (int i=0; i<pixels.length; i++) pixels[i] = bits.get(i%side,i/side) ? 0xff000000 : 0xffffffff;
        if (!raw.equals(QrImport.decode(side,side,pixels))) throw new AssertionError();
        var img = new java.awt.image.BufferedImage(side,side,java.awt.image.BufferedImage.TYPE_INT_RGB);
        img.setRGB(0,0,side,side,pixels,0,side);
        if (args.length > 0) javax.imageio.ImageIO.write(img, "png", new java.io.File(args[0]));
        System.out.println("PASS: QR round trip, SNI change and rejection cases");
    }
}
