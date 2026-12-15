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
        // Synthetic fixture emitted by the Go pp-sub publisher.
        String url = "https://test.example/1W9N7OFERiGIKdZePcAIHoTk56WYSzYZ.pp#pp1=qGPKysY-TvqKnKO0LXnVpZnNPxqdbdHrfdGD01W29I0";
        byte[] blob = java.util.Base64.getDecoder().decode("fyeRC9Gmq6z9U4a6nOng6iyxYDzArXz/M+IqTxEHqx9+J0GqvpNdc4pnWKVdB8F1NiJOpIqgwxQrHbTZa6orssXz0g/rpsUeusb6bIo2Moo955Nh9JhdolQlxEMdvnta+NT4CCzpexTSAk9KrJYG2g6nloplvQT0bfyIWBFeWvtQwtOUhQkXnfOeOxxJJeq67lOrFA66iDpkzJK4TBNwykOilrFI0PAl25cc3Gw0yR+vAt4Z");
        Subscription p = Subscription.open(url,blob);
        if (!raw.equals(p.link) || p.revision <= 0) throw new AssertionError();
        blob[16] ^= 1;
        try { Subscription.open(url,blob); throw new AssertionError("tampered"); }
        catch (javax.crypto.AEADBadTagException expected) {}
        verifyQr(url, null);
        verifyQr(raw, args.length > 0 ? args[0] : null);
        System.out.println("PASS: PP1, QR round trip, SNI change and rejection cases");
    }

    private static void verifyQr(String raw, String output) throws Exception {
        int side = 640;
        var bits = new QRCodeWriter().encode(raw, BarcodeFormat.QR_CODE, side, side);
        int[] pixels = new int[side*side];
        for (int i=0; i<pixels.length; i++) pixels[i] = bits.get(i%side,i/side) ? 0xff000000 : 0xffffffff;
        if (!raw.equals(QrImport.decode(side,side,pixels))) throw new AssertionError();
        var img = new java.awt.image.BufferedImage(side,side,java.awt.image.BufferedImage.TYPE_INT_RGB);
        img.setRGB(0,0,side,side,pixels,0,side);
        if (output != null) javax.imageio.ImageIO.write(img, "png", new java.io.File(output));

    }
}
