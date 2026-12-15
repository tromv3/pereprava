package org.pereprava.mobile;

import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import com.google.zxing.BinaryBitmap;
import com.google.zxing.RGBLuminanceSource;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.qrcode.QRCodeReader;

final class QrImport {
    static String read(android.content.ContentResolver resolver, android.net.Uri uri) throws Exception {
        BitmapFactory.Options opts = new BitmapFactory.Options();
        opts.inJustDecodeBounds = true;
        try (java.io.InputStream in = resolver.openInputStream(uri)) {
            BitmapFactory.decodeStream(in, null, opts);
        }
        int side = Math.max(opts.outWidth, opts.outHeight);
        if (side <= 0 || side > 32768) throw new IllegalArgumentException();
        opts.inJustDecodeBounds = false;
        opts.inSampleSize = 1;
        while (side / opts.inSampleSize > 2048) opts.inSampleSize *= 2;
        try (java.io.InputStream in = resolver.openInputStream(uri)) {
            Bitmap image = BitmapFactory.decodeStream(in, null, opts);
            if (image == null) throw new IllegalArgumentException();
            int w = image.getWidth(), h = image.getHeight();
            int[] pixels = new int[w*h];
            image.getPixels(pixels, 0, w, 0, 0, w, h);
            image.recycle();
            return decode(w, h, pixels);
        }
    }

    static String decode(int width, int height, int[] pixels) throws Exception {
        RGBLuminanceSource source = new RGBLuminanceSource(width, height, pixels);
        String link = new QRCodeReader().decode(new BinaryBitmap(new HybridBinarizer(source))).getText().trim();
        if (Subscription.isFeed(link)) Subscription.key(link);
        else Profile.parse(link);
        return link;
    }
}
