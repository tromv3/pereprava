package org.pereprava.mobile;

import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Path;

final class BridgeArt extends android.view.View {
    private final Paint pen = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Path cable = new Path();

    BridgeArt(android.content.Context context) {
        super(context);
        cable.moveTo(0, 68);
        cable.quadTo(46, 60, 76, 17);
        cable.quadTo(160, 101, 244, 17);
        cable.quadTo(274, 60, 320, 68);
    }

    @Override protected void onDraw(Canvas c) {
        float scale = Math.min(getWidth() / 320f, getHeight() / 112f);
        c.translate((getWidth() - 320 * scale) / 2, (getHeight() - 112 * scale) / 2);
        c.scale(scale, scale);
        pen.setStyle(Paint.Style.FILL);
        pen.setColor(0xffffc476);
        c.drawCircle(197, 31, 19, pen);
        pen.setColor(0xff82e7cc);
        pen.setStyle(Paint.Style.STROKE);
        pen.setStrokeWidth(2);
        c.drawPath(cable, pen);
        for (int x = 88; x < 244; x += 12) {
            float t = (x - 76) / 168f;
            c.drawLine(x, 17 + 168*t*(1-t), x, 74, pen);
        }
        pen.setStrokeWidth(5);
        for (int x : new int[]{76, 244}) c.drawLine(x, 10, x, 89, pen);
        c.drawLine(0, 74, 320, 74, pen);
        pen.setColor(0xff45879b);
        pen.setStrokeWidth(2);
        for (int i = 0; i < 3; i++)
            for (int x = 6 + i*11; x < 295; x += 49)
                c.drawLine(x, 91+i*7, x+29, 91+i*7, pen);
    }
}
