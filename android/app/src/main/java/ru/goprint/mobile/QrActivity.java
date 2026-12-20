// SPDX-License-Identifier: Apache-2.0
package ru.goprint.mobile;

import android.app.Activity;
import android.content.Intent;
import android.graphics.Color;
import android.hardware.Camera;
import android.os.Bundle;
import android.view.*;
import android.widget.*;
import com.google.zxing.*;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.qrcode.QRCodeReader;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

@SuppressWarnings("deprecation")
public final class QrActivity extends Activity implements SurfaceHolder.Callback {
    private final ExecutorService decoder = Executors.newSingleThreadExecutor();
    private Camera camera;
    private SurfaceView surface;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(Color.BLACK);
        surface = new SurfaceView(this);
        root.addView(surface);
        surface.getHolder().addCallback(this);
        Button cancel = new Button(this);
        cancel.setText("Наведите камеру на QR-код МФУ  ·  Отмена");
        cancel.setAllCaps(false);
        cancel.setOnClickListener(v -> finish());
        FrameLayout.LayoutParams params = new FrameLayout.LayoutParams(-1, -2, Gravity.BOTTOM);
        params.bottomMargin = (int)(48 * getResources().getDisplayMetrics().density);
        root.addView(cancel, params);
        setContentView(root);
    }

    private void start() {
        if (camera != null || !surface.getHolder().getSurface().isValid()) return;
        try {
            camera = Camera.open();
            Camera.Parameters params = camera.getParameters();
            if (params.getSupportedFocusModes().contains(Camera.Parameters.FOCUS_MODE_CONTINUOUS_PICTURE)) {
                params.setFocusMode(Camera.Parameters.FOCUS_MODE_CONTINUOUS_PICTURE);
            }
            camera.setParameters(params);
            Camera.CameraInfo info = new Camera.CameraInfo();
            Camera.getCameraInfo(0, info);
            int angle = (info.orientation - getWindowManager().getDefaultDisplay().getRotation() * 90 + 360) % 360;
            camera.setDisplayOrientation(angle);
            Camera.Size size = params.getPreviewSize();
            View parent = (View)surface.getParent();
            float ratio = angle % 180 == 0 ? (float)size.width/size.height : (float)size.height/size.width;
            int width = Math.min(parent.getWidth(), Math.round(parent.getHeight()*ratio));
            surface.setLayoutParams(new FrameLayout.LayoutParams(width, Math.round(width/ratio), Gravity.CENTER));
            camera.setPreviewDisplay(surface.getHolder());
            camera.startPreview();
            camera.setOneShotPreviewCallback(this::frame);
        } catch (Exception e) {
            stop();
            Toast.makeText(this, "Камера недоступна. Введите ссылку вручную.", Toast.LENGTH_LONG).show();
            finish();
        }
    }

    private void frame(byte[] bytes, Camera source) {
        if (camera != source || bytes == null) return;
        Camera.Size size = source.getParameters().getPreviewSize();
        decoder.execute(() -> {
            PlanarYUVLuminanceSource image = new PlanarYUVLuminanceSource(bytes, size.width,
                    size.height, 0, 0, size.width, size.height, false);
            try {
                String url = new QRCodeReader().decode(new BinaryBitmap(new HybridBinarizer(image))).getText();
                runOnUiThread(() -> {
                    if (camera != source) return;
                    setResult(RESULT_OK, new Intent().putExtra("url", url));
                    finish();
                });
            } catch (ReaderException ignored) {
                surface.postDelayed(() -> {
                    if (camera == source) source.setOneShotPreviewCallback(this::frame);
                }, 160);
            }
        });
    }

    private void stop() {
        if (camera != null) {
            camera.release();
            camera = null;
        }
    }

    @Override public void surfaceCreated(SurfaceHolder holder) { start(); }
    @Override public void surfaceChanged(SurfaceHolder holder, int format, int w, int h) {}
    @Override public void surfaceDestroyed(SurfaceHolder holder) { stop(); }
    @Override protected void onPause() { stop(); super.onPause(); }
    @Override protected void onResume() { super.onResume(); start(); }
    @Override protected void onDestroy() { decoder.shutdownNow(); super.onDestroy(); }
}
