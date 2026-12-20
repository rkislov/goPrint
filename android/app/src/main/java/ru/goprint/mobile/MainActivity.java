// SPDX-License-Identifier: Apache-2.0
package ru.goprint.mobile;

import android.Manifest;
import android.app.*;
import android.content.*;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.*;
import android.view.*;
import android.view.inputmethod.InputMethodManager;
import android.webkit.*;
import android.widget.*;
import java.io.*;
import java.net.URL;
import javax.net.ssl.HttpsURLConnection;

public final class MainActivity extends Activity {
    private static final int PICK = 1, SAVE = 2, QR = 3;
    private WebView web;
    private EditText address;
    private TextView error;
    private volatile ServerAddress server;
    private ValueCallback<Uri[]> chooser;
    private String download;
    private boolean firstPage;
    private SharedPreferences prefs;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        setContentView(R.layout.main);
        prefs = getPreferences(MODE_PRIVATE);
        address = findViewById(R.id.address);
        error = findViewById(R.id.error);
        web = findViewById(R.id.portal);
        findViewById(R.id.root).setOnApplyWindowInsetsListener((v, insets) -> {
            v.setPadding(insets.getSystemWindowInsetLeft(), insets.getSystemWindowInsetTop(),
                    insets.getSystemWindowInsetRight(), insets.getSystemWindowInsetBottom());
            return insets.consumeSystemWindowInsets();
        });
        findViewById(R.id.connect).setOnClickListener(v -> connect());
        address.setOnEditorActionListener((v, action, event) -> { connect(); return true; });
        findViewById(R.id.setupQr).setOnClickListener(v -> scan());
        findViewById(R.id.qr).setOnClickListener(v -> scan());
        findViewById(R.id.reload).setOnClickListener(v -> web.reload());
        findViewById(R.id.disconnect).setOnClickListener(v -> new AlertDialog.Builder(this)
                .setTitle("Сменить сервер?").setMessage("Сеанс на телефоне будет завершён.")
                .setPositiveButton("Выйти", (dialog, which) -> reset(""))
                .setNegativeButton("Отмена", null).show());
        configureWeb();
        if (Build.VERSION.SDK_INT >= 33) getOnBackInvokedDispatcher().registerOnBackInvokedCallback(
                android.window.OnBackInvokedDispatcher.PRIORITY_DEFAULT, this::back);
        address.setText(prefs.getString("origin", ""));
        if (state == null && address.length() > 0) connect();
        else if (state != null && state.getString("origin") != null) {
            address.setText(state.getString("origin"));
            connect();
            download = state.getString("download");
        }
    }

    private void connect() {
        try {
            server = new ServerAddress(address.getText().toString(), false);
        } catch (IllegalArgumentException ex) {
            message("Укажите HTTPS-адрес сервера или ссылку на МФУ.");
            return;
        }
        getSystemService(InputMethodManager.class).hideSoftInputFromWindow(address.getWindowToken(), 0);
        findViewById(R.id.setup).setVisibility(View.GONE);
        findViewById(R.id.bar).setVisibility(View.VISIBLE);
        web.setVisibility(View.VISIBLE);
        firstPage = true;
        web.loadUrl(server.origin + server.path);
    }

    private void reset(String reason) {
        server = null;
        download = null;
        prefs.edit().remove("origin").apply();
        web.stopLoading();
        web.setVisibility(View.GONE);
        web.loadUrl("about:blank");
        web.clearHistory();
        web.clearCache(true);
        WebStorage.getInstance().deleteAllData();
        findViewById(R.id.bar).setVisibility(View.GONE);
        findViewById(R.id.setup).setVisibility(View.VISIBLE);
        findViewById(R.id.connect).setEnabled(false);
        CookieManager.getInstance().removeAllCookies(done -> findViewById(R.id.connect).setEnabled(true));
        message(reason);
    }

    private void message(String text) {
        if (server != null) Toast.makeText(this, text, Toast.LENGTH_LONG).show();
        else {
            error.setText(text);
            error.setVisibility(text.isEmpty() ? View.GONE : View.VISIBLE);
        }
    }

    private boolean allowed(String url) {
        ServerAddress current = server;
        return current != null && current.contains(url);
    }

    private void configureWeb() {
        WebSettings settings = web.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        CookieManager.getInstance().setAcceptThirdPartyCookies(web, false);
        web.setWebViewClient(new WebViewClient() {
            @Override public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest req) {
                return !allowed(req.getUrl().toString());
            }
            @Override public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest req) {
                if (allowed(req.getUrl().toString())) return null;
                return new WebResourceResponse("text/plain", "utf-8", new ByteArrayInputStream(new byte[0]));
            }
            @Override public void onPageFinished(WebView view, String url) {
                if (!allowed(url)) return;
                prefs.edit().putString("origin", server.origin).apply();
                if (firstPage || "/login".equals(Uri.parse(url).getPath())) view.clearHistory();
                firstPage = false;
            }
            @Override public void onReceivedError(WebView view, WebResourceRequest req, WebResourceError err) {
                if (req.isForMainFrame() && allowed(req.getUrl().toString())) {
                    reset(err.getErrorCode() == ERROR_FAILED_SSL_HANDSHAKE ?
                            "Не удалось проверить сертификат сервера. Обратитесь к администратору." :
                            "Нет соединения. Проверьте адрес, сеть организации или VPN.");
                }
            }
            @Override public void onReceivedSslError(WebView view, SslErrorHandler handler, android.net.http.SslError err) {
                handler.cancel();
                if (allowed(err.getUrl())) reset("Сертификат сервера не прошёл проверку. Обратитесь к администратору.");
            }
            @Override public void onReceivedHttpError(WebView view, WebResourceRequest req, WebResourceResponse res) {
                if (req.isForMainFrame() && allowed(req.getUrl().toString()))
                    reset("Сервер вернул HTTP " + res.getStatusCode() + ". Проверьте адрес GoPrint.");
            }
        });
        web.setWebChromeClient(new WebChromeClient() {
            @Override public boolean onShowFileChooser(WebView view, ValueCallback<Uri[]> callback, FileChooserParams params) {
                if (!allowed(view.getUrl())) return false;
                if (chooser != null) chooser.onReceiveValue(null);
                chooser = callback;
                launch(new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"), PICK);
                return true;
            }
        });
        web.setDownloadListener((url, agent, disposition, mime, size) -> {
            if (!allowed(url)) return;
            download = url;
            String name = URLUtil.guessFileName(url, disposition, mime);
            launch(new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                    .setType(mime == null ? "application/octet-stream" : mime)
                    .putExtra(Intent.EXTRA_TITLE, name), SAVE);
        });
    }

    private void launch(Intent intent, int code) {
        try { startActivityForResult(intent, code); }
        catch (ActivityNotFoundException e) {
            onActivityResult(code, RESULT_CANCELED, null);
            message("Установите системный файловый менеджер.");
        }
    }

    private void scan() {
        if (checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED)
            launch(new Intent(this, QrActivity.class), QR);
        else requestPermissions(new String[]{Manifest.permission.CAMERA}, QR);
    }

    @Override public void onRequestPermissionsResult(int code, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(code, permissions, results);
        if (code != QR) return;
        if (results.length > 0 && results[0] == PackageManager.PERMISSION_GRANTED) scan();
        else message("Разрешите доступ к камере в настройках Android или вставьте ссылку на экране подключения.");
    }

    @Override protected void onActivityResult(int code, int result, Intent data) {
        super.onActivityResult(code, result, data);
        boolean ok = result == RESULT_OK && data != null;
        Uri uri = ok ? data.getData() : null;
        if (code == PICK && chooser != null) {
            chooser.onReceiveValue(uri != null && "content".equals(uri.getScheme()) ? new Uri[]{uri} : null);
            chooser = null;
        } else if (code == SAVE) {
            if (uri != null && "content".equals(uri.getScheme()) && allowed(download)) save(download, uri);
            download = null;
        } else if (code == QR && ok) {
            try {
                ServerAddress target = new ServerAddress(data.getStringExtra("url"), true);
                if (server == null) {
                    address.setText(target.origin + target.path);
                    message("Проверьте адрес организации перед подключением.");
                } else if (server.origin.equals(target.origin)) web.loadUrl(target.origin + target.path);
                else message("Код относится к другому серверу. Проверьте наклейку МФУ.");
            } catch (IllegalArgumentException ex) { message("Ожидается QR-код устройства GoPrint."); }
        }
    }

    private void save(String url, Uri uri) {
        String cookie = CookieManager.getInstance().getCookie(url);
        new Thread(() -> {
            HttpsURLConnection conn = null;
            try {
                conn = (HttpsURLConnection)new URL(url).openConnection();
                conn.setInstanceFollowRedirects(false);
                conn.setConnectTimeout(15000);
                conn.setReadTimeout(60000);
                if (cookie != null) conn.setRequestProperty("Cookie", cookie);
                if (conn.getResponseCode() != 200) throw new IOException();
                try (InputStream input = conn.getInputStream();
                     OutputStream out = getContentResolver().openOutputStream(uri, "wt")) {
                    if (out == null) throw new IOException();
                    byte[] buf = new byte[32768];
                    int n;
                    while ((n = input.read(buf)) != -1) out.write(buf, 0, n);
                }
                runOnUiThread(() -> message("Файл сохранён"));
            } catch (IOException | SecurityException ex) {
                runOnUiThread(() -> message("Не удалось сохранить файл. Проверьте подключение и повторите загрузку."));
            } finally { if (conn != null) conn.disconnect(); }
        }, "GoPrint-download").start();
    }

    @Override protected void onSaveInstanceState(Bundle state) {
        super.onSaveInstanceState(state);
        if (server != null) state.putString("origin", server.origin);
        state.putString("download", download);
    }

    private void back() {
        if (server != null && web.canGoBack()) web.goBack();
        else finish();
    }
    @Override public void onBackPressed() { back(); }
    @Override protected void onDestroy() {
        if (chooser != null) chooser.onReceiveValue(null);
        web.destroy();
        super.onDestroy();
    }
}
