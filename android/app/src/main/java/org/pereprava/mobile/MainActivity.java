package org.pereprava.mobile;

import android.app.Activity;
import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.text.InputType;

public class MainActivity extends Activity {
    private ProfileStore store;
    private TextView status;
    private TextView vpnStatus;
    private static final int VPN_REQUEST = 100;
    private final android.os.Handler handler = new android.os.Handler(android.os.Looper.getMainLooper());
    private final Runnable monitor = new Runnable() { public void run() { if (vpnStatus != null) vpnStatus.setText(PerepravaVpnService.status()); handler.postDelayed(this, 800); } };
    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE);
        store = new ProfileStore(this);
        ScrollView scroll = new ScrollView(this);
        LinearLayout layout = new LinearLayout(this); layout.setOrientation(LinearLayout.VERTICAL);
        int pad = (int)(20 * getResources().getDisplayMetrics().density); layout.setPadding(pad,pad,pad,pad);
        scroll.addView(layout); setContentView(scroll);
        TextView title = new TextView(this); title.setText("Переправа Mobile"); title.setTextSize(26); layout.addView(title);
        TextView note = new TextView(this); note.setText("Экспериментальная версия. VPN требует совместимый локальный libXray AAR; сетевые испытания не завершены."); layout.addView(note);
        EditText input = new EditText(this); input.setHint("Вставьте vless:// ссылку"); input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS | InputType.TYPE_TEXT_FLAG_MULTI_LINE); input.setSaveEnabled(false); layout.addView(input);
        Button save = new Button(this); save.setText("Проверить и сохранить"); layout.addView(save);
        status = new TextView(this); layout.addView(status);
        vpnStatus = new TextView(this); layout.addView(vpnStatus);
        Button connect = new Button(this); connect.setText("Пробное подключение VPN"); layout.addView(connect);
        connect.setEnabled(AndroidCore.available());
        if (!connect.isEnabled()) { TextView unavailable = new TextView(this); unavailable.setText("Мобильное ядро отсутствует или несовместимо. VPN недоступен."); layout.addView(unavailable); }
        connect.setOnClickListener(v -> {
            try { Profile.parse(store.load()); } catch (Exception e) { status.setText("Сначала сохраните профиль"); return; }
            new android.app.AlertDialog.Builder(this).setMessage("Экспериментальное подключение: связь и защита от утечек не подтверждены. Начать?").setNegativeButton("Отмена",null).setPositiveButton("Начать",(d,w)-> {
                Intent permission = VpnService.prepare(this);
                if (permission != null) startActivityForResult(permission, VPN_REQUEST); else launchVPN();
            }).show();
        });
        Button disconnect = new Button(this); disconnect.setText("Отключить VPN"); layout.addView(disconnect);
        // Android may keep VpnService bound even after stopService(). Explicitly
        // request tunnel teardown rather than waiting for onDestroy().
        disconnect.setOnClickListener(v -> startService(new Intent(this, PerepravaVpnService.class).setAction(PerepravaVpnService.STOP)));
        Button probe = new Button(this); probe.setText("Проверить внешний IP (ipify)"); layout.addView(probe);
        TextView probeResult = new TextView(this); layout.addView(probeResult);
        probe.setOnClickListener(v -> {
            probe.setEnabled(false);
            probeResult.setText("Проверка HTTPS…");
            new Thread(() -> {
                String message;
                try {
                    String before = NetworkProbe.activeTransport(this);
                    String ip = NetworkProbe.publicIp();
                    String after = NetworkProbe.activeTransport(this);
                    message = "Внешний IP: " + ip + "\nСеть Android: " + (before.equals(after) ? after : "изменилась во время проверки");
                }
                catch (Exception e) { message = "HTTPS-проверка не удалась: " + e.getClass().getSimpleName(); }
                final String result = message;
                runOnUiThread(() -> { if (!isDestroyed()) { probeResult.setText(result); probe.setEnabled(true); } });
            }, "network-probe").start();
        });
        Button diagnostics = new Button(this); diagnostics.setText("Диагностика DNS и маршрутов"); layout.addView(diagnostics);
        diagnostics.setOnClickListener(v -> new android.app.AlertDialog.Builder(this)
            .setTitle("Активная сеть Android").setMessage(NetworkProbe.describe(this)).setPositiveButton("Закрыть", null).show());
        Button exclusions = new Button(this); exclusions.setText("Исключения приложений и сайтов"); layout.addView(exclusions);
        exclusions.setOnClickListener(v -> editExclusions());
        Button clear = new Button(this); clear.setText("Удалить сохранённый профиль"); layout.addView(clear);
        save.setOnClickListener(v -> { try { store.save(input.getText().toString().trim()); input.setText(""); refresh(); } catch (Exception e) { status.setText("Не удалось сохранить. Проверьте ссылку или доступность защищённого хранилища."); }});
        clear.setOnClickListener(v -> new android.app.AlertDialog.Builder(this).setMessage("Удалить профиль с телефона?").setNegativeButton("Отмена", null).setPositiveButton("Удалить", (d,w) -> { try { store.clear(); refresh(); } catch(Exception e) { status.setText("Не удалось удалить профиль"); }}).show());
        refresh();
    }
    private void editExclusions() {
        SplitStore splitStore = new SplitStore(this);
        SplitRules existing = splitStore.load();
        LinearLayout box = new LinearLayout(this); box.setOrientation(LinearLayout.VERTICAL);
        int pad = (int)(16 * getResources().getDisplayMetrics().density); box.setPadding(pad,pad,pad,pad);
        TextView hint = new TextView(this); hint.setText("Исключения идут напрямую. Для применения переподключите VPN. Домены распознаются по трафику; DNS исключённых приложений также идёт вне VPN."); box.addView(hint);
        EditText sites = new EditText(this); sites.setHint("example.org\n192.168.1.0/24"); sites.setText(existing.sitesText()); sites.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS); box.addView(sites);
        EditText apps = new EditText(this); apps.setHint("com.example.app"); apps.setText(existing.appsText()); apps.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS); box.addView(apps);
        Button picker = new Button(this); picker.setText("Выбрать установленные приложения"); box.addView(picker);
        picker.setOnClickListener(v -> {
            java.util.TreeMap<String,String> available = new java.util.TreeMap<>();
            Intent launcher = new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER);
            for (android.content.pm.ResolveInfo item : getPackageManager().queryIntentActivities(launcher, 0)) {
                String pkg = item.activityInfo.packageName;
                if (!pkg.equals(getPackageName())) available.put(pkg, item.loadLabel(getPackageManager()) + " (" + pkg + ")");
            }
            String[] packages = available.keySet().toArray(new String[0]);
            String[] labels = available.values().toArray(new String[0]);
            java.util.LinkedHashSet<String> chosen = new java.util.LinkedHashSet<>(java.util.Arrays.asList(apps.getText().toString().split("[,;\\s]+")));
            chosen.remove(""); boolean[] checked = new boolean[packages.length];
            for (int i=0; i<packages.length; i++) checked[i]=chosen.contains(packages[i]);
            new android.app.AlertDialog.Builder(this).setTitle("Приложения напрямую").setMultiChoiceItems(labels,checked,(d,i,on)-> { if(on) chosen.add(packages[i]); else chosen.remove(packages[i]); })
                .setPositiveButton("Готово",(d,w)-> apps.setText(String.join("\n",chosen))).setNegativeButton("Отмена",null).show();
        });
        ScrollView scroll = new ScrollView(this); scroll.addView(box);
        android.app.AlertDialog dialog = new android.app.AlertDialog.Builder(this).setTitle("Исключения VPN").setView(scroll).setNegativeButton("Отмена",null).setPositiveButton("Сохранить",null).create();
        dialog.setOnShowListener(d -> dialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            try { splitStore.save(SplitRules.parse(sites.getText().toString(),apps.getText().toString())); dialog.dismiss(); }
            catch (Exception e) { apps.setError(e.getMessage()); }
        }));
        dialog.show();
    }
    private void refresh() {
        try { String raw = store.load(); if (raw == null) {status.setText("Профиль не сохранён"); return;} Profile p = Profile.parse(raw); status.setText("Профиль сохранён\nСервер: " + p.host + ":" + p.port + "\nSNI: " + p.sni); }
        catch(Exception e) { status.setText("Сохранённый профиль недоступен. Можно удалить и импортировать заново."); }
    }
    private void launchVPN() { startForegroundService(new Intent(this,PerepravaVpnService.class).setAction(PerepravaVpnService.START)); }
    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) { super.onActivityResult(requestCode,resultCode,data); if (requestCode == VPN_REQUEST && resultCode == RESULT_OK) launchVPN(); }
    @Override protected void onResume() { super.onResume(); handler.post(monitor); }
    @Override protected void onPause() { handler.removeCallbacks(monitor); super.onPause(); }
}
