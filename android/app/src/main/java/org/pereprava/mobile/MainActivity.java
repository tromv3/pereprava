package org.pereprava.mobile;

import android.app.Activity;
import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;
import android.view.WindowManager;
import android.view.View;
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
    private TextView comparison;
    private Button mtu, compare;
    private static final int VPN_REQUEST = 100;
    private static final String VPN_NOTICE = "Приложения и сайты из исключений могут работать вне VPN. Для защиты при обрыве включите в системных настройках «Постоянный VPN» и «Блокировать соединения без VPN». Тогда исключённые приложения могут потерять доступ к сети.";
    private final android.os.Handler handler = new android.os.Handler(android.os.Looper.getMainLooper());
    private final Runnable monitor = new Runnable() {
        public void run() {
            updateMtu();
            render();
            handler.postDelayed(this, 800);
        }
    };
    private int card = -1;
    private Button pick, source, quickPick, star, rename, quickQr, qr;
    private EditText input;
    private String previousSync = "";
    private String profileName = "";
    private boolean hasSlots, importing, subscribed;
    private int INK = 0xff102f43, SEA = 0xff006957, PAPER = 0xffeff4f6;
    private final ScrollView[] pages = new ScrollView[4];
    private final Button[] tabs = new Button[4];
    private Button connect, disconnect, save, clear;
    private TextView headline, details, profileHint;
    private boolean hasProfile, core;
    private int selected;

    private int dp(int size) {
        return Math.round(size * getResources().getDisplayMetrics().density);
    }

    private android.graphics.drawable.GradientDrawable surface(int color, int radius) {
        android.graphics.drawable.GradientDrawable bg = new android.graphics.drawable.GradientDrawable();
        bg.setColor(color);
        bg.setCornerRadius(dp(radius));
        return bg;
    }

    private LinearLayout column(LinearLayout parent, int color) {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(16), dp(14), dp(16), dp(14));
        box.setBackground(surface(color, 22));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.bottomMargin = dp(14);
        parent.addView(box, lp);
        return box;
    }

    private TextView label(LinearLayout parent, String text, int size, int color) {
        TextView view = new TextView(this);
        view.setText(text);
        view.setTextSize(size);
        view.setTextColor(color);
        if (size >= 20) view.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
        view.setPadding(0, dp(5), 0, dp(7));
        parent.addView(view);
        return view;
    }

    private void style(Button button, int background, int foreground) {
        button.setAllCaps(false);
        button.setSingleLine(false);
        button.setHorizontallyScrolling(false);
        button.setMaxLines(Integer.MAX_VALUE);
        button.setEllipsize(null);
        button.setMinWidth(0);
        button.setMinimumWidth(0);
        button.setTextColor(foreground);
        button.setMinHeight(dp(52));
        button.setPadding(dp(6), dp(10), dp(6), dp(10));
        button.setBackground(new android.graphics.drawable.RippleDrawable(
            android.content.res.ColorStateList.valueOf(0x32008080), surface(background, 16), null));
        button.setStateListAnimator(null);
    }

    private void showHistory() {
        android.app.AlertDialog.Builder dialog = new android.app.AlertDialog.Builder(this)
            .setTitle("История подключений").setNegativeButton("Закрыть",null);
        try {
            org.json.JSONArray rows = store.history();
            StringBuilder text = new StringBuilder("Последние 100 событий на этом устройстве. Сайты и ссылки не записываются.");
            if (rows.length()==0) text.append("\n\nПодключений пока нет.");
            java.text.DateFormat fmt = java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.SHORT,java.text.DateFormat.MEDIUM);
            for (int i=rows.length()-1;i>=0;i--) {
                org.json.JSONObject row = rows.getJSONObject(i);
                text.append("\n\n").append(row.getString("kind"));
                if (row.has("seconds")) {
                    long seconds=row.getLong("seconds");
                    text.append(" · ").append(seconds/60).append(" мин ").append(seconds%60).append(" с");
                }
                text.append("\n").append(row.getString("name")).append(" · ").append(fmt.format(new java.util.Date(row.getLong("at"))));
            }
            dialog.setMessage(text);
        } catch (Exception e) { dialog.setMessage("Не удалось прочитать историю."); }
        dialog.setNeutralButton("Очистить историю",(d,w)->new android.app.AlertDialog.Builder(this)
            .setTitle("Очистить историю?").setMessage("Записи на этом устройстве будут удалены. Подключение сохранится.")
            .setNegativeButton("Отмена",null).setPositiveButton("Очистить",(a,b)->store.clearHistory()).show());
        dialog.show();
    }

    private void showPage(int index) {
        selected = index;
        getSystemService(android.view.inputmethod.InputMethodManager.class)
            .hideSoftInputFromWindow(pages[0].getWindowToken(), 0);
        for (int i = 0; i < tabs.length; i++) {
            boolean on = index == i;
            pages[i].setVisibility(on ? android.view.View.VISIBLE : android.view.View.GONE);
            tabs[i].setSelected(on);
            style(tabs[i], on ? 0xff006957 : card, on ? 0xffffffff : INK);
            tabs[i].setElevation(0);
        }
    }

    @Override protected void onSaveInstanceState(Bundle out) {
        super.onSaveInstanceState(out);
        out.putInt("page", selected);
    }

    private void render() {
        PerepravaVpnService.Tunnel tunnel = PerepravaVpnService.tunnel();
        boolean active = tunnel != null;
        String state = PerepravaVpnService.status();
        String sync = PerepravaVpnService.syncMessage;
        if (!previousSync.equals(sync)) { previousSync = sync; refresh(); }
        if (!sync.isEmpty()) state += "\n" + sync;
        boolean starting = !active && (state.startsWith("Подготовка") || state.startsWith("Запуск"));
        String title = active ? (state.startsWith("Сбой") || state.startsWith("Восстановление") ||
            state.startsWith("Не удалось") ? "Проверьте связь" : "Туннель открыт") :
            starting ? "Подключение…" : "Нет подключения";
        if (!title.contentEquals(headline.getText())) headline.setText(title);
        if (!state.contentEquals(vpnStatus.getText())) vpnStatus.setText(state);
        String info = hasProfile ? profileName + "   ·   MTU " +
            (active ? tunnel.mtu : PerepravaVpnService.savedMtu(this)) : "Добавьте ссылку VLESS в профиле";
        if (!info.contentEquals(details.getText())) details.setText(info);
        connect.setVisibility(active || starting ? android.view.View.GONE : android.view.View.VISIBLE);
        disconnect.setVisibility(active || starting ? android.view.View.VISIBLE : android.view.View.GONE);
        String action = hasProfile ? "Подключить VPN" : "Добавить профиль";
        if (!action.contentEquals(connect.getText())) connect.setText(action);
        connect.setEnabled(!importing && (core || !hasProfile));
        save.setEnabled(!importing && !active && !starting);
        pick.setEnabled(save.isEnabled() && hasSlots);
        quickPick.setVisibility(hasSlots && !active && !starting ? View.VISIBLE : View.GONE);
        quickPick.setEnabled(pick.isEnabled());
        quickQr.setVisibility(!hasProfile && !active && !starting ? View.VISIBLE : View.GONE);
        quickQr.setEnabled(save.isEnabled());
        qr.setEnabled(save.isEnabled());
        profileHint.setVisibility(active || starting ? View.VISIBLE : View.GONE);
        for (Button b : new Button[]{pick, star, rename, source, clear})
            b.setVisibility(hasSlots ? View.VISIBLE : View.GONE);
        star.setEnabled(save.isEnabled() && hasProfile);
        rename.setEnabled(star.isEnabled());
        source.setEnabled(save.isEnabled() && hasProfile && !subscribed);
        clear.setEnabled(pick.isEnabled());
        for (Button b : new Button[]{save, clear, connect, compare, mtu}) b.setAlpha(b.isEnabled() ? 1f : .45f);
    }

    @Override public void onCreate(Bundle saved) {
        boolean night = (getResources().getConfiguration().uiMode & android.content.res.Configuration.UI_MODE_NIGHT_MASK)
            == android.content.res.Configuration.UI_MODE_NIGHT_YES;
        String theme = getSharedPreferences("ui", MODE_PRIVATE).getString("theme", "system");
        boolean dark = "dark".equals(theme) || ("system".equals(theme) && night);
        if (dark) {
            setTheme(android.R.style.Theme_Material_NoActionBar);
            card = 0xff193347;
            INK = 0xffdbeef6;
            PAPER = 0xff0a1e2b;
        }
        super.onCreate(saved);
        getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE);
        store = new ProfileStore(this);
        core = AndroidCore.packaged();
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(PAPER);
        root.setFitsSystemWindows(true);
        setContentView(root);
        LinearLayout nav = new LinearLayout(this);
        nav.setOrientation(LinearLayout.VERTICAL);
        nav.setBackgroundColor(card);
        nav.setPadding(dp(4), dp(6), dp(4), dp(6));
        String[] names = {"VPN", "Профиль", "Тесты", "Настройки"};
        LinearLayout[] bodies = new LinearLayout[4];
        for (int i = 0; i < names.length; i++) {
            final int index = i;
            ScrollView page = pages[i] = new ScrollView(this);
            root.addView(page, new LinearLayout.LayoutParams(-1, 0, 1));
            LinearLayout body = bodies[i] = new LinearLayout(this);
            body.setOrientation(LinearLayout.VERTICAL);
            body.setPadding(dp(16), dp(18), dp(16), dp(16));
            page.addView(body);
            label(body, i == 0 ? "Переправа" : names[i], 28, INK);
            Button tab = tabs[i] = new Button(this);
            tab.setText(names[i]);
            tab.setTextSize(13);
            tab.setOnClickListener(v -> showPage(index));
        }
        int needed = dp(8);
        for (Button tab : tabs)
            needed += Math.ceil(tab.getPaint().measureText(tab.getText().toString())) + dp(22);
        int perRow = needed > dp(getResources().getConfiguration().screenWidthDp) ? 2 : 4;
        for (int i = 0; i < tabs.length; i += perRow) {
            LinearLayout row = new LinearLayout(this);
            row.setBaselineAligned(false);
            nav.addView(row, new LinearLayout.LayoutParams(-1, -2));
            for (int j = i; j < i + perRow; j++) {
                Button tab = tabs[j];
                int width = perRow == 2 ? 0 : (int)Math.ceil(tab.getPaint().measureText(names[j])) + dp(14);
                row.addView(tab, new LinearLayout.LayoutParams(width, -1, 1));
            }
        }
        root.addView(nav);
        LinearLayout home = column(bodies[0], 0xff102f43);
        label(home, "МОЁ ПОДКЛЮЧЕНИЕ", 12, 0xff82e7cc);
        home.addView(new BridgeArt(this), new LinearLayout.LayoutParams(-1, dp(78)));
        headline = label(home, "", 26, -1);
        vpnStatus = label(home, "", 16, 0xffd0e3ef);
        details = label(home, "", 14, 0xff82e7cc);
        quickPick = new Button(this);
        quickPick.setText("Выбрать профиль");
        style(quickPick,PAPER,INK);
        LinearLayout shortcuts = column(bodies[0], card);
        quickQr = new Button(this);
        quickQr.setText("Добавить из QR-кода");
        style(quickQr,PAPER,INK);
        quickQr.setOnClickListener(v -> chooseQr());
        shortcuts.addView(quickQr);
        shortcuts.addView(quickPick);
        Button history = new Button(this);
        history.setText("История подключений");
        style(history, dark ? 0xff214b4c : 0xffd9f4ed, dark ? 0xff9af5de : 0xff00594b);
        shortcuts.addView(history);
        ((LinearLayout.LayoutParams)quickQr.getLayoutParams()).bottomMargin = dp(8);
        ((LinearLayout.LayoutParams)quickPick.getLayoutParams()).bottomMargin = dp(8);
        history.setOnClickListener(v -> showHistory());
        quickPick.setOnClickListener(v -> pickProfile());
        LinearLayout profile = column(bodies[1], card);
        status = label(profile, "", 16, INK);
        profileHint = label(profile, "Отключите VPN перед заменой или удалением профиля.", 14, INK);
        LinearLayout layout = column(bodies[2], card);
        label(layout, "Доступ в интернет", 20, INK);
        LinearLayout settings = column(bodies[3], card);
        Button themeButton = new Button(this);
        String[] themes = {"system", "light", "dark"};
        String[] titles = {"Как в системе", "Светлая", "Тёмная"};
        int chosen = java.util.Arrays.asList(themes).indexOf(theme);
        themeButton.setText("Тема · " + titles[chosen]);
        style(themeButton, PAPER, INK);
        settings.addView(themeButton);
        label(settings, "Защита и уведомления", 20, INK);
        label(settings, VPN_NOTICE, 15, INK);
        label(settings, "Пока VPN работает, в шторке доступны состояние соединения и кнопка «Отключить». Если кнопки не видно, разверните уведомление.", 15, INK);
        Button alerts = new Button(this);
        alerts.setText("Настройки уведомлений VPN");
        style(alerts, PAPER, INK);
        alerts.setOnClickListener(v -> {
            Intent intent = new Intent(android.provider.Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                .putExtra(android.provider.Settings.EXTRA_APP_PACKAGE, getPackageName());
            try { startActivity(intent); }
            catch (android.content.ActivityNotFoundException e) {
                startActivity(new Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    android.net.Uri.parse("package:" + getPackageName())));
            }
        });
        settings.addView(alerts);
        themeButton.setOnClickListener(v -> new android.app.AlertDialog.Builder(this).setTitle("Оформление")
            .setSingleChoiceItems(titles, chosen, (dialog, index) -> {
                getSharedPreferences("ui", MODE_PRIVATE).edit().putString("theme", themes[index]).apply();
                dialog.dismiss();
                recreate();
            }).show());
        label(settings, "Восстановление связи", 20, INK);
        pick = new Button(this);
        star = new Button(this);
        rename = new Button(this);
        rename.setText("Переименовать профиль");
        star.setOnClickListener(v -> {
            try { store.toggleFavorite(); refresh(); render(); }
            catch(Exception e) { status.setText("Не удалось изменить избранное"); }
        });
        rename.setOnClickListener(v -> {
            EditText field = new EditText(this);
            field.setSingleLine(true);
            field.setHint("Пустое поле вернёт исходное имя");
            try { field.setText(store.alias(store.selected())); }
            catch(Exception e) { status.setText("Имя недоступно"); return; }
            new android.app.AlertDialog.Builder(this).setTitle("Имя профиля").setView(field)
                .setNegativeButton("Отмена",null).setPositiveButton("Сохранить",(d,w)->{
                    try { store.rename(field.getText().toString()); refresh(); render(); }
                    catch(Exception e) { status.setText("Не удалось сохранить имя. До 48 символов, без ссылок."); }
                }).show();
        });
        source = new Button(this);
        qr = new Button(this);
        for (Button b : new Button[]{pick, star, rename, source, qr}) {
            profile.addView(b);
            style(b, PAPER, INK);
            ((LinearLayout.LayoutParams)b.getLayoutParams()).bottomMargin = dp(8);
        }
        pick.setOnClickListener(v -> pickProfile());
        source.setOnClickListener(v -> editSource());
        qr.setText("Добавить из QR-кода");
        qr.setOnClickListener(v -> chooseQr());
        input = new EditText(this); input.setMaxLines(4); input.setHint("Подписка Переправы или vless://"); input.setImportantForAutofill(android.view.View.IMPORTANT_FOR_AUTOFILL_NO); input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS | InputType.TYPE_TEXT_FLAG_MULTI_LINE); input.setSaveEnabled(false); profile.addView(input);
        save = new Button(this); save.setText("Проверить и сохранить"); profile.addView(save);
        connect = new Button(this); home.addView(connect);
        if (!core) { TextView unavailable = new TextView(this); unavailable.setText("Мобильное ядро отсутствует или несовместимо. VPN недоступен."); bodies[0].addView(unavailable); }
        connect.setOnClickListener(v -> {
            if (!hasProfile) { showPage(1); return; }
            try { Profile.parse(store.load()); } catch (Exception e) { status.setText("Сначала сохраните профиль"); return; }
            android.content.SharedPreferences prefs = getSharedPreferences("notifications", MODE_PRIVATE);
            if (prefs.getBoolean("noticeSeen", false)) { prepareVpn(); return; }
            new android.app.AlertDialog.Builder(this).setTitle("Защита при обрыве VPN").setMessage(VPN_NOTICE)
                .setNegativeButton("Отмена",null).setPositiveButton("Продолжить",(d,w)-> {
                    prefs.edit().putBoolean("noticeSeen",true).apply();
                    prepareVpn();
                }).show();
        });
        disconnect = new Button(this); disconnect.setText("Отключить VPN"); home.addView(disconnect);
        Button tests = new Button(this);
        tests.setText("Открыть диагностику");
        shortcuts.addView(tests);
        tests.setOnClickListener(v -> showPage(2));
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
                catch (java.net.SocketTimeoutException e) {
                    message = "Сервис проверки IP не ответил вовремя. Проверьте Wi-Fi или мобильную сеть и повторите попытку.";
                } catch (Exception e) {
                    message = "Не удалось узнать внешний IP. Проверьте интернет кнопкой ниже.";
                }
                final String result = message;
                runOnUiThread(() -> { if (!isDestroyed()) { probeResult.setText(result); probe.setEnabled(true); } });
            }, "network-probe").start();
        });
        Button internet = new Button(this); internet.setText("Проверить интернет через VPN"); layout.addView(internet);
        internet.setOnClickListener(v -> {
            internet.setEnabled(false);
            internet.setText("Проверка 1.1.1.1 и gstatic…");
            new Thread(() -> {
                String message;
                try { message = NetworkProbe.internet(getApplicationContext()).text; }
                catch (RuntimeException e) { message = "Ошибка проверки сети. Повторите проверку."; }
                String result = message;
                runOnUiThread(() -> {
                    if (isFinishing() || isDestroyed()) return;
                    internet.setEnabled(true);
                    internet.setText("Проверить интернет через VPN");
                    new android.app.AlertDialog.Builder(this).setTitle("Проверка интернета через VPN")
                        .setMessage(result).setPositiveButton("Закрыть", null).show();
                });
            }, "vpn-internet-check").start();
        });
        android.widget.CheckBox auto = new android.widget.CheckBox(this);
        auto.setText("Автопроверка HTTPS (1.1.1.1 и gstatic) и однократное восстановление VPN");
        android.content.SharedPreferences prefs = getSharedPreferences("diagnostics", MODE_PRIVATE);
        auto.setChecked(prefs.getBoolean("auto", false));
        auto.setOnCheckedChangeListener((button, checked) -> prefs.edit().putBoolean("auto", checked).apply());
        settings.addView(auto);
        label(settings, "Маршрутизация", 20, INK);
        label(settings, "Исключения действуют после переподключения.", 15, INK);
        layout = column(bodies[2], card);
        label(layout, "Маршрут и MTU", 20, INK);
        Button bridge = new Button(this); bridge.setText("Мост и MTU"); layout.addView(bridge);
        bridge.setOnClickListener(v -> chooseBridgeNetwork(bridge));
        mtu = new Button(this);
        mtu.setOnClickListener(v -> chooseMtu());
        layout.addView(mtu);
        compare = new Button(this);
        compare.setOnClickListener(v -> compareMtu());
        layout.addView(compare);
        comparison = new TextView(this);
        comparison.setTextIsSelectable(true);
        layout.addView(comparison);
        updateMtu();
        Button diagnostics = new Button(this); diagnostics.setText("Диагностика DNS и маршрутов"); layout.addView(diagnostics);
        diagnostics.setOnClickListener(v -> new android.app.AlertDialog.Builder(this)
            .setTitle("Активная сеть Android").setMessage(NetworkProbe.describe(this)).setPositiveButton("Закрыть", null).show());
        Button exclusions = new Button(this); exclusions.setText("Исключения приложений и сайтов"); settings.addView(exclusions);
        exclusions.setOnClickListener(v -> editExclusions());
        clear = new Button(this); clear.setText("Удалить сохранённый профиль"); profile.addView(clear);
        for (Button b : new Button[]{tests, probe, internet, bridge, mtu, compare, diagnostics, exclusions}) {
            style(b, PAPER, INK);
            ((LinearLayout.LayoutParams)b.getLayoutParams()).topMargin = dp(8);
        }
        style(save, SEA, -1);
        style(clear, dark ? 0xff492b34 : 0xffffeeee, dark ? 0xffffb1a9 : 0xff982626);
        for (Button b : new Button[]{save,clear,connect,disconnect})
            ((LinearLayout.LayoutParams)b.getLayoutParams()).topMargin = dp(8);
        style(connect, 0xff82e7cc, 0xff102f43);
        style(disconnect, -1, 0xff102f43);
        showPage(saved == null ? 0 : saved.getInt("page", 0));
        save.setOnClickListener(v -> confirmProfile(input.getText().toString().trim(),false));
        clear.setOnClickListener(v -> new android.app.AlertDialog.Builder(this).setMessage("Удалить профиль с телефона?").setNegativeButton("Отмена", null).setPositiveButton("Удалить", (d,w) -> { try { store.clear(); refresh(); } catch(Exception e) { status.setText("Не удалось удалить профиль"); }}).show());
        refresh();
        render();
    }
    private void updateMtu() {
        int saved = PerepravaVpnService.savedMtu(this);
        PerepravaVpnService.Tunnel active = PerepravaVpnService.tunnel();
        boolean testing = PerepravaVpnService.comparing;
        mtu.setEnabled(!testing);
        mtu.setText("MTU · " + saved + (active != null && active.mtu != saved ? " (сейчас " + active.mtu + ")" : ""));
        compare.setEnabled(active != null);
        compare.setText(testing ? "Остановить сравнение MTU" : "Сравнить MTU через VPN");
        String text = PerepravaVpnService.comparison;
        if (!text.contentEquals(comparison.getText())) comparison.setText(text);
        comparison.setVisibility(text.isEmpty() ? android.view.View.GONE : android.view.View.VISIBLE);
    }

    private void chooseMtu() {
        int[] options = MobileCoreConfig.mtuOptions();
        String[] names = new String[options.length];
        int selected = 0;
        for (int i = 0; i < options.length; i++) {
            names[i] = options[i] + (i == 0 ? " (по умолчанию)" : "");
            if (options[i] == PerepravaVpnService.savedMtu(this)) selected = i;
        }
        new android.app.AlertDialog.Builder(this).setTitle("MTU при следующем подключении")
            .setSingleChoiceItems(names, selected, (dialog, index) -> {
                getSharedPreferences("diagnostics", MODE_PRIVATE).edit().putInt("mtu", options[index]).apply();
                dialog.dismiss();
                updateMtu();
            }).setNegativeButton("Отмена", null).show();
    }

    private void compareMtu() {
        Intent service = new Intent(this, PerepravaVpnService.class);
        if (PerepravaVpnService.comparing) {
            startService(service.setAction(PerepravaVpnService.CANCEL));
            return;
        }
        new android.app.AlertDialog.Builder(this).setTitle("Сравнить четыре значения MTU?")
            .setMessage("VPN несколько раз сменит туннель. Открытые соединения могут оборваться. Для защиты от прямого трафика включите системную блокировку без VPN.\n\nПроверим 1.1.1.1 и www.gstatic.com и загрузим по 64 КиБ с speed.cloudflare.com для каждого MTU. Не переключайте сеть. В конце вернём исходный MTU.")
            .setNegativeButton("Отмена", null)
            .setPositiveButton("Начать", (d,w) -> startService(service.setAction(PerepravaVpnService.COMPARE))).show();
    }

    private void chooseBridgeNetwork(Button button) {
        java.util.ArrayList<BridgeProbe> choices;
        try { choices = BridgeProbe.choices(this); }
        catch (Exception e) { showBridge("Проверьте сохранённый профиль. Нужен IPv4-адрес моста."); return; }
        if (choices.isEmpty()) { showBridge("Нет доступной сети. Включите Wi-Fi или мобильные данные."); return; }
        String[] names = new String[choices.size()];
        for (int i = 0; i < names.length; i++) names[i] = choices.get(i).title();
        new android.app.AlertDialog.Builder(this)
            .setTitle("Проверить мост напрямую, вне VPN, по TCP и ICMP через выбранную сеть?")
            .setItems(names, (dialog, index) -> {
                button.setEnabled(false);
                button.setText("Проверка моста и MTU…");
                new Thread(() -> {
                    String message;
                    try { message = choices.get(index).run(getApplicationContext()); }
                    catch (RuntimeException e) { message = "Ошибка проверки моста. Повторите проверку."; }
                    String result = message;
                    runOnUiThread(() -> {
                        if (isFinishing() || isDestroyed()) return;
                        button.setEnabled(true);
                        button.setText("Мост и MTU");
                        showBridge(result);
                    });
                }, "bridge-probe").start();
            }).setNegativeButton("Отмена", null).show();
    }

    private void showBridge(String text) {
        new android.app.AlertDialog.Builder(this).setTitle("Мост и MTU").setMessage(text)
            .setPositiveButton("Закрыть", null).show();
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
    private void saveProfile(String raw, String url, long revision) {
        try {
            store.save(raw, url, revision);
            input.setText("");
            refresh();
            render();
            showPage(0);
        } catch (Exception e) {
            input.setError("Не удалось сохранить профиль. Проверьте ссылку и версию подписки.");
        }
    }

    private void importFeed(String url) {
        importing = true;
        input.setEnabled(false);
        save.setText("Загрузка подписки…");
        render();
        new Thread(() -> {
            Subscription result;
            try { result = Subscription.fetch(url); }
            catch (Exception e) { result = null; }
            Subscription fresh = result;
            runOnUiThread(() -> {
                if (isFinishing() || isDestroyed()) return;
                importing = false;
                input.setEnabled(true);
                save.setText("Проверить и сохранить");
                render();
                if (fresh == null) input.setError("Проверьте доступность подписки, ключ и IPv4 профиля.");
                else if (save.isEnabled()) saveProfile(fresh.link, url, fresh.revision);
            });
        }, "subscription-import").start();
    }

    private void pickProfile() {
        java.util.List<String> ids = store.slots();
        String[] names = new String[ids.size()];
        for (int i = 0; i < names.length; i++) {
            try {
                String link = store.read(ids.get(i));
                Profile p = Profile.parse(link);
                String name = java.net.URI.create(link).getFragment();
                String alias = store.alias(ids.get(i));
                if (alias != null) name = alias;
                names[i] = (store.favorite(ids.get(i))?"★ ":"") + (name == null ? "" : name + " · ") + p.host + ":" + p.port + "\n" + p.sni;
            } catch (Exception e) { names[i] = "Профиль недоступен"; }
        }
        new android.app.AlertDialog.Builder(this).setTitle("Профили")
            .setSingleChoiceItems(names, ids.indexOf(store.selected()), (dialog, index) -> {
                if (pick.isEnabled()) {
                    try { store.select(ids.get(index)); refresh(); render(); }
                    catch (Exception e) { status.setText("Ошибка выбора профиля"); }
                }
                dialog.dismiss();
            }).setNegativeButton("Закрыть", null).show();
    }

    private void editSource() {
        EditText url = new EditText(this);
        url.setSaveEnabled(false);
        url.setHint("https://example.org/sni.txt");
        url.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        try { url.setText(store.source()); } catch (Exception ignored) {}
        new android.app.AlertDialog.Builder(this).setTitle("Обновление SNI")
            .setMessage("Укажите доверенный HTTPS-файл с одним доменом. До запуска VPN запрос идёт напрямую, затем каждые 5 минут через текущую сеть. Изменение перезапустит ядро. Пустое поле отключает проверку.")
            .setView(url).setNegativeButton("Отмена", null)
            .setPositiveButton("Сохранить", (d,w) -> {
                if (!source.isEnabled()) return;
                try { store.setSource(url.getText().toString().trim()); refresh(); }
                catch (Exception e) { status.setText("Проверьте HTTPS-адрес источника."); }
            }).show();
    }

    private void chooseQr() {
        try {
            startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT)
                .addCategory(Intent.CATEGORY_OPENABLE).setType("image/*"), 101);
        } catch (android.content.ActivityNotFoundException e) {
            showPage(1);
            input.setError("Выбор изображения недоступен. Вставьте ссылку.");
        }
    }

    private void confirmProfile(String value, boolean fromQr) {
        if (!save.isEnabled()) return;
        if (value.startsWith("https://")) {
            try { Subscription.key(value); }
            catch (Exception e) { input.setError("Нужна полная ссылка Переправы с #pp1="); return; }
            new android.app.AlertDialog.Builder(this).setTitle("Добавить подписку?")
                .setMessage("Источник " + java.net.URI.create(value).getHost() +
                    " сможет менять адрес и ключи VPN. Проверка при импорте и до подключения идёт напрямую, затем каждые 5 минут через текущую сеть. Доверяйте только своему администратору.")
                .setNegativeButton("Отмена", null)
                .setPositiveButton("Добавить", (d,w) -> {
                    if (save.isEnabled()) { showPage(1); importFeed(value); }
                }).show();
        } else if (fromQr) {
            Profile profile = Profile.parse(value);
            new android.app.AlertDialog.Builder(this).setTitle("Добавить профиль?")
                .setMessage("Сервер " + profile.host + ":" + profile.port +
                    "\nДобавляйте QR-коды только от тех, кому доверяете.")
                .setNegativeButton("Отмена", null)
                .setPositiveButton("Добавить", (d,w) -> {
                    if (save.isEnabled()) { showPage(1); saveProfile(value, "", 0); }
                }).show();
        } else saveProfile(value, "", 0);
    }

    private void readImage(android.net.Uri uri) {
        new Thread(() -> {
            try {
                String link = QrImport.read(getContentResolver(), uri);
                runOnUiThread(() -> {
                    if (isDestroyed() || isFinishing()) return;
                    confirmProfile(link,true);
                });
            } catch (Exception e) {
                runOnUiThread(() -> {
                    if (!isDestroyed() && !isFinishing())
                        new android.app.AlertDialog.Builder(this).setTitle("QR-код не распознан")
                            .setMessage("Выберите изображение с QR-кодом подписки Переправы или профиля VLESS.")
                            .setPositiveButton("Выбрать снова",(d,w)->chooseQr()).setNegativeButton("Отмена",null).show();
                });
            }
        }, "qr-import").start();
    }

    private void refresh() {
        int count = store.slots().size();
        hasSlots = count > 0;
        pick.setText("Выбрать профиль · " + count);
        star.setText(store.favorite(store.selected()) ? "★ Убрать из избранного" : "☆ В избранное");
        source.setText("Обновление SNI · выкл.");
        hasProfile = false;
        subscribed = false;
        try {
            String raw = store.load();
            if (raw == null) { status.setText("Профиль не сохранён"); return; }
            Profile p = Profile.parse(raw);
            String name = java.net.URI.create(raw).getFragment();
            profileName = name == null || name.trim().isEmpty() ? "VLESS / REALITY" :
                name.replaceAll("\\p{Cntrl}", " ").substring(0, Math.min(42, name.length()));
            String alias = store.alias(store.selected());
            if(alias!=null)profileName=alias;
            if(store.favorite(store.selected()))profileName="★ "+profileName;
            hasProfile = true;
            String url = store.source();
            subscribed = Subscription.isFeed(url);
            if (subscribed) source.setText("Подписка · " + java.net.URI.create(url).getHost());
            else if (url != null) source.setText("Обновление SNI · вкл.");
            status.setText(profileName + "\nСервер: " + p.host + ":" + p.port + "\nSNI: " + p.sni);
        }
        catch(Exception e) { status.setText("Сохранённый профиль недоступен. Можно удалить и импортировать заново."); }
    }
    private void prepareVpn() {
        if (android.os.Build.VERSION.SDK_INT >= 33 &&
                checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) != android.content.pm.PackageManager.PERMISSION_GRANTED) {
            android.content.SharedPreferences prefs = getSharedPreferences("notifications", MODE_PRIVATE);
            if (!prefs.getBoolean("asked", false)) {
                prefs.edit().putBoolean("asked", true).apply();
                requestPermissions(new String[]{android.Manifest.permission.POST_NOTIFICATIONS}, 503);
                return;
            }
        }
        requestVpnConsent();
    }
    @Override public void onRequestPermissionsResult(int code, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(code, permissions, results);
        if (code == 503 && results.length > 0) requestVpnConsent();
    }
    private void requestVpnConsent() {
        Intent permission = VpnService.prepare(this);
        if (permission != null) startActivityForResult(permission, VPN_REQUEST); else launchVPN();
    }
    private void launchVPN() {
        startForegroundService(new Intent(this,PerepravaVpnService.class).setAction(PerepravaVpnService.START));
    }
    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) { super.onActivityResult(requestCode,resultCode,data); if (requestCode == 101 && resultCode == RESULT_OK && data != null && data.getData() != null) readImage(data.getData());
        if (requestCode == VPN_REQUEST && resultCode == RESULT_OK) launchVPN(); }
    @Override protected void onResume() { super.onResume(); handler.post(monitor); }
    @Override protected void onPause() { handler.removeCallbacks(monitor); super.onPause(); }
}
