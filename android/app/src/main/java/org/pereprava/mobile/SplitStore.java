package org.pereprava.mobile;

import android.content.Context;
import android.content.SharedPreferences;

final class SplitStore {
    private final SharedPreferences prefs;
    SplitStore(Context context) { prefs = context.getSharedPreferences("split-routing", Context.MODE_PRIVATE); }
    SplitRules load() { return SplitRules.parse(prefs.getString("sites", ""), prefs.getString("apps", "")); }
    void save(SplitRules rules) {
        if (!prefs.edit().putString("sites", rules.sitesText()).putString("apps", rules.appsText()).commit()) throw new IllegalStateException("Не удалось сохранить исключения");
    }
}
