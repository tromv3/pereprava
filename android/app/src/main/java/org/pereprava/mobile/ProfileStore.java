package org.pereprava.mobile;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

final class ProfileStore {
    private static final String ALIAS = "pereprava-profile-v1";
    private final SharedPreferences preferences;
    ProfileStore(Context context) { preferences = context.getSharedPreferences("profile", Context.MODE_PRIVATE); }

    private SecretKey key(boolean create) throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore"); ks.load(null);
        if (ks.containsAlias(ALIAS)) return (SecretKey) ks.getKey(ALIAS, null);
        if (!create) throw new IllegalStateException("Ключ недоступен");
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        generator.init(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setKeySize(256).build());
        return generator.generateKey();
    }

    private String encrypt(String value) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key(true));
        return Base64.encodeToString(cipher.getIV(), Base64.NO_WRAP) + ":" +
            Base64.encodeToString(cipher.doFinal(value.getBytes(StandardCharsets.UTF_8)), Base64.NO_WRAP);
    }

    private String decrypt(String value) throws Exception {
        if (value == null) return null;
        String[] parts = value.split(":", 2);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key(false), new GCMParameterSpec(128, Base64.decode(parts[0], Base64.NO_WRAP)));
        return new String(cipher.doFinal(Base64.decode(parts[1], Base64.NO_WRAP)), StandardCharsets.UTF_8);
    }

    // Keep the original encrypted slot readable without migrating or copying it.
    String selected() { return preferences.getString("selected", "encrypted"); }

    private static final String HISTORY = "session_history";
    org.json.JSONArray history() throws Exception {
        String data = read(HISTORY);
        return data == null ? new org.json.JSONArray() : new org.json.JSONArray(data);
    }

    void clearHistory() {
        synchronized (ProfileStore.class) { preferences.edit().remove(HISTORY).apply(); }
    }

    // Only the service writes events. Never persist diagnostic text or the profile URL.
    void event(String kind, String title, long start) {
        synchronized (ProfileStore.class) {
            try {
                org.json.JSONArray rows = history();
                if (kind.equals("Подключено") && rows.length() > 0) {
                    org.json.JSONObject last = rows.getJSONObject(rows.length()-1);
                    if (last.optBoolean("open")) {
                        rows.put(new org.json.JSONObject().put("at", System.currentTimeMillis())
                            .put("kind","При запуске обнаружен прерванный сеанс").put("name",last.optString("name")));
                    }
                }
                boolean end = kind.equals("Отключено");
                long now = System.currentTimeMillis();
                org.json.JSONObject row = new org.json.JSONObject().put("at",now).put("kind",kind)
                    .put("name",title).put("open",!end && start>0);
                if (end) row.put("seconds",Math.max(0,(now-start)/1000));
                rows.put(row);
                while (rows.length() > 100) rows.remove(0);
                preferences.edit().putString(HISTORY,encrypt(rows.toString())).apply();
            } catch (Exception ignored) { /* Recording must never interrupt the tunnel. */ }
        }
    }
    String load() throws Exception { return read(selected()); }
    String read(String slot) throws Exception { return decrypt(preferences.getString(slot, null)); }
    String source() throws Exception { return read("url." + selected()); }

    java.util.List<String> slots() {
        java.util.List<String> ids = new java.util.ArrayList<>();
        for (String id : preferences.getAll().keySet())
            if (id.equals("encrypted") || id.startsWith("profile.")) ids.add(id);
        java.util.Collections.sort(ids, (a,b) -> {
            int order = Boolean.compare(favorite(b),favorite(a));
            return order == 0 ? a.compareTo(b) : order;
        });
        return ids;
    }

    boolean favorite(String id) { return preferences.getBoolean("star." + id, false); }
    void toggleFavorite() {
        String id = selected();
        commit(preferences.edit().putBoolean("star." + id, !favorite(id)));
    }
    String alias(String id) throws Exception { return read("alias." + id); }
    void rename(String name) throws Exception {
        String value = name.trim();
        if (value.length()>48 || value.contains("://")) throw new IllegalArgumentException();
        commit(preferences.edit().putString("alias."+selected(),value.isEmpty()?null:encrypt(value)));
    }

    private void commit(SharedPreferences.Editor editor) {
        if (!editor.commit()) throw new IllegalStateException("Ошибка записи профиля");
    }

    void select(String id) throws Exception {
        Profile.parse(read(id));
        commit(preferences.edit().putString("selected", id));
    }

    void save(String link, String url, long revision) throws Exception {
        Profile.parse(link);
        boolean feed = Subscription.isFeed(url);
        if (feed) Subscription.key(url);
        else if (!url.isEmpty()) SniSource.validate(url);
        String id = "profile." + java.util.UUID.randomUUID();
        for (String existing : slots()) {
            try {
                String src = read("url." + existing);
                if (feed ? url.equals(src) : !Subscription.isFeed(src) && link.equals(read(existing))) {
                    id = existing;
                    break;
                }
            }
            catch (Exception ignored) { /* allow recovery from a lost key */ }
        }
        checkVersion(id, revision, link);
        SharedPreferences.Editor editor = preferences.edit().putLong("rev." + id, revision).putString(id, encrypt(link)).putString("selected", id);
        if (!url.isEmpty()) editor.putString("url." + id, encrypt(url));
        commit(editor);
    }

    private void checkVersion(String id, long revision, String link) throws Exception {
        long previous = preferences.getLong("rev." + id, 0);
        if (revision < previous || (previous > 0 && revision == previous && !link.equals(read(id))))
            throw new IllegalArgumentException("Старая версия подписки");
    }

    void setSource(String value) throws Exception {
        Profile.parse(load());
        if (Subscription.isFeed(source())) throw new IllegalStateException();
        if (!value.isEmpty()) SniSource.validate(value);
        commit(preferences.edit().putString("url." + selected(), value.isEmpty() ? null : encrypt(value)));
    }

    boolean update(String id, String previous, String url, String next, long revision) throws Exception {
        if (!id.equals(selected()) || !previous.equals(load()) || !url.equals(source())) return false;
        Profile.parse(next);
        checkVersion(id, revision, next);
        if (!next.equals(previous) || preferences.getLong("rev." + id, 0) != revision)
            commit(preferences.edit().putLong("rev." + id, revision).putString(id, encrypt(next)));
        return true;
    }

    void clear() {
        String id = selected();
        java.util.List<String> rest = slots();
        rest.remove(id);
        commit(preferences.edit().remove(id).remove("rev." + id).remove("url." + id).remove("star."+id).remove("alias."+id)
            .putString("selected", rest.isEmpty() ? "encrypted" : rest.get(0)));
    }
}
