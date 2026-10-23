package id.rev.shopeesign;

import java.io.*;
import java.util.*;
import org.json.*;

public final class PrefStore {
    private static Map<String, Map<String, Object>> cache;
    private PrefStore() {}

    public static synchronized Map<String, Map<String, Object>> load() {
        if (cache != null) return cache;
        cache = new HashMap<>();
        try (InputStream is = PrefStore.class.getResourceAsStream("/shared_prefs.json")) {
            if (is == null) { System.err.println("[prefstore] shared_prefs.json missing"); return cache; }
            String s = new String(is.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
            JSONObject root = new JSONObject(s);
            for (String file : root.keySet()) {
                JSONObject entries = root.getJSONObject(file);
                Map<String,Object> map = new HashMap<>();
                for (String key : entries.keySet()) {
                    JSONObject e = entries.getJSONObject(key);
                    String type = e.getString("type");
                    Object v;
                    switch (type) {
                        case "string": v = e.isNull("value") ? "" : e.getString("value"); break;
                        case "int": v = e.getInt("value"); break;
                        case "long": v = e.getLong("value"); break;
                        case "float": v = (float) e.getDouble("value"); break;
                        case "boolean": v = e.getBoolean("value"); break;
                        case "set":
                            Set<String> set = new HashSet<>();
                            JSONArray a = e.getJSONArray("value");
                            for (int i = 0; i < a.length(); i++) set.add(a.getString(i));
                            v = set; break;
                        default: continue;
                    }
                    map.put(key, v);
                }
                cache.put(file, map);
            }
            System.err.println("[prefstore] loaded " + cache.size() + " files, " +
                    cache.values().stream().mapToInt(Map::size).sum() + " entries");
        } catch (IOException e) {
            e.printStackTrace();
        }
        return cache;
    }

    public static Map<String,Object> get(String fileName) {
        Map<String,Map<String,Object>> all = load();
        return all.getOrDefault(fileName, Collections.emptyMap());
    }
}
