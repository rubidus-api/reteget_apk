package org.reteget.core;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Tracks checked files and folders across folder navigation in {@code BrowseUi}.
 * Entries are keyed by {@link Listings#stripUserInfo(String)} so revisiting a folder
 * (which produces fresh {@link RemoteEntry} instances) preserves selection state.
 */
public final class BrowseSelection {

    private final Map<String, RemoteEntry> selected = new LinkedHashMap<String, RemoteEntry>();

    private static String key(RemoteEntry e) {
        return Listings.stripUserInfo(e.url);
    }

    public boolean contains(RemoteEntry e) {
        return e != null && selected.containsKey(key(e));
    }

    public void set(RemoteEntry e, boolean on) {
        if (e == null) return;
        String k = key(e);
        if (on) selected.put(k, e);
        else selected.remove(k);
    }

    public boolean toggle(RemoteEntry e) {
        if (e == null) return false;
        String k = key(e);
        if (selected.containsKey(k)) {
            selected.remove(k);
            return false;
        }
        selected.put(k, e);
        return true;
    }

    public int size() {
        return selected.size();
    }

    public void clear() {
        selected.clear();
    }

    /**
     * Returns checked entries in insertion order, omitting any entry strictly inside
     * another checked directory so overlapping selections are not queued twice.
     */
    public List<RemoteEntry> effectiveEntries() {
        List<String> dirs = new ArrayList<String>();
        for (Map.Entry<String, RemoteEntry> en : selected.entrySet()) {
            if (en.getValue().directory) dirs.add(Listings.asFolder(en.getKey()));
        }
        List<RemoteEntry> out = new ArrayList<RemoteEntry>();
        for (Map.Entry<String, RemoteEntry> en : selected.entrySet()) {
            String k = en.getKey();
            boolean covered = false;
            for (String d : dirs) {
                if (k.length() > d.length() && k.startsWith(d)) {
                    covered = true;
                    break;
                }
            }
            if (!covered) out.add(en.getValue());
        }
        return out;
    }
}
