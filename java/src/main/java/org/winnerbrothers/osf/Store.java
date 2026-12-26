/*
 * OSF (Orbital State Function) for Java 17+. No dependencies.
 *
 * Copyright (c) 2026 Winner Brothers Group. All rights reserved.
 * Applicant: LEE Junghoon. Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong.
 * PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
 * Licensed under PolyForm Noncommercial 1.0.0 — commercial or production use
 * requires a separate commercial license. See LICENSE-COMMERCIAL.md.
 * https://github.com/winnerbrothers/osf
 */
package org.winnerbrothers.osf;

import java.util.HashMap;
import java.util.Map;

/**
 * Where {@link LoginServer} and {@link TxVerifier} keep their data. For several processes implement these methods over
 * your database. {@code add} and {@code take} must be atomic: they are what stops a second use.
 *
 * Expired entries count as absent. {@code expiresAtMs} is Unix time in milliseconds, or {@link #NEVER}.
 */
public interface Store {
    long NEVER = Long.MAX_VALUE;

    /** Creates or replaces an entry. */
    void put(String kind, String id, String value, long expiresAtMs, String group);

    /** Creates an entry; returns false and changes nothing if there already is one. */
    boolean add(String kind, String id, String value, long expiresAtMs, String group);

    /** Returns the value or null. */
    String get(String kind, String id);

    /** Returns the value or null, and removes the entry in the same step. */
    String take(String kind, String id);

    /** Returns true if there was an entry. */
    boolean delete(String kind, String id);

    /** Removes all entries of this kind and group; returns how many. */
    int deleteGroup(String kind, String group);

    /** Removes expired entries. */
    void purge();

    /** Keeps data in memory; it is gone when the process ends. */
    static Store inMemory() { return new Memory(); }

    /** See {@link #inMemory()}. */
    final class Memory implements Store {
        private record Entry(String kind, String value, long expiresAtMs, String group) {
            boolean live() { return expiresAtMs > System.currentTimeMillis(); }
        }

        private final Map<String, Entry> map = new HashMap<>();

        private Memory() {}

        @Override public synchronized void put(String kind, String id, String value, long expiresAtMs, String group) {
            map.put(kind + "|" + id, new Entry(kind, value, expiresAtMs, group));
        }

        @Override public synchronized boolean add(String kind, String id, String value, long expiresAtMs, String group) {
            if (get(kind, id) != null) return false;
            put(kind, id, value, expiresAtMs, group);
            return true;
        }

        @Override public synchronized String get(String kind, String id) {
            Entry e = map.get(kind + "|" + id);
            return e != null && e.live() ? e.value : null;
        }

        @Override public synchronized String take(String kind, String id) {
            Entry e = map.remove(kind + "|" + id);
            return e != null && e.live() ? e.value : null;
        }

        @Override public synchronized boolean delete(String kind, String id) { return map.remove(kind + "|" + id) != null; }

        @Override public synchronized int deleteGroup(String kind, String group) {
            int before = map.size();
            map.values().removeIf(e -> e.kind.equals(kind) && e.group.equals(group));
            return before - map.size();
        }

        @Override public synchronized void purge() { map.values().removeIf(e -> !e.live()); }
    }
}
