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

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Just enough JSON for the messages of this library. */
final class Json {
    private static final Pattern NUMBER = Pattern.compile("-?(?:0|[1-9][0-9]*)(\\.[0-9]+)?([eE][+-]?[0-9]+)?");
    private static final int MAX_DEPTH = 100;
    private static final BigInteger SAFE = BigInteger.valueOf(Crypto.MAX_T);
    private final String s;
    private int i;

    private Json(String s) { this.s = s; }

    /** Returns Map, List, String, Long, Double, Boolean or null. Throws IllegalArgumentException if it is not JSON. */
    static Object parse(String text) {
        Json j = new Json(text);
        Object v = j.value(0);
        if (j.peek() != -1) throw bad();
        return v;
    }

    private static IllegalArgumentException bad() { return new IllegalArgumentException("not JSON"); }

    /** Skips white space and returns the next character, or -1. */
    private int peek() {
        while (i < s.length() && " \t\r\n".indexOf(s.charAt(i)) >= 0) i++;
        return i < s.length() ? s.charAt(i) : -1;
    }

    private boolean eat(char c) {
        if (peek() != c) return false;
        i++;
        return true;
    }

    private void need(char c) { if (!eat(c)) throw bad(); }

    private Object value(int depth) {
        if (depth > MAX_DEPTH) throw bad();
        switch (peek()) {
            case '{': {
                Map<String, Object> m = new LinkedHashMap<>();
                i++;
                if (eat('}')) return m;
                do {
                    if (peek() != '"') throw bad();
                    String k = string();
                    need(':');
                    m.put(k, value(depth + 1));
                } while (eat(','));
                need('}');
                return m;
            }
            case '[': {
                List<Object> l = new ArrayList<>();
                i++;
                if (eat(']')) return l;
                do l.add(value(depth + 1)); while (eat(','));
                need(']');
                return l;
            }
            case '"': return string();
            case 't': return word("true", true);
            case 'f': return word("false", false);
            case 'n': return word("null", null);
            default: return number();
        }
    }

    private Object word(String w, Object v) {
        if (!s.startsWith(w, i)) throw bad();
        i += w.length();
        return v;
    }

    private Object number() {
        Matcher m = NUMBER.matcher(s).region(i, s.length());
        if (!m.lookingAt()) throw bad();
        i = m.end();
        if (m.group(1) == null && m.group(2) == null && m.group().length() < 19) return Long.valueOf(m.group());
        return Double.valueOf(m.group());
    }

    private String string() {
        StringBuilder b = new StringBuilder();
        for (i++; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"') { i++; return b.toString(); }
            if (c < 0x20) throw bad();
            if (c == '\\') {
                if (++i >= s.length()) throw bad();
                c = s.charAt(i);
                int e = "\"\\/bfnrt".indexOf(c);
                if (e >= 0) c = "\"\\/\b\f\n\r\t".charAt(e);
                else if (c == 'u' && i + 4 < s.length()) {
                    int v = 0;
                    for (int n = 0; n < 4; n++) {
                        char h = s.charAt(++i);
                        int d = h < 128 ? Character.digit(h, 16) : -1;
                        if (d < 0) throw bad();
                        v = v << 4 | d;
                    }
                    c = (char) v;
                } else throw bad();
            }
            b.append(c);
        }
        throw bad();
    }

    /** Members sorted by code point, no white space, whole numbers only. */
    static String canonical(Object v) {
        StringBuilder b = new StringBuilder();
        write(b, v, 0);
        return b.toString();
    }

    private static void write(StringBuilder b, Object v, int depth) {
        if (depth > 500) throw new IllegalArgumentException("data is nested too deeply");
        if (v == null || v instanceof Boolean) b.append(v);
        else if (v instanceof String) quote(b, (String) v);
        else if (v instanceof Long || v instanceof Integer || v instanceof Short || v instanceof Byte || v instanceof BigInteger) {
            if (new BigInteger(v.toString()).abs().compareTo(SAFE) > 0) throw new IllegalArgumentException("number out of range: use a string");
            b.append(v);
        } else if (v instanceof Number) {
            throw new IllegalArgumentException("use integers (smallest unit) or strings for amounts");
        } else if (v instanceof List || v instanceof Object[]) {
            String sep = "";
            b.append('[');
            for (Object x : v instanceof List ? (List<?>) v : Arrays.asList((Object[]) v)) {
                b.append(sep);
                write(b, x, depth + 1);
                sep = ",";
            }
            b.append(']');
        } else if (v instanceof java.util.Properties) {
            throw new IllegalArgumentException("Properties may have defaults that would be left out: copy them to a map");
        } else if (v instanceof Map) {
            Map<String, Object> sorted = new TreeMap<>(Json::byCodePoint);
            for (Map.Entry<?, ?> e : ((Map<?, ?>) v).entrySet()) {
                if (!(e.getKey() instanceof String)) throw new IllegalArgumentException("names must be strings");
                if (sorted.containsKey(e.getKey())) throw new IllegalArgumentException("the same name appears twice");
                sorted.put((String) e.getKey(), e.getValue());
            }
            String sep = "";
            b.append('{');
            for (Map.Entry<String, Object> e : sorted.entrySet()) {
                quote(b.append(sep), e.getKey());
                write(b.append(':'), e.getValue(), depth + 1);
                sep = ",";
            }
            b.append('}');
        } else {
            throw new IllegalArgumentException("not JSON data");
        }
    }

    /** String.compareTo orders by UTF-16 unit, which differs above U+FFFF. */
    private static int byCodePoint(String a, String b) {
        return Arrays.compare(a.codePoints().toArray(), b.codePoints().toArray());
    }

    private static void quote(StringBuilder b, String s) {
        b.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            int e = "\"\\\b\f\n\r\t".indexOf(c);
            if (e >= 0) b.append('\\').append("\"\\bfnrt".charAt(e));
            else if (Character.isHighSurrogate(c) && i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1))) b.append(c).append(s.charAt(++i));
            else if (Character.isSurrogate(c)) throw new IllegalArgumentException("not valid text");
            else if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
            else b.append(c);
        }
        b.append('"');
    }
}
