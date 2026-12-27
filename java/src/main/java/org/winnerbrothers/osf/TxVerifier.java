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

import java.util.concurrent.atomic.AtomicLong;

/** Accepts each signed transaction once. It holds the same key as the signer. */
public final class TxVerifier {
    private final Store store;
    private final long maxAgeMs;
    private final AtomicLong nextPurge = new AtomicLong();

    /** In memory, for transactions up to one minute old. */
    public TxVerifier() { this(Store.inMemory(), 60_000); }

    public TxVerifier(Store store, long maxAgeMs) {
        if (maxAgeMs < 0 || maxAgeMs > Crypto.MAX_T) throw new IllegalArgumentException("bad maximum age");
        this.store = store;
        this.maxAgeMs = maxAgeMs;
    }

    /** @param tx see {@link Osf#canonicalTx}
     *  @param token from {@link Osf#signTx}
     *  @return false also for data that cannot be a transaction, such as an amount with a decimal point */
    public boolean accept(String key, Object tx, String token) {
        String data;
        try {
            data = Osf.canonicalTx(tx);
        } catch (IllegalArgumentException e) {
            return false;
        }
        if (!Osf.verify(key, data, token, "tx", maxAgeMs)) return false;
        long now = System.currentTimeMillis(), due = nextPurge.get();
        if (now >= due && nextPurge.compareAndSet(due, now + 60_000)) store.purge();
        return store.add("tx", Crypto.shaHex(token), "1", now + maxAgeMs * 2 + 2000, "");
    }
}
