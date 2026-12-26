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

/** Accepts each signed transaction once. It holds the same key as the signer. */
public final class TxVerifier {
    private final Store store;
    private final long maxAgeMs;

    /** In memory, for transactions up to one minute old. */
    public TxVerifier() { this(Store.inMemory(), 60_000); }

    public TxVerifier(Store store, long maxAgeMs) {
        if (maxAgeMs < 0 || maxAgeMs > Crypto.MAX_T) throw new IllegalArgumentException("bad maximum age");
        this.store = store;
        this.maxAgeMs = maxAgeMs;
    }

    /** @param tx see {@link Osf#canonicalTx}
     *  @param token from {@link Osf#signTx} */
    public boolean accept(String key, Object tx, String token) {
        return Osf.verify(key, Osf.canonicalTx(tx), token, "tx", maxAgeMs)
            && store.add("tx", Crypto.shaHex(token), "1", System.currentTimeMillis() + maxAgeMs * 2 + 2000, "");
    }
}
