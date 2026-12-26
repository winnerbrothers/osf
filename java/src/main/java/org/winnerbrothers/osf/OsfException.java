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

/** Base class. Anything the library refuses throws a subclass of this. Messages never contain key material. */
public class OsfException extends RuntimeException {
    private static final long serialVersionUID = 1;

    public OsfException(String message) { super(message); }

    /** The text is not a valid {@code osfk_} key. */
    public static final class InvalidKey extends OsfException {
        private static final long serialVersionUID = 1;
        InvalidKey() { super("not an osfk_ key"); }
    }

    /** Data failed authentication, was altered, expired or replayed. */
    public static final class Rejected extends OsfException {
        private static final long serialVersionUID = 1;
        Rejected(String reason) { super(reason); }
        /** Short reason for logs, for example {@code malformed}, {@code forged}, {@code replay}. */
        public String reason() { return getMessage(); }
    }

    /** The user name is taken. */
    public static final class AlreadyEnrolled extends OsfException {
        private static final long serialVersionUID = 1;
        AlreadyEnrolled(String user) { super(user); }
    }

    /** The server could not prove that it holds this user's key. Do not continue. */
    public static final class ServerNotAuthentic extends OsfException {
        private static final long serialVersionUID = 1;
        ServerNotAuthentic(String message) { super(message); }
    }
}
