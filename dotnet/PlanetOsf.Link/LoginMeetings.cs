// OSF (Orbital State Function) for .NET 8+.
//
// Copyright (c) 2026 Winner Brothers Group. All rights reserved.
// Applicant: LEE Junghoon. Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong.
// PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
// Licensed under PolyForm Noncommercial 1.0.0 — commercial or production use
// requires a separate commercial license. See LICENSE-COMMERCIAL.md.
// https://github.com/winnerbrothers/osf

namespace PlanetOsf;

/// <summary>Login and other acts of a user as meetings (spec sections 8 and 10): every act has its own two planets.</summary>
public static class LoginMeetings
{
    /// <summary>
    /// The server's side of a meeting with this user, whose program calls <c>Meeting.Request(key, user, site, act)</c>. When it is
    /// <see cref="Meeting.Ready"/>, call <see cref="SessionAsync"/> for a login, or <see cref="HoldsAsync"/> before carrying out
    /// another act. A name that nobody has is refused like a wrong key.
    /// </summary>
    /// <param name="server">a server with a site</param>
    /// <param name="user">as sent by the user's program</param>
    /// <param name="acts">the acts to allow; "login" if left out</param>
    /// <param name="idleMs">end after this time without a valid frame from the user; null for no limit</param>
    /// <param name="deltaMs">how far a frame's time may be from ours; that of the server if left out</param>
    /// <param name="activeMs">how long the meeting may last</param>
    /// <param name="maxRttMs">refuse a longer round trip; no limit if left out</param>
    /// <exception cref="Rejected">if nobody can have this name</exception>
    public static async Task<Meeting> MeetAsync(this LoginServer server, string? user, IEnumerable<string>? acts = null,
        long? idleMs = 60_000, long? deltaMs = null, long activeMs = 3600_000, double? maxRttMs = null)
    {
        var (site, delta, key, enrolled) = await server.MeetingAsync(user).ConfigureAwait(false);
        var m = Meeting.Accept(key, site, user!, acts ?? ["login"], idleMs, deltaMs ?? delta, activeMs, maxRttMs);
        (m.User, m.Enrolled) = (user, enrolled);
        return m;
    }

    /// <summary>True while the planets of a meeting made by <see cref="MeetAsync"/> are alive and the user still has the same key.
    /// Call it for every act, in the same lock or database transaction that carries the act out.</summary>
    public static async Task<bool> HoldsAsync(this LoginServer server, Meeting m) =>
        m.Ready && m.Alive && m.Enrolled != null && await server.IsCurrentAsync(m.User!, m.Enrolled).ConfigureAwait(false);

    /// <summary>Session token after a meeting for the act "login", or null if it is refused.</summary>
    public static async Task<string?> SessionAsync(this LoginServer server, Meeting m) =>
        m.Act == "login" && await server.HoldsAsync(m).ConfigureAwait(false)
            ? await server.SessionAfterMeetingAsync(m.User!, m.Enrolled!).ConfigureAwait(false) : null;
}
