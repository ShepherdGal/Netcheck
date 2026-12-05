namespace Netcheck.Elevation;

public sealed record DnsSnapshot(DnsChange Target, DnsChange? OtherFamily, string? NativeEvidence = null);

/// <summary>
/// One reviewed change. <see cref="Proposed"/> is for <see cref="DnsSnapshot.Target"/>'s family. P17: when
/// <see cref="ProposedOther"/> is set, the same transaction also changes the other family (IPv6 next to IPv4), so both
/// share one journal entry, one read-back, one verification and one restore. Null keeps the other family exactly as it was.
/// </summary>
public sealed record ReviewedDnsChange(DnsSnapshot Before, DnsChange Proposed, DnsChange? ProposedOther = null);

/// <summary>The journal entry. Records written before P17 have no <see cref="ProposedOther"/> and still restore as before.</summary>
public sealed record DnsRecoveryRecord(DnsSnapshot Before, DnsChange Proposed, DnsChange? ProposedOther = null);

public enum DnsTransactionOutcome
{
    Committed, NoChange, Rejected, Restored, RecoveryRequired, Conflict
}

// The platform must reject baselines it cannot represent and restore losslessly.
public interface IDnsTransactionPlatform
{
    DnsSnapshot Read(Guid adapterId, DnsTargetFamily family);
    bool Permits(DnsChange change);
    void Write(DnsChange change);
}

// A broker implementation must hold an exclusive, cross-process lease and
// verify the provenance and integrity of any record before handing it back.
public interface IDnsRecoveryStore
{
    IDisposable AcquireExclusive();
    DnsRecoveryRecord? Read();
    void Persist(DnsRecoveryRecord record);
    void Clear();
}

public sealed class DnsTransaction(IDnsTransactionPlatform platform, IDnsRecoveryStore recovery)
{
    public DnsTransactionOutcome Apply(ReviewedDnsChange review, Func<CancellationToken, bool> verify,
        CancellationToken token = default)
    {
        ArgumentNullException.ThrowIfNull(verify);
        var record = new DnsRecoveryRecord(Copy(review.Before), Copy(review.Proposed),
            review.ProposedOther is { } other ? Copy(other) : null);
        if (!Valid(record))
            return DnsTransactionOutcome.Rejected;

        using var lease = recovery.AcquireExclusive();
        try
        {
            if (recovery.Read() is not null)
                return DnsTransactionOutcome.RecoveryRequired;
        }
        catch (InvalidDataException) { return DnsTransactionOutcome.RecoveryRequired; }
        if (token.IsCancellationRequested || !PermitsProposed(record) || !BaselineMatches(record))
            return DnsTransactionOutcome.Rejected;
        if (Same(record.Before.Target, record.Proposed) && Same(record.Before.OtherFamily, OtherAfter(record)))
            return DnsTransactionOutcome.NoChange;
        if (!PermitsBefore(record))
            return DnsTransactionOutcome.Rejected;

        // Persist and flush before crossing the write boundary.
        recovery.Persist(record);
        try
        {
            if (token.IsCancellationRequested || !PermitsProposed(record) || !PermitsBefore(record) ||
                !BaselineMatches(record))
                return Clear(DnsTransactionOutcome.Rejected);

            // Only a family that really changes is written; the other one is left alone.
            if (!Same(record.Before.Target, record.Proposed))
                platform.Write(record.Proposed);
            if (record.ProposedOther is { } proposedOther && !Same(record.Before.OtherFamily, proposedOther))
                platform.Write(proposedOther);
            if (!token.IsCancellationRequested &&
                MatchesAfter(Read(record), record) &&
                verify(token) && !token.IsCancellationRequested &&
                MatchesAfter(Read(record), record))
                return Clear(DnsTransactionOutcome.Committed);
        }
        catch (Exception)
        {
            // The platform can fail after changing state. Always classify read-back before restoring.
        }
        return Restore(record);
    }

    public DnsTransactionOutcome Recover()
    {
        using var lease = recovery.AcquireExclusive();
        DnsRecoveryRecord? record;
        try { record = recovery.Read(); }
        catch (InvalidDataException) { return DnsTransactionOutcome.RecoveryRequired; }
        if (record is null)
            return DnsTransactionOutcome.NoChange;
        return Valid(record) ? Restore(record) : DnsTransactionOutcome.RecoveryRequired;
    }

    private DnsTransactionOutcome Restore(DnsRecoveryRecord record)
    {
        try
        {
            var current = Read(record);
            if (MatchesBefore(current, record))
                return Clear(DnsTransactionOutcome.Restored);
            // Each family must be either as it was or as Netcheck set it (a crash between the two writes leaves one of
            // each). Anything else is someone else's edit: keep it and the journal (Conflict).
            if (!Restorable(current, record))
                return DnsTransactionOutcome.Conflict;
            if (!PermitsBefore(record))
                return DnsTransactionOutcome.RecoveryRequired;
            current = Read(record);
            if (!Restorable(current, record))
                return DnsTransactionOutcome.Conflict;

            if (!Same(current.Target, record.Before.Target))
                platform.Write(record.Before.Target);
            if (record.ProposedOther is not null && record.Before.OtherFamily is { } otherBefore &&
                !Same(current.OtherFamily, otherBefore))
                platform.Write(otherBefore);
            return MatchesBefore(Read(record), record)
                ? Clear(DnsTransactionOutcome.Restored) : DnsTransactionOutcome.RecoveryRequired;
        }
        catch (Exception)
        {
            return DnsTransactionOutcome.RecoveryRequired;
        }
    }

    private DnsSnapshot Read(DnsRecoveryRecord record) =>
        platform.Read(record.Proposed.AdapterId, record.Proposed.Family);

    private bool BaselineMatches(DnsRecoveryRecord record)
    {
        try { return MatchesBefore(Read(record), record); }
        catch (Exception error) when (error is NotSupportedException or UnauthorizedAccessException or
            System.ComponentModel.Win32Exception or System.Net.NetworkInformation.NetworkInformationException)
        {
            return false;
        }
    }

    private bool PermitsProposed(DnsRecoveryRecord record) =>
        platform.Permits(record.Proposed) && (record.ProposedOther is not { } other || platform.Permits(other));

    private bool PermitsBefore(DnsRecoveryRecord record) =>
        platform.Permits(record.Before.Target) &&
        (record.ProposedOther is null || record.Before.OtherFamily is { } other && platform.Permits(other));

    private DnsTransactionOutcome Clear(DnsTransactionOutcome outcome)
    {
        // A failed clear leaves an undecided operation for recovery.
        try { recovery.Clear(); }
        catch (Exception) { return DnsTransactionOutcome.RecoveryRequired; }
        return outcome;
    }

    private static bool Valid(DnsRecoveryRecord record) =>
        DnsChangeValidation.Validate(record.Proposed) is null &&
        DnsChangeValidation.Validate(record.Before.Target) is null &&
        record.Proposed.AdapterId == record.Before.Target.AdapterId && record.Proposed.Family == record.Before.Target.Family &&
        (record.Before.OtherFamily is not { } other ||
            DnsChangeValidation.Validate(other) is null && other.AdapterId == record.Proposed.AdapterId &&
            other.Family != record.Proposed.Family) &&
        // A second family can only be changed when its settings from before are known, so they can be put back.
        (record.ProposedOther is not { } proposedOther ||
            record.Before.OtherFamily is { } otherBefore && DnsChangeValidation.Validate(proposedOther) is null &&
            proposedOther.AdapterId == record.Proposed.AdapterId && proposedOther.Family == otherBefore.Family);

    /// <summary>The other family's settings after the change: the proposal, or unchanged.</summary>
    private static DnsChange? OtherAfter(DnsRecoveryRecord record) => record.ProposedOther ?? record.Before.OtherFamily;

    private static bool MatchesBefore(DnsSnapshot snapshot, DnsRecoveryRecord record) =>
        Matches(snapshot, record.Before.Target, record.Before.OtherFamily, record.Before);

    private static bool MatchesAfter(DnsSnapshot snapshot, DnsRecoveryRecord record) =>
        Matches(snapshot, record.Proposed, OtherAfter(record), record.Before);

    /// <summary>Every family as it was or as proposed, and nothing outside the operation changed.</summary>
    private static bool Restorable(DnsSnapshot snapshot, DnsRecoveryRecord record) =>
        (Same(snapshot.Target, record.Before.Target) || Same(snapshot.Target, record.Proposed)) &&
        (Same(snapshot.OtherFamily, record.Before.OtherFamily) || Same(snapshot.OtherFamily, OtherAfter(record))) &&
        string.Equals(snapshot.NativeEvidence, record.Before.NativeEvidence, StringComparison.Ordinal);

    internal static bool Matches(DnsSnapshot snapshot, DnsChange target, DnsSnapshot baseline) =>
        Matches(snapshot, target, baseline.OtherFamily, baseline);

    private static bool Matches(DnsSnapshot snapshot, DnsChange target, DnsChange? other, DnsSnapshot baseline) =>
        Same(snapshot.Target, target) && Same(snapshot.OtherFamily, other) &&
        string.Equals(snapshot.NativeEvidence, baseline.NativeEvidence, StringComparison.Ordinal);

    private static bool Same(DnsChange? a, DnsChange? b) =>
        a is null || b is null ? a is null && b is null :
            a.AdapterId == b.AdapterId && a.Family == b.Family && a.Assignment == b.Assignment &&
            a.AllowPlaintextFallback == b.AllowPlaintextFallback && a.Resolvers.SequenceEqual(b.Resolvers);

    private static DnsChange Copy(DnsChange change) =>
        change.Resolvers is null ? change : change with { Resolvers = Array.AsReadOnly(change.Resolvers.ToArray()) };

    private static DnsSnapshot Copy(DnsSnapshot snapshot) =>
        new(Copy(snapshot.Target), snapshot.OtherFamily is { } other ? Copy(other) : null, snapshot.NativeEvidence);
}
