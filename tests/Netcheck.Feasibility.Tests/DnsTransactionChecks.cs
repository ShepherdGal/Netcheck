using System.Text.Json;
using Netcheck.Elevation;

internal static class DnsTransactionChecks
{
    internal static int Run()
    {
        var lab = new Fixture();
        Require(lab.Apply(() => true) == DnsTransactionOutcome.Committed && lab.Store.Record is null &&
            lab.Platform.Writes == 1 && lab.Platform.Current.OtherFamily == lab.Review.Before.OtherFamily, "commit");
        lab = new Fixture();
        Require(lab.Apply(() => false) == DnsTransactionOutcome.Restored && lab.Platform.Writes == 2 &&
            lab.Store.Record is null && lab.Platform.Current.Target.Assignment == DnsTargetAssignment.Automatic &&
            lab.Platform.Current.Target.Resolvers.Count == 0 &&
            lab.Platform.Current.OtherFamily == lab.Review.Before.OtherFamily, "failed verification restores baseline");
        lab = new Fixture();
        lab.Platform.AfterWrite = () =>
        {
            lab.Platform.AfterWrite = null;
            throw new IOException("Write succeeded before the platform reported an error.");
        };
        Require(lab.Apply(() => true) == DnsTransactionOutcome.Restored && lab.Platform.Writes == 2, "write then throw");
        lab = new Fixture();
        lab.Store.AfterPersist = () => lab.Platform.Allowed = false;
        Require(lab.Apply(() => true) == DnsTransactionOutcome.Rejected && lab.Platform.Writes == 0 &&
            lab.Store.Record is null, "post-journal policy check");
        lab = new Fixture();
        lab.Store.AfterPersist = () => lab.Platform.Disappeared = true;
        Require(lab.Apply(() => true) == DnsTransactionOutcome.Rejected && lab.Platform.Writes == 0 &&
            lab.Store.Record is null, "adapter disappears after journal, before write");
        lab = new Fixture();
        lab.Store.AfterPersist = () => throw new IOException("Journal flush failed.");
        try { _ = lab.Apply(() => true); throw new InvalidOperationException("Expected journal error."); }
        catch (IOException) { Require(lab.Platform.Writes == 0, "journal failure prevents write"); }
        lab = new Fixture();
        var external = lab.Review.Proposed with { Resolvers = [new("9.9.9.9", DnsEncryption.Plaintext)] };
        Require(lab.Apply(() =>
        {
            lab.Platform.Current = lab.Platform.Current with { Target = external };
            return true;
        }) == DnsTransactionOutcome.Conflict && lab.Platform.Current.Target == external &&
            lab.Store.Record is not null && lab.Platform.Writes == 1, "external edit survives verification");
        lab = new Fixture();
        using (var cancel = new CancellationTokenSource())
        {
            lab.Platform.AfterWrite = cancel.Cancel;
            Require(lab.Apply(() => throw new InvalidOperationException("Canceled verification started."), cancel.Token) ==
                DnsTransactionOutcome.Restored && lab.Platform.Writes == 2, "cancellation restores without running verification");
        }
        lab = new Fixture();
        lab.Store.Record = new(lab.Review.Before, lab.Review.Proposed);
        lab.Platform.Current = lab.Platform.Current with { Target = lab.Review.Proposed };
        lab.Platform.Allowed = false;
        Require(lab.NewTransaction().Recover() == DnsTransactionOutcome.RecoveryRequired &&
            lab.Platform.Writes == 0 && lab.Store.Record is not null, "recovery respects current policy");
        lab.Platform.Allowed = true;
        Require(lab.NewTransaction().Recover() == DnsTransactionOutcome.Restored && lab.Platform.Writes == 1 &&
            lab.Store.Record is null, "fresh transaction restores an interrupted operation");
        lab = new Fixture();
        lab.Store.Record = new(lab.Review.Before, lab.Review.Proposed with { AdapterId = Guid.Empty });
        Require(lab.NewTransaction().Recover() == DnsTransactionOutcome.RecoveryRequired && lab.Platform.Writes == 0,
            "invalid recovery record cannot authorize a write");
        Console.WriteLine("PASS DNS transaction (11 scenarios)");
        return BothFamilies();
    }

    /// <summary>P17: one transaction that changes IPv4 and IPv6 together (one journal, one read-back, one restore).</summary>
    private static int BothFamilies()
    {
        var lab = new Fixture(both: true);
        Require(lab.Apply(() => true) == DnsTransactionOutcome.Committed && lab.Platform.Writes == 2 && lab.Store.Record is null &&
            Same(lab.Platform.Current.Target, lab.Review.Proposed) && Same(lab.Platform.Current.OtherFamily, lab.Review.ProposedOther),
            "both families committed");
        Require(lab.Platform.Families.SequenceEqual([DnsTargetFamily.Ipv4, DnsTargetFamily.Ipv6]), "IPv4 written before IPv6");
        lab = new Fixture(both: true);
        Require(lab.Apply(() => false) == DnsTransactionOutcome.Restored && lab.Platform.Writes == 4 && lab.Store.Record is null &&
            Same(lab.Platform.Current, lab.Review.Before), "failed verification restores both families");
        lab = new Fixture(both: true);
        lab.Platform.AfterWrite = () =>
        {
            if (lab.Platform.Writes == 2)
                throw new IOException("IPv6 write failed after changing state.");
        };
        Require(lab.Apply(() => true) == DnsTransactionOutcome.Restored && Same(lab.Platform.Current, lab.Review.Before),
            "IPv6 write error restores both");
        lab = new Fixture(both: true);
        lab.Platform.Denied = DnsTargetFamily.Ipv6;
        Require(lab.Apply(() => true) == DnsTransactionOutcome.Rejected && lab.Platform.Writes == 0 && lab.Store.Record is null,
            "policy on IPv6 blocks the whole change");
        lab = new Fixture(both: true);
        lab.Platform.Current = lab.Platform.Current with { Target = lab.Review.Proposed };
        var onlyIpv6 = lab.Review with { Before = lab.Platform.Current };
        Require(lab.NewTransaction().Apply(onlyIpv6, _ => true) == DnsTransactionOutcome.Committed && lab.Platform.Writes == 1 &&
            lab.Platform.Families.SequenceEqual([DnsTargetFamily.Ipv6]), "an unchanged family is not written");
        lab = new Fixture(both: true);
        Require(lab.NewTransaction().Apply(lab.Review with { Before = lab.Review.Before with { OtherFamily = null } }, _ => true) ==
            DnsTransactionOutcome.Rejected && lab.Platform.Writes == 0, "IPv6 change needs known IPv6 settings to restore");
        Require(lab.NewTransaction().Apply(lab.Review with { ProposedOther = lab.Review.ProposedOther! with { Family = DnsTargetFamily.Ipv4 } },
            _ => true) == DnsTransactionOutcome.Rejected, "second change must be the other family");
        Require(lab.NewTransaction().Apply(lab.Review with { ProposedOther = lab.Review.ProposedOther! with { AdapterId = Guid.NewGuid() } },
            _ => true) == DnsTransactionOutcome.Rejected, "second change must be the same adapter");
        Require(lab.NewTransaction().Apply(lab.Review with
        {
            ProposedOther = lab.Review.ProposedOther! with { Resolvers = [new("1.1.1.1", DnsEncryption.Plaintext)] }
        }, _ => true) == DnsTransactionOutcome.Rejected && lab.Platform.Writes == 0, "IPv6 change is validated as IPv6");

        // Crash between the two writes: IPv4 is Netcheck's, IPv6 still the original. Recovery restores IPv4 only.
        lab = new Fixture(both: true);
        lab.Store.Record = new(lab.Review.Before, lab.Review.Proposed, lab.Review.ProposedOther);
        lab.Platform.Current = lab.Platform.Current with { Target = lab.Review.Proposed };
        Require(lab.NewTransaction().Recover() == DnsTransactionOutcome.Restored && lab.Platform.Writes == 1 &&
            Same(lab.Platform.Current, lab.Review.Before) && lab.Store.Record is null, "recovery after a crash between the writes");
        // Crash after both writes: recovery restores both.
        lab = new Fixture(both: true);
        lab.Store.Record = new(lab.Review.Before, lab.Review.Proposed, lab.Review.ProposedOther);
        lab.Platform.Current = lab.Platform.Current with { Target = lab.Review.Proposed, OtherFamily = lab.Review.ProposedOther };
        Require(lab.NewTransaction().Recover() == DnsTransactionOutcome.Restored && lab.Platform.Writes == 2 &&
            Same(lab.Platform.Current, lab.Review.Before), "recovery after both writes");
        // Someone else changed IPv6 meanwhile: keep their setting and the journal.
        lab = new Fixture(both: true);
        lab.Store.Record = new(lab.Review.Before, lab.Review.Proposed, lab.Review.ProposedOther);
        var theirs = lab.Review.ProposedOther! with { Resolvers = [new("2001:db8::53", DnsEncryption.Plaintext)] };
        lab.Platform.Current = lab.Platform.Current with { Target = lab.Review.Proposed, OtherFamily = theirs };
        Require(lab.NewTransaction().Recover() == DnsTransactionOutcome.Conflict && lab.Platform.Writes == 0 &&
            Same(lab.Platform.Current.OtherFamily, theirs) && lab.Store.Record is not null, "outside IPv6 edit is kept");
        // A single-family journal never lets recovery touch the other family, even if it differs now.
        lab = new Fixture(both: true);
        lab.Store.Record = new(lab.Review.Before, lab.Review.Proposed);
        lab.Platform.Current = lab.Platform.Current with { Target = lab.Review.Proposed, OtherFamily = lab.Review.ProposedOther };
        Require(lab.NewTransaction().Recover() == DnsTransactionOutcome.Conflict && lab.Platform.Writes == 0,
            "IPv4-only journal leaves IPv6 alone");
        // Journals written before P17 have no ProposedOther and still decode.
        var old = JsonSerializer.Serialize(new { Before = lab.Review.Before, Proposed = lab.Review.Proposed });
        Require(JsonSerializer.Deserialize<DnsRecoveryRecord>(old) is { ProposedOther: null, Proposed: not null }, "pre-P17 journal decodes");
        Console.WriteLine("PASS DNS transaction, both families (14 scenarios)");
        return 0;
    }

    private static bool Same(DnsSnapshot a, DnsSnapshot b) =>
        Same(a.Target, b.Target) && Same(a.OtherFamily, b.OtherFamily) && a.NativeEvidence == b.NativeEvidence;

    private static bool Same(DnsChange? a, DnsChange? b) =>
        a is null || b is null ? a is null && b is null : a.AdapterId == b.AdapterId && a.Family == b.Family &&
            a.Assignment == b.Assignment && a.AllowPlaintextFallback == b.AllowPlaintextFallback && a.Resolvers.SequenceEqual(b.Resolvers);

    private static void Require(bool condition, string scenario)
    {
        if (!condition)
            throw new InvalidOperationException($"DNS transaction scenario failed: {scenario}");
    }

    private sealed class Fixture
    {
        internal readonly Store Store = new();
        internal readonly Platform Platform;
        internal readonly ReviewedDnsChange Review;

        internal Fixture(bool both = false)
        {
            var id = Guid.NewGuid();
            var before = new DnsSnapshot(new DnsChange(id, DnsTargetFamily.Ipv4, DnsTargetAssignment.Automatic, [], false),
                both ? new DnsChange(id, DnsTargetFamily.Ipv6, DnsTargetAssignment.Automatic, [], false)
                    : new DnsChange(id, DnsTargetFamily.Ipv6, DnsTargetAssignment.Manual,
                        [new("2606:4700:4700::1111", DnsEncryption.Plaintext)], false), "evidence");
            const string template = "https://cloudflare-dns.com/dns-query";
            Review = new(before, new DnsChange(id, DnsTargetFamily.Ipv4, DnsTargetAssignment.Manual,
                [new("1.1.1.1", DnsEncryption.RequireHttps, template)], false),
                both ? new DnsChange(id, DnsTargetFamily.Ipv6, DnsTargetAssignment.Manual,
                    [new("2606:4700:4700::1111", DnsEncryption.RequireHttps, template),
                        new("2606:4700:4700::1001", DnsEncryption.RequireHttps, template)], false) : null);
            Platform = new Platform(before, Store);
        }

        internal DnsTransaction NewTransaction() => new(Platform, Store);
        internal DnsTransactionOutcome Apply(Func<bool> verify, CancellationToken token = default) =>
            NewTransaction().Apply(Review, _ => verify(), token);
    }

    private sealed class Platform(DnsSnapshot baseline, Store store) : IDnsTransactionPlatform
    {
        internal DnsSnapshot Current = baseline;
        internal int Writes;
        internal bool Allowed = true;
        internal bool Disappeared;
        internal DnsTargetFamily? Denied;
        internal readonly List<DnsTargetFamily> Families = [];
        internal Action? AfterWrite;
        public DnsSnapshot Read(Guid adapterId, DnsTargetFamily family) =>
            Disappeared ? throw new NotSupportedException("Adapter removed.") : Current;
        public bool Permits(DnsChange change) => Allowed && change.Family != Denied;
        public void Write(DnsChange change)
        {
            Require(store.Record is not null, "journal before any write");
            Writes++;
            Families.Add(change.Family);
            // Each family lands in its own slot, like Windows' per-family settings.
            Current = change.Family == Current.Target.Family ? Current with { Target = change } : Current with { OtherFamily = change };
            AfterWrite?.Invoke();
        }
    }

    private sealed class Store : IDnsRecoveryStore, IDisposable
    {
        internal DnsRecoveryRecord? Record;
        internal Action? AfterPersist;
        private bool _leased;
        public IDisposable AcquireExclusive()
        {
            Require(!_leased, "exclusive lease");
            _leased = true;
            return this;
        }
        public DnsRecoveryRecord? Read() => Record;
        public void Persist(DnsRecoveryRecord record)
        {
            Record = record;
            AfterPersist?.Invoke();
        }
        public void Clear() => Record = null;
        public void Dispose() => _leased = false;
    }
}
