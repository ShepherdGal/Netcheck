using System.ComponentModel;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using Netcheck.Core;
using Netcheck.Elevation;
using Netcheck.Measurements;
using Netcheck.Windows;
// .NET 11 adds System.Net.DnsResolver; this file means the helper's own type.
using DnsResolver = Netcheck.Elevation.DnsResolver;

namespace Netcheck;

/// <summary>Result of a switch, in the three outcomes the DNS page shows (plus a reason for the details).</summary>
internal enum SwitchResult { Done, NothingChanged, NeedsFix }

internal sealed record SwitchOutcome(SwitchResult Result, string Reason);

/// <summary>
/// Private (encrypted) DNS on the connection now. Partly = some addresses plain or allowed to fall back, or (P17) one
/// address family private and the other not.
/// </summary>
internal enum PrivateState { Unknown, Off, Partly, On }

/// <summary>One switch: IPv4 always; IPv6 only when <see cref="DnsFamilies.PlanIpv6"/> says so (null = leave it).</summary>
internal sealed record DnsProposal(DnsChange Ipv4, DnsChange? Ipv6);

/// <summary>
/// Switches the connection's DNS through the elevated broker (Detect → Validate → Snapshot → Apply → Read back →
/// Verify → Commit or Restore all happen in <see cref="DnsTransaction"/>). IPv4 always; IPv6 too on networks that use
/// IPv6 DNS, in the same transaction (P17). Remembers the settings from before the first switch so "Switch back"
/// restores exactly those, even after several switches.
/// </summary>
internal static class DnsSwitcher
{
    private static readonly string OriginalPath = AppPaths.Data("dns-original.json");

    /// <summary>True only in the protected Program Files install (the broker refuses everywhere else).</summary>
    public static bool IsAvailable => OperatingSystem.IsWindows() && WindowsDnsBroker.IsEnabled;

    /// <summary>The IPv4 servers this PC used before Netcheck's first switch, or null when nothing is switched.</summary>
    public static DnsChange? Original => Saved?.Ipv4;

    private static SavedDns? Saved
    {
        get
        {
            try
            {
                return File.Exists(OriginalPath) && new FileInfo(OriginalPath).Length <= 16384
                    ? SavedDns.Parse(File.ReadAllText(OriginalPath)) : null;
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or JsonException)
            {
                return null;
            }
        }
    }

    /// <summary>
    /// Switches to <paramref name="target"/>. Private DNS (P11, user choice 2026-11-16: encrypted only): when the provider
    /// publishes an HTTPS template, every address is set to "require HTTPS" with no plain fallback, so the Verify step
    /// (websites open through Windows) can only pass if encrypted lookups really work on this network.
    /// P17: on a network that uses IPv6 DNS, the provider's IPv6 servers are set in the same change when it has them
    /// and is reachable over IPv6; see <see cref="DnsFamilies.PlanIpv6"/>.
    /// </summary>
    public static Task<SwitchOutcome> SwitchToAsync(DnsCandidate target, CancellationToken token = default) =>
        RunAsync((adapter, before) =>
        {
            DnsResolver For(string address) => target.DohTemplate is { } template
                ? new(address, DnsEncryption.RequireHttps, template)
                : new(address, DnsEncryption.Plaintext);
            IReadOnlyList<DnsResolver> resolvers = target.Secondary is { } second ? [For(target.Address), For(second)] : [For(target.Address)];
            var ipv6 = DnsFamilies.PlanIpv6(before.OtherFamily, DnsFamilies.Ipv6DnsInUse(ReportedDns(adapter)),
                target.Address6 is { } six && ReachesOverIpv6(adapter, six), [.. target.Ipv6.Select(For)], Saved?.Ipv6);
            return new DnsProposal(new DnsChange(adapter, DnsTargetFamily.Ipv4, DnsTargetAssignment.Manual, resolvers, false), ipv6);
        }, rememberOriginal: true, token);

    /// <summary>
    /// Whether the connection's lookups are encrypted now, read from Windows' per-adapter settings (Unknown when it
    /// can't be read, e.g. a DNS profile or no route). P17: on a network that uses IPv6 DNS, both families count, so
    /// "On" means every lookup, not just the IPv4 ones.
    /// </summary>
    public static PrivateState ReadPrivateState()
    {
        if (!OperatingSystem.IsWindows())
            return PrivateState.Unknown;
        try
        {
            var route = RouteDiscovery.Read(IPAddress.Parse("1.1.1.1"));
            if (route.State != RouteReadState.Found || route.AdapterId is not { } adapter || ReadCurrent(adapter) is not { } now)
                return PrivateState.Unknown;
            var ipv4 = FamilyPrivacy(adapter, now.Target);
            var ipv6 = DnsFamilies.Ipv6DnsInUse(ReportedDns(adapter)) && now.OtherFamily is { } six
                ? FamilyPrivacy(adapter, six) : (DnsPrivacy?)null;
            return DnsFamilies.Both(ipv4, ipv6) switch
            {
                DnsPrivacy.On => PrivateState.On,
                DnsPrivacy.Off => PrivateState.Off,
                _ => PrivateState.Partly,
            };
        }
        catch (Exception error) when (error is NotSupportedException or System.Net.NetworkInformation.NetworkInformationException or
            UnauthorizedAccessException or Win32Exception or InvalidOperationException)
        {
            return PrivateState.Unknown;
        }
    }

    /// <summary>
    /// P17 honesty: after switching to <paramref name="target"/>, true when Windows still lists IPv6 DNS servers that
    /// aren't the provider's (the network's own, or a provider without IPv6), so some lookups may still go there.
    /// False when it can't be read: the page then says what it says today.
    /// </summary>
    public static bool OtherIpv6DnsAfter(DnsCandidate target)
    {
        if (!OperatingSystem.IsWindows())
            return false;
        try
        {
            var route = RouteDiscovery.Read(IPAddress.Parse("1.1.1.1"));
            return route.State == RouteReadState.Found && route.AdapterId is { } adapter &&
                DnsFamilies.OtherIpv6Dns(ReportedDns(adapter), target.Ipv6).Count > 0;
        }
        catch (Exception error) when (error is NotSupportedException or System.Net.NetworkInformation.NetworkInformationException or
            UnauthorizedAccessException or Win32Exception or InvalidOperationException)
        {
            return false;
        }
    }

    private static DnsPrivacy FamilyPrivacy(Guid adapter, DnsChange settings) =>
        // Automatic DNS (P12b): Windows' per-adapter settings list no servers, but encrypted entries for the router's
        // servers can be left over (seen 2026-11-16 after a cable reconnect). Whether Windows uses them for DHCP servers
        // isn't shown anywhere, so it reads "Partly" (user choice), never "Off" and never "On".
        settings.Assignment == DnsTargetAssignment.Automatic
            ? LeftoverEncrypted(adapter, settings.Family == DnsTargetFamily.Ipv6) ? DnsPrivacy.Partly : DnsPrivacy.Off
            : DnsFamilies.PrivacyOf(settings);

    /// <summary>The DNS servers Windows lists for this adapter now (both families; empty when it can't be read).</summary>
    private static IPAddress[] ReportedDns(Guid adapter) =>
        System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()
            .FirstOrDefault(n => Guid.TryParse(n.Id, out var id) && id == adapter)?.GetIPProperties().DnsAddresses.ToArray() ?? [];

    /// <summary>True when Windows would reach <paramref name="address"/> over IPv6 through this adapter, from a routable address.</summary>
    private static bool ReachesOverIpv6(Guid adapter, string address)
    {
        if (!IPAddress.TryParse(address, out var destination) || destination.AddressFamily != AddressFamily.InterNetworkV6)
            return false;
        var route = RouteDiscovery.Read(destination);
        return route is { State: RouteReadState.Found, Source: { IsIPv6LinkLocal: false, IsIPv6SiteLocal: false } } &&
            route.AdapterId == adapter;
    }

    /// <summary>
    /// The HTTPS template Windows uses for <paramref name="address"/> on the internet connection now (set by hand with
    /// private lookups on), or null when lookups to it go plain or it can't be read. The benchmark and the Check page
    /// time the current DNS this way, so "Now" is what this PC really gets (P12b).
    /// </summary>
    public static string? HttpsTemplateFor(string address)
    {
        if (!OperatingSystem.IsWindows() || address.Length == 0)
            return null;
        try
        {
            var route = RouteDiscovery.Read(IPAddress.Parse("1.1.1.1"));
            return route.State == RouteReadState.Found && route.AdapterId is { } adapter && ReadCurrent(adapter) is { } now
                ? now.Target.Resolvers.FirstOrDefault(r => r.Address == address && r.Encryption != DnsEncryption.Plaintext)?.HttpsTemplate
                : null;
        }
        catch (Exception error) when (error is NotSupportedException or System.Net.NetworkInformation.NetworkInformationException or
            UnauthorizedAccessException or Win32Exception or InvalidOperationException)
        {
            return null;
        }
    }

    /// <summary>True when Windows keeps an encrypted entry for one of the router-given (DHCP) DNS servers of this adapter.</summary>
    private static bool LeftoverEncrypted(Guid adapter, bool ipv6)
    {
        var family = ipv6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork;
        var servers = ReportedDns(adapter).Where(a => a.AddressFamily == family)
            .Select(a => (a.ScopeId == 0 ? a : new IPAddress(a.GetAddressBytes())).ToString()).ToArray();
        // Windows keeps IPv4 entries under "Doh" and IPv6 entries under "Doh6".
        using var doh = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
            $@"SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters\{adapter:B}\DohInterfaceSettings\{(ipv6 ? "Doh6" : "Doh")}");
        if (doh is null)
            return false;
        foreach (var server in servers)
        {
            using var entry = doh.OpenSubKey(server);
            if (entry?.GetValue("DohFlags") is int flags && flags != 0)
                return true;
        }
        return false;
    }

    /// <summary>Puts back the settings from before Netcheck's first switch: IPv4, and IPv6 when a switch changed it.</summary>
    public static Task<SwitchOutcome> SwitchBackAsync(CancellationToken token = default) =>
        Saved is { } saved
            ? RunAsync((adapter, before) => saved.Ipv4.AdapterId != adapter ? null
                : new DnsProposal(saved.Ipv4, before.OtherFamily is not null && saved.Ipv6?.AdapterId == adapter ? saved.Ipv6 : null),
                rememberOriginal: false, token)
            : Task.FromResult(new SwitchOutcome(SwitchResult.NothingChanged, "No earlier DNS settings were saved."));

    /// <summary>Finishes an interrupted change by putting the recorded settings back.</summary>
    public static async Task<SwitchOutcome> FixAsync(CancellationToken token = default)
    {
        if (!IsAvailable)
            return new(SwitchResult.NeedsFix, "Fixing needs the installed app.");
        try
        {
            var outcome = await WindowsDnsBroker.RecoverAsync(token);
            return outcome is DnsTransactionOutcome.Restored or DnsTransactionOutcome.NoChange
                ? new(SwitchResult.NothingChanged, "The earlier DNS settings are back.")
                : new(SwitchResult.NeedsFix, $"Recovery ended as {outcome}.");
        }
        catch (Win32Exception error) when (error.NativeErrorCode == 1223)
        {
            return new(SwitchResult.NeedsFix, "Permission was declined.");
        }
        catch (Exception error)
        {
            // Any failure, not only the expected ones: the page must end on "needs a fix", never on "Fixing…".
            return new(SwitchResult.NeedsFix, error.Message);
        }
    }

    private static async Task<SwitchOutcome> RunAsync(Func<Guid, DnsSnapshot, DnsProposal?> propose, bool rememberOriginal,
        CancellationToken token)
    {
        if (!IsAvailable)
            return new(SwitchResult.NothingChanged, "Switching works in the installed app.");

        ReviewedDnsChange review;
        try
        {
            var snapshot = await Task.Run(() =>
            {
                var route = RouteDiscovery.Read(IPAddress.Parse("1.1.1.1"));
                if (route.State != RouteReadState.Found || route.AdapterId is not { } adapter)
                    return null;
                var before = WindowsDnsBroker.ReadForReview(adapter, DnsTargetFamily.Ipv4);
                return propose(adapter, before) is { } proposed
                    ? new ReviewedDnsChange(before, proposed.Ipv4, proposed.Ipv6) : null;
            }, token);
            if (snapshot is null)
                return new(SwitchResult.NothingChanged, "The connection changed since the DNS was saved.");
            review = snapshot;
        }
        catch (Exception error)
        {
            // Covers DNS set by a profile/policy and settings Netcheck could not restore exactly. Any other failure here
            // is also before the first change, so "nothing changed" is true.
            return new(SwitchResult.NothingChanged, $"Windows DNS settings can't be changed safely here: {error.Message}");
        }

        // Snapshot first: without the saved original there would be no "Switch back", so no switch either. IPv6 is saved
        // the first time a switch changes it, even when an earlier switch only changed IPv4.
        if (rememberOriginal && !SaveOriginal(review))
            return new(SwitchResult.NothingChanged, "Netcheck couldn't save your current DNS first, so it didn't switch.");

        DnsTransactionOutcome outcome;
        try
        {
            outcome = await WindowsDnsBroker.ApplyAsync(review, WebsitesOpenAsync, token);
        }
        catch (Win32Exception error) when (error.NativeErrorCode == 1223)
        {
            ForgetIfUnchanged(rememberOriginal);
            return new(SwitchResult.NothingChanged, "Permission was declined.");
        }
        catch (Exception error)
        {
            // The helper stopped without a final answer (e.g. it refused to start). Only call it broken when the
            // settings actually differ from before; unchanged settings mean nothing happened (seen 2026-11-16).
            if (ReadCurrent(review.Before.Target.AdapterId) is { } now && SameSettings(now.Target, review.Before.Target) &&
                (review.ProposedOther is null || SameSettings(now.OtherFamily, review.Before.OtherFamily)))
            {
                ForgetIfUnchanged(rememberOriginal);
                return new(SwitchResult.NothingChanged, $"Netcheck's helper stopped before changing anything ({error.Message}).");
            }
            return new(SwitchResult.NeedsFix, $"The change ended without a confirmed result: {error.Message}");
        }

        switch (outcome)
        {
            case DnsTransactionOutcome.Committed or DnsTransactionOutcome.NoChange:
                if (!rememberOriginal)
                    Forget();
                return new(SwitchResult.Done, outcome.ToString());
            case DnsTransactionOutcome.Rejected or DnsTransactionOutcome.Restored:
                ForgetIfUnchanged(rememberOriginal);
                return new(SwitchResult.NothingChanged, outcome == DnsTransactionOutcome.Restored
                    ? review.Proposed.Resolvers.Any(r => r.Encryption != DnsEncryption.Plaintext)
                        ? "Private DNS didn't work on this network, so the earlier settings were put back."
                        : "Websites didn't open with the new DNS, so the earlier settings were put back."
                    : "Windows didn't allow the change (VPN, work policy, or the settings changed meanwhile).");
            default:
                return new(SwitchResult.NeedsFix, $"The change ended as {outcome}.");
        }
    }

    /// <summary>Verify step: with the new settings in place, ordinary lookups through Windows must all work.</summary>
    private static async Task<bool> WebsitesOpenAsync(CancellationToken token)
    {
        // Warm-up: right after a change Windows may need a moment (with private DNS, its first encrypted connection).
        // Wait up to ~10 s for one answer, then every name must work as before. Plain DNS answers on the first try.
        for (var attempt = 0; attempt < 5; attempt++)
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(TimeSpan.FromSeconds(2));
            try
            {
                if ((await Dns.GetHostAddressesAsync(MeasurementProtocol.DnsNames[0], AddressFamily.InterNetwork, deadline.Token)).Length > 0)
                    break;
            }
            catch (System.Net.Sockets.SocketException) { await Task.Delay(500, token); }
            catch (OperationCanceledException) when (!token.IsCancellationRequested) { }
        }
        var check = await SystemDnsMeasurement.MeasureAsync(AddressFamily.InterNetwork, "A", token);
        return check.Failed == 0 && check.Milliseconds.Count == MeasurementProtocol.DnsNames.Count;
    }

    /// <summary>After a first switch that didn't happen, the saved "original" is just the current setting: drop it.</summary>
    private static void ForgetIfUnchanged(bool firstSwitch)
    {
        if (firstSwitch && Saved is { } saved && ReadCurrent(saved.Ipv4.AdapterId) is { } now &&
            SameSettings(now.Target, saved.Ipv4) && (saved.Ipv6 is null || SameSettings(now.OtherFamily, saved.Ipv6)))
            Forget();
    }

    private static bool SameSettings(DnsChange? a, DnsChange? b) =>
        a is null || b is null ? a is null && b is null
            : a.Assignment == b.Assignment && a.Resolvers.SequenceEqual(b.Resolvers);

    /// <summary>The connection's settings now: IPv4 as Target, IPv6 as OtherFamily (null when it has no IPv6).</summary>
    private static DnsSnapshot? ReadCurrent(Guid adapter)
    {
        try { return WindowsDnsBroker.ReadForReview(adapter, DnsTargetFamily.Ipv4); }
        catch (Exception) { return null; }
    }

    /// <summary>
    /// Saves what a switch-to is about to replace, unless it is already saved: IPv4 before the first switch, IPv6 before
    /// the first switch that changes it. False only when it had to save and couldn't.
    /// </summary>
    private static bool SaveOriginal(ReviewedDnsChange review)
    {
        var ipv6Before = review.ProposedOther is null ? null : review.Before.OtherFamily;
        return Saved switch
        {
            null => Save(new SavedDns(review.Before.Target, ipv6Before)),
            { Ipv6: null } saved when ipv6Before is not null && saved.Ipv4.AdapterId == ipv6Before.AdapterId =>
                Save(saved with { Ipv6 = ipv6Before }),
            _ => true,
        };
    }

    /// <summary>True when the settings from before the first switch are safely on disk.</summary>
    private static bool Save(SavedDns original)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(OriginalPath)!);
            var temporary = OriginalPath + ".tmp";
            File.WriteAllText(temporary, JsonSerializer.Serialize(original));
            File.Move(temporary, OriginalPath, overwrite: true);
            return true;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static void Forget()
    {
        try { File.Delete(OriginalPath); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
    }
}
