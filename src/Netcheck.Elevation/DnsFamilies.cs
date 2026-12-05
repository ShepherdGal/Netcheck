using System.Net;
using System.Net.Sockets;
using System.Text.Json;

namespace Netcheck.Elevation;

/// <summary>How many of a family's DNS lookups are encrypted.</summary>
public enum DnsPrivacy { Off, Partly, On }

/// <summary>
/// The settings from before Netcheck's first switch ("Switch back" puts these back). <see cref="Ipv6"/> is set only
/// once a switch changed IPv6 (P17).
/// </summary>
public sealed record SavedDns(DnsChange Ipv4, DnsChange? Ipv6 = null)
{
    /// <summary>Reads both file shapes: this record, or the plain IPv4 <see cref="DnsChange"/> written before P17.</summary>
    public static SavedDns? Parse(string json)
    {
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
            return null;
        if (root.TryGetProperty(nameof(Ipv4), out _))
            return root.Deserialize<SavedDns>() is { Ipv4: not null } saved ? saved : null;
        return root.Deserialize<DnsChange>() is { } legacy ? new SavedDns(legacy) : null;
    }
}

/// <summary>
/// P17: DNS on networks that also use IPv6. Windows asks the IPv6 DNS servers too, so a switch that sets only IPv4
/// isn't the whole truth there. These rules decide the IPv6 part of a switch and read the result honestly. Pure
/// functions: the Windows reads happen in the caller, so the rules are checked with fixtures.
/// </summary>
public static class DnsFamilies
{
    /// <summary>
    /// True when Windows lists an IPv6 DNS server for the connection. Windows shows fec0:0:0:ffff::1–3 when IPv6 has
    /// no DNS server at all: those old site-local placeholders are never counted (no network hands them out today).
    /// </summary>
    public static bool Ipv6DnsInUse(IEnumerable<IPAddress> reported) => RealIpv6(reported).Any();

    /// <summary>
    /// The IPv6 part of a switch, or null to leave IPv6 as it is.
    /// The provider's IPv6 servers are set only when this network really uses IPv6 DNS (else Windows never asks them,
    /// and IPv6 servers it can't reach would only slow lookups down) and the provider can be reached over IPv6 through
    /// the same connection. When that isn't possible, an IPv6 setting an earlier Netcheck switch made goes back to how
    /// it was before Netcheck, so IPv6 never stays on a provider the user has left.
    /// </summary>
    /// <param name="current">The connection's IPv6 settings now; null when the connection has no IPv6.</param>
    /// <param name="providerIpv6">The provider's IPv6 servers, already in the encryption the IPv4 part uses.</param>
    /// <param name="savedBeforeNetcheck">IPv6 settings from before Netcheck changed IPv6, or null when it never did.</param>
    public static DnsChange? PlanIpv6(DnsChange? current, bool ipv6DnsInUse, bool providerReachable,
        IReadOnlyList<DnsResolver> providerIpv6, DnsChange? savedBeforeNetcheck)
    {
        if (current is not { Family: DnsTargetFamily.Ipv6 })
            return null;
        if (ipv6DnsInUse && providerReachable && providerIpv6.Count > 0)
            return new DnsChange(current.AdapterId, DnsTargetFamily.Ipv6, DnsTargetAssignment.Manual, providerIpv6, false);
        return savedBeforeNetcheck is { Family: DnsTargetFamily.Ipv6 } saved && saved.AdapterId == current.AdapterId
            ? saved : null;
    }

    /// <summary>
    /// IPv6 DNS servers Windows still uses that aren't <paramref name="chosen"/>: after a switch, a non-empty answer
    /// means some lookups may still go to the earlier DNS, so the page must not say "You're on X now" as if it were all.
    /// </summary>
    public static IReadOnlyList<IPAddress> OtherIpv6Dns(IEnumerable<IPAddress> reported, IEnumerable<string> chosen)
    {
        var mine = chosen.Select(text => IPAddress.TryParse(text, out var address) ? address : null)
            .OfType<IPAddress>().ToHashSet();
        return RealIpv6(reported).Where(address => !mine.Contains(Unscoped(address))).ToArray();
    }

    /// <summary>Encryption of one family's manual settings (automatic = the network's servers, read as plain).</summary>
    public static DnsPrivacy PrivacyOf(DnsChange settings)
    {
        if (settings.Assignment == DnsTargetAssignment.Automatic || settings.Resolvers.Count == 0)
            return DnsPrivacy.Off;
        var encrypted = settings.Resolvers.Count(r => r.Encryption != DnsEncryption.Plaintext);
        return encrypted == 0 ? DnsPrivacy.Off
            : encrypted == settings.Resolvers.Count && settings.Resolvers.All(r => r.Encryption == DnsEncryption.RequireHttps)
                ? DnsPrivacy.On : DnsPrivacy.Partly;
    }

    /// <summary>Both families together: "On" only when every family in use is on. <paramref name="ipv6"/> null = no IPv6 DNS in use.</summary>
    public static DnsPrivacy Both(DnsPrivacy ipv4, DnsPrivacy? ipv6) =>
        ipv6 is not { } six || six == ipv4 ? ipv4 : DnsPrivacy.Partly;

    private static IEnumerable<IPAddress> RealIpv6(IEnumerable<IPAddress> reported) =>
        reported.Where(address => address.AddressFamily == AddressFamily.InterNetworkV6 && !address.IsIPv6SiteLocal &&
            !address.Equals(IPAddress.IPv6Any) && !address.Equals(IPAddress.IPv6Loopback));

    private static IPAddress Unscoped(IPAddress address) =>
        address.ScopeId == 0 ? address : new IPAddress(address.GetAddressBytes());
}
