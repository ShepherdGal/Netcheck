using System.Net;
using System.Text.Json;
using Netcheck.Elevation;
using DnsResolver = Netcheck.Elevation.DnsResolver;

/// <summary>P17 rules for DNS on networks with IPv6, checked with fixtures (the test PC has no IPv6).</summary>
internal static class DnsFamilyChecks
{
    internal static int Run()
    {
        var id = Guid.NewGuid();
        var automatic = new DnsChange(id, DnsTargetFamily.Ipv6, DnsTargetAssignment.Automatic, [], false);
        const string template = "https://cloudflare-dns.com/dns-query";
        DnsResolver[] cloudflare = [new("2606:4700:4700::1111", DnsEncryption.RequireHttps, template),
            new("2606:4700:4700::1001", DnsEncryption.RequireHttps, template)];
        IPAddress[] placeholders = [IPAddress.Parse("fec0:0:0:ffff::1"), IPAddress.Parse("fec0:0:0:ffff::2"), IPAddress.Parse("192.0.2.1")];
        IPAddress[] router = [IPAddress.Parse("192.0.2.1"), IPAddress.Parse("fe80::1%12")];

        // What counts as "this network uses IPv6 DNS".
        Check(!DnsFamilies.Ipv6DnsInUse(placeholders), "Windows' fec0 placeholders are not IPv6 DNS");
        Check(!DnsFamilies.Ipv6DnsInUse([IPAddress.Parse("192.0.2.1")]), "IPv4 only");
        Check(DnsFamilies.Ipv6DnsInUse(router), "router's link-local IPv6 DNS counts");
        Check(DnsFamilies.Ipv6DnsInUse([IPAddress.Parse("2001:db8::53")]), "global IPv6 DNS counts");

        // The IPv6 part of a switch.
        var planned = DnsFamilies.PlanIpv6(automatic, ipv6DnsInUse: true, providerReachable: true, cloudflare, null);
        Check(planned is { Family: DnsTargetFamily.Ipv6, Assignment: DnsTargetAssignment.Manual } && planned.AdapterId == id &&
            planned.Resolvers.SequenceEqual(cloudflare) && DnsChangeValidation.Validate(planned) is null, "IPv6 follows the provider");
        Check(DnsFamilies.PlanIpv6(automatic, ipv6DnsInUse: false, providerReachable: true, cloudflare, null) is null,
            "no IPv6 DNS in use: IPv6 left alone");
        Check(DnsFamilies.PlanIpv6(automatic, ipv6DnsInUse: true, providerReachable: false, cloudflare, null) is null,
            "provider unreachable over IPv6: never set servers Windows can't reach");
        Check(DnsFamilies.PlanIpv6(automatic, ipv6DnsInUse: true, providerReachable: true, [], null) is null,
            "provider without IPv6: IPv6 left alone");
        Check(DnsFamilies.PlanIpv6(null, true, true, cloudflare, null) is null, "connection without IPv6");
        var earlier = automatic with { Assignment = DnsTargetAssignment.Manual, Resolvers = cloudflare };
        Check(DnsFamilies.PlanIpv6(earlier, ipv6DnsInUse: true, providerReachable: false, [], automatic) == automatic,
            "moving to a provider without IPv6 puts IPv6 back to how it was before Netcheck");
        Check(DnsFamilies.PlanIpv6(earlier, true, false, [], automatic with { AdapterId = Guid.NewGuid() }) is null,
            "a saved IPv6 setting from another connection is never used");

        // Honest status: IPv6 DNS servers that aren't the chosen provider's.
        Check(DnsFamilies.OtherIpv6Dns(router, ["2606:4700:4700::1111"]).Count == 1, "router's IPv6 DNS still in use");
        Check(DnsFamilies.OtherIpv6Dns([IPAddress.Parse("2606:4700:4700::1111"), IPAddress.Parse("2606:4700:4700::1001"), .. placeholders],
            ["2606:4700:4700::1111", "2606:4700:4700::1001"]).Count == 0, "only the provider's IPv6 DNS left");
        Check(DnsFamilies.OtherIpv6Dns(placeholders, []).Count == 0, "no IPv6 DNS at all");

        // Private = every family in use is private.
        Check(DnsFamilies.PrivacyOf(planned!) == DnsPrivacy.On && DnsFamilies.PrivacyOf(automatic) == DnsPrivacy.Off, "family privacy");
        Check(DnsFamilies.Both(DnsPrivacy.On, null) == DnsPrivacy.On, "IPv4 only network");
        Check(DnsFamilies.Both(DnsPrivacy.On, DnsPrivacy.On) == DnsPrivacy.On, "both private");
        Check(DnsFamilies.Both(DnsPrivacy.On, DnsPrivacy.Off) == DnsPrivacy.Partly, "IPv6 plain makes it Partly");
        Check(DnsFamilies.Both(DnsPrivacy.Off, DnsPrivacy.Off) == DnsPrivacy.Off, "both plain");

        // "Switch back" file: the new shape and the IPv4-only one written before P17.
        var ipv4 = new DnsChange(id, DnsTargetFamily.Ipv4, DnsTargetAssignment.Automatic, [], false);
        Check(SavedDns.Parse(JsonSerializer.Serialize(ipv4)) is { Ipv6: null } legacy && legacy.Ipv4.AdapterId == id,
            "pre-P17 file still reads");
        var both = SavedDns.Parse(JsonSerializer.Serialize(new SavedDns(ipv4, automatic)));
        Check(both is { Ipv6.Family: DnsTargetFamily.Ipv6 } && both.Ipv4.Family == DnsTargetFamily.Ipv4, "file with both families");
        Check(SavedDns.Parse("[]") is null && SavedDns.Parse("""{"Ipv4":null}""") is null, "odd files read as nothing saved");
        Console.WriteLine("PASS DNS on IPv6 networks (22 rules)");
        return 0;
    }

    private static void Check(bool condition, string rule)
    {
        if (!condition)
            throw new InvalidOperationException($"DNS IPv6 rule failed: {rule}");
    }
}
