using System.Net;
using Netcheck.Windows;

internal static class Phase4Checks
{
    internal static int RunFixtures()
    {
        if (!OperatingSystem.IsWindows())
            return 1;
        var empty = new DnsFamilyConfiguration(0, null, null, null, null, null, [], [], 0, 0, 0, 0);
        Require(ConnectionDiscovery.ClassifyAssignment(empty) == DnsAssignment.Automatic,
            "Automatic assignment");
        Require(ConnectionDiscovery.ClassifyAssignment(empty with { ConfiguredServers = "192.0.2.1" }) == DnsAssignment.Manual,
            "Explicit server assignment");
        Require(ConnectionDiscovery.ClassifyAssignment(empty with { ProfileServers = "192.0.2.1" }) == DnsAssignment.ProfileOverride,
            "Profile resolver override");
        Require(RouteDiscovery.Failed(IPAddress.Loopback, 1231).State == RouteReadState.NoRoute,
            "Offline route result");
        Require(RouteDiscovery.Failed(IPAddress.Loopback, 5).State == RouteReadState.Unavailable,
            "Denied route result");
        Console.WriteLine("PASS discovery fixtures (5 assertions)");
        return 0;
    }

    internal static int RunWindows()
    {
        if (!OperatingSystem.IsWindows())
            return 1;

        var loopback = RouteDiscovery.Read(IPAddress.Loopback);
        Require(loopback.State == RouteReadState.Found, $"IPv4 loopback lookup ({loopback.WindowsError})");
        Require(loopback.AdapterId is not null && Equals(loopback.Source, IPAddress.Loopback) &&
            loopback.Prefix is not null && loopback.PrefixLength is <= 32, "IPv4 route marshalling and identity");
        var mapped = RouteDiscovery.Read(IPAddress.Loopback.MapToIPv6());
        Require(mapped.State == RouteReadState.Found && mapped.AdapterId == loopback.AdapterId,
            "IPv4-mapped route identity");

        var ipv6 = RouteDiscovery.Read(IPAddress.IPv6Loopback);
        if (ipv6.State == RouteReadState.Found)
        {
            Require(ipv6.AdapterId is not null && Equals(ipv6.Source, IPAddress.IPv6Loopback) && ipv6.PrefixLength == 128,
                "IPv6 route marshalling and identity");
        }
        var remote = RouteDiscovery.Read(IPAddress.Parse("192.0.2.1"));
        if (remote.State == RouteReadState.Found)
        {
            Require(remote.AdapterId is { } id && AdapterDiscovery.Read().Any(adapter => adapter.Id == id),
                "Destination route maps to an enumerated adapter");
        }

        Console.WriteLine($"Route lookup: IPv4 loopback={loopback.State}, IPv6 loopback={ipv6.State}, example destination={remote.State}");
        return 0;
    }

    private static void Require(bool condition, string description)
    {
        if (!condition)
            throw new InvalidOperationException($"Discovery check failed: {description}");
    }
}
