try
{
    if (args is ["--updates"])
        UpdateChecks.Run();
    else if (args is ["--history"])
        await HistoryChecks.RunAsync();
    else if (args is ["--speed-units"])
        SpeedUnitChecks.Run();
    else if (args is ["--history-copy", var original])
        HistoryChecks.OpenCopy(original);
    else if (args is ["--interrupt-history", var database])
        HistoryChecks.Interrupt(database);
    else if (args is ["--dns-benchmark"])
        await DnsBenchmarkChecks.RunAsync();
    else if (args is ["--dns-https-live"])
        await DnsBenchmarkChecks.LiveHttpsAsync();
    else if (args is ["--live-dns-pairs"])
        await DnsBenchmarkChecks.LivePairsAsync();
    else if (args is ["--live-dns", ..])
        await DnsBenchmarkChecks.LiveAsync(args.Length > 1 ? args[1] : null);
    else if (args is ["--internet-check"])
        await InternetCheckChecks.RunAsync();
    else if (args is ["--live-check"] or ["--live-check", "small"])
        await InternetCheckChecks.LiveAsync(small: args.Length == 2);
    else
    {
        Console.Error.WriteLine("Pick one suite: --updates, --history, --speed-units, --history-copy <db>, --dns-benchmark, " +
            "--internet-check, or a live one (--dns-https-live, --live-dns-pairs, --live-dns, --live-check).");
        return 1;
    }
    return 0;
}
catch (Exception error)
{
    Console.Error.WriteLine(error);
    return 1;
}
