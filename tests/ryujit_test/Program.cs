// SPDX-License-Identifier: GPL-2.0-only
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

static class Program
{
    [DllImport("cuwtest", EntryPoint = "managed_capture")]
    static extern int Capture();

    static volatile bool sample;
    static int status = 1;

    [MethodImpl(MethodImplOptions.NoInlining)]
    static long Hot(int depth, long x)
    {
        if (depth > 0)
            return x ^ Hot(depth - 1, x * 31 + depth);
        if (sample)
            status = Capture();
        return x + 1;
    }

    static int Main()
    {
        long sum = 0;
        for (int i = 0; i < 100000; i++)
            sum += Hot(12, i);
        sample = true;
        Console.WriteLine(Hot(12, sum));
        return status;
    }
}
