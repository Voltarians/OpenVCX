# SPDX-License-Identifier: LGPL-3.0-only
# Windows PowerShell 5.1. No arguments runs offline tests only.
# -Bench opens the matching local engineering DLL on the isolated Nano bench.
# Close other clients first. Use a fresh PowerShell process per benchmark.
[CmdletBinding()]
param([switch]$Bench,[ValidateRange(1,50)][int]$Hz=20,
      [ValidateRange(1,300)][int]$Seconds=10)
$ErrorActionPreference='Stop'
$arch = if ([Environment]::Is64BitProcess) {'x64'} else {'x86'}
$bits = [IntPtr]::Size * 8
$dll = Join-Path $PSScriptRoot "..\build\$arch\vcxnano_pt$bits.dll"
if ('Promethean.VoltageBench' -as [type]) { throw 'Run in a fresh PowerShell process.' }
if ($Bench) {
    $dll = (Get-Item -LiteralPath $dll).FullName
    $ini = Join-Path (Split-Path $dll) 'vcx_nano.ini'
    if (!(Select-String -LiteralPath $ini -Pattern '^\s*port\s*=\s*COM19\s*$' -Quiet)) {
        throw 'Expected a bench configuration with port=COM19 beside the DLL.'
    }
    Get-FileHash -LiteralPath $dll | Format-List Path,Hash
}
$code = @'
using System;
using System.Diagnostics;
using System.Threading;
using System.Runtime.InteropServices;

namespace Promethean {
public sealed class VoltageService : IDisposable {
    public sealed class Sample {
        public readonly uint Millivolts, MinMV, MaxMV;
        public readonly long Count;
        public readonly double MeanMV, ReadMs;
        public readonly DateTime ReceivedUtc;
        readonly long stamp;
        internal Sample(uint mv, Sample prior, long start, long end) {
            ReceivedUtc = DateTime.UtcNow;
            stamp = end;
            ReadMs = (end-start)*1000.0/Stopwatch.Frequency;
            Millivolts = mv;
            Count = prior == null ? 1 : prior.Count+1;
            MinMV = prior == null ? mv : Math.Min(prior.MinMV,mv);
            MaxMV = prior == null ? mv : Math.Max(prior.MaxMV,mv);
            MeanMV = prior == null ? mv : prior.MeanMV + (mv-prior.MeanMV)/Count;
        }
        public double AgeMs { get { return (Stopwatch.GetTimestamp()-stamp)*1000.0/Stopwatch.Frequency; } }
    }
    readonly Func<uint> read;
    readonly object gate = new object();
    readonly ManualResetEvent stop = new ManualResetEvent(false);
    readonly Thread worker;
    readonly int hz;
    volatile Sample current;
    Sample history;
    volatile bool disposed;
    volatile Exception fault;
    public Exception Fault { get { return fault; } }
    // One instance per open device. The callback must serialize with other device I/O.
    // hz=0 selects manual acquisition. A failed poll invalidates the cache and stops polling.
    public VoltageService(Func<uint> readMV, int frequency) {
        if (readMV == null || frequency < 0 || frequency > 50) throw new ArgumentException();
        read=readMV; hz=frequency;
        if (hz>0) {
            worker=new Thread(Poll); worker.IsBackground=true; worker.Start();
        }
    }
    public Sample Cached(int maxAgeMs) {
        if(maxAgeMs<0) throw new ArgumentOutOfRangeException("maxAgeMs");
        Sample s=current;
        return !disposed && s!=null && s.AgeMs<=maxAgeMs ? s : null;
    }
    public Sample Fresh() {
        lock(gate) {
            if(disposed) throw new ObjectDisposedException("VoltageService");
            try {
                long start=Stopwatch.GetTimestamp();
                uint mv=read();
                history=new Sample(mv,history,start,Stopwatch.GetTimestamp());
                current=history;
                return history;
            } catch(Exception e) { current=null; fault=e; throw; }
        }
    }
    void Poll() {
        Stopwatch clock=Stopwatch.StartNew();
        double period=1000.0/hz, next=0;
        while(!disposed) {
            try { Fresh(); } catch(Exception) { return; }
            double now=clock.Elapsed.TotalMilliseconds;
            do { next+=period; } while(next<=now);
            if(stop.WaitOne((int)Math.Ceiling(next-now))) return;
        }
    }
    public Sample Finish(int maxAgeMs) {
        Sample result;
        lock(gate) {
            if(disposed) return null;
            result=Cached(maxAgeMs);
            disposed=true; current=null; stop.Set();
        }
        if(worker!=null) worker.Join();
        stop.Dispose();
        return result;
    }
    public void Dispose() { Finish(0); }
}
public static class VoltageBench {
    const string Dll=@"__DLL__";
    [DllImport(Dll,ExactSpelling=true)] static extern int PassThruOpen(IntPtr name,out uint id);
    [DllImport(Dll,ExactSpelling=true)] static extern int PassThruClose(uint id);
    [DllImport(Dll,ExactSpelling=true)] static extern int PassThruIoctl(uint id,uint op,IntPtr input,out uint mv);
    static void Check(int rc,string op) {
        if(rc!=0) throw new InvalidOperationException(op+" status=0x"+rc.ToString("X8"));
    }
    static void Assert(bool ok) { if(!ok) throw new Exception("Voltage self-test failed"); }
    public static void Test() {
        int calls=0;
        using(var service=new VoltageService(delegate {
            if(++calls==3) throw new InvalidOperationException("simulated");
            return calls==1 ? 12000u : 11800u;
        },0)) {
            Assert(service.Cached(500)==null);
            var a=service.Fresh();
            for(int i=0;i<1000;i++) Assert(service.Cached(60000)==a);
            Assert(calls==1);
            var b=service.Fresh();
            Assert(b.Count==2 && b.MeanMV==11900 && b.MinMV==11800 && b.MaxMV==12000);
            Thread.Sleep(20); Assert(service.Cached(1)==null);
            try { service.Fresh(); Assert(false); } catch(InvalidOperationException) {}
            Assert(service.Fault!=null && service.Cached(500)==null);
        }
        using(var ready=new ManualResetEvent(false)) {
            using(var poll=new VoltageService(delegate { ready.Set(); return 12000u; },20)) {
                Assert(ready.WaitOne(2000));
                Assert(SpinWait.SpinUntil(delegate { return poll.Cached(2000)!=null; },2000));
            }
        }
    }
    public static string Run(int hz,int seconds) {
        uint id;
        Check(PassThruOpen(IntPtr.Zero,out id),"Open");
        try {
            double total=0,peak=0;
            Stopwatch clock=Stopwatch.StartNew();
            using(var v=new VoltageService(delegate {
                uint mv; long start=Stopwatch.GetTimestamp();
                Check(PassThruIoctl(id,3,IntPtr.Zero,out mv),"READ_VBATT");
                double ms=(Stopwatch.GetTimestamp()-start)*1000.0/Stopwatch.Frequency;
                total+=ms; peak=Math.Max(peak,ms); return mv;
            },hz)) {
                int limit=(int)Math.Ceiling(3000.0/hz);
                int hits=0,misses=0; long ticks=0;
                while(clock.Elapsed.TotalSeconds<seconds && v.Fault==null) {
                    Thread.Sleep(10);
                    long t=Stopwatch.GetTimestamp();
                    var s=v.Cached(limit);
                    ticks+=Stopwatch.GetTimestamp()-t;
                    if(s==null) misses++; else hits++;
                }
                // Freeze counters before reading the final statistics.
                var last=v.Finish(limit);
                double elapsed=clock.Elapsed.TotalSeconds;
                if(v.Fault!=null) throw v.Fault;
                if(last==null) throw new Exception("Missing or stale final sample");
                return String.Format("Target={0}Hz Samples={1} Actual={2:F2}Hz Min/Mean/Max={3}/{4:F1}/{5}mV LastUTC={6:o} CacheHits={7} Misses={8} CacheMean={9:F3}us DirectMean={10:F3}ms DirectMax={11:F3}ms",
                    hz,last.Count,last.Count/elapsed,last.MinMV,last.MeanMV,last.MaxMV,last.ReceivedUtc,
                    hits,misses,ticks*1000000.0/Stopwatch.Frequency/(hits+misses),total/last.Count,peak);
            }
        } finally { Check(PassThruClose(id),"Close"); }
    }
}
}
'@
Add-Type -TypeDefinition ($code.Replace('__DLL__',$dll))
[Promethean.VoltageBench]::Test()
Write-Host "Voltage service offline checks passed ($arch)"
if ($Bench) { [Promethean.VoltageBench]::Run($Hz,$Seconds) }
