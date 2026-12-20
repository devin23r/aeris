<#
  Aeris SS Tool (Minecraft Cheat Scanner) - a screenshare review tool for Minecraft FFA / PvP staff.

  - Mod & version analyzer: every jar is searched for cheat clients, cheat modules,
    injection code (java agents, attach, Unsafe) and obfuscation.
  - javaw process checker: start command (-javaagent, -agentpath ...), injected DLLs,
    optional search of the game memory for client strings.
  - System check: running autoclickers / injectors / Cheat Engine, suspicious files in
    Downloads, Desktop and Temp, and (as admin) programs that ran recently (Prefetch).

  It only reads and never deletes anything. The one thing it can change, and only on a click:
  "Turn on" in the Services section switches a Windows service that is off back on. A flag is a hint for a human
  to look at, not proof - legit mods can contain some of the same words.

  Start:    powershell -ExecutionPolicy Bypass -File .\CheatScanner.ps1
  Console:  -CliScan <folder>   -CliProcess   -CliPid <id> [-Deep]   -CliSystem
#>
param(
    [string]$CliScan,
    [switch]$CliProcess,
    [int]$CliPid,
    [switch]$Deep,
    [switch]$CliSystem,
    [switch]$CliBypass,
    [switch]$CliServices,
    [switch]$CliFullPC,
    [switch]$CliDeep,
    [switch]$CliInject,
    [switch]$CliAll,
    [switch]$NoOpen,
    [string]$EnableService,   # used by the "Turn on" button when the tool itself does not run as administrator
    [int]$Port = 0
)

$ErrorActionPreference = 'Stop'

# The trace services and their normal Windows start type. "Turn on" never touches any other service.
$Script:SvcStart = [ordered]@{ SysMain = 'auto'; PcaSvc = 'delayed-auto'; DPS = 'auto'; EventLog = 'auto'; Schedule = 'auto'; DusmSvc = 'auto'; Appinfo = 'demand'; CDPSvc = 'delayed-auto'; Bam = 'system' }
# Needs administrator. A disabled service gets its normal start type back, then it is started.
function Enable-TraceService([string[]]$Names) {
    $sc = "$env:SystemRoot\System32\sc.exe"
    foreach ($n in $Names) {
        if (-not $Script:SvcStart.Contains($n)) { continue }
        $type = $Script:SvcStart[$n]
        if ((Get-SvcStartValue $n) -eq 4) {
            & $sc config $n start= $type | Out-Null
            # Windows does not let anyone change Task Scheduler this way, only through the registry (counts after a restart)
            if ($LASTEXITCODE -ne 0) { try { Set-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$n" -Name Start -Value $(switch ($type) { 'system' { 1 } 'demand' { 3 } default { 2 } }) -Type DWord } catch { } }
        }
        & $sc start $n | Out-Null
    }
}
# 1 = system, 2 = automatic, 3 = manual, 4 = disabled
function Get-SvcStartValue([string]$Name) { (Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$Name" -ErrorAction SilentlyContinue).Start }
if ($EnableService) { Enable-TraceService ($EnableService -split ','); exit }

Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem

# =====================================================================
#  Signatures
# =====================================================================
# Hacked clients. A match on one of these is a strong signal.
$Script:Clients = @(
    'wurstclient', 'wurst client', 'liquidbounce', 'ccbluex', 'meteorclient', 'meteor-client', 'meteordevelopment',
    'impactclient', 'impact client', 'sigmaclient', 'sigma client', 'novoline', 'rise client', 'riseclient',
    'future client', 'futureclient', 'doomsday client', 'aristois', 'inertiaclient', 'kamiblue', 'kami blue',
    'salhack', '3arthh4ck', 'konasclient', 'rusherhack', 'vape v4', 'vapelite', 'vape lite', 'manthe.vape',
    'entropy client', 'drip client', 'dripclient', 'augustus client', 'nighthawk client', 'moon client',
    'flux client', 'fluxclient', 'jigsaw client', 'wolfram client', 'huzuni', 'skillclient', 'koid client',
    'whiteout client', 'slinky client', 'raven b+', 'ravenb+', 'raven client', 'ravenclient', 'cyemer',
    # current 1.20 / 1.21 ghost clients (crystal / mace / sword PvP)
    'prestigeclient', 'prestige client', 'prestige-client', 'pisstige', 'zprestige', 'openprestige', 'fate injector', 'fateinjector',
    'grimclient', 'grim client', 'grim-client', 'voilclient', 'voil client', 'voil-client', 'voilinstaller',
    'apexxclient', 'apexx client', 'apexx modding', 'ghostclient.st', 'ghostclient.net', 'scrimclient', 'scrim client',
    'argon client', 'argonclient', 'dev/lvstrng', 'catlean', 'marlowclient', 'lumina client', 'luminaclient', 'galacticc', 'vincitsdk',
    # 1.12 - 1.21 utility / anarchy clients (package paths are what ends up inside the jar and in game memory)
    'net/wurstclient', 'net/ccbluex', 'net/futureclient', 'org/rusherhack', 'me/earth/phobos', 'phobos client', 'phobosclient',
    'com/lambda/client', 'me/zeroeightsix/kami', 'trollhack', 'troll hack', 'thunderhack', 'bleachhack',
    'coffeeclient', 'coffee client', 'mioclient', 'mio client', 'aobaclient', 'aoba client', 'shoreline client', 'net/shoreline/client',
    'fdpclient', 'fdp client', 'liquidsense', 'nursultan', 'expensiveclient', 'expensive client', 'wexside', 'akrien', 'deadcode client',
    'mincedclient', 'wildclient', 'wild client',
    # 1.8.9 blatant / ghost clients
    'exhibition client', 'astolfo client', 'astolfoclient', 'zeroday client', 'tenacity client', 'tenacityclient', 'gothaj',
    'vestige client', 'vestigeclient', 'tephra client', 'hanabi client', 'opal client', 'opalclient', 'raven bs', 'ravenbs',
    'raven xd', 'ravenxd', 'ravenb4', 'driplite', 'drip lite', 'hydrogen client', 'augustusclient'
)
# Cheat modules. "Strong" words are names only cheats use; "weak" words also appear in normal mods
# (sodium has "velocity", voice chat has "timer"), so they only count next to strong evidence.
$Script:StrongModules = @(
    'killaura', 'kill aura', 'aimassist', 'aim assist', 'aimbot', 'triggerbot', 'trigger bot', 'autoclicker', 'auto clicker',
    'antiknockback', 'anti knockback', 'legitaura', 'wtap', 'w-tap', 'cheststealer', 'chesstealer', 'autopot', 'autosoup',
    'bunnyhop', 'bhop', 'noslowdown', 'reachhack', 'reachmodule', 'velocitymodule', 'hitboxmodule', 'flyhack', 'speedhack',
    'antibot', 'autoblock', 'blockfly', 'bridgeassist', 'playeresp', 'chestesp', 'invmanager', 'inventorywalk', 'fastplace',
    # crystal / anchor / mace PvP ghost modules (Prestige, Grim, Voil, Apexx, Ghost Client)
    'autocrystal', 'auto crystal', 'crystalaura', 'crystal aura', 'autohitcrystal', 'autoanchor', 'anchoraura', 'safeanchor',
    'automace', 'auto mace', 'macedoubletap', 'macedtap', 'breachswap', 'autocart', 'autoxbowcart', 'antimiss', 'hitselect',
    'smartwtap', 'bowaimbot', 'silentaim', 'silent aim', 'panichide', 'panic hide', 'selfdestruct', 'self destruct',
    # modes made to get past a server anticheat
    'grimdisabler', 'grimbypass', 'grimvelocity', 'grimnoslow', 'polarbypass', 'polardisabler', 'vulcanbypass', 'vulcandisabler',
    'intavebypass', 'verusdisabler', 'watchdogdisabler', 'matrixbypass', 'ncpbypass', 'karhubypass'
)
$Script:WeakModules = @(
    'reach', 'hitbox', 'velocity', 'criticals', 'scaffold', 'xray', 'x-ray', 'tracers', 'nametags', 'freecam', 'flight',
    'nofall', 'antivoid', 'noslow', 'jesus', 'spider', 'timer', 'blink', 'fasteat', 'autototem', 'autoarmor', 'safewalk', 'eagle',
    'backtrack', 'blockhit', 'sprintkeep'
)
$Script:Modules = $Script:StrongModules + $Script:WeakModules
# How code gets into the game: agents, attach, raw memory and class tricks.
$Script:Inject = @(
    'premain', 'agentmain', 'java/lang/instrument', 'java.lang.instrument', 'instrumentation',
    'com/sun/tools/attach', 'virtualmachine.attach', 'loadagent', 'sun/misc/unsafe', 'sun.misc.unsafe',
    'definehiddenclass', 'defineclass', 'redefineclasses', 'retransformclasses', 'classfiletransformer',
    'jni_onload', 'loadlibrary', 'system.load', 'jnativehook', 'createremotethread', 'writeprocessmemory'
)
# Commercial / known obfuscators (only names that do not show up in normal code).
$Script:Obfuscators = @(
    'allatori', 'zelix klassmaster', 'zelixkiller', 'branchlock', 'skidfuscator', 'paramorphism', 'binscure',
    'superblaringstrings', 'scuti obfuscator', 'obfuscated by', 'qprotect', 'smoke obfuscator', 'radon obfuscator', 'caesium obfuscator'
)
# Libraries that legitimately ship a java agent (coroutine debugger, bytecode tools).
$Script:AgentLibs = 'kotlinx|kotlin-|jetbrains|byte-?buddy|mixin|sponge|org_ow2|asm-|jacoco|log4j|netty|guava|mockito|fabric-loader|fabricloader|lunar'
# Known legit mods. Only used to soften module-word matches, never client or injection matches,
# because a cheat can simply be renamed to "sodium.jar".
$Script:Legit = @(
    'sodium', 'lithium', 'iris', 'optifine', 'fabric-api', 'fabric_api', 'fabricloader', 'forge', 'modmenu',
    'phosphor', 'starlight', 'ferritecore', 'lazydfu', 'cloth-config', 'architectury', 'journeymap',
    'xaero', 'roughlyenoughitems', 'jei', 'appleskin', 'entityculling', 'krypton', 'immediatelyfast',
    'continuity', 'indium', 'cullleaves', 'lambdynamiclights', 'replaymod', 'voicechat', 'badoptimizations'
)
# Programs and files that matter in a PvP screenshare.
$Script:Tools = [ordered]@{
    'FLAGGED' = @('autoclicker', 'auto clicker', 'auto-clicker', 'opautoclicker', 'gsautoclicker', 'clicker', 'injector', 'dllinjector',
                  'extremeinjector', 'xenos', 'vape', 'ghostclient', 'ghost client', 'reachmod', 'velocitymod', 'selfdestruct',
                  'koid', 'drip', 'entropy', 'whiteout', 'slinky', 'ravenb', 'manthe', 'cheat', 'hack', 'bypass')
    'WARNING' = @('cheatengine', 'cheat engine', 'processhacker', 'process hacker', 'systeminformer', 'autohotkey', 'ahk', 'jattach', 'jcmd.exe', 'recaf', 'bytecodeviewer',
                  'tinytask', 'jitbit', 'macro', 'macrorecorder', 'pulover', 'x-mouse', 'xmouse', 'bloody', 'razer synapse macro',
                  # trace cleaners and tools to see / wipe what a screenshare looks at
                  'bleachbit', 'privazer', 'ccleaner', 'stringcleaner', 'string cleaner', 'tracecleaner', 'prefetchcleaner', 'shellbagcleaner', 'sdelete',
                  'fileshredder', 'file shredder', 'lastactivityview', 'executedprogramslist', 'sandboxie', 'usncleaner', 'eventlogcleaner')
}

# Web sites of cheat clients (FLAGGED) and of cheat forums / alt shops (WARNING); also "<client>client.*" for every known client
$Script:CheatDomains = [ordered]@{ 'vape.gg' = 'Vape'; 'manthe.industries' = 'Vape'; 'intent.store' = 'Intent (Novoline / Rise loader)'; 'riseclient.com' = 'Rise'; 'meteorclient.com' = 'Meteor'
    'liquidbounce.net' = 'LiquidBounce'; 'ccbluex.net' = 'LiquidBounce'; 'wurstclient.net' = 'Wurst'; 'aristois.net' = 'Aristois'; 'impactclient.net' = 'Impact'; 'futureclient.net' = 'Future'
    'sigmaclient.info' = 'Sigma'; 'novoline.wtf' = 'Novoline'; 'slinky.gg' = 'Slinky'; 'entropy.club' = 'Entropy'; 'doomsdayclient.com' = 'Doomsday'; 'prestigeclient.vip' = 'Prestige'; 'cyemer.github.io' = 'Cyemer' }
$Script:ToolDomains = [ordered]@{ 'cheatengine.org' = 'Cheat Engine'; 'unknowncheats.me' = 'cheat forum'; 'mpgh.net' = 'cheat forum'; 'elitepvpers.com' = 'cheat forum'; 'thealtening.com' = 'alt accounts (ban evasion)'; 'easymc.io' = 'alt accounts (ban evasion)' }
function Get-DomainLevel([string]$HostName) {
    $d = $HostName.ToLowerInvariant().TrimEnd('.'); if (-not $d) { return $null }
    $lab = $d -split '\.'
    foreach ($n in 2, 3) { if ($lab.Count -ge $n) { $base = $lab[(-$n)..-1] -join '.'
        if ($Script:CheatDomains.Contains($base)) { return @('FLAGGED', "cheat client site ($($Script:CheatDomains[$base]))") }
        if ($Script:ToolDomains.Contains($base)) { return @('WARNING', $Script:ToolDomains[$base]) } } }
    if (-not $Script:ClientSiteRx) { $Script:ClientSiteRx = New-Object regex ('^(' + ((@($Script:Clients) | Where-Object { $_ -match '^[a-z0-9]{4,}$' } | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')(client)?$'), 'IgnoreCase' }
    # "<client>client.tld", and "<client>.github.io" pages
    if ($lab.Count -ge 2 -and $lab[-2] -match '^[a-z0-9]+client$' -and $Script:ClientSiteRx.IsMatch($lab[-2])) { return @('FLAGGED', 'cheat client site') }
    if ($d -match '\.github\.io$' -and $lab.Count -ge 3 -and $Script:ClientSiteRx.IsMatch($lab[-3])) { return @('FLAGGED', 'cheat client page') }
    return $null
}

# =====================================================================
#  Mod analysis
# =====================================================================
$Latin1 = [System.Text.Encoding]::GetEncoding(28591)
$TextExt = '\.(class|json|txt|cfg|properties|toml|yml|yaml|mf|mcmeta|js|lang)$'

# One compiled regex per signature list: much faster than searching every word on its own.
$Script:RxCache = @{}
function Get-SigRegex([string[]]$Sigs) {
    $key = $Sigs -join "`n"
    if (-not $Script:RxCache.ContainsKey($key)) {
        $alt = ($Sigs | Sort-Object Length -Descending | ForEach-Object { [regex]::Escape($_) }) -join '|'
        $Script:RxCache[$key] = New-Object regex($alt, ([Text.RegularExpressions.RegexOptions]'IgnoreCase, Compiled, CultureInvariant'))
    }
    return $Script:RxCache[$key]
}
function Find-Hits([string]$Text, [string[]]$Sigs) {
    $hits = New-Object System.Collections.Generic.List[string]
    if (-not $Text) { return , $hits }
    $seen = @{}
    foreach ($m in (Get-SigRegex $Sigs).Matches($Text)) {
        $v = $m.Value.ToLowerInvariant()
        if (-not $seen[$v]) { $seen[$v] = 1; [void]$hits.Add($v) }
    }
    return , $hits
}

# The jar scan itself runs as compiled C#: tens of thousands of class files per modpack are too slow for a PowerShell loop.
if (-not ('JarScanner' -as [type])) {
    Add-Type -ReferencedAssemblies ([IO.Compression.ZipArchive].Assembly.Location), ([IO.Compression.ZipFile].Assembly.Location) -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;

public class JarScanResult {
    public HashSet<string> Clients = new HashSet<string>();
    public HashSet<string> ClientPaths = new HashSet<string>();   // names found in file / package names, not only as text
    public HashSet<string> Modules = new HashSet<string>();
    public HashSet<string> Inject = new HashSet<string>();
    public HashSet<string> Obf = new HashSet<string>();
    public bool Vanilla;
    public int Classes, ShortClasses, WeirdNames, NestedJars, ExtraClasses;
    // class names with Greek / Cyrillic look-alike letters, or names that are empty / invisible (Prestige-style hiding)
    public int Homoglyphs, BlankNames; public string HomoglyphExample;
    public string ExtraExample;
    public List<string> ModuleClasses = new List<string>();
    public string Layout;
    public string Error;
    // loaders like Doomsday: java agent + fake mod files + encrypted class blobs
    public string AgentClass;
    public List<string> LoaderFiles = new List<string>();
    public int Blobs; public long BlobBytes; public string BlobExample;
    // what the jar says it is, and its fingerprint (checked against Modrinth)
    public string ModId, ModName, Sha1;
    // jars inside this jar that were opened, the ones with cheat evidence, and a java agent hidden in one
    public int NestedScanned, NestedBroken;
    public List<string> NestedHits = new List<string>();
    public List<string> NestedIds = new List<string>();
    public List<string> NestedSha1 = new List<string>();
    public List<string> NestedMods = new List<string>();   // "id|version|sha1" of every nested mod jar
    public string ModVersion;
    // Mixins that change the game's attack / click code (what triggerbots, autoclickers, reach and hitboxes need)
    public int MixinClasses;
    public HashSet<string> Hooks = new HashSet<string>();
    public HashSet<string> ClickInvokers = new HashSet<string>();
    public string HookExample;
    public string ClickExample;
    // newest time stamp of a file inside the jar = when it was built (a jar cannot be downloaded before it was built)
    public DateTime NewestEntry;
    public string NewestEntryName;
    // class count per package (first 3 folders): shows whose code is really inside
    public Dictionary<string, int> Packages = new Dictionary<string, int>();
    public string NestedAgent;
}

// Aho-Corasick: finds every signature in one pass over the text, no matter how many signatures there are
// (a regex with hundreds of alternatives tries each one at every position and gets very slow).
public sealed class SigMatcher {
    readonly List<int[]> go = new List<int[]>();
    readonly List<int> fail = new List<int>();
    readonly List<List<string>> outs = new List<List<string>>();
    int NewState() { var a = new int[128]; for (int i = 0; i < 128; i++) a[i] = -1; go.Add(a); fail.Add(0); outs.Add(null); return go.Count - 1; }
    public SigMatcher(string[] sigs) {
        NewState();
        foreach (var raw in sigs) {
            string p = raw.ToLowerInvariant(); if (p.Length == 0) continue;
            int s = 0; bool ok = true;
            foreach (char ch in p) { if (ch >= 128) { ok = false; break; } int c = ch; if (go[s][c] < 0) go[s][c] = NewState(); s = go[s][c]; }
            if (!ok) continue;
            if (outs[s] == null) outs[s] = new List<string>();
            outs[s].Add(p);
        }
        var q = new Queue<int>();
        for (int c = 0; c < 128; c++) { int v = go[0][c]; if (v < 0) go[0][c] = 0; else { fail[v] = 0; q.Enqueue(v); } }
        while (q.Count > 0) {
            int u = q.Dequeue();
            for (int c = 0; c < 128; c++) {
                int v = go[u][c];
                if (v < 0) { go[u][c] = go[fail[u]][c]; continue; }
                fail[v] = go[fail[u]][c];
                var fo = outs[fail[v]];
                if (fo != null) { if (outs[v] == null) outs[v] = new List<string>(); outs[v].AddRange(fo); }
                q.Enqueue(v);
            }
        }
        g = go.ToArray(); o = outs.ToArray();
    }
    int[][] g; List<string>[] o;
    public void FindAll(string text, HashSet<string> set) {
        int s = 0;
        var gg = g; var oo = o;
        for (int i = 0; i < text.Length; i++) {
            int c = text[i];
            if (c >= 128) { s = 0; continue; }
            if (c >= 'A' && c <= 'Z') c += 32;
            s = gg[s][c];
            var hit = oo[s];
            if (hit != null) foreach (var p in hit) set.Add(p);
        }
    }
}

public static class JarScanner {
    // names only cheats use; a class file named like this is shown as evidence
    public static string[] StrongNames;
    static readonly Dictionary<string, Regex> cache = new Dictionary<string, Regex>();
    static readonly Regex TextExt = new Regex(@"\.(class|json|txt|cfg|properties|toml|yml|yaml|mf|mcmeta|js|lang)$", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    // package layout used by hacked clients: module/combat/KillAura.class, hacks/movement/Fly.class ...
    static readonly Regex Layout = new Regex(@"(?:^|/)(?:modules?|hacks?|cheats?|features?)/(?:[^/]+/)?(?:combat|movement|render|player|world|misc|exploit|exploits|ghost|blatant|legit|visual|visuals)/[^/]+\.class$", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    static readonly Regex AllowedInGame = new Regex(@"^(net/optifine/|optifine/|net/fabricmc/|net/minecraftforge/|cpw/mods/|org/spongepowered/|net/neoforged/|org/quiltmc/)", RegexOptions.Compiled);
    static readonly Regex Weird = new Regex(@"[^\x20-\x7E]|^[Il1]{4,}$|^[Oo0]{4,}$", RegexOptions.Compiled);
    static readonly Encoding Latin1 = Encoding.GetEncoding(28591);
    static readonly Regex Homoglyph = new Regex(@"[\u0370-\u03FF\u0400-\u04FF]", RegexOptions.Compiled);
    static readonly Regex Blank = new Regex(@"^[\s\u00A0\u115F\u1160\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2063\u3000\u3164\uFEFF]*$", RegexOptions.Compiled);
    // Zelix KlassMaster writes its version ("ZKM21.0.0") into the constant pool
    static readonly Regex Zkm = new Regex(@"ZKM\d{1,2}\.\d+\.\d+", RegexOptions.Compiled);

    static Regex Build(string[] sigs) {
        string key = string.Join("\n", sigs);
        Regex rx;
        lock (cache) {
        if (!cache.TryGetValue(key, out rx)) {
            var parts = new List<string>(sigs);
            parts.Sort((a, b) => b.Length.CompareTo(a.Length));
            for (int i = 0; i < parts.Count; i++) parts[i] = Regex.Escape(parts[i]);
            rx = new Regex(string.Join("|", parts), RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);
            cache[key] = rx;
        }
        }
        return rx;
    }
    static void Add(Regex rx, string text, HashSet<string> set) {
        foreach (Match m in rx.Matches(text)) set.Add(m.Value.ToLowerInvariant());
    }
    static readonly Dictionary<string, SigMatcher> acCache = new Dictionary<string, SigMatcher>();
    static SigMatcher BuildAc(string[] sigs) {
        string key = string.Join("\n", sigs);
        lock (acCache) {
            SigMatcher m;
            if (!acCache.TryGetValue(key, out m)) { m = new SigMatcher(sigs); acCache[key] = m; }
            return m;
        }
    }
    static void Add(SigMatcher m, string text, HashSet<string> set) { m.FindAll(text, set); }

    // Scans many jars at once on all CPU cores.
    public static JarScanResult[] ScanMany(string[] paths, string[] clients, string[] modules, string[] inject, string[] obf) {
        BuildAc(clients); BuildAc(modules); BuildAc(inject); BuildAc(obf);   // build the matchers once, before the threads start
        if (StrongNames != null) Build(StrongNames);
        var results = new JarScanResult[paths.Length];
        System.Threading.Tasks.Parallel.For(0, paths.Length, i => { results[i] = Scan(paths[i], clients, modules, inject, obf); });
        return results;
    }

    public static JarScanResult Scan(string path, string[] clients, string[] modules, string[] inject, string[] obf) {
        var r = new JarScanResult();
        SigMatcher rc = BuildAc(clients), rm = BuildAc(modules), ri = BuildAc(inject), ro = BuildAc(obf);
        Regex rs = StrongNames != null ? Build(StrongNames) : null;
        byte[] buf = new byte[81920];
        try {
            using (var zip = ZipFile.OpenRead(path)) ScanZip(zip, r, 0, rc, rm, ri, ro, rs, buf);
        } catch (Exception ex) {
            r.Error = ex.Message;
        }
        try {
            using (var sha = System.Security.Cryptography.SHA1.Create())
            using (var fs = File.OpenRead(path))
                r.Sha1 = BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "").ToLowerInvariant();
        } catch { }
        return r;
    }

    // Game methods a mixin can hook. Fabric intermediary names (method_NNNN) are the same in every 1.14+ version and are
    // never renamed by obfuscators, because the game itself has to find them. Mojang names cover unobfuscated versions.
    static readonly string[] HookTok  = { "method_1536", "method_1583", "method_2918", "method_7261", "method_5871", "method_3190",
                                          "startAttack", "continueAttack", "startUseItem", "getAttackStrengthScale", "getPickRadius",
                                          "method_11132", "method_11124", "handleSetEntityMotion", "handleExplosion", "method_10743" };
    static readonly string[] HookName = { "doAttack (left click)", "doItemUse (right click)", "attackEntity (hitting a player)", "getAttackCooldownProgress (hit cooldown)",
                                          "getTargetingMargin (hitbox size)", "updateTargetedEntity (reach)",
                                          "doAttack (left click)", "doAttack (left click)", "doItemUse (right click)", "getAttackCooldownProgress (hit cooldown)", "getTargetingMargin (hitbox size)",
                                          "onEntityVelocityUpdate (knockback)", "onExplosion (knockback)", "onEntityVelocityUpdate (knockback)", "onExplosion (knockback)", "ClientConnection.send (outgoing packets)" };
    static readonly bool[] HookClick  = { true, true, false, false, false, false, true, true, true, false, false, false, false, false, false, false };
    static readonly Regex[] HookRx = BuildHooks();
    static Regex[] BuildHooks() {
        var a = new Regex[HookTok.Length];
        for (int i = 0; i < a.Length; i++) a[i] = new Regex(Regex.Escape(HookTok[i]) + "(?![A-Za-z0-9_])", RegexOptions.Compiled | RegexOptions.CultureInvariant);
        return a;
    }

    // Jars inside the jar (Fabric jar-in-jar, META-INF/jars/...) are opened too: a cheat can hide inside a harmless mod.
    static readonly Regex AgentLib = new Regex(@"(?i)kotlinx|kotlin-|jetbrains|byte-?buddy|mixin|sponge|org_ow2|asm-|jacoco|log4j|netty|guava|mockito|fabric-loader|fabricloader|lunar", RegexOptions.Compiled);
    static void ScanNested(ZipArchiveEntry e, JarScanResult r, SigMatcher rc, SigMatcher rm, SigMatcher ri, SigMatcher ro, Regex rs, byte[] buf) {
        try {
            var ms = new MemoryStream((int)e.Length);
            using (var s = e.Open()) s.CopyTo(ms);
            string nsha;
            using (var sh = System.Security.Cryptography.SHA1.Create())
                nsha = BitConverter.ToString(sh.ComputeHash(ms.GetBuffer(), 0, (int)ms.Length)).Replace("-", "").ToLowerInvariant();
            r.NestedSha1.Add(nsha);
            ms.Position = 0;
            var n = new JarScanResult();
            using (var nz = new ZipArchive(ms, ZipArchiveMode.Read)) ScanZip(nz, n, 1, rc, rm, ri, ro, rs, buf);
            r.NestedScanned++;
            if (n.ModId != null) { r.NestedIds.Add(n.ModId); r.NestedMods.Add(n.ModId + "|" + n.ModVersion + "|" + nsha); }
            string leaf = e.FullName.Substring(e.FullName.LastIndexOf('/') + 1);
            bool hit = n.Clients.Count > 0 || n.Layout != null || n.ModuleClasses.Count > 0 || n.Obf.Count > 0 || n.Homoglyphs >= 3 || n.BlankNames >= 3;
            foreach (var x in n.Clients) r.Clients.Add(x);
            foreach (var x in n.ClientPaths) r.ClientPaths.Add(x);
            foreach (var x in n.Obf) r.Obf.Add(x);
            foreach (var x in n.Modules) r.Modules.Add(x);
            if (r.Layout == null && n.Layout != null) r.Layout = leaf + "!/" + n.Layout;
            foreach (var x in n.ModuleClasses) if (r.ModuleClasses.Count < 12) r.ModuleClasses.Add(leaf + "!/" + x);
            r.Homoglyphs += n.Homoglyphs; r.BlankNames += n.BlankNames;
            r.MixinClasses += n.MixinClasses;
            foreach (var x in n.Hooks) r.Hooks.Add(x);
            foreach (var x in n.ClickInvokers) r.ClickInvokers.Add(x);
            if (r.HookExample == null && n.HookExample != null) r.HookExample = leaf + "!/" + n.HookExample;
            if (r.HomoglyphExample == null && n.HomoglyphExample != null) r.HomoglyphExample = leaf + "!/" + n.HomoglyphExample;
            if (n.AgentClass != null && !AgentLib.IsMatch(leaf) && r.NestedAgent == null) r.NestedAgent = leaf + " (Premain-Class: " + n.AgentClass + ")";
            if (hit && r.NestedHits.Count < 5) r.NestedHits.Add(e.FullName);
        } catch { r.NestedBroken++; }
    }

    static void ScanZip(ZipArchive zip, JarScanResult r, int depth, SigMatcher rc, SigMatcher rm, SigMatcher ri, SigMatcher ro, Regex rs, byte[] buf) {
            {
                // a Minecraft game jar: Mojang's own code is skipped, only code added to it is checked
                foreach (var e in zip.Entries) if (e.FullName == "net/minecraft/client/main/Main.class") { r.Vanilla = true; break; }
                var classDirs = new HashSet<string>();
                var blobCand = new List<ZipArchiveEntry>();
                var tooNew = DateTime.Now.AddDays(1);
                foreach (var e in zip.Entries) {
                    string full = e.FullName;
                    if (depth == 0) {
                        try { var lw = e.LastWriteTime.DateTime; if (lw > r.NewestEntry && lw < tooNew) { r.NewestEntry = lw; r.NewestEntryName = full; } } catch { }
                    }
                    int slash = full.LastIndexOf('/');
                    string dir = slash >= 0 ? full.Substring(0, slash) : "";
                    string leaf = full.Substring(slash + 1);
                    if (full.EndsWith(".class", StringComparison.OrdinalIgnoreCase)) classDirs.Add(dir);
                    else if (leaf.Length > 0 && leaf.IndexOf('.') < 0 && e.Length > 8192 && !full.StartsWith("META-INF/") && !full.StartsWith("assets/") && !full.StartsWith("data/")
                             && !Regex.IsMatch(leaf, "(?i)license|licence|notice|readme|copying|authors|changelog")) blobCand.Add(e);
                    if (full == "fabric.mod.json" || full == "quilt.mod.json" || full == "mcmod.info" || full == "META-INF/mods.toml" || full == "META-INF/neoforge.mods.toml") {
                        r.LoaderFiles.Add(full);
                        if (r.ModId == null && e.Length < 262144) {
                            string meta;
                            using (var sr = new StreamReader(e.Open())) meta = sr.ReadToEnd();
                            bool toml = full.EndsWith(".toml");
                            var mi = Regex.Match(meta, toml ? "(?m)^\\s*modId\\s*=\\s*\"([^\"]+)\"" : "\"(?:id|modid)\"\\s*:\\s*\"([^\"]+)\"");
                            var mn = Regex.Match(meta, toml ? "(?m)^\\s*displayName\\s*=\\s*\"([^\"]+)\"" : "\"name\"\\s*:\\s*\"([^\"]+)\"");
                            var mv = Regex.Match(meta, toml ? "(?m)^\\s*version\\s*=\\s*\"([^\"]+)\"" : "\"version\"\\s*:\\s*\"([^\"]+)\"");
                            if (mi.Success) r.ModId = mi.Groups[1].Value;
                            if (mn.Success) r.ModName = mn.Groups[1].Value;
                            if (mv.Success) r.ModVersion = mv.Groups[1].Value;
                        }
                    }
                    if (full == "META-INF/MANIFEST.MF" && e.Length < 65536) {
                        using (var sr = new StreamReader(e.Open())) {
                            var m = Regex.Match(sr.ReadToEnd(), @"(?im)^(?:Premain|Agent|Launcher-Agent)-Class:\s*(\S+)");
                            if (m.Success) r.AgentClass = m.Groups[1].Value;
                        }
                    }
                }
                long biggest = 0;
                foreach (var e in blobCand) {
                    int slash = e.FullName.LastIndexOf('/');
                    if (!classDirs.Contains(slash >= 0 ? e.FullName.Substring(0, slash) : "")) continue;
                    r.Blobs++; r.BlobBytes += e.Length;
                    if (e.Length > biggest) { biggest = e.Length; r.BlobExample = e.FullName + " " + (e.Length / 1024) + " KB"; }
                }
                foreach (var e in zip.Entries) {
                    string full = e.FullName;
                    Add(rc, full, r.Clients);
                    Add(rc, full, r.ClientPaths);
                    Add(ro, full, r.Obf);
                    if (r.Layout == null && Layout.IsMatch(full)) r.Layout = full;
                    if (full.EndsWith(".jar", StringComparison.OrdinalIgnoreCase)) {
                        r.NestedJars++;
                        if (depth == 0 && e.Length > 0 && e.Length < 64L * 1024 * 1024) ScanNested(e, r, rc, rm, ri, ro, rs, buf);
                    }
                    bool isClass = full.EndsWith(".class", StringComparison.OrdinalIgnoreCase);
                    if (isClass) {
                        r.Classes++;
                        if (depth == 0) {
                            var segs = full.Split('/');
                            string pkg = segs.Length <= 1 ? "(root)" : string.Join("/", segs, 0, Math.Min(3, segs.Length - 1));
                            int pc; r.Packages.TryGetValue(pkg, out pc); r.Packages[pkg] = pc + 1;
                        }
                        string simple = Path.GetFileNameWithoutExtension(full);
                        int d = simple.IndexOf('$');
                        if (d >= 0) simple = simple.Substring(0, d);
                        if (simple.Length <= 2) r.ShortClasses++;
                        if (Weird.IsMatch(simple)) r.WeirdNames++;
                        if (Homoglyph.IsMatch(full)) { r.Homoglyphs++; if (r.HomoglyphExample == null) r.HomoglyphExample = full; }
                        if (Blank.IsMatch(Path.GetFileNameWithoutExtension(full))) r.BlankNames++;
                        if (rs != null && r.ModuleClasses.Count < 12 && rs.IsMatch(simple)) r.ModuleClasses.Add(full);
                    }
                    if (r.Vanilla) {
                        bool mojang = full.StartsWith("net/minecraft/") || full.StartsWith("com/mojang/") || full.StartsWith("assets/") || full.StartsWith("data/") || full.StartsWith("META-INF/");
                        bool loader = AllowedInGame.IsMatch(full);
                        // 1.8.9-style obfuscated game classes sit in the root folder with 1-3 letter names
                        bool rootObf = isClass && full.IndexOf('/') < 0 && Path.GetFileNameWithoutExtension(full).Split('$')[0].Length <= 3;
                        if (isClass && !mojang && !loader && !rootObf) { r.ExtraClasses++; if (r.ExtraExample == null) r.ExtraExample = full; }
                        if (mojang || loader || rootObf) continue;
                    }
                    if (!TextExt.IsMatch(full) || e.Length == 0 || e.Length > 4 * 1024 * 1024) continue;
                    byte[] data;
                    using (var s = e.Open())
                    using (var ms = new MemoryStream((int)e.Length)) {
                        int n;
                        while ((n = s.Read(buf, 0, buf.Length)) > 0) ms.Write(buf, 0, n);
                        data = ms.ToArray();
                    }
                    string text = Latin1.GetString(data);
                    Add(rc, text, r.Clients);
                    Add(ri, text, r.Inject);
                    Add(ro, text, r.Obf);
                    if (isClass) {
                        if (text.IndexOf("org/spongepowered/asm/mixin/", StringComparison.Ordinal) >= 0) {
                            r.MixinClasses++;
                            bool invoker = text.IndexOf("org/spongepowered/asm/mixin/gen/Invoker", StringComparison.Ordinal) >= 0;
                            for (int h = 0; h < HookRx.Length; h++) {
                                if (!HookRx[h].IsMatch(text)) continue;
                                r.Hooks.Add(HookName[h]);
                                if (r.HookExample == null) r.HookExample = full;
                                if (invoker && HookClick[h]) { r.ClickInvokers.Add(HookName[h]); if (r.ClickExample == null) r.ClickExample = full; }
                            }
                        }
                        Add(rm, text, r.Modules);
                        var z = Zkm.Match(text);
                        if (z.Success) r.Obf.Add("zelix klassmaster (" + z.Value + ")");
                    }
                }
            }
    }
}
'@
}

# Popular mods that cheats like to pretend to be. A jar that claims one of these ids but is not the official file is suspicious.
$Script:KnownMods = @(
    'sodium', 'sodium-extra', 'iris', 'lithium', 'fabric-api', 'fabricloader', 'modmenu', 'cloth-config', 'cloth_config', 'ferritecore',
    'entityculling', 'immediatelyfast', 'krypton', 'lambdynamiclights', 'continuity', 'indium', 'appleskin', 'fwm', 'dynamic_fps', 'dynamicfps',
    'zoomify', 'betterf3', 'modernfix', 'c2me', 'moreculling', 'puzzle', 'yet_another_config_lib_v3', 'yacl', 'voicechat', 'replaymod',
    'xaerominimap', 'xaeroworldmap', 'journeymap', 'jei', 'rei', 'roughlyenoughitems', 'architectury', 'starlight', 'lazydfu', 'reeses-sodium-options',
    'notenoughanimations', 'skinlayers3d', 'wthit', 'jade', 'mousetweaks', 'inventoryprofilesnext', 'controlling', 'freelook', 'okzoomer', 'ok_zoomer', 'chat_heads', 'nochatreports'
)

# Fabric API is one jar with ~45 modules inside (fabric-renderer-indigo, fabric-rendering-v1 ...). Their code is always in net/fabricmc/.
# Grim Client ships as a jar named / registered like such a module (e.g. fabric-renderer-indigo), so a "module" with foreign code is a disguise.
# (Third-party libraries like fabric-permissions-api-v0 by lucko are NOT on this list on purpose: they are not FabricMC's code.)
$Script:FabricModules = @(
    'fabric-api-base', 'fabric-api-lookup-api-v1', 'fabric-biome-api-v1', 'fabric-block-api-v1', 'fabric-block-view-api-v2', 'fabric-blockrenderlayer-v1',
    'fabric-client-tags-api-v1', 'fabric-client-gametest-api-v1', 'fabric-command-api-v1', 'fabric-command-api-v2', 'fabric-commands-v0', 'fabric-containers-v0',
    'fabric-content-registries-v0', 'fabric-convention-tags-v1', 'fabric-convention-tags-v2', 'fabric-crash-report-info-v1', 'fabric-data-attachment-api-v1',
    'fabric-data-generation-api-v1', 'fabric-dimensions-v1', 'fabric-entity-events-v1', 'fabric-events-interaction-v0', 'fabric-events-lifecycle-v0',
    'fabric-game-rule-api-v1', 'fabric-gametest-api-v1', 'fabric-item-api-v1', 'fabric-item-group-api-v1', 'fabric-key-binding-api-v1', 'fabric-keybindings-v0',
    'fabric-lifecycle-events-v1', 'fabric-loot-api-v2', 'fabric-loot-api-v3', 'fabric-loot-tables-v1', 'fabric-message-api-v1', 'fabric-mining-level-api-v1',
    'fabric-model-loading-api-v1', 'fabric-models-v0', 'fabric-networking-api-v1', 'fabric-networking-v0', 'fabric-networking-blockentity-v0',
    'fabric-object-builder-api-v1', 'fabric-particles-v1', 'fabric-recipe-api-v1', 'fabric-registry-sync-v0', 'fabric-renderer-api-v1', 'fabric-renderer-indigo',
    'fabric-renderer-registries-v1', 'fabric-rendering-data-attachment-v1', 'fabric-rendering-fluids-v1', 'fabric-rendering-v0', 'fabric-rendering-v1',
    'fabric-resource-conditions-api-v1', 'fabric-resource-loader-v0', 'fabric-resource-loader-v1', 'fabric-screen-api-v1', 'fabric-screen-handler-api-v1',
    'fabric-serialization-api-v1', 'fabric-sound-api-v1', 'fabric-tag-api-v1', 'fabric-tag-extensions-v0', 'fabric-textures-v0', 'fabric-tool-attribute-api-v1',
    'fabric-transfer-api-v1', 'fabric-transitive-access-wideners-v1', 'fabric-object-builders-v0', 'fabric-language-kotlin', 'fabric-api'
)
# sha1 -> label of every jar packed inside an official (Modrinth-verified) mod, e.g. the modules inside fabric-api.jar
$Script:OfficialNested = @{}; $Script:OfficialNestedVer = @{}
function Add-OfficialNested($Scan, [string]$Label) {
    foreach ($m in $Scan.NestedMods) {
        $p = $m.Split('|'); if ($p.Count -lt 3) { continue }
        $Script:OfficialNested[$p[2]] = @{ Id = $p[0]; Version = $p[1]; From = $Label }
        $Script:OfficialNestedVer[$p[0] + '|' + $p[1]] = $p[2]
    }
}

# Ask Modrinth which of these SHA1 hashes are official mod files. Only the hashes are sent.
$Script:ModrinthOnline = $null
function Get-ModrinthInfo([string[]]$Hashes) {
    $out = @{}
    $Hashes = @($Hashes | Where-Object { $_ } | Select-Object -Unique)
    if (-not $Hashes.Count) { return $out }
    try {
        $ua = 'aeris-ss-tool/1.0'
        $body = @{ hashes = $Hashes; algorithm = 'sha1' } | ConvertTo-Json -Compress
        $r = Invoke-RestMethod -Method Post -Uri 'https://api.modrinth.com/v2/version_files' -Body $body -ContentType 'application/json' -UserAgent $ua -TimeoutSec 20
        $ids = @($r.PSObject.Properties | ForEach-Object { $_.Value.project_id } | Select-Object -Unique)
        $titles = @{}
        for ($i = 0; $i -lt $ids.Count; $i += 100) {
            $chunk = $ids[$i..([Math]::Min($i + 99, $ids.Count - 1))]
            $q = [Uri]::EscapeDataString((ConvertTo-Json -InputObject @($chunk) -Compress))
            # (Windows PowerShell returns a JSON array as ONE object: store it first, then foreach walks the items)
            $projects = Invoke-RestMethod -Uri "https://api.modrinth.com/v2/projects?ids=$q" -UserAgent $ua -TimeoutSec 20
            foreach ($p in $projects) { $titles[[string]$p.id] = [string]$p.title }
        }
        foreach ($prop in $r.PSObject.Properties) {
            $v = $prop.Value
            $out[$prop.Name] = @{ Title = $(if ($titles[$v.project_id]) { $titles[$v.project_id] } else { $v.project_id }); Version = $v.version_number }
        }
        $Script:ModrinthOnline = $true
    } catch { $Script:ModrinthOnline = $false }
    return $out
}

function Test-ModJar([string]$Path, $Scan, $Mr = $null, $Mojang = $null) {
    $name = [IO.Path]::GetFileName($Path)
    $reasons = New-Object System.Collections.Generic.List[string]
    $r = if ($Scan) { $Scan } else { [JarScanner]::StrongNames = [string[]]$Script:StrongModules; [JarScanner]::Scan($Path, $Script:Clients, $Script:Modules, $Script:Inject, $Script:Obfuscators) }
    if ($r.Error -and -not $r.Classes) {
        return [pscustomobject]@{ Name = $name; Path = $Path; Verdict = 'SUSPICIOUS'; Score = 30; Reasons = @('Not a readable jar/zip (renamed or corrupted file).') }
    }
    $looksLegit = $false
    foreach ($l in $Script:Legit) { if ($name.IndexOf($l, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $looksLegit = $true } }
    $shortRatio = if ($r.Classes) { $r.ShortClasses / $r.Classes } else { 0 }
    $strong = @($r.Modules | Where-Object { $_ -in $Script:StrongModules } | Sort-Object)
    $weak = @($r.Modules | Where-Object { $_ -in $Script:WeakModules } | Sort-Object)

    $score = 0; $verified = $false
    if ($r.Clients.Count) { $score += 100; $reasons.Add('Known cheat client: ' + (($r.Clients | Sort-Object) -join ', ')) }
    if ($r.Layout) { $score += 60; $reasons.Add('Cheat client folder layout (module categories like combat / movement): ' + $r.Layout) }
    $agentHits = @($r.Inject | Where-Object { $_ -in 'premain', 'agentmain', 'com/sun/tools/attach', 'virtualmachine.attach', 'loadagent', 'createremotethread', 'writeprocessmemory' })
    if ($agentHits.Count) {
        if ($name -match "(?i)$Script:AgentLibs") { $reasons.Add('Contains a java agent, normal for this library (' + ($agentHits -join ', ') + ').') }
        else { $score += 40; $reasons.Add('Can inject itself into a running game (java agent / attach): ' + ($agentHits -join ', ')) }
    }
    $otherInject = @($r.Inject | Where-Object { $_ -notin $agentHits })
    if ($otherInject.Count -ge 4 -and -not $r.Vanilla -and ($agentHits.Count -or $strong.Count)) { $score += 10; $reasons.Add('Low-level class / memory tricks: ' + ($otherInject -join ', ')) }
    if ($r.Obf.Count) { $score += 40; $reasons.Add('Obfuscator markers: ' + (($r.Obf | Sort-Object) -join ', ')) }
    if ($r.Vanilla) {
        # Mojang ships the game with short class names, so obfuscation and common words say nothing here.
        $reasons.Insert(0, ('Minecraft game jar ({0} classes). Mojang''s code is skipped; only code added to it is checked.' -f $r.Classes))
        if ($r.ExtraClasses) { $score += 70; $reasons.Add(('Game jar was modified: {0} class(es) added outside Minecraft''s own code, e.g. {1}' -f $r.ExtraClasses, $r.ExtraExample)) }
        if ($Mojang -and $Mojang.Official) {
            if ($Mojang.Match) {
                $score = 0; $verified = $true
                $reasons.Insert(0, ('VERIFIED: byte-for-byte the official Mojang file of Minecraft {0} (SHA-1 matches Mojang''s server). Nothing was added or changed.' -f $Mojang.Id))
            } else {
                $score += 100
                $reasons.Add(('NOT the official Mojang file: Minecraft {0} from Mojang has SHA-1 {1}, this one has {2}. The game code was changed - a cheat can patch Mojang''s own classes, which the class check cannot see.' -f $Mojang.Id, $Mojang.Official, $Mojang.Local))
            }
        } elseif ($Mojang -and $Mojang.Unknown) {
            if ($Mojang.Id -match '(?i)fabric|forge|optifine|quilt|neoforge|lunar|badlion|feather|labymod|liteloader') {
                $reasons.Add(('Version "{0}" is a mod loader / launcher version, not a plain Mojang one.' -f $Mojang.Id))
            } else {
                $score += 30; $reasons.Add(('Version "{0}" is not a Mojang version name and not a known mod loader - a custom or renamed client. Look at what it is.' -f $Mojang.Id))
            }
        } elseif ($Mojang -and $Mojang.Offline) {
            $reasons.Add('Could not reach Mojang to compare this game jar with the official file (no internet).')
        }
    } else {
        if ($r.Classes -ge 30 -and $shortRatio -ge 0.5) { $score += 35; $reasons.Add(('Heavily obfuscated: {0} of {1} classes have 1-2 letter names' -f $r.ShortClasses, $r.Classes)) }
        elseif ($r.Classes -ge 30 -and $shortRatio -ge 0.25) { $score += 15; $reasons.Add(('Partly obfuscated: {0} of {1} classes have 1-2 letter names' -f $r.ShortClasses, $r.Classes)) }
        if ($r.WeirdNames -ge 5) { $score += 25; $reasons.Add("$($r.WeirdNames) classes with confusing names (lIlIl / non-ASCII)") }
        if ($r.Homoglyphs -ge 3) { $score += 50; $reasons.Add(('{0} class names use Greek / Cyrillic letters that look like Latin ones (e.g. {1}) - a trick to hide the real class names, used by ghost clients like Prestige.' -f $r.Homoglyphs, $r.HomoglyphExample)) }
        if ($r.BlankNames -ge 3) { $score += 50; $reasons.Add(('{0} class files have an empty / invisible name - normal tools cannot show them. Only done to hide code.' -f $r.BlankNames)) }
        if ($r.ModuleClasses.Count) {
            # strongest evidence: whole class files named after cheat modules
            $score += [Math]::Min(80, 30 + $r.ModuleClasses.Count * 10)
            $shown = @($r.ModuleClasses | Select-Object -First 6)
            $more = if ($r.ModuleClasses.Count -gt 6) { " (+$($r.ModuleClasses.Count - 6) more)" } else { '' }
            $reasons.Add(('Class files named after cheat modules ({0}): {1}{2}' -f $r.ModuleClasses.Count, ($shown -join ', '), $more))
        } elseif ($strong.Count) {
            $score += [Math]::Min(60, $strong.Count * $(if ($looksLegit) { 6 } else { 15 }))
            $reasons.Add(('Cheat module names in the code ({0}): {1}' -f $strong.Count, ($strong -join ', ')))
        }
        if ($weak.Count -and ($strong.Count -or $r.Layout -or $r.Clients.Count)) {
            $score += [Math]::Min(15, $weak.Count * 3)
            $reasons.Add(('Also contains: {0}' -f ($weak -join ', ')))
        }
        if ($r.NestedHits.Count) { $score += 20; $reasons.Add(('Cheat code is hidden in a jar INSIDE this jar: {0} - a harmless-looking mod used as a wrapper.' -f ($r.NestedHits -join ', '))) }
        if ($r.NestedAgent -and $name -notmatch "(?i)$Script:AgentLibs") { $score += 40; $reasons.Add(('A jar inside this mod is a java agent (built to be injected): {0}' -f $r.NestedAgent)) }
        # mixins on the game's attack code: names like method_1536 survive any obfuscator, so this also finds renamed / unknown clients
        if ($r.Hooks.Count) {
            $kb = @($r.Hooks | Where-Object { $_ -match 'knockback' } | Sort-Object -Unique)
            $atk = @($r.Hooks | Where-Object { $_ -notmatch 'knockback|outgoing packets' } | Sort-Object)
            $pkt = @($r.Hooks | Where-Object { $_ -match 'outgoing packets' })
            if ($r.ClickInvokers.Count) {
                $score += 40; $reasons.Add(('Can click by itself: a mixin invoker calls the game''s {0} directly - this is how autoclickers and triggerbots attack without the mouse (e.g. {1}).' -f (@($r.ClickInvokers | Sort-Object) -join ' / '), $r.ClickExample))
            } elseif ($atk.Count) {
                $score += 15; $reasons.Add(('Changes the game''s attack code with mixins: {0} (e.g. {1}). Normal for some combat / animation mods, needed by triggerbot, reach and hitbox cheats.' -f ($atk -join ', '), $r.HookExample))
            }
            if ($kb.Count) {
                $score += 30; $reasons.Add(('Changes how the server''s knockback is applied: {0}. That is what Velocity / Anti-Knockback cheats hook; normal mods almost never touch it.' -f ($kb -join ', ')))
            }
            if ($pkt.Count -and ($kb.Count -or $atk.Count)) { $reasons.Add('Also hooks every packet the game sends (ClientConnection.send) - used for Blink / FakeLag, but also by protocol and replay mods.') }
            if (([string]$r.ModId).ToLowerInvariant() -in $Script:KnownMods -and $r.ModId -notmatch '^fabric' -and ($atk.Count -or $kb.Count)) {
                $score += 30; $reasons.Add(('Says it is "{0}", a performance / visual / utility mod that has no reason to touch the attack code.' -f $r.ModId))
            }
        }
        if ($r.NestedJars -ge 3 -and $r.Classes -lt 20) { $score += 15; $reasons.Add("Mostly a wrapper around $($r.NestedJars) hidden jars") }
        $isAgentLib = $name -match "(?i)$Script:AgentLibs"
        if ($r.AgentClass -and $r.LoaderFiles.Count -and -not $isAgentLib) {
            # a real mod is loaded by Fabric/Forge; a jar that is also a java agent is built to be injected
            $score += 40; $reasons.Add(('Pretends to be a mod ({0}) but is really a java agent loader (Premain-Class: {1}) - this is how injection clients like Doomsday get into the game.' -f ($r.LoaderFiles -join ', '), $r.AgentClass))
        }
        if ($r.LoaderFiles.Count -ge 3 -and $r.Classes -lt 60) { $score += 20; $reasons.Add(('Claims to be a mod for {0} different loaders at once ({1}) with only {2} classes - a disguise.' -f $r.LoaderFiles.Count, ($r.LoaderFiles -join ', '), $r.Classes)) }
        if ($r.Blobs -and $r.BlobBytes -gt 32KB -and $r.Classes -lt 300) {
            $score += 35; $reasons.Add(('Encrypted / hidden code: {0} file(s) without extension between the classes ({1} KB, e.g. {2}). The real code is decrypted when the game runs.' -f $r.Blobs, [int]($r.BlobBytes / 1KB), $r.BlobExample))
        }
        $base = [IO.Path]::GetFileNameWithoutExtension(($name -replace '\.disabled$', ''))
        if ($base -match '^[a-z0-9]{8,}$' -and $base -match '\d' -and $base -notmatch '[aeiou]{2}' -and $score -gt 0) { $score += 15; $reasons.Add('Random-looking file name, a common trick to hide a cheat.') }
    }

    # ---- Modrinth: is this the official file, or a copy that only uses a known name?
    # ($verified is set at the top; a Mojang-verified game jar keeps it)
    if (-not $r.Vanilla -and $r.LoaderFiles.Count) {
        # works offline: famous open-source mods are never obfuscated, so an obfuscated "lithium" / "sodium" is a cheat wearing its name
        $knownId = ([string]$r.ModId).ToLowerInvariant() -in $Script:KnownMods
        if ($knownId -and -not $Mr -and ($r.Obf.Count -or $r.Homoglyphs -ge 3 -or $r.BlankNames -ge 3 -or ($r.Classes -ge 30 -and $shortRatio -ge 0.5))) {
            $score += 50; $reasons.Add(('Says it is the open-source mod "{0}", but its code is obfuscated / hidden. The real {0} is not - this is a cheat using a famous mod''s name.' -f $r.ModId))
        }
        $idTxt =if ($r.ModId) { ' (mod id "{0}"{1})' -f $r.ModId, $(if ($r.ModName -and $r.ModName -ne $r.ModId) { ", name `"$($r.ModName)`"" } else { '' }) } else { '' }
        if ($Mr) {
            $verified = $true
            # an official file only stays flagged with hard cheat evidence; a client's name as plain text is a compatibility check
            $hard = $r.ClientPaths.Count -or $r.Layout -or $r.ModuleClasses.Count -or $r.Obf.Count -or $r.Homoglyphs -ge 3 -or $r.BlankNames -ge 3 -or $r.ClickInvokers.Count
            if (-not $hard -and $r.Clients.Count) {
                $score -= 100
                [void]$reasons.RemoveAll([Predicate[string]] { param($x) $x -like 'Known cheat client:*' })
                $reasons.Add(('Only mentions the name {0} as text (for example to check if that mod is installed); none of its code is inside.' -f (($r.Clients | Sort-Object) -join ', ')))
            }
            if (-not $hard -and $score -ge 70 -and $agentHits.Count) {
                $score = 40
                [void]$reasons.RemoveAll([Predicate[string]] { param($x) $x -like 'Pretends to be a mod*' })
                $reasons.Add('Official mod, not a known cheat - but it can change code or mods while the game runs. Ask what it is used for.')
            }
            if ($score -lt 70 -and -not ($score -eq 40 -and $r.AgentClass)) { $score = 0 }
            $reasons.Insert(0, ('VERIFIED: official Modrinth file of {0} {1}.' -f $Mr.Title, $Mr.Version))
        } elseif ($Script:ModrinthOnline) {
            $id = ([string]$r.ModId).ToLowerInvariant()
            $base = ([IO.Path]::GetFileNameWithoutExtension(($name -replace '\.disabled$', ''))).ToLowerInvariant() -replace '[^a-z0-9]', ''
            $nameClaim = $Script:KnownMods | Where-Object { $_.Length -ge 4 -and $base.StartsWith(($_ -replace '[^a-z0-9]', '')) -and $id -and -not $id.Replace('_', '-').Contains($_.Replace('_', '-')) -and -not $_.Replace('_', '-').Contains($id.Replace('_', '-')) } | Select-Object -First 1
            if ($nameClaim) {
                $score += 50; $reasons.Add(('File name says "{0}" but the mod inside is "{1}" - a disguised jar.' -f $nameClaim, $r.ModId))
            } elseif ($id -and $id -in $Script:KnownMods) {
                $score += 40; $reasons.Add(('Says it is a well-known mod{0}, but this exact file is NOT the official one on Modrinth: renamed, modified, or a cheat using its name.' -f $idTxt))
            } elseif ($name -notmatch '-[0-9a-f]{14,16}\.jar(\.disabled)?$') {   # Lunar's own extracted libraries end in a hash
                $reasons.Add(('Not an official Modrinth file{0} - could be from CurseForge, a launcher or a private build.' -f $idTxt))
            }
        }
    }

    # ---- Fabric API modules: Grim Client ships as a jar that looks like the Fabric API module "fabric-renderer-indigo"
    if (-not $r.Vanilla) {
        $id = ([string]$r.ModId).ToLowerInvariant()
        $plain = ($name -replace '(?i)\.disabled$', '').ToLowerInvariant()
        $nameMod = $Script:FabricModules | Where-Object { $plain -eq "$_.jar" -or ($plain.StartsWith("$_-") -and $plain.Substring($_.Length + 1) -match '^\d') } | Sort-Object Length -Descending | Select-Object -First 1
        $idMod = if ($id -in $Script:FabricModules) { $id } else { $null }
        if ($nameMod -and $nameMod -ne $id) {
            $score += 60
            if ($id) { $reasons.Add(('File name says it is the Fabric API module "{0}", but the mod inside is "{1}" - a disguise (Grim Client hides as fabric-renderer-indigo).' -f $nameMod, $r.ModId)) }
            else { $reasons.Add(('File name says it is the Fabric API module "{0}", but it is not a Fabric mod at all (no fabric.mod.json) - a disguise.' -f $nameMod)) }
        }
        $claim = if ($idMod) { $idMod } else { $nameMod }
        $inLunarDeps = $Path -match '(?i)\\\.lunarclient\\.*\\dependencies\\[^\\]+$'
        if ($claim) {
            # the real modules only contain FabricMC's own code
            $foreign = @($r.Packages.Keys | Where-Object { $_ -notmatch '^net/fabricmc(/|$)' } | Sort-Object { -$r.Packages[$_] })
            $nForeign = [int]($foreign | ForEach-Object { $r.Packages[$_] } | Measure-Object -Sum).Sum
            if ($nForeign) {
                $score += 80
                $reasons.Add(('Says it is the Fabric API module "{0}", but {1} of its {2} classes are NOT Fabric code (in {3}). The real module only has net/fabricmc classes - this is how Grim Client hides (as fabric-renderer-indigo).' -f $claim, $nForeign, $r.Classes, ((@($foreign | Select-Object -First 4)) -join ', ')))
            }
            $off = $Script:OfficialNested[[string]$r.Sha1]
            if ($off) {
                $verified = $true
                if ($score -lt 70) { $score = 0 }
                [void]$reasons.RemoveAll([Predicate[string]] { param($x) $x -like 'Not an official Modrinth file*' })
                $reasons.Insert(0, ('VERIFIED: byte-for-byte the module {0} {1} from inside the official {2}.' -f $off.Id, $off.Version, $off.From))
            } elseif ($claim -ne 'fabric-api' -and -not $Mr) {
                $twin = if ($r.ModVersion) { $Script:OfficialNestedVer[$id + '|' + $r.ModVersion] } else { $null }
                if ($twin) {
                    $score += 60; $reasons.Add(('Same module and version ({0} {1}) as the one inside the official Fabric API here, but this file is different - it was changed after release.' -f $r.ModId, $r.ModVersion))
                } elseif (-not $inLunarDeps) {
                    $score += 30; $reasons.Add(('Fabric API module "{0}" lies as its own jar in the mods folder. Fabric API brings its modules inside fabric-api.jar, so a loose copy is not needed - Grim Client hides under exactly this kind of name. Check where it came from.' -f $claim))
                } elseif ($Script:OfficialNested.Count) {
                    $reasons.Add(('Not the same file as the {0} inside the Fabric API here (other version {1}, maybe bundled by another mod).' -f $claim, $r.ModVersion))
                }
            }
        }
        # any other library that is byte-for-byte a jar from inside an official mod (Lunar extracts them, e.g. Kotlin for fabric-language-kotlin)
        $off2 = $Script:OfficialNested[[string]$r.Sha1]
        if ($off2 -and -not $claim -and -not $verified) {
            $verified = $true
            if ($score -lt 70) { $score = 0 }
            [void]$reasons.RemoveAll([Predicate[string]] { param($x) $x -like 'Not an official Modrinth file*' })
            $reasons.Insert(0, ('VERIFIED: byte-for-byte the jar {0} {1} from inside the official {2}.' -f $off2.Id, $off2.Version, $off2.From))
        }
        # Lunar extracts the jars it needs into ...\dependencies\ and always names them <name>-<hash>.jar
        if ($inLunarDeps -and $name -notmatch '-[0-9a-f]{14,16}\.jar(\.disabled)?$') {
            $score += 30; $reasons.Add('Lunar names every jar it extracts into its dependencies folder "<name>-<hash>.jar"; this one has no hash, so it was put there by hand. Lunar loads it like a mod.')
        }
    }

    # ---- faked file times (timestomp): the files inside a jar carry the time it was built, and nobody can download it before that
    try {
        $fi = Get-Item -LiteralPath $Path -Force
        if ($r.NewestEntry.Year -ge 2000) {
            $limit = $r.NewestEntry.AddDays(-2)
            if ($fi.LastWriteTime -lt $limit -or $fi.CreationTime -lt $limit) {
                $score += $(if ($verified) { 30 } else { 40 })
                $reasons.Add(('File times were set back (timestomp): the file says changed {0} / created {1}, but the jar was only built on {2} ({3}). A file cannot exist before it was built - someone made it look old.' -f $fi.LastWriteTime.ToString('yyyy-MM-dd HH:mm'), $fi.CreationTime.ToString('yyyy-MM-dd HH:mm'), $r.NewestEntry.ToString('yyyy-MM-dd HH:mm'), $r.NewestEntryName))
            }
        }
        $future = (Get-Date).AddDays(1)
        if ($fi.LastWriteTime -gt $future -or $fi.CreationTime -gt $future) {
            $score += 30; $reasons.Add(('File times are in the future (changed {0}, created {1}) - the clock or the time stamps were changed.' -f $fi.LastWriteTime.ToString('yyyy-MM-dd HH:mm'), $fi.CreationTime.ToString('yyyy-MM-dd HH:mm')))
        }
    } catch { }

    $verdict = if ($score -ge 70) { 'FLAGGED' } elseif ($score -ge 30) { 'SUSPICIOUS' } else { 'CLEAN' }
    if (-not $reasons.Count) { $reasons.Add("No cheat signatures in $($r.Classes) classes.") }
    return [pscustomobject]@{ Name = $name; Path = $Path; Verdict = $verdict; Score = $score; Reasons = @($reasons); Verified = $verified; ModId = $r.ModId; Changed = $(try { (Get-Item -LiteralPath $Path -Force).LastWriteTime.ToString('yyyy-MM-dd HH:mm') } catch { '' }) }
}

# which of these jars are byte-for-byte official Modrinth files?
function Get-OfficialJars([string[]]$Paths) {
    $ok = @{}; $sha = @{}
    foreach ($p in $Paths) { try { $sha[$p] = (Get-FileHash -LiteralPath $p -Algorithm SHA1 -ErrorAction Stop).Hash.ToLowerInvariant() } catch { } }
    $mr = Get-ModrinthInfo @($sha.Values)
    foreach ($p in $sha.Keys) { if ($mr[$sha[$p]]) { $ok[$p] = $true } }
    return $ok
}

function Get-ModResults([string]$Folder) {
    $files = Get-ChildItem -LiteralPath $Folder -File -Recurse -ErrorAction SilentlyContinue |
        Where-Object { $_.Extension -in '.jar', '.zip', '.disabled' -or $_.Name -match '\.jar\.' }
    $paths = [string[]]@($files | ForEach-Object FullName)
    if (-not $paths.Count) { return }
    [JarScanner]::StrongNames = [string[]]$Script:StrongModules
    $scans = [JarScanner]::ScanMany($paths, $Script:Clients, $Script:Modules, $Script:Inject, $Script:Obfuscators)
    $mr = Get-ModrinthInfo @($scans | ForEach-Object { $_.Sha1 })
    # jars inside official mods (the modules inside fabric-api.jar) become official too
    for ($i = 0; $i -lt $paths.Count; $i++) { $m = $mr[[string]$scans[$i].Sha1]; if ($m -and $scans[$i].NestedMods.Count) { Add-OfficialNested $scans[$i] ('{0} {1} (Modrinth)' -f $m.Title, $m.Version) } }
    $hasModule = @($scans | Where-Object { ([string]$_.ModId).ToLowerInvariant() -in $Script:FabricModules }).Count
    if ($hasModule -and -not $Script:OfficialNested.Count) {
        # only a Lunar "dependencies" folder was picked: the fabric-api jar lies one or two folders higher
        $up = @((Split-Path $Folder), (Split-Path (Split-Path $Folder))) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }
        $fa = [string[]]@($up | ForEach-Object { Get-ChildItem -LiteralPath $_ -File -Filter 'fabric-api*.jar' -ErrorAction SilentlyContinue } | ForEach-Object FullName | Select-Object -Unique)
        if ($fa.Count) {
            $fs = [JarScanner]::ScanMany($fa, $Script:Clients, $Script:Modules, $Script:Inject, $Script:Obfuscators)
            $fm = Get-ModrinthInfo @($fs | ForEach-Object { $_.Sha1 })
            foreach ($s in $fs) { $m = $fm[[string]$s.Sha1]; if ($m) { Add-OfficialNested $s ('{0} {1} (Modrinth)' -f $m.Title, $m.Version) } }
        }
    }
    for ($i = 0; $i -lt $paths.Count; $i++) {
        $mj = if ($scans[$i].Vanilla) { Get-MojangInfo $paths[$i] } else { $null }
        Test-ModJar $paths[$i] $scans[$i] $mr[[string]$scans[$i].Sha1] $mj
    }
}

# Game jars are compared with Mojang's own SHA-1 for that version (from Mojang's version manifest).
# A jar whose Mojang classes were patched in place cannot be seen by the class check, but its hash changes.
$Script:MojangManifest = $null; $Script:MojangVersions = @{}
function Get-MojangInfo([string]$JarPath) {
    try {
        # versions\<id>\<id>.jar - the id is the folder name; the version file may say which Mojang version it really is
        $id = Split-Path (Split-Path $JarPath) -Leaf
        $json = Join-Path (Split-Path $JarPath) "$id.json"
        if (Test-Path -LiteralPath $json) { $j = Get-Content -LiteralPath $json -Raw | ConvertFrom-Json; if ($j.jar) { $id = $j.jar } elseif ($j.inheritsFrom) { $id = $j.inheritsFrom } elseif ($j.id) { $id = $j.id } }
        # OneClient names the folder <minecraft>-<loader version>; the jar itself still has to match Mojang's hash
        if ($JarPath -match '(?i)\\Polyfrost\\OneClient\\metadata\\versions\\' -and $id -match '^(\d+(?:\.\d+)+)-[\d.]+$') { $id = $Matches[1] }
        if ($null -eq $Script:MojangManifest) {
            $Script:MojangManifest = try { Invoke-RestMethod 'https://piston-meta.mojang.com/mc/game/version_manifest_v2.json' -TimeoutSec 15 -UserAgent 'aeris-ss-tool/1.0' } catch { $false }
        }
        if (-not $Script:MojangManifest) { return @{ Id = $id; Offline = $true } }
        $v = $Script:MojangManifest.versions | Where-Object id -eq $id | Select-Object -First 1
        if (-not $v) { return @{ Id = $id; Unknown = $true } }   # not a Mojang version name (custom / renamed client)
        if (-not $Script:MojangVersions.ContainsKey($id)) { $Script:MojangVersions[$id] = Invoke-RestMethod $v.url -TimeoutSec 15 -UserAgent 'aeris-ss-tool/1.0' }
        $official = [string]$Script:MojangVersions[$id].downloads.client.sha1
        $local = (Get-FileHash -LiteralPath $JarPath -Algorithm SHA1).Hash.ToLowerInvariant()
        return @{ Id = $id; Official = $official; Local = $local; Match = ($official -eq $local) }
    } catch { return $null }
}

# Folders where Minecraft launchers keep mods and installed versions (hacked clients often live in "versions").
function Find-ModFolders {
    $roots = @(
        "$env:APPDATA\.minecraft", "$env:USERPROFILE\.lunarclient", "$env:APPDATA\.feather", "$env:USERPROFILE\curseforge\minecraft\Instances",
        "$env:APPDATA\ModrinthApp\profiles", "$env:APPDATA\com.modrinth.theseus\profiles", "$env:APPDATA\PrismLauncher\instances",
        "$env:APPDATA\.tlauncher", "$env:APPDATA\.technic\modpacks", "$env:APPDATA\.minecraft\.labymod", "$env:APPDATA\badlion client",
        "$env:USERPROFILE\.weave", "$env:APPDATA\MultiMC\instances", "$env:APPDATA\Polyfrost\OneClient"
    )
    $found = New-Object System.Collections.Generic.List[object]
    function Walk($dir, $depth) {
        foreach ($d in (Get-ChildItem -LiteralPath $dir -Directory -ErrorAction SilentlyContinue)) {
            # jarmods patch the game jar, agents / weave mods are injected into Lunar
            if ($d.Name -in 'mods', 'versions', 'jarmods', 'agents', 'coremods') {
                $jars = @(Get-ChildItem -LiteralPath $d.FullName -Filter *.jar -File -Recurse -ErrorAction SilentlyContinue).Count
                if ($jars) { $found.Add([pscustomobject]@{ Path = $d.FullName; Jars = $jars; Kind = $d.Name }) }
            } elseif ($depth -lt 4 -and $d.Name -notmatch '^(assets|libraries|logs|saves|screenshots|resourcepacks|shaderpacks|cache|natives|runtime|jre|jdk|webcache.*)$') {
                Walk $d.FullName ($depth + 1)
            }
        }
    }
    foreach ($r in $roots) { if (Test-Path -LiteralPath $r) { Walk $r 0 } }
    return @($found | Sort-Object Path -Unique)
}

# =====================================================================
#  Process analysis
# =====================================================================
if (-not ('CsMem' -as [type])) {
    Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class CsMem {
    [StructLayout(LayoutKind.Sequential)]
    public struct MBI {
        public IntPtr BaseAddress; public IntPtr AllocationBase; public int AllocationProtect; public int pad1;
        public long RegionSize; public int State; public int Protect; public int Type; public int pad2;
    }
    [DllImport("kernel32.dll", SetLastError = true)] public static extern IntPtr OpenProcess(int access, bool inherit, int pid);
    [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll")] public static extern int VirtualQueryEx(IntPtr h, IntPtr addr, out MBI info, int size);
    [DllImport("kernel32.dll")] public static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, int size, out int read);
}
'@
}

function Get-JavaProcesses {
    @(Get-CimInstance Win32_Process -Filter "Name='javaw.exe' OR Name='java.exe'" |
        ForEach-Object {
            $c = [string]$_.CommandLine
            $client = @('oneclient', 'lunar', 'badlion', 'feather', 'labymod', 'fabric', 'forge', 'quilt', 'neoforge', 'optifine') | Where-Object { $c -match $_ } | Select-Object -First 3
            [pscustomobject]@{ Id = $_.ProcessId; Name = $_.Name; CommandLine = $c; Path = $_.ExecutablePath; Client = ($client -join ', ') }
        })
}

# Which jar did a DLL in the game come from? Compared by content (SHA-1), so a renamed or swapped DLL is not trusted.
if (-not ('JarOrigin' -as [type])) {
    Add-Type -ReferencedAssemblies ([IO.Compression.ZipArchive].Assembly.Location), ([IO.Compression.ZipFile].Assembly.Location) -TypeDefinition @'
using System; using System.Collections.Generic; using System.IO; using System.IO.Compression; using System.Text; using System.Threading.Tasks;
public class JarOrigin {
    public Dictionary<string, List<string>> Owners = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
    public List<string> AgentJars = new List<string>();
    Dictionary<string, List<string>> want = new Dictionary<string, List<string>>(); HashSet<long> sizes = new HashSet<long>();
    static string Sha(byte[] b) { using (var h = System.Security.Cryptography.SHA1.Create()) return BitConverter.ToString(h.ComputeHash(b)); }
    static byte[] Bytes(ZipArchiveEntry e) { using (var s = e.Open()) using (var m = new MemoryStream()) { s.CopyTo(m); return m.ToArray(); } }
    static byte[] ReadShared(string p) { using (var f = new FileStream(p, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) using (var m = new MemoryStream()) { f.CopyTo(m); return m.ToArray(); } }
    void Zip(Stream s, string jar, int depth, ref bool agent) {
        using (var z = new ZipArchive(s, ZipArchiveMode.Read)) foreach (var e in z.Entries) {
            if (e.Length == 0 || e.Length > 256L * 1024 * 1024) continue;
            if (sizes.Contains(e.Length)) {
                List<string> hit;
                if (want.TryGetValue(Sha(Bytes(e)), out hit)) lock (Owners) foreach (var d in hit) { if (!Owners.ContainsKey(d)) Owners[d] = new List<string>(); if (!Owners[d].Contains(jar)) Owners[d].Add(jar); }
            }
            if (!agent && e.FullName.EndsWith(".class") && e.Length < 1024 * 1024) {
                string t = Encoding.GetEncoding(28591).GetString(Bytes(e));
                if (t.IndexOf("loadAgent", StringComparison.Ordinal) >= 0 || t.IndexOf("Launcher-Agent", StringComparison.Ordinal) >= 0) agent = true;
            }
            if (depth < 3 && e.FullName.EndsWith(".jar", StringComparison.OrdinalIgnoreCase)) { try { Zip(new MemoryStream(Bytes(e)), jar, depth + 1, ref agent); } catch (InvalidDataException) { } }
        }
    }
    public JarOrigin(string[] jars, string[] dlls) {
        foreach (var d in dlls) { try { var b = ReadShared(d); sizes.Add(b.Length); var h = Sha(b); if (!want.ContainsKey(h)) want[h] = new List<string>(); want[h].Add(d); } catch { } }
        Parallel.ForEach(jars, new ParallelOptions { MaxDegreeOfParallelism = Math.Max(1, Math.Min(4, Environment.ProcessorCount / 2)) }, j => {
            try { bool agent = false; using (var f = new FileStream(j, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) Zip(f, j, 0, ref agent); if (agent) lock (AgentJars) AgentJars.Add(j); } catch { }
        });
    }
}
'@
}
# value of a start option, also when the whole option is quoted ("-Dx=C:\a b")
function Get-ArgPath([string]$Cmd, [string]$Rx) {
    $m = [regex]::Match($Cmd, "(?i)`"$Rx([^`"]+)`"|$Rx(?:`"([^`"]+)`"|([^\s`"]+))")
    if ($m.Success) { ($m.Groups[1].Value + $m.Groups[2].Value + $m.Groups[3].Value) }
}
$Script:OriginCache = @{}
$Script:OneClientMods = '(?i)\\AppData\\Roaming\\Polyfrost\\OneClient\\(clusters\\[^\\]+|metadata\\packages)\\mods\\'
function Get-GameOrigin($Game) {
    $key = '{0}|{1}' -f $Game.ProcessId, $Game.CreationDate
    if ($Script:OriginCache.ContainsKey($key)) { return $Script:OriginCache[$key] }
    $res = @{ Dlls = @{}; AgentMods = @() }
    try {
        $cmd = [string]$Game.CommandLine
        $cp = @((Get-ArgPath $cmd '\s-(?:cp|classpath)\s+') -split ';' | Where-Object { $_ -match '(?i)\.jar$' -and (Test-Path -LiteralPath $_) })
        $gd = Get-ArgPath $cmd '--gameDir\s+'
        $dirs = @((Get-ArgPath $cmd '-Dfabric\.modsFolder='), $(if ($gd) { Join-Path $gd 'mods' })) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }
        $jars = @($dirs | ForEach-Object { Get-ChildItem -LiteralPath $_ -Filter *.jar -File -Recurse -ErrorAction SilentlyContinue } | ForEach-Object FullName)
        $javaDir = if ($Game.ExecutablePath) { Split-Path (Split-Path $Game.ExecutablePath) } else { '?' }
        $dlls = @((Get-Process -Id $Game.ProcessId).Modules | ForEach-Object FileName | Where-Object { $_ -and -not $_.StartsWith($env:WINDIR, 'OrdinalIgnoreCase') -and -not $_.StartsWith($javaDir, 'OrdinalIgnoreCase') })
        $o = New-Object JarOrigin ([string[]]@($cp + $jars | Select-Object -Unique)), ([string[]]$dlls)
        $sha = @{}
        foreach ($j in @($o.Owners.Values | ForEach-Object { $_ }) + @($o.AgentJars) | Select-Object -Unique) { if ($j -notin $cp) { $sha[$j] = (Get-FileHash -LiteralPath $j -Algorithm SHA1).Hash.ToLowerInvariant() } }
        $mr = Get-ModrinthInfo @($sha.Values)
        foreach ($d in $o.Owners.Keys) {
            # a jar that is official wins, so a copy in another mod does not matter: the bytes are the same
            $best = $null
            foreach ($j in $o.Owners[$d]) {
                $m = if ($sha[$j]) { $mr[$sha[$j]] } else { $null }
                if ($m) { $best = @{ Trusted = $true; Text = ('the official mod {0} {1} (same file as inside its jar)' -f $m.Title, $m.Version) }; break }
                if ($j -in $cp -and $j -match '(?i)\\libraries\\') { $best = @{ Trusted = $true; Text = ('the Minecraft library ' + [IO.Path]::GetFileName($j)) }; break }
                $best = @{ Trusted = $false; Text = ('{0}, which is not an official Modrinth file - check this jar' -f [IO.Path]::GetFileName($j)) }
            }
            $res.Dlls[$d] = $best
        }
        $res.AgentMods = @($o.AgentJars | Where-Object { $sha[$_] -and $mr[$sha[$_]] } | ForEach-Object { $mr[$sha[$_]].Title } | Sort-Object -Unique)
    } catch { }
    $Script:OriginCache[$key] = $res
    return $res
}
# official mods that load a Java agent themselves, but only when it was loaded before the game window (cheats are injected later)
function Get-EarlyAgentMods($Game, [string[]]$Modules) {
    $at = [array]::IndexOf($Modules, 'instrument.dll'); $win = -1
    for ($i = 0; $i -lt $Modules.Count; $i++) { if ($Modules[$i] -match '^(glfw|lwjgl)') { $win = $i; break } }
    if ($win -lt 0 -or $at -gt $win) { return }
    (Get-GameOrigin $Game).AgentMods
}

function Test-JavaProcess([int]$ProcId, [bool]$Deep) {
    $out = New-Object System.Collections.Generic.List[object]
    $add = { param($level, $text) $out.Add([pscustomobject]@{ Level = $level; Text = $text }) }
    $cim = Get-CimInstance Win32_Process -Filter "ProcessId=$ProcId"
    if (-not $cim) { & $add 'ERROR' "Process $ProcId is gone."; return , $out }
    $cmd = [string]$cim.CommandLine
    $javaDir = if ($cim.ExecutablePath) { Split-Path (Split-Path $cim.ExecutablePath) } else { '' }

    # ---- start command: how the game was started
    & $add 'INFO' ('Executable: ' + $cim.ExecutablePath)
    # who started the game: normally a launcher; cheat loaders start Minecraft themselves
    $parent = Get-CimInstance Win32_Process -Filter "ProcessId=$($cim.ParentProcessId)"
    if (-not $parent -or $parent.CreationDate -gt $cim.CreationDate) { & $add 'INFO' 'Started by: the launcher is already closed.' }
    elseif ($parent.Name -match '(?i)lunar|minecraft|badlion|feather|labymod|prism|multimc|polymc|curseforge|overwolf|modrinth|theseus|tlauncher|technic|atlauncher|gdlauncher|sklauncher|^javaw?\.exe$') { & $add 'INFO' ('Started by: ' + $parent.Name) }
    elseif ($parent.Name -match '(?i)^oneclient' -and $parent.ExecutablePath -match '(?i)\\OneClient\\[^\\]+$' -and (Get-SignState $parent.ExecutablePath) -eq 'Valid') { & $add 'INFO' ('Started by: ' + $parent.Name + ' (OneClient launcher by Polyfrost, valid signature)') }
    else { & $add 'WARNING' ('Minecraft was started by {0} ({1}), not by a launcher. Cheat loaders start the game themselves.' -f $parent.Name, $parent.ExecutablePath) }
    $agents = @([regex]::Matches($cmd, '-javaagent:("[^"]+"|\S+)') | ForEach-Object { $_.Groups[1].Value.Trim('"') -replace '=.*$', '' })
    foreach ($a in $agents) {
        $lvl = if ($a -match '(?i)authlib|log4j|jmx|newrelic|yourkit|jprofiler|essential|lunar|badlion|feather|labymod') { 'WARNING' } else { 'FLAGGED' }
        if ($a -match '(?i)\\(temp|tmp|downloads|desktop)\\') { $lvl = 'FLAGGED' }
        & $add $lvl "Java agent loaded at start: $a  (agents can change the game's code while it runs)"
        if (-not (Test-Path -LiteralPath $a)) { & $add 'FLAGGED' "The agent jar $a was DELETED after the game started (self-destruct)." }
        elseif ($a -match '(?i)\.jar$') {
            # open the agent itself: what does it contain, where did it come from?
            $r = Test-ModJar $a $null
            if ($r.Verdict -ne 'CLEAN') { & $add 'FLAGGED' ('Agent jar {0} is {1}: {2}' -f [IO.Path]::GetFileName($a), $r.Verdict, (($r.Reasons | Select-Object -First 3) -join ' / ')) }
            $zone = Get-Content -LiteralPath $a -Stream Zone.Identifier -ErrorAction SilentlyContinue
            $url = (($zone | Where-Object { $_ -match '^(HostUrl|ReferrerUrl)=https?:' }) -replace '^\w+=', '' -replace '[\x00\s]+$', '') | Select-Object -First 1
            if ($url) { & $add 'WARNING' ('Agent jar was downloaded from ' + $url.Trim()) }
        }
    }
    if ($cmd -match '-agentlib:jdwp|-Xrunjdwp|-Xdebug') { & $add 'FLAGGED' 'Java debugger interface is open (jdwp): it lets another program change the game while it runs.' }
    elseif ($cmd -match '-agentlib:|-agentpath:') { & $add 'FLAGGED' 'Native agent loaded at start (-agentlib / -agentpath).' }
    # classpath: jars the game was started with
    $cp = [regex]::Match($cmd, '(?i)\s-(?:cp|classpath)\s+("[^"]+"|\S+)')
    if ($cp.Success) {
        $gone = 0; $odd = 0
        foreach ($e in ($cp.Groups[1].Value.Trim('"') -split ';')) {
            if (-not $e -or $e -match '\*$') { continue }
            if ($e -match '(?i)\\(temp|tmp|downloads|desktop)\\' -and $odd -lt 5) { $odd++; & $add 'FLAGGED' "Game classpath contains a jar from a temp / download folder: $e" }
            if (-not (Test-Path -LiteralPath $e) -and $gone -lt 5) { $gone++; & $add 'FLAGGED' "A jar the game was started with is DELETED now (self-destruct?): $e" }
        }
    }
    if ($cmd -match '-Xbootclasspath') { & $add 'WARNING' 'Boot classpath changed (-Xbootclasspath): code loaded before the game.' }
    # extra mods loaded from outside the mods folder (Fabric -Dfabric.addMods, Forge 1.8.9 coremods, a moved Lunar mods folder)
    foreach ($m in [regex]::Matches($cmd, '(?i)-D(fabric\.addMods|fml\.coreMods\.load|ichor\.fabric\.localModPath)=("[^"]+"|\S+)')) {
        $k = $m.Groups[1].Value; $v = $m.Groups[2].Value.Trim('"')
        if ($k -match 'localModPath') {
            if ($v -notmatch '(?i)\\\.lunarclient\\profiles\\') { & $add 'FLAGGED' "Lunar loads its mods from an unusual folder: $v" } else { & $add 'INFO' "Lunar mods folder: $v" }
            continue
        }
        & $add 'FLAGGED' ('-D{0}={1}: loads extra mods / code that are NOT in the mods folder.' -f $k, $v)
        foreach ($p in ($v -split ';')) {
            $p = $p.TrimStart('@')
            if (-not $p) { continue }
            if (-not (Test-Path -LiteralPath $p)) { & $add 'FLAGGED' "  $p is gone now (deleted after the start?)"; continue }
            $items = if (Test-Path -LiteralPath $p -PathType Container) { @(Get-ModResults $p) } elseif ($p -match '(?i)\.jar$') { @(Test-ModJar $p $null) } else { @() }
            foreach ($r in $items) { if ($r.Verdict -ne 'CLEAN') { & $add 'FLAGGED' ('  {0} is {1}: {2}' -f $r.Name, $r.Verdict, (($r.Reasons | Select-Object -First 2) -join ' / ')) } }
        }
    }
    $mf = Get-ArgPath $cmd '-Dfabric\.modsFolder='
    if ($mf) {
        if ($mf -match '(?i)\\AppData\\Roaming\\Polyfrost\\OneClient\\clusters\\[^\\]+\\mods\\?$') { & $add 'INFO' "OneClient mods folder: $mf" }
        else {
            & $add 'WARNING' "Fabric loads its mods from another folder: $mf"
            if (Test-Path -LiteralPath $mf) { foreach ($r in @(Get-ModResults $mf)) { if ($r.Verdict -ne 'CLEAN') { & $add 'FLAGGED' ('  {0} is {1}: {2}' -f $r.Name, $r.Verdict, (($r.Reasons | Select-Object -First 2) -join ' / ')) } } }
        }
    }
    if ($cmd -match 'EnableDynamicAgentLoading|-XX:\+StartAttachListener') { & $add 'WARNING' 'Dynamic agent loading / attach listener enabled.' }
    foreach ($h in (Find-Hits $cmd $Script:Clients)) { & $add 'FLAGGED' "Cheat client in the start command: $h" }
    foreach ($m in [regex]::Matches($cmd, '(?i)--gameDir\s+("[^"]+"|\S+)')) { & $add 'INFO' ('Game folder: ' + $m.Groups[1].Value.Trim('"')) }
    foreach ($m in [regex]::Matches($cmd, '(?i)--version\s+("[^"]+"|\S+)')) {
        $v = $m.Groups[1].Value.Trim('"')
        $hit = Find-Hits $v $Script:Clients
        if ($hit.Count) { & $add 'FLAGGED' "Started version is a cheat client: $v" } else { & $add 'INFO' "Version: $v" }
    }
    $launcher = @('oneclient', 'lunar', 'badlion', 'feather', 'labymod', 'fabric', 'forge', 'quilt', 'neoforge') | Where-Object { $cmd -match $_ } | Select-Object -First 3
    if ($launcher) { & $add 'INFO' ('Loader / client: ' + ($launcher -join ', ')) }

    # ---- loaded DLLs: injectors show up here
    try {
        $mods = (Get-Process -Id $ProcId).Modules
        & $add 'INFO' ("{0} DLLs loaded in the process." -f $mods.Count)
        # Java's own DLLs that show how code got in while the game runs
        $jdll = @($mods | ForEach-Object { [IO.Path]::GetFileName([string]$_.FileName).ToLowerInvariant() })
        if ('instrument.dll' -in $jdll) {
            if ($agents.Count) { & $add 'INFO' 'instrument.dll loaded (belongs to the -javaagent above).' }
            elseif ($early = Get-EarlyAgentMods $cim $jdll) { & $add 'INFO' ('instrument.dll was loaded before the game window opened, and these official mods load such an agent themselves: {0}. An agent attached later cannot be told apart here - the deep memory scan looks for client names.' -f ($early -join ', ')) }
            else { & $add 'FLAGGED' 'A Java agent was ATTACHED while the game was running (instrument.dll is loaded but the game was started without -javaagent). This is how injection clients get in.' }
        }
        if ('jdwp.dll' -in $jdll) { & $add 'FLAGGED' 'Java debugger (jdwp.dll) is loaded in the game: another program can change its code.' }
        if ('attach.dll' -in $jdll) { & $add 'WARNING' 'attach.dll is loaded: the game itself used the Java attach API (used to inject agents into Java programs).' }
        foreach ($m in $mods) {
            $p = $m.FileName
            if (-not $p) { continue }
            $file = [IO.Path]::GetFileName($p)
            $inWin = $p.StartsWith($env:WINDIR, [StringComparison]::OrdinalIgnoreCase)
            $inJava = $javaDir -and $p.StartsWith($javaDir, [StringComparison]::OrdinalIgnoreCase)
            # Minecraft unpacks its own native libraries (LWJGL, OpenAL, JNA) into a temp folder: those are normal.
            $gameNative = $file -match '(?i)^(lwjgl|liblwjgl|glfw|openal|jemalloc|jnidispatch|jinput|tinyfd|libglfw|SAPIWrapper|nfd|stb|discord_game_sdk)'
            # Overlays and customisation tools that hook into every program on the PC.
            $overlay = $p -match '(?i)\\(windhawk|nvidia|amd|ati technologies|intel|discord|obs-studio|obs|steam|overwolf|medal|rtss|rivatuner|msi afterburner|razer|logitech|lghub|wallpaper engine|translucenttb)\\|\\Microsoft\\|\\Common Files\\'
            $badPlace = $p -match '(?i)\\(temp|tmp|downloads|desktop|recycle\.bin)\\'
            $sig = $null
            try { $sig = (Get-AuthenticodeSignature -LiteralPath $p).Status } catch { }
            $nameHit = Find-Hits $file ($Script:Clients + @('inject', 'cheat', 'hack', 'bypass', 'clicker', 'vape', 'aimbot', 'killaura'))
            if ($gameNative -and -not $nameHit.Count) { continue }
            if ($overlay -and -not $nameHit.Count) {
                if ($p -match '(?i)\\windhawk\\') { & $add 'INFO' "Windhawk mod in the process (PC customisation, not a cheat): $file" }
                continue
            }
            if ($nameHit.Count) {
                & $add 'FLAGGED' "Suspicious DLL inside Minecraft: $p  (name matches: $($nameHit -join ', '))"
            } elseif (($badPlace -or (-not $inWin -and -not $inJava -and $sig -ne 'Valid')) -and ($own = (Get-GameOrigin $cim).Dlls[$p])) {
                & $add $(if ($own.Trusted) { 'INFO' } else { 'WARNING' }) ('DLL unpacked by {0}: {1}' -f $own.Text, $p)
            } elseif ($badPlace) {
                & $add 'FLAGGED' "DLL loaded from a temp / download folder: $p  (typical for injectors)"
            } elseif (-not $inWin -and -not $inJava -and $sig -ne 'Valid') {
                & $add 'WARNING' "Unsigned DLL from outside Java and Windows: $p"
            }
        }
    } catch {
        & $add 'WARNING' ('Could not read the loaded DLLs (' + $_.Exception.Message + '). Run as administrator.')
    }

    # ---- optional: search the game's memory for client strings
    if ($Deep) {
        # only words that never appear in vanilla Minecraft; "reach", "velocity" or "scaffold" are in the game itself
        $sigs = $Script:Clients + @('killaura', 'aimassist', 'autoclicker', 'triggerbot', 'legitaura', 'chesstealer', 'cheststealer', 'aimbot', 'wallhack')
        $found = Search-ProcessMemory $ProcId $sigs
        if ($found -is [string]) { & $add 'WARNING' $found }
        else {
            & $add 'INFO' ('Memory scanned: {0} MB' -f $found.MB)
            foreach ($k in $found.Hits.Keys) {
                $lvl = if ($k -in $Script:Clients) { 'FLAGGED' } else { 'WARNING' }
                & $add $lvl ("Found in game memory: '{0}' ({1}x)" -f $k, $found.Hits[$k])
            }
            foreach ($k in $found.Files.Keys) { & $add 'WARNING' ("File name in game memory: '{0}' ({1}x)" -f $k, $found.Files[$k]) }
            if (-not $found.Hits.Count) { & $add 'CLEAN' 'No cheat client strings found in the scanned memory.' }
        }
    }
    if (-not ($out | Where-Object { $_.Level -in 'FLAGGED', 'WARNING' })) { & $add 'CLEAN' 'Nothing suspicious in start command and loaded DLLs.' }
    return , $out
}

function Search-ProcessMemory([int]$ProcId, [string[]]$Sigs) {
    $h = [CsMem]::OpenProcess(0x0410, $false, $ProcId)   # QUERY_INFORMATION | VM_READ
    if ($h -eq [IntPtr]::Zero) { return 'Could not open the game memory. Run this tool as administrator.' }
    $found = @{}; $files = @{}
    $fileRx = New-Object regex '[\w\-. ]{0,60}(aimbot|wallhack|killaura|triggerbot|autoclicker|aimassist)[\w\-. ]{0,40}\.(exe|jar|dll|zip|rar|ahk)\b'
    $patterns = foreach ($s in $Sigs) {
        @{ Sig = $s; A = $s.ToLower(); U = $Latin1.GetString([Text.Encoding]::Unicode.GetBytes($s.ToLower())) }
    }
    $addr = [long]0; $total = [long]0; $cap = 1.5GB; $sw = [Diagnostics.Stopwatch]::StartNew()
    $buf = New-Object byte[] (4MB)
    try {
        while ($total -lt $cap -and $sw.Elapsed.TotalSeconds -lt 60) {
            $mbi = New-Object CsMem+MBI
            if ([CsMem]::VirtualQueryEx($h, [IntPtr]$addr, [ref]$mbi, [Runtime.InteropServices.Marshal]::SizeOf($mbi)) -eq 0) { break }
            $size = $mbi.RegionSize
            $readable = $mbi.State -eq 0x1000 -and ($mbi.Protect -band 0xEE) -and -not ($mbi.Protect -band 0x101)
            if ($readable -and $size -lt 512MB) {
                $off = [long]0
                while ($off -lt $size -and $total -lt $cap) {
                    $len = [int][Math]::Min($buf.Length, $size - $off)
                    $read = 0
                    if ([CsMem]::ReadProcessMemory($h, [IntPtr]($addr + $off), $buf, $len, [ref]$read) -and $read -gt 0) {
                        $lower = $Latin1.GetString($buf, 0, $read).ToLowerInvariant()
                        foreach ($p in $patterns) {
                            $c = 0; $i = $lower.IndexOf($p.A, [StringComparison]::Ordinal)
                            while ($i -ge 0 -and $c -lt 50) { $c++; $i = $lower.IndexOf($p.A, $i + 1, [StringComparison]::Ordinal) }
                            $i = $lower.IndexOf($p.U, [StringComparison]::Ordinal)
                            while ($i -ge 0 -and $c -lt 100) { $c++; $i = $lower.IndexOf($p.U, $i + 1, [StringComparison]::Ordinal) }
                            if ($c) { $found[$p.Sig] = [int]$found[$p.Sig] + $c }
                        }
                        foreach ($m in $fileRx.Matches($lower)) { $fn = $m.Value.Trim(); if ($files.Count -lt 40 -or $files.ContainsKey($fn)) { $files[$fn] = [int]$files[$fn] + 1 } }
                        $total += $read
                    }
                    $off += $len
                }
            }
            $addr += [Math]::Max($size, 4096)
            if ($addr -ge 0x7FFFFFFFFFFF) { break }
        }
    } finally {
        [void][CsMem]::CloseHandle($h)
    }
    return @{ Hits = $found; Files = $files; MB = [int]($total / 1MB) }
}

# =====================================================================
#  System check: running tools, files, recently run programs
# =====================================================================
function Get-ToolLevel([string]$Text) {
    $t = $Text.ToLowerInvariant() -replace '[\s_.-]', ''
    # anti-cheat software and this tool itself contain "cheat" too
    if ($t -match 'anticheat|battleye|vanguard|vgtray|vgc|faceit|punkbuster|equ8|ricochet|cheatscanner|minecraftcheatscanner|cheatscan|liquidsstool|aerissstool') { return $null }
    foreach ($lvl in $Script:Tools.Keys) {
        foreach ($w in $Script:Tools[$lvl]) {
            if ($t.Contains(($w -replace '[\s_.-]', ''))) { return @($lvl, $w) }
        }
    }
    foreach ($c in $Script:Clients) { if ($t.Contains(($c -replace '[\s_.-]', ''))) { return @('FLAGGED', $c) } }
    return $null
}

function Test-System {
    $out = New-Object System.Collections.Generic.List[object]
    $add = { param($level, $area, $text) $out.Add([pscustomobject]@{ Level = $level; Area = $area; Text = $text }) }

    # ---- running programs
    $seen = @{}
    foreach ($p in (Get-CimInstance Win32_Process)) {
        $key = [string]$p.Name + '|' + [string]$p.ExecutablePath
        if ($seen[$key]) { continue }; $seen[$key] = 1
        $hit = Get-ToolLevel ([string]$p.Name + ' ' + [IO.Path]::GetFileName([string]$p.ExecutablePath))
        if ($hit) { & $add $hit[0] 'Running' ("{0} (PID {1}) matches '{2}'  {3}" -f $p.Name, $p.ProcessId, $hit[1], $p.ExecutablePath) }
    }

    # ---- suspicious files in typical places
    $places = @(
        @{ Name = 'Downloads'; Path = Join-Path $env:USERPROFILE 'Downloads'; Depth = 1 },
        @{ Name = 'Desktop'; Path = [Environment]::GetFolderPath('Desktop'); Depth = 1 },
        @{ Name = 'Documents'; Path = [Environment]::GetFolderPath('MyDocuments'); Depth = 0 },
        @{ Name = 'Temp'; Path = $env:TEMP; Depth = 0 },
        @{ Name = 'AppData'; Path = $env:APPDATA; Depth = 0 }
    )
    foreach ($pl in $places) {
        if (-not $pl.Path -or -not (Test-Path -LiteralPath $pl.Path)) { continue }
        $items = Get-ChildItem -LiteralPath $pl.Path -Recurse -Depth $pl.Depth -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.PSIsContainer -or $_.Extension -in '.exe', '.jar', '.dll', '.zip', '.rar', '.7z', '.ahk', '.bat', '.msi' }
        foreach ($i in $items) {
            $hit = Get-ToolLevel $i.Name
            if (-not $hit) { continue }
            $when = $i.LastWriteTime.ToString('yyyy-MM-dd HH:mm')
            $lvl = if ($hit[0] -eq 'FLAGGED' -and $i.Extension -in '.exe', '.jar', '.dll', '.ahk') { 'FLAGGED' } else { 'WARNING' }
            & $add $lvl $pl.Name ("{0}  matches '{1}', changed {2}" -f $i.FullName, $hit[1], $when)
        }
    }

    # ---- settings left behind by cheat clients: the config folder stays when the jar is deleted,
    #      and its "last changed" time says when the cheat was last running
    try {
        $games = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($g in "$env:APPDATA\.minecraft", "$env:APPDATA\.feather", "$env:APPDATA\.tlauncher") { if (Test-Path -LiteralPath $g) { [void]$games.Add($g) } }
        foreach ($fo in @(Find-ModFolders | Where-Object Kind -eq 'mods')) { $gd = Split-Path $fo.Path; if ($gd -and (Test-Path -LiteralPath $gd)) { [void]$games.Add($gd) } }
        # folder names cheat clients use for their settings (short names that are not in the client list)
        $cfgNames = '^(wurst|meteorclient|liquidbounce|fdpclient|cyemer|prestige|prestigeclient|grimclient|thunderhack|rusherhack|bleachhack|aristois|novoline|tenacity|astolfo|exhibition|konas|kamiblue|catlean|nursultan|wexside|akrien|voil|apexx|scrimclient)$'
        $strongFlat = @($Script:StrongModules | ForEach-Object { $_ -replace '[\s_.-]', '' } | Select-Object -Unique)
        $modsIn = { param($file)
            if ($file.Length -gt 2MB -or $file.Extension -notmatch '^(\.(json|json5|txt|cfg|toml|properties|ya?ml|conf|ini|xml|nbt))?$') { return @() }
            $flat = try { ([IO.File]::ReadAllText($file.FullName)).ToLowerInvariant() -replace '[\s_.-]', '' } catch { '' }
            @($strongFlat | Where-Object { $flat.Contains($_) }) }
        $done = @{}; $nChecked = 0
        foreach ($gd in $games) {
            $top = @(Get-ChildItem -LiteralPath $gd -Force -ErrorAction SilentlyContinue)
            $cfg = @(Get-ChildItem -LiteralPath (Join-Path $gd 'config') -Force -ErrorAction SilentlyContinue)
            foreach ($i in ($top + $cfg)) {
                if ($done.ContainsKey($i.FullName)) { continue }; $done[$i.FullName] = 1
                $flatName = ($(if ($i.PSIsContainer) { $i.Name } else { $i.BaseName })).ToLowerInvariant() -replace '[\s_.-]', ''
                $byName = $flatName -match $cfgNames -or (Find-Hits $i.Name $Script:Clients).Count -gt 0
                $inConfig = $cfg -contains $i
                if (-not $byName -and -not $inConfig) { continue }   # only the config folder is read; other game folders only by name
                $files = if ($i.PSIsContainer) { @(Get-ChildItem -LiteralPath $i.FullName -Recurse -Depth 3 -File -Force -ErrorAction SilentlyContinue | Select-Object -First 300) } else { @($i) }
                $found = @{}; $newest = $i.LastWriteTime; $best = $null; $bestN = 0
                foreach ($f in $files) {
                    $nChecked++
                    if ($f.LastWriteTime -gt $newest) { $newest = $f.LastWriteTime }
                    $m = & $modsIn $f
                    foreach ($x in $m) { $found[$x] = 1 }
                    if ($m.Count -gt $bestN) { $bestN = $m.Count; $best = $f }
                }
                if (-not $byName -and $found.Count -lt 3) { continue }
                $modTxt = if ($found.Count) { ' Cheat modules in its settings: ' + ((@($found.Keys | Sort-Object) | Select-Object -First 12) -join ', ') + $(if ($best -and $best.FullName -ne $i.FullName) { ' (e.g. in ' + $best.Name + ', changed ' + $best.LastWriteTime.ToString('yyyy-MM-dd HH:mm') + ')' } else { '' }) + '.' } else { '' }
                $why = if ($byName) { 'Settings of a cheat client' } else { 'Settings file full of cheat modules' }
                & $add 'FLAGGED' 'Cheat configs' ('{0} left behind: {1} - last changed {2}.{3} These stay when the cheat jar is deleted; the time shows when it was last used.' -f $why, $i.FullName, $newest.ToString('yyyy-MM-dd HH:mm'), $modTxt)
            }
        }
        & $add 'INFO' 'Cheat configs' ('Looked for cheat settings in {0} game folder(s), {1} file(s) read.' -f $games.Count, $nChecked)
    } catch { & $add 'INFO' 'Cheat configs' ('Could not check: ' + $_.Exception.Message) }

    # ---- programs that ran recently (Windows Prefetch, admin only)
    $pf = Join-Path $env:WINDIR 'Prefetch'
    try {
        $files = Get-ChildItem -LiteralPath $pf -Filter *.pf -ErrorAction Stop
        $n = 0
        foreach ($f in $files) {
            $exe = $f.Name -replace '-[0-9A-F]{8}\.pf$', ''
            $hit = Get-ToolLevel $exe
            if ($hit) { $n++; & $add $hit[0] 'Ran recently' ("{0} was started, last {1} (matches '{2}')" -f $exe, $f.LastWriteTime.ToString('yyyy-MM-dd HH:mm'), $hit[1]) }
        }
        & $add 'INFO' 'Ran recently' ("Checked {0} programs in the Windows Prefetch." -f $files.Count)
    } catch {
        & $add 'INFO' 'Ran recently' 'Prefetch (list of recently started programs) needs administrator rights.'
    }

    # ---- autostart and scheduled tasks: tools that start with Windows
    try {
        foreach ($s in @(Get-CimInstance Win32_StartupCommand)) {
            $c = [string]$s.Command
            $exe = if ($c -match '^"([^"]+)"') { $Matches[1] } else { ($c -split '\s')[0] }
            $hit = Get-ToolLevel ([string]$s.Name + ' ' + [IO.Path]::GetFileName($exe))
            if ($hit) { & $add $hit[0] 'Autostart' ("{0} starts with Windows: {1} (matches '{2}')" -f $s.Name, $c, $hit[1]) }
        }
        foreach ($t in @(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -notlike '\Microsoft\*' })) {
            foreach ($a in @($t.Actions)) {
                $x = [string]$a.Execute
                if (-not $x) { continue }
                $hit = Get-ToolLevel ($t.TaskName + ' ' + [IO.Path]::GetFileName($x.Trim('"')))
                if ($hit) { & $add $hit[0] 'Autostart' ("Scheduled task {0} runs {1} {2} (matches '{3}')" -f $t.TaskName, $x, $a.Arguments, $hit[1]) }
            }
        }
    } catch { }

    # ---- recycle bin: deleted cheat files
    try {
        $shell = New-Object -ComObject Shell.Application
        foreach ($item in $shell.NameSpace(10).Items()) {
            $hit = Get-ToolLevel $item.Name
            if ($hit) { & $add 'WARNING' 'Recycle bin' ("Deleted: {0} (matches '{1}')" -f $item.Name, $hit[1]) }
        }
    } catch { }

    # ---- click scripts: an autoclicker does not need a cheat program - an AutoHotkey script or a mouse-software
    #      Lua script / macro that repeats the left click does the same, and the file names look harmless
    try {
        $lat = [Text.Encoding]::GetEncoding(28591)
        $readText = { param([string]$p) try { $fs = New-Object IO.FileStream($p, 'Open', 'Read', 'ReadWrite, Delete'); $buf = New-Object byte[] ([Math]::Min($fs.Length, 8MB)); [void]$fs.Read($buf, 0, $buf.Length); $fs.Close(); $lat.GetString($buf) } catch { '' } }
        # AutoHotkey: script files in the usual places + the script of every running AutoHotkey
        $ahkRoots = if ($Script:ClickRoots) { $Script:ClickRoots } else { @((Join-Path $env:USERPROFILE 'Downloads'), [Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('MyDocuments'), (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'), $env:TEMP) }
        $ahk = @{}
        foreach ($r in $ahkRoots) { if ($r -and (Test-Path -LiteralPath $r)) { Get-ChildItem -LiteralPath $r -Recurse -Depth 3 -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)\.ahk$' } | Select-Object -First 500 | ForEach-Object { $ahk[$_.FullName] = 'file' } } }
        foreach ($p in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)autohotkey' })) {
            foreach ($m in [regex]::Matches([string]$p.CommandLine, '"([^"]+\.ahk)"|(\S+\.ahk)')) { $ahk[$m.Groups[1].Value + $m.Groups[2].Value] = "running now (PID $($p.ProcessId))" }
        }
        $nAhk = 0
        foreach ($f in $ahk.Keys) {
            $t = & $readText $f; if (-not $t) { continue }; $nAhk++
            $click = $t -match '(?im)^\s*(Click\b|MouseClick\b|Send(Input|Play|Event)?[\s,(]+[^\r\n]*\{\s*(L|R)?Button|ControlClick\b|DllCall\([^\r\n]*mouse_event)'
            $loop = $t -match '(?im)\b(Loop\b|While\b|SetTimer\b)'
            if (-not ($click -and $loop)) { continue }
            $why = New-Object System.Collections.Generic.List[string]
            if ($t -match '(?i)GetKeyState\(\s*"?[LR]Button|GetKeyState,\s*\w+,\s*[LR]Button|~?\*?[LR]Button::') { $why.Add('clicks while a mouse button is held') }
            if ($t -match '(?i)\bRandom\b') { $why.Add('random delays (to look human)') }
            if ($t -match '(?i)javaw|minecraft|lunar|badlion|feather') { $why.Add('made for Minecraft') }
            $lvl = if ($why.Count) { 'FLAGGED' } else { 'WARNING' }
            $st = if ($ahk[$f] -ne 'file') { ', ' + $ahk[$f] } else { ', changed ' + (Get-Item -LiteralPath $f -Force).LastWriteTime.ToString('yyyy-MM-dd HH:mm') }
            & $add $lvl 'Click scripts' ('AutoHotkey script that clicks in a loop (autoclicker){0}: {1}{2}' -f $(if ($why.Count) { ' - ' + ($why -join ', ') } else { '' }), $f, $st)
        }
        # Logitech G HUB / Gaming Software: Lua scripts and macros live in the settings database / profiles
        $lg = if ($Script:GHubFiles) { $Script:GHubFiles } else { @("$env:LOCALAPPDATA\LGHUB\settings.db", "$env:LOCALAPPDATA\LGHUB\settings.db-wal") + @(Get-ChildItem -LiteralPath "$env:LOCALAPPDATA\LGHUB\scripts", "$env:LOCALAPPDATA\Logitech\Logitech Gaming Software\profiles" -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object FullName) }
        $lgHits = @{}
        foreach ($f in $lg) {
            if (-not (Test-Path -LiteralPath $f)) { continue }
            $t = & $readText $f; if (-not $t) { continue }
            foreach ($m in [regex]::Matches($t, '(?i)PressAndReleaseMouseButton\s*\(\s*1\s*\)|PressMouseButton\s*\(\s*1\s*\)')) {
                $w = $t.Substring([Math]::Max(0, $m.Index - 1500), [Math]::Min(3000, $t.Length - [Math]::Max(0, $m.Index - 1500)))
                if ($w -match '(?i)\b(repeat|while|for)\b' -and $w -match '(?i)IsMouseButtonPressed|OnEvent') { $lgHits['lua'] = $f }
            }
            if ($t -match '(?i)MoveMouseRelative\s*\(' -and $t -match '(?i)IsMouseButtonPressed\s*\(\s*1\s*\)') { $lgHits['jitter'] = $f }
            foreach ($m in [regex]::Matches($t, '"macro"\s*:\s*\{')) {
                $w = $t.Substring($m.Index, [Math]::Min(4000, $t.Length - $m.Index))
                $w = $w.Substring(0, $(if (($e = $w.IndexOf('"attribute"', 10)) -gt 0) { $e } else { $w.Length }))
                if ($w -match '(?i)"(LEFT|BUTTON_?1|LEFT_?BUTTON|MOUSE_?LEFT|LMB)"' -and $w -match '(?i)REPEAT|TOGGLE|WHILE_?HOLD') { $lgHits['macro'] = $f }
            }
        }
        if ($lgHits['lua']) { & $add 'FLAGGED' 'Click scripts' ('Logitech mouse Lua script clicks the left button in a loop (autoclicker): {0}' -f $lgHits['lua']) }
        if ($lgHits['jitter']) { & $add 'WARNING' 'Click scripts' ('Logitech mouse Lua script moves the mouse while the left button is held (jitter / recoil script): {0}' -f $lgHits['jitter']) }
        if ($lgHits['macro']) { & $add 'WARNING' 'Click scripts' ('Logitech G HUB macro repeats / toggles a left click - a hardware autoclicker. Open G HUB and look at the macros: {0}' -f $lgHits['macro']) }
        & $add 'INFO' 'Click scripts' ('Checked {0} AutoHotkey script(s) and {1} Logitech settings / script file(s).' -f $nAhk, @($lg | Where-Object { Test-Path -LiteralPath $_ }).Count)
    } catch { & $add 'INFO' 'Click scripts' ('Could not check: ' + $_.Exception.Message) }

    # ---- DNS cache: web sites looked up in the last hours (cheat shops / client sites), also after the browser history was wiped
    try {
        $dns = if ($Script:DnsNames) { $Script:DnsNames } else { @(Get-DnsClientCache -ErrorAction Stop | ForEach-Object { [string]$_.Entry } | Select-Object -Unique) }
        $hits = @{}
        foreach ($d in $dns) {
            $lv = Get-DomainLevel $d
            if ($lv) { $hits[($d.ToLowerInvariant().TrimEnd('.') -replace '^www\.', '')] = @($lv[0], $lv[1], $d) }
        }
        foreach ($h in $hits.Values) { & $add $h[0] 'Web sites' ('{0} was opened recently - {1}. (Windows DNS cache: kept for minutes to hours, also after the browser history was cleared.)' -f $h[2], $h[1]) }
        & $add 'INFO' 'Web sites' $(if ($dns.Count) { "Checked $($dns.Count) recently opened web addresses (DNS cache)." } else { 'DNS cache is empty: it was flushed (ipconfig /flushdns) or could not be read.' })
    } catch { & $add 'INFO' 'Web sites' ('Could not read the DNS cache: ' + $_.Exception.Message) }

    if (-not ($out | Where-Object { $_.Level -in 'FLAGGED', 'WARNING' })) { & $add 'CLEAN' 'System' 'No cheat tools, injectors or autoclickers found.' }
    return , $out
}

# =====================================================================
#  Injection paths: every way code can get into the game besides the mods folder
# =====================================================================
# (fabric.addMods / fml.coreMods.load load mods from any folder, so they never show up in the mods folder)
$Script:AgentArgRx = '(?i)-javaagent[:=]\S+|-agentpath[:=]\S+|-agentlib:\S+|-Xrunjdwp\S*|-Xbootclasspath\S*|-Dfabric\.addMods=\S+|-Dfml\.coreMods\.load=\S+'
$Script:SafeAgentRx = '(?i)lunar|badlion|feather|labymod|essential|authlib|log4j|jmx'

function Test-Injection {
    $out = New-Object System.Collections.Generic.List[object]
    $add = { param($level, $area, $text) $out.Add([pscustomobject]@{ Level = $level; Area = $area; Text = $text }) }
    $try = { param($area, [scriptblock]$sb) try { & $sb } catch { & $add 'INFO' $area ('Could not check: ' + $_.Exception.Message) } }
    $now = Get-Date; $fmt = 'yyyy-MM-dd HH:mm'
    $argLevel = { param([string]$a) if ($a -match '(?i)weave') { 'WARNING' } elseif ($a -match $Script:SafeAgentRx -and $a -notmatch '(?i)\\(temp|downloads|desktop)\\') { 'INFO' } else { 'FLAGGED' } }

    # ---- 1. Java options in Windows variables: added to EVERY Java program, including Minecraft
    & $try 'Java options' {
        $n = 0
        foreach ($scope in 'User', 'Machine', 'Process') {
            foreach ($v in 'JAVA_TOOL_OPTIONS', '_JAVA_OPTIONS', 'JDK_JAVA_OPTIONS', 'CLASSPATH') {
                $val = [Environment]::GetEnvironmentVariable($v, $scope)
                if (-not $val) { continue }
                $n++
                $lvl = if ($val -match $Script:AgentArgRx) { 'FLAGGED' } elseif ($v -eq 'CLASSPATH') { 'WARNING' } else { 'WARNING' }
                & $add $lvl 'Java options' ('{0} ({1}) = "{2}" - Java adds this to every program it starts, Minecraft included.' -f $v, $scope, $val)
            }
        }
        if (-not $n) { & $add 'INFO' 'Java options' 'No global Java options (JAVA_TOOL_OPTIONS, _JAVA_OPTIONS, JDK_JAVA_OPTIONS) set.' }
    }

    # ---- 2. Windows ways to load a DLL into every program / into javaw
    & $try 'Windows' {
        foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows') {
            $p = Get-ItemProperty $k -ErrorAction SilentlyContinue
            if ($p -and $p.AppInit_DLLs -and $p.LoadAppInit_DLLs -eq 1) { & $add 'FLAGGED' 'Windows' ('AppInit_DLLs is active: "{0}" is loaded into every program.' -f $p.AppInit_DLLs) }
        }
        foreach ($exe in 'javaw.exe', 'java.exe', 'Minecraft.exe', 'MinecraftLauncher.exe', 'Lunar Client.exe') {
            $k = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\$exe"
            $p = Get-ItemProperty $k -ErrorAction SilentlyContinue
            if (-not $p) { continue }
            foreach ($name in 'Debugger', 'VerifierDlls', 'GlobalFlag') {
                if ($p.$name) { & $add 'FLAGGED' 'Windows' ('{0} has "{1}" = {2} in Image File Execution Options - Windows runs / loads that every time it starts.' -f $exe, $name, $p.$name) }
            }
        }
    }

    # ---- 3. Java installations: auto-loaded jars, proxy DLLs, changed core files
    & $try 'Java runtime' {
        $roots = @("$env:ProgramFiles\Java", "$env:ProgramFiles\Eclipse Adoptium", "$env:ProgramFiles\Zulu", "$env:ProgramFiles\BellSoft", "$env:ProgramFiles\Amazon Corretto",
            "${env:ProgramFiles(x86)}\Java", "${env:ProgramFiles(x86)}\Minecraft Launcher\runtime", "$env:APPDATA\.minecraft\runtime", "$env:USERPROFILE\.lunarclient\jre",
            "$env:APPDATA\.feather", "$env:LOCALAPPDATA\Packages\Microsoft.4297127D64EC6_8wekyb3d8bbwe\LocalCache\Local\runtime", "$env:APPDATA\.tlauncher", "$env:APPDATA\PrismLauncher\java", "$env:APPDATA\badlion client", "$env:APPDATA\Polyfrost\OneClient\metadata\java")
        $roots += @(Get-ChildItem "$env:ProgramFiles\Microsoft" -Directory -Filter 'jdk-*' -ErrorAction SilentlyContinue | ForEach-Object FullName)
        if ($env:JAVA_HOME) { $roots += $env:JAVA_HOME }
        $exes = @(foreach ($r in $roots) { if ($r -and (Test-Path -LiteralPath $r)) { Get-ChildItem -LiteralPath $r -Filter javaw.exe -File -Recurse -Depth 6 -ErrorAction SilentlyContinue } })
        $exes += @(Get-CimInstance Win32_Process -Filter "Name='javaw.exe' OR Name='java.exe'" | Where-Object ExecutablePath | ForEach-Object { Get-Item -LiteralPath $_.ExecutablePath })
        $proxy = '^(version|winmm|dinput8|d3d9|d3d11|dxgi|opengl32|winhttp|wininet|dbghelp|xinput1_3|xinput1_4|xinput9_1_0|dsound|hid|msimg32|iphlpapi|userenv|dwmapi|uxtheme|winspool|mswsock|powrprof|wtsapi32|cryptbase|ddraw|d3d8|d3d10|vulkan-1)\.dll$'
        $stdExt = '^(access-bridge(-64|-32)?|cldrdata|dnsns|jaccess|jfxrt|localedata|nashorn|sunec|sunjce_provider|sunmscapi|sunpkcs11|zipfs|jfr|meta-index)\.jar$'
        $done = @{}
        foreach ($exe in $exes) {
            $bin = $exe.DirectoryName; $jhome = Split-Path $bin
            if ($done[$jhome.ToLowerInvariant()]) { continue }; $done[$jhome.ToLowerInvariant()] = 1
            $ref = $exe.LastWriteTime
            foreach ($f in @(Get-ChildItem -LiteralPath $bin -Filter *.dll -File -ErrorAction SilentlyContinue)) {
                if ($f.Name -match $proxy) { & $add 'FLAGGED' 'Java runtime' ('{0} sits next to javaw.exe - a fake Windows DLL that Java loads instead of the real one (DLL hijack).' -f $f.FullName); continue }
                if ([Math]::Abs(($f.LastWriteTime - $ref).TotalDays) -gt 2) {
                    $sig = try { (Get-AuthenticodeSignature -LiteralPath $f.FullName).Status } catch { 'Unknown' }
                    if ($sig -ne 'Valid') { & $add 'WARNING' 'Java runtime' ('{0} was added / changed later ({1}, Java is from {2}) and is not signed.' -f $f.FullName, $f.LastWriteTime.ToString('yyyy-MM-dd'), $ref.ToString('yyyy-MM-dd')) }
                }
            }
            foreach ($dir in (Join-Path $jhome 'lib\ext'), (Join-Path $jhome 'jre\lib\ext'), (Join-Path $jhome 'lib\endorsed')) {
                foreach ($j in @(Get-ChildItem -LiteralPath $dir -Filter *.jar -File -ErrorAction SilentlyContinue)) {
                    if ($j.Name -match $stdExt) { continue }
                    & $add 'FLAGGED' 'Java runtime' ('{0} is in Java''s auto-load folder: it is loaded into every Java program, Minecraft included.' -f $j.FullName)
                }
            }
            foreach ($core in (Join-Path $jhome 'lib\modules'), (Join-Path $jhome 'lib\rt.jar'), (Join-Path $jhome 'jre\lib\rt.jar')) {
                $c = Get-Item -LiteralPath $core -ErrorAction SilentlyContinue
                if ($c -and ($c.LastWriteTime - $ref).TotalDays -gt 2) { & $add 'FLAGGED' 'Java runtime' ('{0} (Java''s own classes) was changed on {1}, after Java was installed ({2}).' -f $c.FullName, $c.LastWriteTime.ToString('yyyy-MM-dd'), $ref.ToString('yyyy-MM-dd')) }
            }
        }
        & $add 'INFO' 'Java runtime' ('Checked {0} Java installation(s): {1}' -f $done.Count, (($done.Keys | ForEach-Object { $_ -replace '^.*\\(\.lunarclient|\.minecraft|java|runtime|jre)\\', '$1\' }) -join ', '))
        # proxy DLLs in the game folders themselves
        foreach ($g in "$env:APPDATA\.minecraft", "$env:APPDATA\.minecraft\bin", "$env:USERPROFILE\.lunarclient", "$env:USERPROFILE\.lunarclient\offline") {
            foreach ($f in @(Get-ChildItem -LiteralPath $g -Filter *.dll -File -ErrorAction SilentlyContinue)) {
                $lvl = if ($f.Name -match $proxy) { 'FLAGGED' } else { 'WARNING' }
                & $add $lvl 'Game folder' ('{0}: a DLL in the game folder can be loaded into the game.' -f $f.FullName)
            }
        }
    }

    # ---- 4. launcher settings: extra JVM arguments (agents, boot classpath)
    & $try 'Launcher' {
        $roots = "$env:APPDATA\.minecraft", "$env:USERPROFILE\.lunarclient", "$env:APPDATA\.feather", "$env:APPDATA\PrismLauncher", "$env:APPDATA\MultiMC", "$env:APPDATA\.tlauncher",
                 "$env:APPDATA\badlion client", "$env:APPDATA\.technic", "$env:USERPROFILE\curseforge\minecraft\Install", "$env:APPDATA\com.modrinth.theseus", "$env:APPDATA\ModrinthApp", "$env:USERPROFILE\.weave", "$env:APPDATA\Polyfrost\OneClient"
        $skip = '(?i)\\(logs?|mods|assets|libraries|versions|saves|resourcepacks|shaderpacks|cache|jre|runtime|offline|screenshots|natives|crash-reports|webcache|textures|licenses)\\'
        $n = 0; $hits = 0
        foreach ($r in $roots) {
            if (-not (Test-Path -LiteralPath $r)) { continue }
            foreach ($f in @(Get-ChildItem -LiteralPath $r -File -Recurse -Depth 3 -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)\.(json|cfg|properties|toml|txt|ini)$' })) {
                if ($f.FullName -match $skip -or $f.Length -gt 2MB) { continue }
                $n++
                $text = try { [IO.File]::ReadAllText($f.FullName) } catch { '' }
                if (-not $text) { continue }
                foreach ($m in [regex]::Matches($text, $Script:AgentArgRx)) {
                    $a = $m.Value.Trim('",\')
                    $lvl = & $argLevel $a
                    if (++$hits -gt 20) { break }
                    $why = if ($a -match '(?i)weave') { 'Weave loader: loads extra mods into Lunar from ~/.weave/mods (checked in section 1).' } else { 'the launcher adds this to the game start.' }
                    & $add $lvl 'Launcher' ('{0} contains {1} - {2}' -f $f.FullName, $a, $why)
                }
                if ($f.Name -eq 'launcher_profiles.json') {
                    foreach ($m in [regex]::Matches($text, '"javaDir"\s*:\s*"([^"]+)"')) {
                        $jd = $m.Groups[1].Value -replace '\\\\', '\'
                        if ($jd -match '(?i)\\(temp|downloads|desktop)\\') { & $add 'FLAGGED' 'Launcher' "Launcher profile uses Java from an odd place: $jd" }
                        else { & $add 'INFO' 'Launcher' "Launcher profile uses its own Java: $jd" }
                    }
                }
            }
        }
        & $add 'INFO' 'Launcher' "Checked $n launcher / instance settings files for extra JVM arguments."
    }

    # ---- 5. version files: what the launcher really starts
    & $try 'Versions' {
        $okMain = '^(net\.minecraft\.client\.main\.Main|net\.minecraft\.launchwrapper\.Launch|net\.fabricmc\.loader\.(impl\.)?launch\.knot\.KnotClient|org\.quiltmc\.loader\.impl\.launch\.knot\.KnotClient|cpw\.mods\.(modlauncher\.Launcher|bootstraplauncher\.BootstrapLauncher)|net\.minecraftforge\.bootstrap\.ForgeBootstrap|net\.neoforged\..+|net\.minecraft\.client\.Minecraft|net\.labymod\..+|com\.moonsworth\..+|optifine\..+|net\.ornithemc\..+|net\.legacyfabric\..+)$'
        $okTweak = '^(optifine\.OptiFine(Forge)?Tweaker|(net\.minecraftforge|cpw\.mods)\.fml\.common\.launcher\.FML(Server)?Tweaker|org\.spongepowered\.asm\.launch\.MixinTweaker|com\.mumfrey\.liteloader\.launch\.LiteLoaderTweaker|net\.labymod\..+|gg\.essential\..+)$'
        $okHost = '(?i)(^|\.)(minecraft\.net|mojang\.com|fabricmc\.net|minecraftforge\.net|neoforged\.net|quiltmc\.org|maven\.org|apache\.org|optifine\.net|spongepowered\.org|labymod\.net|legacyfabric\.net|jitpack\.io|ornithemc\.net|essential\.gg|modmaven\.dev|modrinth\.com|github\.com|githubusercontent\.com|build\.lwjgl\.org|polyfrost\.org)$'
        $n = 0
        foreach ($fo in @(Find-ModFolders | Where-Object Kind -eq 'versions')) {
            foreach ($f in @(Get-ChildItem -LiteralPath $fo.Path -Filter *.json -File -Recurse -Depth 1 -ErrorAction SilentlyContinue)) {
                if ($f.Length -gt 3MB) { continue }
                $j = try { [IO.File]::ReadAllText($f.FullName) | ConvertFrom-Json } catch { $null }
                if (-not $j -or -not ($j.PSObject.Properties.Name -contains 'mainClass')) { continue }
                $n++
                $v = $f.BaseName
                $hit = Find-Hits ($v + ' ' + $j.mainClass + ' ' + $j.id) $Script:Clients
                if ($hit.Count) { & $add 'FLAGGED' 'Versions' ('Version "{0}" is a cheat client ({1}).' -f $v, ($hit -join ', ')) }
                if ($j.mainClass -and $j.mainClass -notmatch $okMain) { & $add 'WARNING' 'Versions' ('Version "{0}" starts a custom main class: {1} (normal: net.minecraft.client.main.Main, Fabric / Forge loaders).' -f $v, $j.mainClass) }
                $argText = (@($j.minecraftArguments) + @($j.arguments.game | Where-Object { $_ -is [string] }) + @($j.arguments.jvm | Where-Object { $_ -is [string] })) -join ' '
                foreach ($m in [regex]::Matches($argText, '--tweakClass\s+(\S+)')) {
                    if ($m.Groups[1].Value -notmatch $okTweak) { & $add 'FLAGGED' 'Versions' ('Version "{0}" loads an unknown tweaker: {1} (tweakers can change the game code).' -f $v, $m.Groups[1].Value) }
                }
                foreach ($m in [regex]::Matches($argText, $Script:AgentArgRx)) { & $add (& $argLevel $m.Value) 'Versions' ('Version "{0}" starts the game with {1}' -f $v, $m.Value) }
                foreach ($lib in @($j.libraries)) {
                    $url = if ($lib.downloads.artifact.url) { $lib.downloads.artifact.url } else { $lib.url }
                    if (-not $url) { continue }
                    $h = try { ([Uri]$url).Host } catch { '' }
                    if ($h -and $h -notmatch $okHost) { & $add 'WARNING' 'Versions' ('Version "{0}" downloads library {1} from an unusual server: {2}' -f $v, $lib.name, $h) }
                }
            }
        }
        & $add 'INFO' 'Versions' "Checked $n version files (main class, tweakers, JVM arguments, library sources)."
    }

    # ---- 7. Cracked paid cheats: a fake licence server on this PC needs a trusted root certificate and / or a hosts-file redirect
    #         (the cracked Prestige injector installs a "mitmproxy" root certificate and answers for api.prestigeclient.vip itself)
    & $try 'Certificates' {
        $mitm = '(?i)mitmproxy|fiddler|do_not_trust|charles proxy|portswigger|burp|http ?toolkit|proxyman|httpdebugger|telerik'
        $n = 0
        foreach ($store in 'Cert:\CurrentUser\Root', 'Cert:\LocalMachine\Root') {
            foreach ($c in @(Get-ChildItem -LiteralPath $store -ErrorAction SilentlyContinue)) {
                $n++
                if ($c.Subject -match $mitm -or $c.Issuer -match $mitm) {
                    & $add 'WARNING' 'Certificates' ('Trusted root certificate "{0}" (valid from {1}, {2}) lets a program fake any website. Cracked cheats (e.g. Prestige) install one to fake their licence server; it is also used by developer tools - ask.' -f ($c.Subject -replace '^CN=', '' -replace ',.*$', ''), $c.NotBefore.ToString('yyyy-MM-dd HH:mm'), ($store -replace '^Cert:\\', ''))
                }
            }
        }
        & $add 'INFO' 'Certificates' "Checked $n trusted root certificates for interception / crack certificates."
    }
    & $try 'Hosts file' {
        $hf = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
        $lines = @([IO.File]::ReadAllLines($hf) | ForEach-Object { ($_ -replace '#.*$', '').Trim() } | Where-Object { $_ })
        $clientRx = ($Script:Clients | ForEach-Object { [regex]::Escape(($_ -replace '[\s_.-]', '')) }) -join '|'
        $n = 0
        foreach ($l in $lines) {
            $parts = $l -split '\s+'
            if ($parts.Count -lt 2) { continue }
            $ip = $parts[0]
            foreach ($h in $parts[1..($parts.Count - 1)]) {
                $n++
                $flat = $h.ToLowerInvariant() -replace '[\s_.-]', ''
                $local = $ip -match '^(127\.|::1$|192\.168\.|10\.)'
                if ($flat -match "($clientRx)") { & $add 'FLAGGED' 'Hosts file' ('{0} is redirected to {1} - the licence server of a cheat client is faked on this PC (cracked cheat).' -f $h, $ip) }
                elseif ($local -and $h -match '(?i)licen[cs]e|hwid|auth|activation|client|loader') { & $add 'WARNING' 'Hosts file' ('{0} is redirected to {1} (this PC / local network) - typical for a cracked program with a faked licence check.' -f $h, $ip) }
                elseif ($h -match '(?i)(mojang|minecraft(services)?|xboxlive|lunarclientprod|lunarclient|feathermc|badlion)\.(com|net|gg)$' -and $ip -notmatch '^0\.0\.0\.0$') { & $add 'WARNING' 'Hosts file' ('{0} (Minecraft / launcher server) is redirected to {1}.' -f $h, $ip) }
            }
        }
        & $add 'INFO' 'Hosts file' ("Checked the hosts file ({0} entries, last changed {1})." -f $n, (Get-Item -LiteralPath $hf).LastWriteTime.ToString('yyyy-MM-dd HH:mm'))
    }

    # ---- Java programs: every Java program writes %TEMP%\hsperfdata_<user>\<pid> with its main class, class path and start
    #      options. A separate Java injector / loader shows up here (also one that crashed or was killed), and so does an attach.
    & $try 'Java programs' {
        $mcRx = '(?i)net\.minecraft|minecraft|lunar|genesis|ichor|fabricmc|knot|quilt|launchwrapper|cpw\.mods|neoforge|badlion|feather|labymod|prismlauncher|multimc|modrinth|curseforge|tlauncher|optifine|oneclient'
        $okRx = '(?i)gradle|jetbrains|intellij|kotlin|maven|eclipse|netbeans|jshell|sun\.tools|languageserver|vscode|redhat|sonarlint|jenkins|paper|spigot|bungeecord|velocity|server\.jar'
        $redact = { param([string]$s) ($s -replace '(?i)(--(accessToken|uuid|xuid|clientId|session|username|userProperties)\s+)\S+', '$1***') }
        $lat = [Text.Encoding]::GetEncoding(28591)
        $n = 0
        $perfDirs = @(Get-ChildItem -LiteralPath $env:TEMP -Directory -Filter 'hsperfdata_*' -Force -ErrorAction SilentlyContinue) + @(Get-ChildItem -LiteralPath "$env:SystemRoot\Temp" -Directory -Filter 'hsperfdata_*' -Force -ErrorAction SilentlyContinue)
        foreach ($pd in $perfDirs) {
            foreach ($f in @(Get-ChildItem -LiteralPath $pd.FullName -File -Force -ErrorAction SilentlyContinue)) {
                $text = try { $fs = New-Object IO.FileStream($f.FullName, 'Open', 'Read', 'ReadWrite, Delete'); $buf = New-Object byte[] ([Math]::Min($fs.Length, 1MB)); [void]$fs.Read($buf, 0, $buf.Length); $fs.Close(); $lat.GetString($buf) } catch { '' }
                if (-not $text) { continue }
                $get = { param($k) [regex]::Match($text, [regex]::Escape($k) + '\x00+([^\x00]*)').Groups[1].Value }
                $cmd = & $get 'sun.rt.javaCommand'; $vm = & $get 'java.rt.vmArgs'; $cp = & $get 'java.property.java.class.path'
                $n++
                $procId = 0; [void][int]::TryParse($f.Name, [ref]$procId)
                $alive = $procId -and (Get-Process -Id $procId -ErrorAction SilentlyContinue)
                $state = if ($alive) { "is running now (PID $procId)" } else { 'ran and did not close normally (killed / crashed / still locked), trace from ' + $f.LastWriteTime.ToString($fmt) }
                $main = (& $redact $cmd); if ($main.Length -gt 160) { $main = $main.Substring(0, 160) + ' …' }
                $isMc = ($cmd + ' ' + $cp) -match $mcRx
                $agent = [regex]::Match($vm, '(?i)-javaagent\S*|-agentpath\S*|-agentlib:\S*|-Xbootclasspath\S*')
                if ($agent.Success -and -not ($agent.Value -match $Script:SafeAgentRx)) { & $add 'FLAGGED' 'Java programs' ('Java program {0} was started with {1}: {2}' -f $state, $agent.Value, $main) }
                if ($isMc) { continue }   # the game itself: its arguments hold the account name, so no name matching there
                $hit = Get-ToolLevel ($cmd + ' ' + $cp)
                $clientHit = Find-Hits ($cmd + ' ' + $cp) $Script:Clients
                if ($clientHit.Count -or $hit) {
                    & $add 'FLAGGED' 'Java programs' ('Java program {0}: {1} (class path {2}) - matches ''{3}''.' -f $state, $main, $cp, $(if ($clientHit.Count) { $clientHit -join ', ' } else { $hit[1] }))
                } elseif (($cmd + ' ' + $cp) -notmatch $okRx) {
                    $lvl = if ($alive -or $f.LastWriteTime -gt $now.AddDays(-3)) { 'WARNING' } else { 'INFO' }
                    & $add $lvl 'Java programs' ('A Java program that is not Minecraft {0}: {1} (class path {2}). Injectors and cheat loaders are often a separate Java program - ask what it is.' -f $state, $main, $cp)
                }
            }
        }
        # ".attach_pid<pid>": created when a program attaches to a running Java process (runtime agent injection)
        $att = @(foreach ($d in @($env:TEMP, "$env:SystemRoot\Temp", "$env:APPDATA\.minecraft") + @(Get-ChildItem -LiteralPath "$env:USERPROFILE\.lunarclient\profiles" -Directory -ErrorAction SilentlyContinue | ForEach-Object FullName)) {
            Get-ChildItem -LiteralPath $d -Force -File -Filter '.attach_pid*' -ErrorAction SilentlyContinue })
        foreach ($a in $att) { & $add $(if ($a.LastWriteTime -gt $now.AddDays(-1)) { 'FLAGGED' } else { 'WARNING' }) 'Java programs' ('{0} (created {1}): a program attached to Java process {2} at runtime - this is how agents are injected into a running game.' -f $a.FullName, $a.CreationTime.ToString($fmt), ($a.Name -replace '\D', '')) }
        & $add 'INFO' 'Java programs' ('Read {0} Java program trace(s), {1} attach file(s).' -f $n, $att.Count)
    }

    # ---- Kernel drivers: kernel cheats and injectors load a (vulnerable) driver; Windows logs every new driver / service (System 7045)
    & $try 'Drivers' {
        $bad = [ordered]@{
            'iqvw64e' = @('FLAGGED', 'Intel network driver abused by kdmapper to load unsigned cheat drivers'); 'dbk64' = @('FLAGGED', 'Cheat Engine kernel driver'); 'dbk32' = @('FLAGGED', 'Cheat Engine kernel driver')
            'capcom' = @('FLAGGED', 'Capcom driver abused to run code in the kernel'); 'blackbone' = @('FLAGGED', 'BlackBone memory / injection driver'); 'kdmapper' = @('FLAGGED', 'driver mapper')
            'gdrv' = @('WARNING', 'Gigabyte driver often abused by driver mappers'); 'rtcore64' = @('WARNING', 'MSI Afterburner driver, also abused to read / write kernel memory')
            'kprocesshacker' = @('WARNING', 'Process Hacker driver (can read / write any process)'); 'mhyprot2' = @('WARNING', 'Genshin anti-cheat driver, abused to kill / read processes'); 'mhyprot3' = @('WARNING', 'Genshin anti-cheat driver, abused to kill / read processes')
            'physmem' = @('WARNING', 'raw physical memory driver'); 'winio64' = @('WARNING', 'raw memory / port driver'); 'echo_driver' = @('WARNING', 'driver abused to read / write process memory'); 'asrdrv10' = @('WARNING', 'ASRock driver abused by mappers')
        }
        $okPath = '(?i)^"?(\\\?\?\\)?(\\SystemRoot\\|%SystemRoot%|system32\\|[A-Z]:\\Windows\\|[A-Z]:\\Program Files)'
        $userPath = '(?i)\\(Users\\[^\\]+\\(Downloads|Desktop|Documents|AppData)|Temp|ProgramData\\[^\\]+\\Temp)\\'
        $seen = @{}; $n = 0
        $judge = { param([string]$name, [string]$path, [bool]$kernel, [string]$src)
            if (-not $path) { return }
            $file = ([string]($path -replace '^"([^"]+)".*$', '$1' -replace '\s+-.*$', '' -replace '^.*[\\/]', '' -replace '\.[^.]*$', '')).ToLowerInvariant()
            $key = "$name|$path"; if ($seen.ContainsKey($key)) { return }; $seen[$key] = 1
            $real = $path -replace '^\\\?\?\\', '' -replace '^\\SystemRoot', $env:SystemRoot -replace '^%SystemRoot%', $env:SystemRoot -replace '^"([^"]+)".*$', '$1'
            if ($real -match '^system32\\') { $real = Join-Path $env:SystemRoot $real }
            $gone = $false; if ($real -match '^[A-Za-z]:\\[^<>|"*?]*$') { try { $gone = -not (Test-Path -LiteralPath $real -ErrorAction Stop) } catch { } }
            $b = $bad.Keys | Where-Object { $file -eq $_ -or $name.ToLowerInvariant() -eq $_ } | Select-Object -First 1
            if ($b) { & $add $bad[$b][0] 'Drivers' ('{0}: {1} ({2}) - {3}{4}.' -f $src, $name, $path, $bad[$b][1], $(if ($gone) { '; the driver file is GONE now' } else { '' })); return }
            $hit = Get-ToolLevel "$name $file"
            if ($hit) { & $add $hit[0] 'Drivers' ('{0}: {1} ({2}) matches ''{3}''.' -f $src, $name, $path, $hit[1]); return }
            if ($kernel -and $path -notmatch $okPath) {
                $lvl = if ($path -match $userPath -or $gone) { 'FLAGGED' } else { 'WARNING' }
                & $add $lvl 'Drivers' ('{0}: kernel driver {1} from an unusual place: {2}{3}. Cheat / injector drivers are loaded from a user folder and deleted again.' -f $src, $name, $path, $(if ($gone) { ' - file is GONE now' } else { '' }))
            } elseif (-not $kernel -and $path -match $userPath) {
                & $add 'WARNING' 'Drivers' ('{0}: service {1} runs a program from a user folder: {2}' -f $src, $name, $path)
            } }
        foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045; StartTime = $now.AddDays(-30) } -ErrorAction SilentlyContinue)) {
            $d = @{}; foreach ($x in ([xml]$e.ToXml()).Event.EventData.Data) { $d[$x.Name] = $x.'#text' }
            $n++
            & $judge ([string]$d.ServiceName) ([string]$d.ImagePath) ([string]$d.ServiceType -match '(?i)kernel|file system') ('Installed ' + $e.TimeCreated.ToString($fmt))
        }
        foreach ($drv in @(Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue)) {
            $n++
            & $judge ([string]$drv.Name) ([string]$drv.PathName) $true $(if ($drv.State -eq 'Running') { 'Loaded now' } else { 'Registered driver' })
        }
        & $add 'INFO' 'Drivers' "Checked $n driver / service entries (loaded drivers and installs of the last 30 days)."
    }

    # ---- Mods loaded from a hidden folder: Lunar writes the folder it loads mods from into its launcher log at every start
    & $try 'Mod load path' {
        $seen = @{}; $last = $null
        $logs = @(Get-ChildItem -LiteralPath "$env:USERPROFILE\.lunarclient\logs\launcher" -Filter 'main*.log' -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-14) })
        foreach ($f in $logs) {
            $text = try { $sr = New-Object IO.StreamReader((New-Object IO.FileStream($f.FullName, 'Open', 'Read', 'ReadWrite'))); $sr.ReadToEnd(); $sr.Close() } catch { '' }
            foreach ($line in ($text -split "`r?`n")) {
                if ($line -notmatch '^\[(\d{4}-\d\d-\d\d \d\d:\d\d)[^\]]*\].*\[Launch\] System properties: (.*)$') { continue }
                $when = $Matches[1]; $props = $Matches[2]
                foreach ($m in [regex]::Matches($props, '"(-D[^"=]+)=?((?:[^"\\]|\\.)*)"')) {
                    $k = $m.Groups[1].Value; $v = $m.Groups[2].Value -replace '\\\\', '\'
                    if ($k -eq '-Dichor.fabric.localModPath') {
                        if (-not $last -or $when -ge $last.When) { $last = @{ Path = $v; When = $when } }
                        if ($v -notmatch '(?i)\\\.lunarclient\\profiles\\' -and -not $seen.ContainsKey("p$v")) {
                            $seen["p$v"] = 1; & $add 'FLAGGED' 'Mod load path' ('Lunar was started at {0} with its mods folder moved to {1} - mods there are loaded but are not in the normal mods folder. Scan that folder.' -f $when, $v)
                        }
                    } elseif ($k -match '(?i)^-D(fabric\.addMods|fml\.coreMods\.load|fabric\.gameJarPath)$' -and -not $seen.ContainsKey("k$k$v")) {
                        $seen["k$k$v"] = 1; & $add 'FLAGGED' 'Mod load path' ('Lunar was started at {0} with {1}={2} - loads extra code from outside the mods folder.' -f $when, $k, $v)
                    }
                }
            }
        }
        if ($last) { & $add 'INFO' 'Mod load path' ('Last Lunar start ({0}) loaded mods from {1}.' -f $last.When, $last.Path) }
    }

    if (-not ($out | Where-Object { $_.Level -in 'FLAGGED', 'WARNING' })) { & $add 'CLEAN' 'Injection' 'No extra way for code to get into the game was found.' }
    return , $out
}

# =====================================================================
#  Bypass check: traces that were switched off, cleared, faked or hidden
# =====================================================================
if (-not ('CsDos' -as [type])) {
    Add-Type @'
using System;
using System.Text;
using System.Runtime.InteropServices;
public static class CsDos {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] public static extern uint QueryDosDevice(string name, StringBuilder target, int max);
}
'@
}

# Readers for the NTFS file journal and Prefetch files (both need administrator rights).
if (-not ('CsForensic' -as [type])) {
    Add-Type @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Runtime.InteropServices;

public class UsnEntry { public string Name; public string NewName; public DateTime Time; public uint Reason; public ulong Parent; public string Dir; }

public static class CsForensic {
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr CreateFile(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(IntPtr h, uint code, byte[] inBuf, int inSize, byte[] outBuf, int outSize, out int ret, IntPtr ov);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [StructLayout(LayoutKind.Sequential)] struct FILE_ID_DESCRIPTOR { public int dwSize; public int Type; public long FileId; public long Pad; }
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenFileById(IntPtr hint, ref FILE_ID_DESCRIPTOR id, uint access, uint share, IntPtr sec, uint flags);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern uint GetFinalPathNameByHandle(IntPtr h, StringBuilder buf, uint size, uint flags);
    [DllImport("ntdll.dll")] static extern uint RtlGetCompressionWorkSpaceSize(ushort fmt, out uint ws, out uint fs);

    // Folder of a journal entry: the parent folder usually still exists even when the file is deleted.
    public static void ResolveDirs(string drive, List<UsnEntry> entries) {
        IntPtr hint = CreateFile(drive + @"\", 0, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero);
        if (hint == new IntPtr(-1)) return;
        var cache = new Dictionary<ulong, string>();
        try {
            foreach (var e in entries) e.Dir = Resolve(hint, e.Parent, cache, 0);
        } finally { CloseHandle(hint); }
    }

    // open the folder by its id; if it was deleted, take its name from the journal and resolve its parent
    static string Resolve(IntPtr hint, ulong r, Dictionary<ulong, string> cache, int depth) {
        string dir;
        if (cache.TryGetValue(r, out dir)) return dir;
        dir = null;
        var id = new FILE_ID_DESCRIPTOR { dwSize = Marshal.SizeOf(typeof(FILE_ID_DESCRIPTOR)), Type = 0, FileId = (long)r };
        IntPtr h = OpenFileById(hint, ref id, 0x80, 7, IntPtr.Zero, 0x02000000);
        if (h != new IntPtr(-1)) {
            var sb = new StringBuilder(1024);
            if (GetFinalPathNameByHandle(h, sb, 1024, 0) > 0) dir = sb.ToString().Replace(@"\\?\", "");
            CloseHandle(h);
        } else {
            KeyValuePair<string, ulong> d;
            if (depth < 64 && dirs.TryGetValue(r, out d) && d.Value != r) {
                string parent = Resolve(hint, d.Value, cache, depth + 1);
                if (parent != null) dir = parent.TrimEnd('\\') + "\\" + d.Key;
            }
        }
        cache[r] = dir;
        return dir;
    }
    [DllImport("ntdll.dll")] static extern uint RtlDecompressBufferEx(ushort fmt, byte[] outBuf, int outSize, byte[] inBuf, int inSize, out int finalSize, byte[] work);

    public const uint Create = 0x100, Delete = 0x200, RenameOld = 0x1000, RenameNew = 0x2000;
    // every folder seen in the journal (name + parent), so paths of deleted folders can be rebuilt
    static Dictionary<ulong, KeyValuePair<string, ulong>> dirs = new Dictionary<ulong, KeyValuePair<string, ulong>>();

    // Reads the whole USN journal of a drive; keeps creates / deletes / renames of names matching the regex.
    public static List<UsnEntry> ReadUsn(string drive, string nameRegex, DateTime since, out string info) {
        var list = new List<UsnEntry>();
        info = "";
        IntPtr h = CreateFile(@"\\.\" + drive, 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (h == new IntPtr(-1)) { info = "cannot open " + drive + " (error " + Marshal.GetLastWin32Error() + ")"; return list; }
        try {
            byte[] q = new byte[80]; int ret;
            if (!DeviceIoControl(h, 0x000900f4, null, 0, q, q.Length, out ret, IntPtr.Zero)) { info = "journal query failed (error " + Marshal.GetLastWin32Error() + ")"; return list; }
            ulong jid = BitConverter.ToUInt64(q, 0); long start = BitConverter.ToInt64(q, 8); long next = BitConverter.ToInt64(q, 16);
            var rx = new Regex(nameRegex, RegexOptions.IgnoreCase | RegexOptions.Compiled);
            var oldNames = new Dictionary<ulong, string>();
            byte[] input = new byte[40], buf = new byte[1 << 20];
            long records = 0; DateTime oldest = DateTime.MaxValue;
            while (start < next) {
                Array.Clear(input, 0, 40);
                BitConverter.GetBytes(start).CopyTo(input, 0);
                BitConverter.GetBytes(0xFFFFFFFFu).CopyTo(input, 8);
                BitConverter.GetBytes(jid).CopyTo(input, 32);
                if (!DeviceIoControl(h, 0x000900bb, input, 40, buf, buf.Length, out ret, IntPtr.Zero)) { info = "journal read failed (error " + Marshal.GetLastWin32Error() + ") "; break; }
                if (ret <= 8) break;
                long nextStart = BitConverter.ToInt64(buf, 0);
                int off = 8;
                while (off + 60 <= ret) {
                    int len = BitConverter.ToInt32(buf, off);
                    if (len <= 0) break;
                    if (BitConverter.ToUInt16(buf, off + 4) == 2) {
                        records++;
                        ulong fref = BitConverter.ToUInt64(buf, off + 8), pref = BitConverter.ToUInt64(buf, off + 16);
                        DateTime t = DateTime.FromFileTime(BitConverter.ToInt64(buf, off + 32));
                        if (t < oldest) oldest = t;
                        uint reason = BitConverter.ToUInt32(buf, off + 40);
                        string name = Encoding.Unicode.GetString(buf, off + BitConverter.ToUInt16(buf, off + 58), BitConverter.ToUInt16(buf, off + 56));
                        if ((reason & RenameOld) != 0) oldNames[fref] = name;
                        if ((BitConverter.ToUInt32(buf, off + 52) & 0x10) != 0 && (reason & RenameOld) == 0) dirs[fref] = new KeyValuePair<string, ulong>(name, pref);
                        if (t >= since) {
                            if ((reason & RenameNew) != 0) {
                                string old;
                                if (oldNames.TryGetValue(fref, out old) && old != name && (rx.IsMatch(old) || rx.IsMatch(name)))
                                    list.Add(new UsnEntry { Name = old, NewName = name, Time = t, Reason = RenameNew, Parent = pref });
                            } else if ((reason & (Create | Delete)) != 0 && rx.IsMatch(name)) {
                                list.Add(new UsnEntry { Name = name, Time = t, Reason = reason & (Create | Delete), Parent = pref });
                            }
                        }
                        if ((reason & RenameNew) != 0) oldNames.Remove(fref);
                    }
                    off += len;
                }
                if (nextStart <= start) break;
                start = nextStart;
            }
            info = records + " journal records, oldest " + (oldest == DateTime.MaxValue ? "-" : oldest.ToString("yyyy-MM-dd HH:mm"));
        } finally { CloseHandle(h); }
        return list;
    }

    // Prefetch file (Windows 10/11, MAM-compressed SCCA v30/31): run count, last run times, files the program loaded.
    public static string[] ReadPrefetch(string path, out DateTime[] runs, out int runCount) {
        byte[] d = File.ReadAllBytes(path);
        runs = new DateTime[0]; runCount = 0;
        if (d.Length > 8 && d[0] == 'M' && d[1] == 'A' && d[2] == 'M') {
            int size = BitConverter.ToInt32(d, 4);
            byte[] o = new byte[size], src = new byte[d.Length - 8];
            Array.Copy(d, 8, src, 0, src.Length);
            uint ws, fs; RtlGetCompressionWorkSpaceSize(4, out ws, out fs);
            int fin;
            uint st = RtlDecompressBufferEx(4, o, size, src, src.Length, out fin, new byte[ws]);
            if (st != 0) throw new Exception("decompress failed 0x" + st.ToString("X"));
            d = o;
        }
        if (d.Length < 0xD4 || d[4] != 'S' || d[5] != 'C' || d[6] != 'C' || d[7] != 'A') throw new Exception("not a prefetch file");
        var rl = new List<DateTime>();
        for (int i = 0; i < 8; i++) { long ft = BitConverter.ToInt64(d, 0x80 + i * 8); if (ft > 0) rl.Add(DateTime.FromFileTime(ft)); }
        runs = rl.ToArray();
        runCount = BitConverter.ToInt32(d, 0x54) == 0x128 ? BitConverter.ToInt32(d, 0xC8) : BitConverter.ToInt32(d, 0xD0);
        int so = BitConverter.ToInt32(d, 0x64), ss = BitConverter.ToInt32(d, 0x68);
        if (so <= 0 || so + ss > d.Length) return new string[0];
        return Encoding.Unicode.GetString(d, so, ss).Split(new[] { '\0' }, StringSplitOptions.RemoveEmptyEntries);
    }
}
'@
}

# Commands that switch off or wipe the traces a screenshare relies on.
function Find-BypassCommands([string[]]$Lines, [string]$Source) {
    # MCSCANNER-RULES (marker: script blocks holding these rules are this tool, not a user command)
    $svc = '(sysmain|pcasvc|dps|eventlog|bam|appinfo|diagtrack|schedule|dusmsvc|cdpsvc)'
    $rules = @(
        @('FLAGGED', "\b(sc|sc\.exe)\s+(stop|config|delete|pause)\s+`"?$svc\b", 'stops or changes a service that records program use'),
        @('FLAGGED', "\bnet(1)?\s+stop\s+`"?$svc\b", 'stops a service that records program use'),
        @('FLAGGED', "\b(stop|set|suspend)-service\b.*\b$svc\b", 'stops or changes a service that records program use'),
        @('FLAGGED', '\bwevtutil(\.exe)?\s+(cl|clear-log|sl|set-log)\b|\b(clear|remove|limit)-eventlog\b', 'clears or changes an event log'),
        @('FLAGGED', '\bfsutil(\.exe)?\s+usn\s+deletejournal\b', 'deletes the NTFS file journal (list of changed / deleted files)'),
        @('FLAGGED', '\b(del|erase|rd|rmdir|remove-item|ri|rm)\b.*\\prefetch\b', 'deletes Prefetch files (list of started programs)'),
        @('WARNING', '\bipconfig(\.exe)?\s+[/-]flushdns\b|(^|[;|&{(]\s*)clear-dnsclientcache\b', 'clears the DNS cache (list of recently opened web sites)'),
        @('FLAGGED', '\b(reg(\.exe)?\s+delete|remove-item(property)?|clear-item(property)?|rp)\b.*(\\bam\b|userassist|muicache|recentdocs|bagmru|shellbags|appcompatcache|compatibility assistant|\\recent\b)', 'deletes program-run traces'),
        @('FLAGGED', '\b(reg(\.exe)?\s+add|set-itemproperty|new-itemproperty|sp)\b.*(start_trackprogs|start_trackdocs|enableprefetcher|enablesuperfetch)', 'switches off Windows activity tracking'),
        @('FLAGGED', '\bclear-history\b|historysavestyle\s+savenothing|\b(remove-item|del|erase|clear-content|set-content|ri|rm)\b.*consolehost_history', 'clears the PowerShell command history'),
        @('WARNING', '\b(cipher(\.exe)?\s+/w|sdelete(64)?|bleachbit|privazer)\b', 'wipes deleted files so they cannot be recovered'),
        @('WARNING', '\b(taskkill|stop-process|kill|spps)\b.*\bexplorer\b', 'restarts Explorer (clears traces kept in its memory)'),
        @('WARNING', '\bset-date\b|\bw32tm\b.*/unregister', 'changes the system clock (can fake file times)'),
        @('WARNING', '\battrib(\.exe)?\s+\+[hs]\b|attributes\s*=\s*.*hidden', 'hides files')
    )
    foreach ($line in $Lines) {
        # skip regex rule text (other scanners, this tool): real commands do not contain \b or (?i)
        if (-not $line -or $line.Contains('\b') -or $line.Contains('(?i)')) { continue }
        foreach ($r in $rules) {
            if ($line -match $r[1]) {
                $t = $line.Trim(); if ($t.Length -gt 180) { $t = $t.Substring(0, 180) + ' …' }
                [pscustomobject]@{ Level = $r[0]; Area = 'Command history'; Text = ('{0}: "{1}" ({2})' -f $Source, $t, $r[2]) }
                break
            }
        }
    }
}

function ConvertFrom-Rot13([string]$s) {
    $c = $s.ToCharArray()
    for ($i = 0; $i -lt $c.Length; $i++) {
        $n = [int]$c[$i]
        if ($n -ge 65 -and $n -le 90) { $c[$i] = [char](65 + ($n - 65 + 13) % 26) }
        elseif ($n -ge 97 -and $n -le 122) { $c[$i] = [char](97 + ($n - 97 + 13) % 26) }
    }
    -join $c
}

# Is this a program file a user dropped somewhere (not Windows, not an installed app, not a temp installer)?
function Test-UserProgramPath([string]$p) {
    if (-not $p -or $p -notmatch '^[A-Za-z]:\\') { return $false }
    if ($p -notmatch '(?i)\.(exe|jar|bat|cmd|ahk|vbs|ps1|dll)$') { return $false }
    if ($p -match '(?i)\\AppData\\Local\\Temp\\|\\Windows\\|\\Program Files|\\WindowsApps\\|\\AppData\\Local\\Microsoft\\|\\AppData\\Local\\Programs\\') { return $false }
    # apps that update themselves into a new version folder (Roblox, Discord, Medal ...) leave old paths behind
    if ($p -match '(?i)\\(versions?|version-[0-9a-f]+|app-[\d.]+|current|packages|\d+\.\d+[\d.]*)\\') { return $false }
    if ($p.IndexOfAny([IO.Path]::GetInvalidPathChars()) -ge 0) { return $false }
    return $true
}
# installers and updaters delete themselves: a gone one is normal
function Get-GoneLevel([string]$p) {
    if ((($p -split '\\')[-1]) -match '(?i)setup|install|webinst|update|uninst|bootstrap|vc_?redist|dotnet|_is\d') { 'INFO' } else { 'WARNING' }
}

# The "Turn on" button. Afterwards Windows is asked what really happened, so the answer is never just assumed.
$Script:SvcSwitched = @{}
function Get-TraceServiceState([string]$Name) {
    $class = if ($Name -eq 'Bam') { 'Win32_SystemDriver' } else { 'Win32_Service' }
    Get-CimInstance $class -Filter "Name='$Name'"
}
function Start-TraceService([string[]]$Names) {
    $was = [ordered]@{}
    foreach ($n in @($Script:SvcStart.Keys | Where-Object { $_ -in $Names })) {
        $s = Get-TraceServiceState $n
        if ($s -and ($s.State -ne 'Running' -or $s.StartMode -eq 'Disabled' -or (Get-SvcStartValue $n) -eq 4)) { $was[$n] = @{ State = $s.State; StartMode = $s.StartMode } }
    }
    if (-not $was.Count) { return @{ error = 'Nothing to turn on.' } }
    if (Test-IsAdmin) { Enable-TraceService @($was.Keys) }
    else {
        try {
            $p = Start-Process "$PSHOME\powershell.exe" -Verb RunAs -WindowStyle Hidden -PassThru -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-EnableService', (@($was.Keys) -join ',')
            [void]$p.WaitForExit(30000)
        } catch { return @{ error = 'Nothing was changed, Windows did not give administrator rights: ' + $_.Exception.Message } }
    }
    $end = (Get-Date).AddSeconds(8)
    while ((Get-Date) -lt $end -and @($was.Keys | Where-Object { (Get-TraceServiceState $_).State -eq 'Start Pending' }).Count) { Start-Sleep -Milliseconds 300 }
    $res = foreach ($n in $was.Keys) {
        $runs = (Get-TraceServiceState $n).State -eq 'Running'; $enabled = (Get-SvcStartValue $n) -ne 4
        $result = if ($runs -and $enabled) { 'on' } elseif ($enabled -and ($was[$n].StartMode -eq 'Disabled' -or $Script:SvcSwitched[$n])) { 'restart' } else { 'failed' }
        if ($result -ne 'failed' -and -not $Script:SvcSwitched[$n]) { $Script:SvcSwitched[$n] = @{ When = Get-Date; Was = $was[$n] } }
        @{ Svc = $n; Result = $result }
    }
    return @{ results = @($res) }
}

# Services and drivers that record which programs ran: one status row per service
# (state, start type, when it started) plus findings when one is off or was restarted.
function Test-Services {
    $out = New-Object System.Collections.Generic.List[object]
    $add = { param($level, $area, $text) $out.Add([pscustomobject]@{ Level = $level; Area = $area; Text = $text }) }
    $now = Get-Date
    $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
    $fmt = 'yyyy-MM-dd HH:mm'
    $since = { param([datetime]$t) $d = $t - $boot; '{0}h {1:00}m after boot' -f [int][math]::Floor($d.TotalHours), $d.Minutes }
    # status row: Level is the worst finding for this service, so the table can colour it
    $row = { param($level, $name, $display, $state, $mode, $started, $note)
        $text = '{0,-9} {1} - {2} / {3}, {4}' -f $name, $display, $state, $mode, $(if ($started) { 'started ' + $started } else { $note })
        $out.Add([pscustomobject]@{ Level = $level; Area = 'Service status'; Text = $text; Svc = $name; Display = $display; State = $state; StartMode = $mode; Started = $started; Note = $note }) }

    # Level when disabled / stopped, why it matters, and whether it starts on demand
    # (on-demand services may be stopped or start late without anyone touching them).
    $info = [ordered]@{
        'SysMain'  = @('WARNING', 'SysMain: writes the Prefetch (list of started programs). Often switched off by "PC tweaks", but it also hides traces - ask when and why', $false)
        'PcaSvc'   = @('WARNING', 'Program Compatibility Assistant: remembers started programs', $false)
        'DPS'      = @('WARNING', 'Diagnostic Policy Service: keeps traces of started programs in memory', $false)
        'EventLog' = @('FLAGGED', 'Windows Event Log: without it nothing is logged', $false)
        'Schedule' = @('FLAGGED', 'Task Scheduler: Windows does not let you switch it off normally, so this was done through the registry', $false)
        'DusmSvc'  = @('WARNING', 'Data Usage: records how much network each program used (SRUM), also for deleted programs', $false)
        'Appinfo'  = @('WARNING', 'Application Information: starts programs as administrator (UAC); off means "Run as admin" breaks', $true)
        'CDPSvc'   = @('WARNING', 'Connected Devices Platform: feeds the activity history (which programs and files were used)', $false)
    }
    foreach ($name in $info.Keys) {
        try {
            $lvl, $why, $onDemand = $info[$name]
            $s = Get-CimInstance Win32_Service -Filter "Name='$name'"
            if (-not $s) {
                & $row $lvl $name '' 'Missing' '' $null 'service does not exist'
                & $add $lvl 'Services' "$name service is missing. $why."
                continue
            }
            $p = $null
            if ($s.State -eq 'Running' -and $s.ProcessId) { $p = Get-CimInstance Win32_Process -Filter "ProcessId=$($s.ProcessId)" }
            $started = $null; $note = 'not running'
            if ($p -and $p.CreationDate) { $started = '{0} ({1})' -f $p.CreationDate.ToString('yyyy-MM-dd HH:mm:ss'), (& $since $p.CreationDate) }
            elseif ($s.State -eq 'Running') { $note = 'start time unknown' }

            $rowLvl = 'CLEAN'
            if ($sw = $Script:SvcSwitched[$name]) {
                # switched on with the button: the finding has to stay, and the new start time is not the player's doing
                & $add $lvl 'Services' ('{0} was OFF ({1} / {2}) when it was checked and was switched on with Aeris at {3}. {4}.' -f $s.DisplayName, $sw.Was.State, $sw.Was.StartMode, $sw.When.ToString($fmt), $why)
                if ($s.State -ne 'Running') { $rowLvl = 'INFO' }
            }
            elseif ($s.StartMode -eq 'Disabled') { $rowLvl = $lvl; & $add $lvl 'Services' "$($s.DisplayName) is DISABLED. $why." }
            elseif ($s.State -ne 'Running') {
                $rowLvl = if ($onDemand -or ($name -eq 'DPS' -and $s.StartMode -eq 'Manual')) { 'INFO' } else { $lvl }
                & $add $rowLvl 'Services' "$($s.DisplayName) is not running (start: $($s.StartMode)). $why."
            } elseif ($p -and -not $onDemand -and $p.CreationDate -gt $boot.AddMinutes(30)) {
                $rowLvl = switch ($name) { 'EventLog' { 'FLAGGED' } 'DPS' { 'INFO' } default { 'WARNING' } }
                & $add $rowLvl 'Services' ('{0} was (re)started at {1}, {2}. Restarting it clears the traces it held in memory.' -f $s.DisplayName, $p.CreationDate.ToString($fmt), (& $since $p.CreationDate))
            }
            & $row $rowLvl $name $s.DisplayName $s.State $s.StartMode $started $note
        } catch { & $add 'INFO' 'Services' ("Could not check ${name}: " + $_.Exception.Message) }
    }
    try {
        $bam = Get-CimInstance Win32_SystemDriver -Filter "Name='bam'"
        if (-not $bam) {
            & $row 'WARNING' 'Bam' '' 'Missing' '' $null 'driver does not exist'
            & $add 'WARNING' 'Services' 'BAM driver (Background Activity Moderator, logs every started program) not found.'
        } else {
            $bad = $bam.StartMode -eq 'Disabled' -or $bam.State -ne 'Running'
            if ($sw = $Script:SvcSwitched['Bam']) { & $add 'FLAGGED' 'Services' ('BAM driver (logs every started program) was OFF ({0} / {1}) when it was checked and was switched on with Aeris at {2}. It is only switched off to hide traces.' -f $sw.Was.State, $sw.Was.StartMode, $sw.When.ToString($fmt)) }
            & $row $(if ($bad) { 'FLAGGED' } else { 'CLEAN' }) 'Bam' $bam.DisplayName $bam.State $bam.StartMode $null 'driver, no start time'
            if ($bad -and -not $Script:SvcSwitched['Bam']) { & $add 'FLAGGED' 'Services' "BAM driver (logs every started program) is $($bam.State) / $($bam.StartMode). It is only switched off to hide traces." }
        }
    } catch { & $add 'INFO' 'Services' ('Could not check the BAM driver: ' + $_.Exception.Message) }
    $out
}

# =====================================================================
#  Full PC check: walks every drive (takes a few minutes)
# =====================================================================
if (-not ('CsWalk' -as [type])) {
    Add-Type @'
using System;
using System.IO;
using System.Collections.Generic;
using System.Text.RegularExpressions;
public static class CsWalk {
    public static int Dirs, Files, Denied;
    // Walks the roots without following links. Returns files and folders whose name matches nameRx
    // (name lower case, spaces _ . - removed) and, separately, every jar.
    public static void Walk(string[] roots, string skipRx, string nameRx, string extRx, int maxHits, int maxJars,
                            List<string> fileHits, List<string> dirHits, List<string> jars) {
        Dirs = 0; Files = 0; Denied = 0;
        var skip = new Regex(skipRx, RegexOptions.IgnoreCase | RegexOptions.Compiled);
        var name = new Regex(nameRx, RegexOptions.Compiled);
        var ext = new Regex(extRx, RegexOptions.IgnoreCase | RegexOptions.Compiled);
        var flatRx = new Regex(@"[\s_.\-]", RegexOptions.Compiled);
        var stack = new Stack<string>(roots);
        while (stack.Count > 0) {
            string dir = stack.Pop();
            Dirs++;
            try {
                foreach (var d in new DirectoryInfo(dir).EnumerateDirectories()) {
                    if ((d.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                    if (skip.IsMatch(d.FullName + "\\")) continue;
                    if (dirHits.Count < maxHits && name.IsMatch(flatRx.Replace(d.Name.ToLowerInvariant(), ""))) dirHits.Add(d.FullName);
                    stack.Push(d.FullName);
                }
                foreach (var f in new DirectoryInfo(dir).EnumerateFiles()) {
                    Files++;
                    string n = f.Name;
                    if (n.EndsWith(".jar", StringComparison.OrdinalIgnoreCase)) { if (jars.Count < maxJars && f.Length < 64L * 1024 * 1024) jars.Add(f.FullName); }
                    if (fileHits.Count < maxHits && ext.IsMatch(n) && name.IsMatch(flatRx.Replace(n.ToLowerInvariant(), ""))) fileHits.Add(f.FullName);
                }
            } catch { Denied++; }
        }
    }
}
'@
}

function Test-FullPC {
    $out = New-Object System.Collections.Generic.List[object]
    $add = { param($level, $area, $text) $out.Add([pscustomobject]@{ Level = $level; Area = $area; Text = $text }) }
    $sw = [Diagnostics.Stopwatch]::StartNew()

    # every local and USB drive
    $roots = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=2 OR DriveType=3' -ErrorAction SilentlyContinue | ForEach-Object { $_.DeviceID + '\' } | Where-Object { Test-Path -LiteralPath $_ })
    if (-not $roots) { $roots = @("$env:SystemDrive\") }
    # Windows itself, update / restore stores and package caches are skipped (huge and never hold a dropped cheat)
    $skip = '^[A-Z]:\\(Windows\\(WinSxS|servicing|Installer|assembly|Microsoft\.NET|System32\\DriverStore|SoftwareDistribution|Fonts|IME|Speech|Logs)|System Volume Information|\$WinREAgent|\$SysReset|Recovery|Windows\.old)\\|\\node_modules\\|\\\.git\\objects\\|\\WindowsApps\\|\\\.nuget\\packages\\|\\target\\(debug|release)\\|\\\.?cargo\\registry\\|\\\.rustup\\|\\site-packages\\|\\Lib\\encodings\\|\\share\\doc\\|\\Temp\\claude\\'
    $words = @(@($Script:Tools.Values | ForEach-Object { $_ }) + $Script:Clients | ForEach-Object { ([string]$_).ToLowerInvariant() -replace '[\s_.-]', '' } | Where-Object { $_.Length -ge 3 -and $_ -notin 'macro', 'ahk' } | Select-Object -Unique)
    # (macro / ahk name every programming macro folder on a PC; click scripts are checked in section 3)
    $nameRx = ($words | ForEach-Object { [regex]::Escape($_) }) -join '|'
    $extRx = '\.(exe|jar|dll|ahk|bat|cmd|zip|rar|7z|msi|lua|vbs|ps1|py|disabled)$'

    $fileHits = New-Object 'System.Collections.Generic.List[string]'
    $dirHits = New-Object 'System.Collections.Generic.List[string]'
    $jars = New-Object 'System.Collections.Generic.List[string]'
    [CsWalk]::Walk([string[]]$roots, $skip, $nameRx, $extRx, 400, 4000, $fileHits, $dirHits, $jars)
    $walkTime = $sw.Elapsed.TotalSeconds

    # installed software is less interesting than something dropped in a user folder
    $installed = '(?i)^[A-Z]:\\(Program Files|ProgramData|Windows)\\|^[A-Z]:\\Program Files \(x86\)\\'
    $nHit = 0
    foreach ($p in $fileHits) {
        $leaf = [IO.Path]::GetFileName($p)
        $hit = Get-ToolLevel $leaf
        if (-not $hit) { continue }
        $item = Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
        $when = if ($item) { $item.LastWriteTime.ToString('yyyy-MM-dd HH:mm') } else { '?' }
        $lvl = if ($hit[0] -eq 'FLAGGED' -and $leaf -match '(?i)\.(exe|jar|dll|ahk)$' -and $p -notmatch $installed) { 'FLAGGED' } elseif ($p -match $installed) { 'INFO' } else { 'WARNING' }
        if (++$nHit -gt 150) { continue }
        & $add $lvl 'Files' ("{0}  matches '{1}', changed {2}" -f $p, $hit[1], $when)
    }
    if ($nHit -gt 150) { & $add 'WARNING' 'Files' ("{0} more files match a cheat / tool name; only the first 150 are listed." -f ($nHit - 150)) }
    $nDir = 0
    foreach ($p in $dirHits) {
        $hit = Get-ToolLevel ([IO.Path]::GetFileName($p))
        if (-not $hit) { continue }
        if (++$nDir -gt 60) { continue }
        $lvl = if ($p -match $installed) { 'INFO' } else { 'WARNING' }
        $when = try { (Get-Item -LiteralPath $p -Force).LastWriteTime.ToString('yyyy-MM-dd HH:mm') } catch { '?' }
        & $add $lvl 'Folders' ("{0}  folder name matches '{1}', changed {2}" -f $p, $hit[1], $when)
    }

    # every jar on the PC is opened and searched like a mod (library caches skipped: thousands of normal jars)
    # Lunar's own files: its client / loader jars and the hashed copies in "dependencies" (section 1 checks those against Modrinth)
    $libs = '(?i)\\\.lunarclient\\(offline|jre|licenses)\\|\\\.ichor\\|\\dependencies\\[^\\]+-[0-9a-f]{16}\.jar$|\\(libraries|\.gradle\\caches|\.m2\\repository|jdk[^\\]*|jre[^\\]*|java\\[^\\]+\\lib|JetBrains|Android\\Sdk|eclipse|plugins)\\'
    $toScan = [string[]]@($jars | Where-Object { $_ -notmatch $libs })
    $nJarFlag = 0
    if ($toScan.Count) {
        [JarScanner]::StrongNames = [string[]]$Script:StrongModules
        $scans = [JarScanner]::ScanMany($toScan, $Script:Clients, $Script:Modules, $Script:Inject, $Script:Obfuscators)
        # official Modrinth files (only the hash is sent) are verified, like in section 1
        $mr = try { Get-ModrinthInfo @($scans | ForEach-Object { $_.Sha1 }) } catch { @{} }
        if (-not $mr) { $mr = @{} }
        for ($i = 0; $i -lt $toScan.Count; $i++) { $m = $mr[[string]$scans[$i].Sha1]; if ($m -and $scans[$i].NestedMods.Count) { Add-OfficialNested $scans[$i] ('{0} {1} (Modrinth)' -f $m.Title, $m.Version) } }
        for ($i = 0; $i -lt $toScan.Count; $i++) {
            $r = try { Test-ModJar $toScan[$i] $scans[$i] $mr[[string]$scans[$i].Sha1] $null } catch { $null }
            if (-not $r -or $r.Verdict -eq 'CLEAN') { continue }
            $nJarFlag++
            $lvl = if ($r.Verdict -eq 'FLAGGED') { 'FLAGGED' } else { 'WARNING' }
            $why = (@($r.Reasons) | Select-Object -First 2) -join ' '
            & $add $lvl 'Jars' ('{0} ({1}, changed {2}): {3}' -f $r.Path, $r.Verdict, $r.Changed, $why)
        }
    }

    & $add 'INFO' 'Full PC check' ('Searched {0}: {1:n0} folders, {2:n0} files in {3:n0} s ({4:n0} folders could not be opened{5}). Opened {6:n0} jars (of {7:n0} found; library caches skipped), {8} flagged or suspicious. Total {9:n0} s.' -f ($roots -join ' '), [CsWalk]::Dirs, [CsWalk]::Files, $walkTime, [CsWalk]::Denied, $(if (([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { '' } else { ' - run as admin to see more' }), $toScan.Count, $jars.Count, $nJarFlag, $sw.Elapsed.TotalSeconds)
    if (-not ($out | Where-Object { $_.Level -in 'FLAGGED', 'WARNING' })) { & $add 'CLEAN' 'Full PC check' 'No cheat files, folders or jars found on the whole PC.' }
    return , $out
}

function Test-Bypass {
    $out = New-Object System.Collections.Generic.List[object]
    $add = { param($level, $area, $text) $out.Add([pscustomobject]@{ Level = $level; Area = $area; Text = $text }) }
    $try = { param($area, [scriptblock]$sb) try { & $sb } catch { & $add 'INFO' $area ('Could not check: ' + $_.Exception.Message) } }
    $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $now = Get-Date
    $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
    $fmt = 'yyyy-MM-dd HH:mm'
    $ago = { param([datetime]$t) $m = [int]($now - $t).TotalMinutes; if ($m -lt 120) { "$m min ago" } elseif ($m -lt 2880) { '{0} h ago' -f [int]($m / 60) } else { '{0} days ago' -f [int]($m / 1440) } }

    # ---- 1. restart right before the screenshare clears everything that only lives in memory
    & $try 'Restart' {
        $up = $now - $boot
        if ($up.TotalMinutes -lt 30) { & $add 'WARNING' 'Restart' ('PC was restarted {0} ({1}). A restart clears traces in memory (game strings, Explorer, services). Ask why.' -f (& $ago $boot), $boot.ToString($fmt)) }
        else { & $add 'INFO' 'Restart' ('PC running since {0} ({1}).' -f $boot.ToString($fmt), (& $ago $boot)) }
    }

    # ---- 2. Explorer restarted (service checks have their own section: Test-Services)
    & $try 'Explorer' {
        foreach ($e in @(Get-CimInstance Win32_Process -Filter "Name='explorer.exe'")) {
            if ($e.CreationDate -gt $boot.AddMinutes(30)) {
                $l = if ($e.CreationDate -gt $now.AddMinutes(-30)) { 'WARNING' } else { 'INFO' }
                & $add $l 'Explorer' ('Explorer was restarted at {0} ({1}). Restarting Explorer clears traces in its memory; it also happens after crashes or theme tools.' -f $e.CreationDate.ToString($fmt), (& $ago $e.CreationDate))
            }
        }
    }

    # ---- 3. event logs: cleared logs, services stopped or switched off
    & $try 'Event logs' {
        $since = $now.AddDays(-30)
        $cleared = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 104; StartTime = $since } -ErrorAction SilentlyContinue)
        if ($admin) { $cleared += @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 1102; StartTime = $since } -ErrorAction SilentlyContinue) }
        foreach ($e in $cleared) {
            $l = if ($e.TimeCreated -gt $now.AddDays(-7)) { 'FLAGGED' } else { 'WARNING' }
            $what = ([string]$e.Message -split "`n")[0].Trim()
            & $add $l 'Event logs' ('Event log was CLEARED at {0} ({1}): {2}' -f $e.TimeCreated.ToString($fmt), (& $ago $e.TimeCreated), $what)
        }
        $sys = Get-WinEvent -ListLog System
        $oldest = (Get-WinEvent -LogName System -MaxEvents 1 -Oldest).TimeCreated
        if ($oldest -gt $now.AddDays(-3) -and $sys.FileSize -lt 0.8 * $sys.MaximumSizeInBytes) {
            & $add 'WARNING' 'Event logs' ('System log only goes back to {0} and is not full - it was probably cleared or recreated.' -f $oldest.ToString($fmt))
        } else { & $add 'INFO' 'Event logs' ('System log goes back to {0}.' -f $oldest.ToString($fmt)) }

        $watch = 'sysmain|pcasvc|dps|eventlog|bam|appinfo|schedule|dusmsvc|cdpsvc'
        foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7040; StartTime = $now.AddDays(-14) } -ErrorAction SilentlyContinue)) {
            $p = @($e.Properties | ForEach-Object { [string]$_.Value })
            if ($p.Count -ge 4 -and $p[3] -match "^($watch)$") {
                if ($p[2] -match '^auto|automat' -or ($p[1] -match 'disabl|deaktiv' -and $p[2] -notmatch 'disabl|deaktiv')) { continue }   # switched on again: harmless
                $fresh = $e.TimeCreated -gt $now.AddDays(-1)
                $l = if ($p[2] -match 'disabl|deaktiv') { if ($fresh) { 'FLAGGED' } else { 'WARNING' } } elseif ($fresh) { 'WARNING' } else { 'INFO' }
                & $add $l 'Event logs' ('{0}: start type changed from "{1}" to "{2}" at {3} ({4}).' -f $p[0], $p[1], $p[2], $e.TimeCreated.ToString($fmt), (& $ago $e.TimeCreated))
            }
        }
        $names = @{}; foreach ($n in 'SysMain', 'PcaSvc', 'DPS', 'EventLog', 'Appinfo', 'Schedule', 'DusmSvc', 'CDPSvc') { $s = Get-CimInstance Win32_Service -Filter "Name='$n'"; if ($s) { $names[$s.DisplayName] = $n } }
        $stops = 0
        foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7036, 7034, 7031; StartTime = $now.AddDays(-7) } -ErrorAction SilentlyContinue)) {
            $p = @($e.Properties | ForEach-Object { [string]$_.Value })
            if (-not $p.Count -or -not $names.ContainsKey($p[0])) { continue }
            if ($e.Id -eq 7036 -and $p[1] -notmatch 'stop|beendet') { continue }
            if ($e.TimeCreated -lt $boot -and $e.TimeCreated -gt $boot.AddMinutes(-5)) { continue }   # normal shutdown
            if (++$stops -gt 10) { break }
            $how = if ($e.Id -eq 7036) { 'was stopped' } else { 'was killed / crashed' }
            & $add 'WARNING' 'Event logs' ('{0} {1} at {2} ({3}).' -f $p[0], $how, $e.TimeCreated.ToString($fmt), (& $ago $e.TimeCreated))
        }
    }

    # ---- 4. NTFS file journal (records every created / deleted file): deleting it wipes that history
    & $try 'File journal' {
        $txt = (fsutil usn queryjournal C: 2>$null) -join "`n"
        if ($txt -match '(?i)Journal.?ID\s*:\s*(0x[0-9a-f]+)') {
            $created = [DateTime]::FromFileTime([Convert]::ToInt64($Matches[1], 16))
            if ($created -gt $boot) { & $add 'FLAGGED' 'File journal' ('The file journal of C: was deleted and recreated at {0} ({1}), after the last restart. That wipes the record of deleted files.' -f $created.ToString($fmt), (& $ago $created)) }
            elseif ($created -gt $now.AddDays(-7)) { & $add 'WARNING' 'File journal' ('The file journal of C: was recreated at {0} ({1}). Windows updates can do this, deleting it on purpose hides deleted files.' -f $created.ToString($fmt), (& $ago $created)) }
            else { & $add 'INFO' 'File journal' ('File journal of C: exists since {0} (not reset).' -f $created.ToString('yyyy-MM-dd')) }
        } elseif ($txt -match '(?i)not active|nicht aktiv') { & $add 'FLAGGED' 'File journal' 'The file journal of C: is switched off.' }
        else { & $add 'INFO' 'File journal' 'Could not read the file journal.' }

        # as admin: read the journal itself - deleted and renamed jars / programs of the last 7 days
        if (-not $admin) { & $add 'INFO' 'File journal' 'Reading deleted and renamed files from the journal needs administrator rights.'; return }
        $info = ''
        $ev = [CsForensic]::ReadUsn('C:', '\.(jar|exe|dll|ahk|bat|cmd|pf|ps1|vbs|zip|rar|7z|disabled)$', $now.AddDays(-7), [ref]$info)
        & $add 'INFO' 'File journal' "Read the file journal of C: ($info)."
        [CsForensic]::ResolveDirs('C:', $ev)
        $full = { param($e, [string]$n) if ($e.Dir) { $e.Dir.TrimEnd('\') + '\' + $n } else { $n } }
        $created = @{}
        foreach ($e in $ev) { if (-not $e.NewName -and ($e.Reason -band 0x100)) { $k = $e.Name.ToLowerInvariant(); if (-not $created[$k] -or $created[$k] -lt $e.Time) { $created[$k] = $e.Time } } }
        $seenJ = @{}; $pfDel = New-Object System.Collections.Generic.List[object]; $jarDel = 0; $ren = 0
        foreach ($e in @($ev | Sort-Object Time -Descending)) {
            $when = '{0} ({1})' -f $e.Time.ToString($fmt), (& $ago $e.Time)
            if ($e.NewName) {
                $a = $e.Name; $b = $e.NewName
                if ($seenJ["r|$a|$b"]) { continue }; $seenJ["r|$a|$b"] = 1
                $hit = Get-ToolLevel ($a + ' ' + $b)
                if ($hit) { & $add 'FLAGGED' 'File journal' ("Renamed {0} -> {1} at {2} (matches '{3}')" -f (& $full $e $a), $b, $when, $hit[1]); continue }
                # updaters replace a file by renaming the old one to a temp name and writing the new one: not interesting
                $ca = $created[$a.ToLowerInvariant()]
                if ($b -match '^[0-9A-Fa-f]{12,}$|\.(tmp|old|bak)$|^~|\.~' -or ($ca -and $ca -ge $e.Time.AddMinutes(-1))) { continue }
                if ($ren -ge 15) { continue }
                if ($a -match '(?i)\.jar$' -and $b -notmatch '(?i)\.jar$') { $ren++; & $add 'WARNING' 'File journal' ('Jar renamed so it is no longer loaded / looks like something else: {0} -> {1} at {2}' -f (& $full $e $a), $b, $when) }
                elseif ($b -match '(?i)\.jar$' -and $a -notmatch '(?i)\.jar$') { $ren++; & $add 'WARNING' 'File journal' ('File renamed into a jar: {0} -> {1} at {2}' -f (& $full $e $a), $b, $when) }
                continue
            }
            if (-not ($e.Reason -band 0x200)) { continue }
            $k = $e.Name.ToLowerInvariant()
            if ($seenJ["d|$k"]) { continue }; $seenJ["d|$k"] = 1
            if ($k.EndsWith('.pf')) { $pfDel.Add($e); continue }
            $path = & $full $e $e.Name
            $hit = Get-ToolLevel $e.Name
            if ($hit) { & $add 'FLAGGED' 'File journal' ("DELETED: {0} at {1} (matches '{2}')" -f $path, $when, $hit[1]); continue }
            # a jar that was deleted and not created again (an update creates it again)
            if ($k.EndsWith('.jar') -and -not ($created[$k] -and $created[$k] -gt $e.Time) -and -not ($e.Dir -and (Test-Path -LiteralPath $path)) -and $jarDel -lt 15) {
                $folderGone = if ($e.Dir -and -not (Test-Path -LiteralPath $e.Dir)) { ' - the whole folder is deleted too' } else { '' }
                $jarDel++; & $add 'WARNING' 'File journal' ('Jar DELETED: {0} at {1}{2}' -f $path, $when, $folderGone)
            }
        }
        if ($pfDel.Count) {
            $t = @($pfDel | Sort-Object Time | ForEach-Object Time)
            $burst = 0; for ($i = 0; $i -lt $t.Count; $i++) { $c = @($t | Where-Object { $_ -ge $t[$i] -and $_ -le $t[$i].AddMinutes(10) }).Count; if ($c -gt $burst) { $burst = $c } }
            $l = if ($burst -ge 10) { 'FLAGGED' } else { 'WARNING' }
            & $add $l 'File journal' ('{0} Prefetch files were deleted between {1} and {2} (up to {3} within 10 minutes), e.g. {4}. Windows rarely deletes them itself.' -f $pfDel.Count, $t[0].ToString($fmt), $t[-1].ToString($fmt), $burst, (($pfDel | Select-Object -First 4 | ForEach-Object Name) -join ', '))
        }
        # deleted files whose name says nothing: still worth one line each when they were in the usual hiding places
        $odd = 0
        foreach ($e in @($ev | Where-Object { -not $_.NewName -and ($_.Reason -band 0x200) -and $_.Dir -match '(?i)\\(Downloads|Desktop)(\\|$)' -and $_.Name -match '(?i)\.(exe|jar|dll|ahk)$' } | Sort-Object Time -Descending)) {
            if ($seenJ["o|$($e.Dir)|$($e.Name)"] -or $odd -ge 10) { continue }; $seenJ["o|$($e.Dir)|$($e.Name)"] = 1
            $p = & $full $e $e.Name
            if (Test-Path -LiteralPath $p) { continue }
            $odd++; & $add 'INFO' 'File journal' ('Deleted from {0}: {1} at {2}' -f ($e.Dir -replace '^.*\\', ''), $p, $e.Time.ToString($fmt))
        }
    }

    # ---- 5. Prefetch (list of started programs)
    & $try 'Prefetch' {
        $ep = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters' -ErrorAction SilentlyContinue).EnablePrefetcher
        if ($ep -eq 0) { & $add 'WARNING' 'Prefetch' 'Prefetch is switched off in the registry (EnablePrefetcher = 0): Windows does not record started programs.' }
        $pf = Join-Path $env:WINDIR 'Prefetch'
        if ($admin) {
            $files = @(Get-ChildItem -LiteralPath $pf -Filter *.pf -ErrorAction Stop)
            if ($files.Count -lt 30) { & $add 'FLAGGED' 'Prefetch' "Only $($files.Count) Prefetch files - a normal PC has 100+. It was probably emptied." }
            else {
                $first = ($files | Sort-Object CreationTime | Select-Object -First 1).CreationTime
                $last = ($files | Sort-Object LastWriteTime -Descending | Select-Object -First 1).LastWriteTime
                if ($first -gt $now.AddDays(-1)) { & $add 'WARNING' 'Prefetch' ('All {0} Prefetch files are newer than {1} - it was probably emptied recently.' -f $files.Count, $first.ToString($fmt)) }
                if ($last -lt $boot) { & $add 'WARNING' 'Prefetch' ('Prefetch has not recorded anything since the restart (newest {0}) - it is not working.' -f $last.ToString($fmt)) }
                else { & $add 'INFO' 'Prefetch' ("$($files.Count) Prefetch files, newest {0}." -f $last.ToString($fmt)) }
            }
            # read inside every Prefetch file: programs that ran and were deleted, and every jar / DLL Java loaded
            $native = '(?i)^(lwjgl|liblwjgl|glfw|openal|jemalloc|jnidispatch|jinput|tinyfd|libglfw|sapiwrapper|nfd|stb|discord_game_sdk|java|jvm|awt|net|nio|zip|jimage|management|verify|instrument|attach|sunmscapi|prefs|fontmanager|lcms|freetype|jsound|dt_|jaas|j2pkcs11|w2k_lsa_auth|sspi_bridge|extnet|rmi|mlib_image|javajpeg|splashscreen|jawt|syslookup|jli|vcruntime|msvcp|ucrtbase|api-ms-win)'
            $gone = 0; $jgone = 0; $parsed = 0; $javaRuns = @()
            foreach ($f in $files) {
                $runs = $null; $rc = 0
                try { $names = [CsForensic]::ReadPrefetch($f.FullName, [ref]$runs, [ref]$rc) } catch { continue }
                $parsed++
                $lastRun = @($runs | Sort-Object -Descending)[0]
                $exe = $f.Name -replace '-[0-9A-F]{8}\.pf$', ''
                $paths = @($names | ForEach-Object { $_ -replace '^\\VOLUME\{[^}]+\}', $env:SystemDrive })
                $self = $paths | Where-Object { [IO.Path]::GetFileName($_) -eq $exe } | Select-Object -First 1
                if ($self -and $lastRun -gt $now.AddDays(-7) -and (Test-UserProgramPath $self) -and -not (Test-Path -LiteralPath $self) -and $gone -lt 15) {
                    $gone++; & $add (Get-GoneLevel $self) 'Prefetch' ('{0} ran {1} time(s), last {2}, and the file is GONE now.' -f $self, $rc, $lastRun.ToString($fmt))
                }
                if ($exe -notmatch '^(JAVAW|JAVA)\.EXE$') { continue }
                $javaRuns += ('{0}: {1} runs, last {2}' -f $f.Name, $rc, $(if ($lastRun) { $lastRun.ToString($fmt) } else { '-' }))
                foreach ($p in $paths) {
                    if ($p -notmatch '(?i)\.(jar|dll|exe)$') { continue }
                    $file = [IO.Path]::GetFileName($p)
                    $hit = Get-ToolLevel $file
                    if ($hit) { & $add 'FLAGGED' 'Prefetch' ("Java loaded {0} (matches '{1}'), last Java run {2}." -f $p, $hit[1], $lastRun.ToString($fmt)); continue }
                    if ($file -match $native) { continue }
                    if ($p -match '(?i)\\(downloads|desktop)\\') { & $add 'FLAGGED' 'Prefetch' ("Java loaded a file straight from Downloads / Desktop: {0} (last Java run {1})." -f $p, $lastRun.ToString($fmt)) }
                    elseif ($p -match '(?i)\\temp\\' -and $p -match '(?i)\.jar$') { & $add 'WARNING' 'Prefetch' "Java loaded a jar from Temp: $p" }
                    elseif ($p -match '(?i)\.jar$' -and $p -notmatch '(?i)\\(libraries|offline|runtime|jre|versions|cache|multiver|natives)\\' -and $jgone -lt 15 -and -not (Test-Path -LiteralPath $p)) {
                        $jgone++; & $add 'WARNING' 'Prefetch' ('Java loaded {0}, the file is GONE now.' -f $p)
                    }
                }
            }
            & $add 'INFO' 'Prefetch' ("Read inside $parsed Prefetch files. Java: " + $(if ($javaRuns) { $javaRuns -join '; ' } else { 'no Java Prefetch file' }))
        } else { & $add 'INFO' 'Prefetch' 'Checking if the Prefetch was emptied needs administrator rights.' }
    }

    # ---- 6. program-run traces: UserAssist, BAM, MuiCache (also show programs that ran and were deleted)
    & $try 'Program traces' {
        $adv = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' -ErrorAction SilentlyContinue
        if ($adv.Start_TrackProgs -eq 0) { & $add 'WARNING' 'Program traces' 'Windows is told not to remember started programs (Start_TrackProgs = 0).' }
        if ($adv.Start_TrackDocs -eq 0) { & $add 'WARNING' 'Program traces' 'Windows is told not to remember opened files (Start_TrackDocs = 0).' }
        $kf = @{
            '{F38BF404-1D43-42F2-9305-67DE0B28FC23}' = $env:WINDIR; '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}' = "$env:WINDIR\System32"
            '{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}' = "$env:WINDIR\SysWOW64"; '{6D809377-6AF0-444B-8957-A3773F02200E}' = $env:ProgramFiles
            '{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}' = ${env:ProgramFiles(x86)}; '{374DE290-123F-4565-9164-39C4925E467B}' = "$env:USERPROFILE\Downloads"
            '{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}' = [Environment]::GetFolderPath('Desktop'); '{FDD39AD0-238F-46AF-ADB4-6C85480369C7}' = [Environment]::GetFolderPath('MyDocuments')
            '{F1B32785-6FBA-4FCF-9D55-7B8E7F157091}' = $env:LOCALAPPDATA; '{3EB685DB-65F9-4CF6-A03A-E3EF65729F3D}' = $env:APPDATA
            '{5E6C858F-0E22-4760-9AFE-EA3317B67173}' = $env:USERPROFILE; '{0762D272-C50A-4BB0-A382-697DCD729B80}' = (Split-Path $env:USERPROFILE)
        }
        $seen = @{}
        $report = {
            param($src, [string]$path, $when)
            $file = ($path -split '[\\/]')[-1]
            $key = $src + '|' + $path.ToLowerInvariant(); if ($seen[$key]) { return }; $seen[$key] = 1
            $whenTxt = if ($when) { ', last run ' + $when.ToString($fmt) } else { '' }
            $hit = Get-ToolLevel $file
            if ($hit) { & $add $hit[0] 'Program traces' ("{0}: {1}{2} (matches '{3}')" -f $src, $path, $whenTxt, $hit[1]); return }
            if ($when -and $when -gt $now.AddDays(-7) -and (Test-UserProgramPath $path) -and -not (Test-Path -LiteralPath $path)) {
                & $add (Get-GoneLevel $path) 'Program traces' ('{0}: {1} ran {2} and the file is GONE now. Ask what it was.' -f $src, $path, (& $ago $when))
            }
        }
        # UserAssist: programs started from Explorer / Start, with time, readable without admin
        $ua = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist'
        $uaCount = 0
        foreach ($k in @(Get-ChildItem $ua -ErrorAction SilentlyContinue)) {
            $ck = Get-Item (Join-Path $k.PSPath 'Count') -ErrorAction SilentlyContinue
            if (-not $ck) { continue }
            foreach ($vn in $ck.GetValueNames()) {
                $name = ConvertFrom-Rot13 $vn
                if ($name -match '^UEME_') { continue }
                $uaCount++
                $data = $ck.GetValue($vn)
                $when = $null
                if ($data -is [byte[]] -and $data.Length -ge 68) { $ft = [BitConverter]::ToInt64($data, 60); if ($ft -gt 0) { try { $when = [DateTime]::FromFileTime($ft) } catch { } } }
                if ($name -match '^(\{[0-9A-Fa-f-]{36}\})(.*)$' -and $kf[$Matches[1].ToUpperInvariant()]) { $name = $kf[$Matches[1].ToUpperInvariant()] + $Matches[2] }
                & $report 'UserAssist' $name $when
            }
        }
        if ($uaCount -lt 10 -and $adv.Start_TrackProgs -ne 0) { & $add 'WARNING' 'Program traces' "UserAssist (programs started from Explorer) has only $uaCount entries - it was probably cleared." }
        else { & $add 'INFO' 'Program traces' "Checked $uaCount UserAssist entries (programs started from Explorer / Start)." }

        # MuiCache: every program that ever showed a window, no time
        $mui = Get-Item 'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache' -ErrorAction SilentlyContinue
        if ($mui) { foreach ($vn in $mui.GetValueNames()) { if ($vn -match '^(.+?)\.(FriendlyAppName|ApplicationCompany)$') { & $report 'MuiCache' $Matches[1] $null } } }

        # Shimcache: programs Windows has seen, newest first (saved at shutdown), readable without admin
        try {
            $b = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache' -ErrorAction Stop).AppCompatCache
            $off = [BitConverter]::ToInt32($b, 0); $i = 0; $sgone = 0
            while ($off + 14 -lt $b.Length -and [Text.Encoding]::ASCII.GetString($b, $off, 4) -eq '10ts') {
                $size = [BitConverter]::ToInt32($b, $off + 8); $pl = [BitConverter]::ToUInt16($b, $off + 12)
                $path = [Text.Encoding]::Unicode.GetString($b, $off + 14, $pl)
                $i++
                & $report 'Shimcache' $path $null
                if ($i -le 60 -and $sgone -lt 10 -and (Test-UserProgramPath $path) -and -not (Test-Path -LiteralPath $path)) {
                    $sgone++; & $add (Get-GoneLevel $path) 'Program traces' ('Shimcache (#{0} of the most recent programs): {1} is GONE now.' -f $i, $path)
                }
                $off += 12 + $size
            }
            & $add 'INFO' 'Program traces' "Checked $i Shimcache entries (programs Windows has seen)."
        } catch { & $add 'INFO' 'Program traces' ('Shimcache not readable: ' + $_.Exception.Message) }

        # BAM: every started program with time (admin)
        if ($admin) {
            $dev = @{}
            foreach ($d in [IO.DriveInfo]::GetDrives()) {
                $sb = New-Object Text.StringBuilder 260
                if ([CsDos]::QueryDosDevice($d.Name.TrimEnd('\'), $sb, 260)) { $dev[$sb.ToString()] = $d.Name.TrimEnd('\') }
            }
            $bamRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings'
            $bamCount = 0
            foreach ($u in @(Get-ChildItem $bamRoot -ErrorAction Stop)) {
                $key = Get-Item $u.PSPath
                foreach ($vn in $key.GetValueNames()) {
                    if ($vn -notmatch '^\\Device\\') { continue }
                    $bamCount++
                    $path = $vn
                    foreach ($dk in $dev.Keys) { if ($vn.StartsWith($dk + '\', [StringComparison]::OrdinalIgnoreCase)) { $path = $dev[$dk] + $vn.Substring($dk.Length); break } }
                    $data = $key.GetValue($vn); $when = $null
                    if ($data -is [byte[]] -and $data.Length -ge 8) { try { $when = [DateTime]::FromFileTime([BitConverter]::ToInt64($data, 0)) } catch { } }
                    & $report 'BAM' $path $when
                }
            }
            if ($bamCount -lt 5) { & $add 'FLAGGED' 'Program traces' "BAM (log of started programs) has only $bamCount entries - it was cleared." }
            else { & $add 'INFO' 'Program traces' "Checked $bamCount BAM entries (all started programs)." }
        } else { & $add 'INFO' 'Program traces' 'BAM (log of every started program, even deleted ones) needs administrator rights.' }
    }

    # ---- 6b. Windows Defender: detections, protection switched off, exclusions added (hide cheat files from scans)
    & $try 'Defender' {
        $log = 'Microsoft-Windows-Windows Defender/Operational'
        $since = $now.AddDays(-30)
        $seenD = @{}
        foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = $log; Id = 1116, 1117; StartTime = $since } -ErrorAction SilentlyContinue)) {
            $m = [string]$e.Message
            $name = if ($m -match '(?m)^\s*Name:\s*(.+?)\s*$') { $Matches[1] } else { '?' }
            $path = if ($m -match '(?m)^\s*Path:\s*(.+?)\s*$') { $Matches[1] -replace '^\w+:_', '' } else { '' }
            $path = ($path -split ';')[0].Trim()
            if ($seenD["$name|$path"]) { continue }; $seenD["$name|$path"] = 1
            if ($path -match '(?i)sstool|ss-tool|modanalyzer|screenshare|clientsfucker|echo\.ac|paladin|avenge|redlotus|cheat-?scanner|liquid-?ss|aeris-?ss') {
                & $add 'INFO' 'Defender' ('Defender flagged a screenshare tool as {0} on {1} (common false alarm for these tools): {2}' -f $name, $e.TimeCreated.ToString($fmt), $path); continue
            }
            $l = if ($name -match '(?i)hacktool|cheat|gametrainer|injector|trainer' -or (Get-ToolLevel (($path -split '\s')[0] -split '[\\/]')[-1]) -or $path -match '(?i)\.jar|minecraft|lunar|javaw') { 'FLAGGED' } else { 'WARNING' }
            & $add $l 'Defender' ('Defender found {0} on {1} ({2}): {3}' -f $name, $e.TimeCreated.ToString($fmt), (& $ago $e.TimeCreated), $path)
        }
        foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = $log; Id = 5001, 5010, 5012; StartTime = $since } -ErrorAction SilentlyContinue)) {
            & $add 'WARNING' 'Defender' ('Defender protection was switched OFF at {0} ({1}): {2}' -f $e.TimeCreated.ToString($fmt), (& $ago $e.TimeCreated), ([string]$e.Message -split "`n")[0].Trim())
        }
        # exclusions, grouped per minute (an installer adds several at once)
        $groups = [ordered]@{}
        foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = $log; Id = 5007; StartTime = $since } -ErrorAction SilentlyContinue)) {
            foreach ($mm in [regex]::Matches([string]$e.Message, 'New value:\s*HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\(\w+)\\(.+?)\s*=\s*0x0')) {
                $kind = $mm.Groups[1].Value; $val = $mm.Groups[2].Value
                if ($seenD["x|$kind|$val"]) { continue }; $seenD["x|$kind|$val"] = 1
                $isFile = $kind -eq 'Paths' -and $val -match '\.[A-Za-z0-9]{2,4}$'
                # dangerous: Java / Minecraft, whole drives, whole Downloads / Desktop / Temp / AppData folders, jar / dll / exe as a type, cheat names
                $risky = $val -match '(?i)javaw|java\.exe|\.minecraft|lunarclient|\.lunar|feather|badlion|labymod|\.jar$|^[a-z]:\\?$' -or
                         ($kind -eq 'Extensions' -and $val -match '^\.?(jar|dll|exe|bat|ahk)$') -or
                         (-not $isFile -and $val -match '(?i)\\(downloads|desktop|temp|appdata|appdata\\(local|roaming)|documents)\\?$') -or
                         ((Get-ToolLevel (($val -split '\\')[-1])) -ne $null)
                $g = $e.TimeCreated.ToString($fmt)
                if (-not $groups.Contains($g)) { $groups[$g] = @{ Time = $e.TimeCreated; Items = New-Object System.Collections.Generic.List[string]; Risky = $false } }
                $groups[$g].Items.Add("$kind $val"); if ($risky) { $groups[$g].Risky = $true }
            }
        }
        foreach ($g in $groups.Values) {
            $l = if ($g.Risky) { 'FLAGGED' } else { 'WARNING' }
            $shown = @($g.Items | Select-Object -First 6); $more = if ($g.Items.Count -gt 6) { " (+$($g.Items.Count - 6) more)" } else { '' }
            & $add $l 'Defender' ('{0} Defender exclusion(s) added at {1} ({2}) - not scanned anymore: {3}{4}' -f $g.Items.Count, $g.Time.ToString($fmt), (& $ago $g.Time), ($shown -join '; '), $more)
        }
        if ($admin) {
            try {
                $pref = Get-MpPreference -ErrorAction Stop
                foreach ($x in @($pref.ExclusionPath) + @($pref.ExclusionProcess) + @($pref.ExclusionExtension)) {
                    if (-not $x -or $seenD["now|$x"]) { continue }; $seenD["now|$x"] = 1
                    & $add 'INFO' 'Defender' "Current Defender exclusion: $x"
                }
            } catch { }
        }
        & $add 'INFO' 'Defender' 'Checked Defender detections, switched-off protection and new exclusions of the last 30 days.'
    }

    # ---- 7. recently opened files, including files that were deleted afterwards
    & $try 'Recent files' {
        $sh = New-Object -ComObject WScript.Shell
        $n = 0
        $shown = @{}
        foreach ($l in @(Get-ChildItem (Join-Path $env:APPDATA 'Microsoft\Windows\Recent') -Filter *.lnk -ErrorAction SilentlyContinue)) {
            $t = try { $sh.CreateShortcut($l.FullName).TargetPath } catch { '' }
            if (-not $t) { continue }
            $n++
            $hit = Get-ToolLevel ([IO.Path]::GetFileName($t))
            $ch = Find-Hits ([IO.Path]::GetFileName($t)) $Script:Clients; if ($ch.Count) { $hit = @('FLAGGED', ('cheat client ' + ($ch -join ', '))) }
            if ($hit) { $shown[[IO.Path]::GetFileName($t).ToLowerInvariant()] = 1; & $add $hit[0] 'Recent files' ("Opened {0} on {1} (matches '{2}')" -f $t, $l.LastWriteTime.ToString($fmt), $hit[1]); continue }
            if ($t -match '(?i)\.(jar|exe|dll|ahk|bat)$' -and $l.LastWriteTime -gt $now.AddDays(-7) -and -not (Test-Path -LiteralPath $t)) {
                & $add 'WARNING' 'Recent files' ('Opened {0} {1}, the file is GONE now.' -f $t, (& $ago $l.LastWriteTime))
            }
        }
        $rd = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs'
        $jars = New-Object System.Collections.Generic.List[string]
        foreach ($ext in '.jar', '.exe', '.dll', '.ahk', '.zip', '.rar', '.7z') {
            $k = Get-Item (Join-Path $rd $ext) -ErrorAction SilentlyContinue
            if (-not $k) { continue }
            foreach ($vn in $k.GetValueNames()) {
                $b = $k.GetValue($vn)
                if ($vn -eq 'MRUListEx' -or -not ($b -is [byte[]])) { continue }
                $name = [Text.Encoding]::Unicode.GetString($b); $z = $name.IndexOf([char]0); if ($z -ge 0) { $name = $name.Substring(0, $z) }
                $hit = Get-ToolLevel $name
                $ch = Find-Hits $name $Script:Clients; if ($ch.Count) { $hit = @('FLAGGED', ('cheat client ' + ($ch -join ', '))) }
                if ($hit) { if (-not $shown[$name.ToLowerInvariant()]) { & $add $hit[0] 'Recent files' ("Recently opened: {0} (matches '{1}')" -f $name, $hit[1]) } }
                elseif ($ext -eq '.jar') { $jars.Add($name) }
            }
        }
        if ($jars.Count) { & $add 'INFO' 'Recent files' ('Jar files opened by hand: ' + (($jars | Select-Object -First 12) -join ', ')) }
        & $add 'INFO' 'Recent files' "Checked $n recently opened files."
    }

    # ---- 8. commands typed to switch traces off (PowerShell history + PowerShell script log)
    & $try 'Command history' {
        $hist = Join-Path $env:APPDATA 'Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'
        if (Test-Path -LiteralPath $hist) {
            $lines = [IO.File]::ReadAllLines($hist)
            foreach ($f in (Find-BypassCommands $lines 'PowerShell history')) { $out.Add($f) }
            & $add 'INFO' 'Command history' ('PowerShell history: {0} commands, last change {1}.' -f $lines.Count, (Get-Item -LiteralPath $hist).LastWriteTime.ToString($fmt))
        } else { & $add 'INFO' 'Command history' 'No PowerShell history file (never used, or deleted).' }
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; StartTime = $now.AddDays(-7) } -MaxEvents 3000 -ErrorAction SilentlyContinue)
        # big scripts are logged in several parts with one id: skip every part of this tool's own code
        $own = @{}
        foreach ($e in $ev) {
            $sbText = [string]$e.Properties[2].Value; $sbPath = [string]$e.Properties[4].Value
            if ($sbPath -match '(?i)cheatscanner' -or $sbText.Contains('MCSCANNER-RULES') -or $sbText.Contains('Find-BypassCommands') -or $sbText.Contains('Minecraft Cheat Scanner') -or $sbText.Contains('Liquid SS Tool') -or $sbText.Contains('Aeris SS Tool')) { $own[[string]$e.Properties[3].Value] = 1 }
        }
        $hits = 0
        foreach ($e in $ev) {
            $sbText = [string]$e.Properties[2].Value
            if (-not $sbText -or $own[[string]$e.Properties[3].Value]) { continue }
            foreach ($f in (Find-BypassCommands ($sbText -split "`r?`n") ('PowerShell script log ' + $e.TimeCreated.ToString($fmt)))) {
                if (++$hits -gt 15) { break }
                $out.Add($f)
            }
        }
    }

    # ---- 9. hidden or disguised jars in Minecraft folders, and where each mod came from
    & $try 'Hidden files' {
        $known = '(?i)(^|\.)(modrinth\.com|curseforge\.com|forgecdn\.net|github\.com|githubusercontent\.com|optifine\.net|fabricmc\.net|minecraft\.net|mojang\.com|lunarclientcdn\.com|lunarclient\.com|feathermc\.com|labymod\.net|quiltmc\.org|neoforged\.net|minecraftforge\.net|planetminecraft\.com|google\.com|mediafire\.com)$'
        $okStreams = '^(:\$DATA|Zone\.Identifier|SmartScreen|ms-properties|com\.dropbox\..*|OECustomProperty|encryptable|AFP_AfpInfo|Afp_Resource)$'
        $recent = 0; $ocNew = New-Object System.Collections.Generic.List[object]
        foreach ($fo in (Find-ModFolders)) {
            foreach ($f in @(Get-ChildItem -LiteralPath $fo.Path -File -Recurse -Depth 3 -Force -ErrorAction SilentlyContinue)) {
                $isJar = $f.Extension -in '.jar', '.zip', '.disabled' -or $f.Name -match '\.jar\.'
                if (-not $isJar -and $f.Length -gt 100) {
                    $head = New-Object byte[] 4
                    try { $fs = [IO.File]::OpenRead($f.FullName); [void]$fs.Read($head, 0, 4); $fs.Close() } catch { continue }
                    if ($head[0] -eq 0x50 -and $head[1] -eq 0x4B -and $head[2] -eq 3 -and $head[3] -eq 4) {
                        & $add 'WARNING' 'Hidden files' ('{0} is really a jar/zip with a fake "{1}" ending (hidden mod?).' -f $f.FullName, $f.Extension)
                    }
                    continue
                }
                if (-not $isJar) { continue }
                if ($f.Attributes -band ([IO.FileAttributes]::Hidden -bor [IO.FileAttributes]::System)) { & $add 'WARNING' 'Hidden files' ('{0} is a HIDDEN file.' -f $f.FullName) }
                foreach ($st in @(Get-Item -LiteralPath $f.FullName -Stream * -ErrorAction SilentlyContinue)) {
                    if ($st.Stream -match $okStreams) { continue }
                    $l = if ($st.Length -gt 4096) { 'FLAGGED' } else { 'WARNING' }
                    & $add $l 'Hidden files' ('{0} has a hidden data stream "{1}" ({2} bytes) - a way to hide a second file inside.' -f $f.FullName, $st.Stream, $st.Length)
                }
                $zone = Get-Content -LiteralPath $f.FullName -Stream Zone.Identifier -ErrorAction SilentlyContinue
                if ($zone) {
                    $url = (($zone | Where-Object { $_ -match '^(HostUrl|ReferrerUrl)=' }) -replace '^\w+=', '' -replace '[\x00\s]+$', '') | Select-Object -First 1
                    if ($url) {
                        $hostName = try { ([Uri]$url).Host } catch { '' }
                        $hit = Get-ToolLevel $url
                        if ($hit) { & $add 'FLAGGED' 'Hidden files' ("{0} was downloaded from {1} (matches '{2}')" -f $f.Name, $url, $hit[1]) }
                        elseif ($hostName -match 'discord') { & $add 'WARNING' 'Hidden files' ('{0} was sent over Discord ({1}) - private cheats are often shared this way.' -f $f.Name, $hostName) }
                        elseif ($hostName -and $hostName -notmatch $known) { & $add 'WARNING' 'Hidden files' ('{0} was downloaded from an unusual site: {1}' -f $f.Name, $hostName) }
                    }
                }
                if ($f.LastWriteTime -gt $now.AddHours(-2) -and $f.FullName -match $Script:OneClientMods) { $ocNew.Add($f) }
                elseif ($fo.Path -notmatch '(?i)\\\.lunarclient\\' -and $f.LastWriteTime -gt $now.AddHours(-2) -and $recent -lt 10) {
                    $recent++
                    & $add 'WARNING' 'Hidden files' ('{0} was changed {1}. Mods swapped right before a screenshare are suspicious.' -f $f.FullName, (& $ago $f.LastWriteTime))
                }
            }
        }
        if ($ocNew.Count) {
            # OneClient updates its mods when the game starts: official files are normal, anything else is not
            $ok = Get-OfficialJars @($ocNew | ForEach-Object FullName)
            foreach ($f in $ocNew) { if (-not $ok[$f.FullName]) { & $add 'WARNING' 'Hidden files' ('{0} was changed {1} and is not an official Modrinth file. Mods swapped right before a screenshare are suspicious.' -f $f.FullName, (& $ago $f.LastWriteTime)) } }
            if ($ok.Count) { & $add 'INFO' 'Hidden files' ('OneClient: {0} official mod(s) were updated in the last 2 hours: {1}' -f $ok.Count, (@($ok.Keys | ForEach-Object { [IO.Path]::GetFileName($_) } | Sort-Object) -join ', ')) }
        }
    }

    # ---- 10. loose jars outside the Minecraft folders (clients kept in Downloads / Desktop / Temp / USB)
    & $try 'Loose jars' {
        $places = @(
            @{ P = Join-Path $env:USERPROFILE 'Downloads'; D = 2 }, @{ P = [Environment]::GetFolderPath('Desktop'); D = 1 },
            @{ P = [Environment]::GetFolderPath('MyDocuments'); D = 1 }, @{ P = $env:TEMP; D = 1 },
            @{ P = $env:APPDATA; D = 0 }, @{ P = $env:LOCALAPPDATA; D = 0 }, @{ P = $env:USERPROFILE; D = 0 }
        )
        foreach ($d in @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=2')) {
            & $add 'WARNING' 'USB' ('Removable drive {0} ({1}) is connected - cheats can run straight from a USB stick. Its jars are scanned below.' -f $d.DeviceID, $d.VolumeName)
            $places += @{ P = $d.DeviceID + '\'; D = 2 }
        }
        $jars = New-Object System.Collections.Generic.List[string]
        foreach ($pl in $places) {
            if (-not $pl.P -or -not (Test-Path -LiteralPath $pl.P)) { continue }
            foreach ($f in @(Get-ChildItem -LiteralPath $pl.P -File -Recurse -Depth $pl.D -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -eq '.jar' -and $_.Length -lt 150MB })) {
                if ($f.FullName -match '(?i)\\(\.minecraft|\.lunarclient|\.feather|curseforge|modrinthapp|prismlauncher|\.tlauncher|\.technic)\\') { continue }
                if ($jars.Count -lt 300 -and -not $jars.Contains($f.FullName)) { $jars.Add($f.FullName) }
            }
        }
        if ($jars.Count) {
            [JarScanner]::StrongNames = [string[]]$Script:StrongModules
            $scans = [JarScanner]::ScanMany([string[]]$jars, $Script:Clients, $Script:Modules, $Script:Inject, $Script:Obfuscators)
            for ($i = 0; $i -lt $jars.Count; $i++) {
                $r = Test-ModJar $jars[$i] $scans[$i]
                $zone = Get-Content -LiteralPath $jars[$i] -Stream Zone.Identifier -ErrorAction SilentlyContinue
                $url = (($zone | Where-Object { $_ -match '^(HostUrl|ReferrerUrl)=https?:' }) -replace '^\w+=', '' -replace '[\x00\s]+$', '') | Select-Object -First 1
                $urlHit = if ($url) { Get-ToolLevel $url } else { $null }
                $from = if ($url) { ' Downloaded from ' + $url.Trim() + '.' } else { '' }
                if ($urlHit) { & $add 'FLAGGED' 'Loose jars' ("{0} was downloaded from {1} (matches '{2}'). {3}" -f $r.Path, $url.Trim(), $urlHit[1], (($r.Reasons | Select-Object -First 2) -join ' / ')); continue }
                if ($r.Verdict -eq 'CLEAN') { continue }
                $l = if ($r.Verdict -eq 'FLAGGED') { 'FLAGGED' } else { 'WARNING' }
                & $add $l 'Loose jars' ('{0}: {1}{2}' -f $r.Path, (($r.Reasons | Select-Object -First 2) -join ' / '), $from)
            }
        }
        & $add 'INFO' 'Loose jars' "Scanned $($jars.Count) jar files outside the Minecraft folders (Downloads, Desktop, Documents, Temp, AppData, USB)."
        try {
            $usb = @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR' -ErrorAction Stop | ForEach-Object { $_.PSChildName -replace '^Disk&Ven_', '' -replace '&Prod_', ' ' -replace '&Rev_.*$', '' -replace '_', ' ' })
            if ($usb.Count) { & $add 'INFO' 'USB' ('USB drives used on this PC before: ' + (($usb | Select-Object -First 10) -join ', ')) }
        } catch { }
    }

    # ---- 11. Minecraft logs that mention a cheat client
    & $try 'Minecraft logs' {
        $sigs = @($Script:Clients + $Script:StrongModules | ForEach-Object { [regex]::Escape($_) }) -join '|'
        $rx = New-Object Text.RegularExpressions.Regex ("(?i)\b($sigs)\b|-javaagent|-agentpath|picked up \w*java\w*_options", 'Compiled')
        # crash reports too: their stack trace names the classes that were running (also of a cheat that is deleted now)
        $roots = "$env:APPDATA\.minecraft\logs", "$env:APPDATA\.minecraft\crash-reports", "$env:USERPROFILE\.lunarclient\logs", "$env:USERPROFILE\.lunarclient\profiles", "$env:APPDATA\.feather\logs", "$env:APPDATA\.tlauncher\logs", "$env:APPDATA\PrismLauncher\logs", "$env:APPDATA\PrismLauncher\instances", "$env:USERPROFILE\curseforge\minecraft\Instances", "$env:APPDATA\ModrinthApp\profiles", "$env:APPDATA\badlion client\logs", "$env:APPDATA\Polyfrost\OneClient\.minecraft\logs", "$env:APPDATA\Polyfrost\OneClient\clusters"
        # (-Include does not filter together with -LiteralPath, so the names are filtered here)
        $files = @(foreach ($r in $roots) { if (Test-Path -LiteralPath $r) { Get-ChildItem -LiteralPath $r -Recurse -Depth 3 -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)\.(log|txt)(\.gz)?$' -and $_.LastWriteTime -gt $now.AddDays(-14) -and $_.Length -lt 40MB } } })
        $hitFiles = 0
        foreach ($f in $files) {
            $text = try {
                if ($f.Extension -eq '.gz') {
                    $fs = [IO.File]::OpenRead($f.FullName); $gz = New-Object IO.Compression.GZipStream($fs, [IO.Compression.CompressionMode]::Decompress)
                    $sr = New-Object IO.StreamReader($gz); $t = $sr.ReadToEnd(); $sr.Close(); $t
                } else {
                    $fs = New-Object IO.FileStream($f.FullName, 'Open', 'Read', 'ReadWrite'); $sr = New-Object IO.StreamReader($fs); $t = $sr.ReadToEnd(); $sr.Close(); $t
                }
            } catch { '' }
            if (-not $text -or -not $rx.IsMatch($text)) { continue }
            $found = @{}
            foreach ($line in ($text -split "`r?`n")) {
                if ($line -match '\[CHAT\]|\bchat\b' -or -not $rx.IsMatch($line)) { continue }   # chat messages are other players talking
                $w = $rx.Match($line).Value.ToLowerInvariant()
                if (-not $found.ContainsKey($w)) { $found[$w] = $line.Trim() }
            }
            if (-not $found.Count) { continue }
            $hitFiles++
            $isClient = @($found.Keys | Where-Object { $_ -in $Script:Clients -or $_ -in '-javaagent', '-agentpath' -or $_ -like 'picked up*' }).Count
            $l = if ($isClient) { 'FLAGGED' } else { 'WARNING' }
            $sample = ($found.Values | Select-Object -First 2 | ForEach-Object { if ($_.Length -gt 140) { $_.Substring(0, 140) + ' …' } else { $_ } }) -join ' | '
            & $add $l 'Minecraft logs' ('{0} ({1}) mentions {2}: {3}' -f $f.FullName, $f.LastWriteTime.ToString($fmt), (($found.Keys | Sort-Object) -join ', '), $sample)
            if ($hitFiles -ge 10) { break }
        }
        & $add 'INFO' 'Minecraft logs' "Searched $($files.Count) Minecraft log files from the last 14 days."
    }

    # ---- 11b. Mod history: mods that were loaded in a recent game but are gone now (played with a cheat, deleted it before the check)
    & $try 'Mod history' {
        $norm = { param([string]$s) (($s -replace '(?i)\.disabled$', '' -replace '(?i)\.jar$', '').ToLowerInvariant() -replace '[^a-z0-9]', '') }
        # everything that is in a mods folder now: file name, mod id and mod name
        $cur = @{}
        $modFiles = @(foreach ($fo in @(Find-ModFolders | Where-Object Kind -eq 'mods')) { Get-ChildItem -LiteralPath $fo.Path -Recurse -Depth 3 -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)\.jar(\.disabled)?$' } })
        foreach ($m in $modFiles) { $cur[(& $norm $m.Name)] = 1 }
        if ($modFiles.Count) {
            [JarScanner]::StrongNames = [string[]]$Script:StrongModules
            foreach ($s in [JarScanner]::ScanMany([string[]]@($modFiles.FullName), $Script:Clients, $Script:Modules, $Script:Inject, $Script:Obfuscators)) {
                if ($s.ModId) { $cur[(& $norm $s.ModId)] = 1 }; if ($s.ModName) { $cur[(& $norm $s.ModName)] = 1 }
                foreach ($nid in $s.NestedIds) { $cur[(& $norm $nid)] = 1 }
            }
        }
        # name without its version: "sodium-fabric-0.5.8+mc1.20.1" -> "sodiumfabric", so an updated mod does not count as gone
        $stem = { param([string]$s) & $norm (($s -replace '(?i)\.disabled$', '' -replace '(?i)\.jar$', '') -replace '[-_+ ]v?\d[\w.+-]*$', '') }
        $isThere = { param([string]$n) $k = & $norm $n; $st = & $stem $n; if (-not $k) { return $true }; if ($cur.ContainsKey($k) -or $cur.ContainsKey($st)) { return $true }
            foreach ($c in $cur.Keys) { foreach ($x in $k, $st) { if ($c.Length -ge 3 -and $x.Length -ge 3 -and ($c.StartsWith($x) -or ($x.Length -ge 5 -and $x.StartsWith($c) -and $c.Length -ge 5))) { return $true } } }; return $false }
        $unlinked = @{}
        $skip = '^(minecraft|java|fabricloader|fabric-loader|mixinextras|forge|neoforge|quilt_loader|lunar.*|ichor.*|genesis.*)$'   # (ichor / genesis: Lunar's own loader)
        $gone = @{}   # name -> last time it was seen loaded / switched on
        $note = { param($name, $when, $how) $k = & $norm $name; if ($name -match $skip -or (& $isThere $name)) { return }
            if (-not $gone.ContainsKey($k) -or $gone[$k].When -lt $when) { $gone[$k] = @{ Name = $name; When = $when; How = $how } } }
        $read = { param($f) try { if ($f.Extension -eq '.gz') { $fs = [IO.File]::OpenRead($f.FullName); $sr = New-Object IO.StreamReader((New-Object IO.Compression.GZipStream($fs, [IO.Compression.CompressionMode]::Decompress))) }
                                  else { $sr = New-Object IO.StreamReader((New-Object IO.FileStream($f.FullName, 'Open', 'Read', 'ReadWrite'))) }
                                  $t = $sr.ReadToEnd(); $sr.Close(); $t } catch { '' } }
        $since = $now.AddDays(-14); $nLaunch = 0

        # Lunar: the launcher lists every enabled mod at each start, and logs every mod switched on/off or removed
        $lunarLogs = @(Get-ChildItem -LiteralPath "$env:USERPROFILE\.lunarclient\logs\launcher" -Filter 'main*.log' -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -gt $since })
        foreach ($f in $lunarLogs) {
            foreach ($line in ((& $read $f) -split "`r?`n")) {
                if ($line -notmatch '^\[(\d{4}-\d\d-\d\d \d\d:\d\d)') { continue }
                $t = [datetime]::ParseExact($Matches[1], 'yyyy-MM-dd HH:mm', $null)
                if ($t -lt $since) { continue }
                if ($line -match '\]\s+\* (.+?) v(\S+): Enabled\s*$') { & $note $Matches[1] $t ('enabled in Lunar (v{0})' -f $Matches[2]) }
                elseif ($line -match 'Toggled mod (.+?) for profile \S+ to (true|false)') {
                    $mn = $Matches[1]; $on = $Matches[2] -eq 'true'
                    if ($on) { & $note $mn $t 'switched on in Lunar' }
                    elseif ($t -gt $now.AddHours(-24)) { & $add 'INFO' 'Mod history' ('Mod "{0}" was switched off in Lunar at {1} ({2}).' -f $mn, $t.ToString($fmt), (& $ago $t)) }
                } elseif ($line -match 'Detected change \(event: unlink\) to (.+?\.(jar|disabled)) in profile') {
                    $p = $Matches[1]
                    $still = (Test-Path -LiteralPath $p) -or (Test-Path -LiteralPath ($p + '.disabled')) -or (Test-Path -LiteralPath ($p -replace '(?i)\.disabled$', ''))
                    $leaf = Split-Path $p -Leaf
                    if (-not $still -and -not (& $isThere $leaf)) {   # a newer version of the same mod is there: just an update
                        $key = & $norm $leaf
                        if (-not $unlinked.ContainsKey($key) -or $unlinked[$key].When -lt $t) { $unlinked[$key] = @{ Path = ($p -replace '(?i)\.disabled$', ''); When = $t } }
                    }
                } elseif ($line -match '\[Fabric\] \d+ mods resolve cleanly') { $nLaunch++ }
            }
        }
        # Fabric / Quilt (vanilla launcher, Prism, MultiMC, Modrinth, CurseForge): "Loading 85 mods:" list in every game log
        $fabricRoots = "$env:APPDATA\.minecraft\logs", "$env:APPDATA\PrismLauncher\instances", "$env:APPDATA\ModrinthApp\profiles", "$env:USERPROFILE\curseforge\minecraft\Instances", "$env:APPDATA\.feather\logs", "$env:APPDATA\.tlauncher\logs", "$env:APPDATA\Polyfrost\OneClient\.minecraft\logs", "$env:APPDATA\Polyfrost\OneClient\clusters"
        $looseMods = @{}
        $gameLogs = @(foreach ($r in $fabricRoots) { if (Test-Path -LiteralPath $r) { Get-ChildItem -LiteralPath $r -Recurse -Depth 4 -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)\.log(\.gz)?$' -and $_.LastWriteTime -gt $since -and $_.Length -lt 40MB } } })
        foreach ($f in $gameLogs) {
            $lines = (& $read $f) -split "`r?`n"
            for ($i = 0; $i -lt $lines.Count; $i++) {
                if ($lines[$i] -notmatch 'Loading (\d+) mods:(.*)$') { continue }
                $nLaunch++
                if ($Matches[2].Trim()) { foreach ($m in ($Matches[2] -split ',\s*')) { if ($m -match '^([\w.-]+)@') { & $note $Matches[1] $f.LastWriteTime ('loaded by Fabric ({0})' -f $f.Name) } } ; continue }
                $tree = $false; $top = @()
                for ($j = $i + 1; $j -lt $lines.Count; $j++) {
                    if ($lines[$j] -match '^\s+- ([\w.-]+) (\S+)\s*$') { & $note $Matches[1] $f.LastWriteTime ('loaded by Fabric v{0} ({1})' -f $Matches[2], $f.Name); $top += , @($Matches[1], $Matches[2]) }
                    elseif ($lines[$j] -match '^\s+(\||\\--)') { $tree = $true }   # nested mods (|-- / \--) are part of a mod that is still listed above
                    else { break }
                }
                # newer Fabric Loader prints Fabric API's modules nested under fabric-api; one on its own line was loaded from its own jar
                if ($tree) {
                    foreach ($t in $top) {
                        if ($t[0] -in $Script:FabricModules -and $t[0] -notin 'fabric-api', 'fabric-language-kotlin' -and -not $looseMods.ContainsKey($t[0])) { $looseMods[$t[0]] = @{ Ver = $t[1]; When = $f.LastWriteTime; Log = $f.FullName } }
                    }
                }
            }
        }
        # crash reports list every mod that was loaded when the game crashed ("Fabric Mods:", two tabs = a mod, three = a jar inside it)
        $crashRoots = "$env:APPDATA\.minecraft\crash-reports", "$env:USERPROFILE\.lunarclient\profiles", "$env:APPDATA\PrismLauncher\instances", "$env:APPDATA\ModrinthApp\profiles", "$env:USERPROFILE\curseforge\minecraft\Instances", "$env:APPDATA\Polyfrost\OneClient\.minecraft\crash-reports", "$env:APPDATA\Polyfrost\OneClient\clusters"
        $crashes = @(foreach ($r in $crashRoots) { if (Test-Path -LiteralPath $r) { Get-ChildItem -LiteralPath $r -Recurse -Depth 3 -File -Filter 'crash-*.txt' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -gt $since } } })
        foreach ($f in $crashes) {
            $in = $false
            foreach ($line in ((& $read $f) -split "`r?`n")) {
                if ($line -match '^\s*Fabric Mods:\s*$') { $in = $true; continue }
                if (-not $in) { continue }
                if ($line -match '^\t\t([\w.-]+): .*?(\S+)\s*$' -and $line -notmatch '^\t\t\t') { & $note $Matches[1] $f.LastWriteTime ('loaded when the game crashed ({0})' -f $f.Name) }
                elseif ($line -notmatch '^\t\t') { $in = $false }
            }
        }

        foreach ($u in ($unlinked.Values | Sort-Object { $_.When } -Descending | Select-Object -First 15)) {
            $hit = Get-ToolLevel (Split-Path $u.Path -Leaf)
            $lvl = if ($hit -and $hit[0] -eq 'FLAGGED') { 'FLAGGED' } else { 'WARNING' }
            & $add $lvl 'Mod history' ('Mod file {0} was removed from the mods folder at {1} ({2}) and is gone now (deleted, moved or renamed).' -f $u.Path, $u.When.ToString($fmt), (& $ago $u.When))
        }
        foreach ($g in ($gone.Values | Where-Object { -not $unlinked.ContainsKey((& $norm $_.Name)) } | Sort-Object { $_.When } -Descending | Select-Object -First 15)) {
            $hit = Get-ToolLevel $g.Name
            $lvl = if ($hit -and $hit[0] -eq 'FLAGGED') { 'FLAGGED' } else { 'WARNING' }
            & $add $lvl 'Mod history' ('Mod "{0}" was {1} at {2} ({3}) but is in no mods folder now - deleted or swapped out before the check?' -f $g.Name, $g.How, $g.When.ToString($fmt), (& $ago $g.When))
        }
        foreach ($k in $looseMods.Keys) {
            $l = $looseMods[$k]
            & $add 'WARNING' 'Mod history' ('Fabric loaded "{0}" v{1} as its own mod at {2} ({3}), not from inside Fabric API. Grim Client hides as the Fabric API module fabric-renderer-indigo - look at that jar (log: {4}).' -f $k, $l.Ver, $l.When.ToString($fmt), (& $ago $l.When), $l.Log)
        }
        & $add 'INFO' 'Mod history' ('Compared {0} game starts from the last 14 days with the {1} mod files that are there now.' -f $nLaunch, $modFiles.Count)
    }

    # ---- 12. recycle bin emptied right before the check
    & $try 'Recycle bin' {
        $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $rb = Get-Item -LiteralPath ("$env:SystemDrive\`$Recycle.Bin\$sid") -Force -ErrorAction Stop
        $items = @(Get-ChildItem -LiteralPath $rb.FullName -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' })
        if (-not $items.Count -and $rb.LastWriteTime -gt $now.AddHours(-3)) { & $add 'WARNING' 'Recycle bin' ('Recycle bin was emptied {0} ({1}).' -f (& $ago $rb.LastWriteTime), $rb.LastWriteTime.ToString($fmt)) }
    }

    # ---- 13. system clock changed by hand: setting the clock back makes new cheat files look old and confuses every time based check
    & $try 'Clock changes' {
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-General'; Id = 1; StartTime = $now.AddDays(-30) } -ErrorAction SilentlyContinue)
        $n = 0
        foreach ($e in $ev) {
            $d = @{}; foreach ($x in ([xml]$e.ToXml()).Event.EventData.Data) { $d[$x.Name] = $x.'#text' }
            if ($d.Reason -ne '1') { continue }   # 2 = synced with the hardware clock at start, 3 = time zone
            $proc = [string]$d.ProcessName
            if ($proc -match '(?i)\\svchost\.exe$') { continue }   # Windows time service (internet time sync)
            $diff = try { ([datetime]$d.NewTime - [datetime]$d.OldTime).TotalSeconds } catch { 0 }
            if ([Math]::Abs($diff) -lt 60) { continue }
            $n++
            $lvl = if ([Math]::Abs($diff) -ge 600) { 'FLAGGED' } else { 'WARNING' }
            $span = if ([Math]::Abs($diff) -ge 86400) { '{0:n1} days' -f ([Math]::Abs($diff) / 86400) } elseif ([Math]::Abs($diff) -ge 3600) { '{0:n1} hours' -f ([Math]::Abs($diff) / 3600) } else { '{0:n0} minutes' -f ([Math]::Abs($diff) / 60) }
            & $add $lvl 'Clock changes' ('The clock was set {0} by {1} at {2} ({3}): {4} {5}. Cheaters do this so files they create look old, or to break time based checks.' -f $(if ($diff -lt 0) { 'BACK' } else { 'forward' }), $span, $e.TimeCreated.ToString($fmt), (& $ago $e.TimeCreated), ($proc -replace '^\\Device\\HarddiskVolume\d+', ''), "(PID $($d.ProcessID))")
        }
        if (-not $n) { & $add 'INFO' 'Clock changes' ('No hand-made clock changes in the last 30 days ({0} time events checked).' -f $ev.Count) }
    }

    # ---- 14. Windows 11 launch list (PcaAppLaunchDic.txt): every program started from Explorer, with the time - deleting or emptying it is a known bypass
    & $try 'PCA launch list' {
        $build = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue).CurrentBuildNumber
        $pf = if ($Script:PcaFile) { $Script:PcaFile } else { Join-Path $env:SystemRoot 'appcompat\pca\PcaAppLaunchDic.txt' }   # (PcaFile: for tests)
        if ($build -lt 22621) { & $add 'INFO' 'PCA launch list' "Windows build $build has no PCA launch list (Windows 11 22H2+ only)."; return }
        if (-not (Test-Path -LiteralPath $pf)) { & $add 'WARNING' 'PCA launch list' "$pf is MISSING. Windows 11 keeps it all the time - it was probably deleted to hide started programs."; return }
        $fi = Get-Item -LiteralPath $pf -Force
        $rows = @(foreach ($l in [IO.File]::ReadAllLines($pf)) {
            if ($l -match '^(.+?)\|(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)') { [pscustomobject]@{ Path = $Matches[1]; When = [datetime]::SpecifyKind([datetime]::ParseExact($Matches[2], 'yyyy-MM-dd HH:mm:ss', $null), 'Utc').ToLocalTime() } }
        })
        if (-not $rows.Count) { & $add 'WARNING' 'PCA launch list' ('The Windows 11 launch list is EMPTY (changed {0}) - it was cleared.' -f $fi.LastWriteTime.ToString($fmt)); return }
        $installed = try { (Get-CimInstance Win32_OperatingSystem).InstallDate } catch { $null }
        $oldest = ($rows | Sort-Object When | Select-Object -First 1).When
        if ($installed -and $installed -lt $now.AddDays(-7) -and $oldest -gt $now.AddDays(-2)) {
            & $add 'WARNING' 'PCA launch list' ('The launch list only goes back to {0}, but Windows was installed {1}: older entries were removed (list cleared / edited).' -f $oldest.ToString($fmt), $installed.ToString('yyyy-MM-dd'))
        }
        $gone = 0; $hits = 0
        foreach ($r in ($rows | Sort-Object When -Descending)) {
            $hit = Get-ToolLevel ([IO.Path]::GetFileName($r.Path))
            if ($hit -and $hits -lt 15) { $hits++; & $add $hit[0] 'PCA launch list' ('{0} was started at {1} ({2}) - matches ''{3}''{4}.' -f $r.Path, $r.When.ToString($fmt), (& $ago $r.When), $hit[1], $(if (Test-Path -LiteralPath $r.Path) { '' } else { ', file is GONE now' })); continue }
            if ($r.When -gt $now.AddDays(-14) -and $gone -lt 15 -and (Test-UserProgramPath $r.Path) -and -not (Test-Path -LiteralPath $r.Path)) {
                $gone++; & $add (Get-GoneLevel $r.Path) 'PCA launch list' ('{0} was started at {1} ({2}) and the file is GONE now.' -f $r.Path, $r.When.ToString($fmt), (& $ago $r.When))
            }
        }
        & $add 'INFO' 'PCA launch list' ('Read {0} program starts from the Windows 11 launch list (oldest {1}, changed {2}).' -f $rows.Count, $oldest.ToString($fmt), $fi.LastWriteTime.ToString($fmt))
    }

    # ---- 15. mods folder that is really a link to another place (junction / symlink), or jar files that are links:
    #          the real files sit somewhere else, can be switched in a second and are not where the screensharer looks
    & $try 'Linked folders' {
        $n = 0; $seen = @{}; $ocLinks = New-Object System.Collections.Generic.List[string]
        foreach ($fo in @(Find-ModFolders)) {
            $chain = @(); $p = $fo.Path
            for ($k = 0; $k -lt 4 -and $p; $k++) { $chain += $p; $p = Split-Path $p }   # the folder and the folders above it
            foreach ($c in $chain) {
                if ($seen.ContainsKey($c)) { continue }; $seen[$c] = 1
                $it = Get-Item -LiteralPath $c -Force -ErrorAction SilentlyContinue
                if ($it -and ($it.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                    $n++; & $add 'FLAGGED' 'Linked folders' ('{0} is a {1} that points to {2}. The files Minecraft loads really live there, outside the normal folder. Scan that folder too.' -f $c, $(if ($it.LinkType) { $it.LinkType } else { 'link' }), $(if ($it.Target) { @($it.Target) -join ', ' } else { '(unknown target)' }))
                }
            }
            foreach ($j in @(Get-ChildItem -LiteralPath $fo.Path -Recurse -Depth 2 -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)\.jar' })) {
                if ($j.Attributes -band [IO.FileAttributes]::ReparsePoint) { $n++; & $add 'FLAGGED' 'Linked folders' ('{0} is a {1} to {2} - the real jar lives somewhere else.' -f $j.FullName, $j.LinkType, (@($j.Target) -join ', ')) }
                elseif ($j.LinkType -eq 'HardLink' -and $j.FullName -match $Script:OneClientMods) { $ocLinks.Add($j.FullName) }
                elseif ($j.LinkType -eq 'HardLink') { $n++; & $add 'WARNING' 'Linked folders' ('{0} is a hard link: the same file also exists under another name / folder.' -f $j.FullName) }
            }
        }
        if ($ocLinks.Count) {
            # OneClient links its mods from its own store, so the content decides
            $ok = Get-OfficialJars @($ocLinks)
            foreach ($p in $ocLinks) { if (-not $ok[$p]) { $n++; & $add 'WARNING' 'Linked folders' ('{0} is a hard link and not an official Modrinth file: the same file also exists under another name / folder.' -f $p) } }
            if ($ok.Count) { & $add 'INFO' 'Linked folders' ('OneClient: {0} official mods are hard links to the launcher''s own store, normal for this launcher.' -f $ok.Count) }
        }
        if (-not $n) { & $add 'INFO' 'Linked folders' ('No mods / versions folder is a link ({0} folders checked).' -f $seen.Count) }
    }

    # ---- 16. Run box (Win+R) and Explorer address bar: bypass guides open Prefetch / Temp / Recent / services by hand
    & $try 'Typed commands' {
        $bypassRx = '(?i)prefetch|%temp%|\\temp\b|^temp$|shell:recent|\\recent\b|^recent$|appcompat|\\pca\b|eventvwr|wevtutil|services\.msc|regedit|fsutil|usn|\bsc(\.exe)?\s+(stop|config)|taskkill|vssadmin|cleanmgr|recycle|bam\b|sysmain|journal|flushdns'
        $n = 0
        foreach ($src in @(@{ Key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU'; Name = 'Run box (Win+R)'; Rx = '^[a-z]$' },
                           @{ Key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths'; Name = 'Explorer address bar'; Rx = '^url\d+$' })) {
            $k = Get-ItemProperty -LiteralPath $src.Key -ErrorAction SilentlyContinue
            if (-not $k) { continue }
            foreach ($p in $k.PSObject.Properties) {
                if ($p.Name -notmatch $src.Rx) { continue }
                $v = ([string]$p.Value) -replace '\\1$', ''
                $n++
                $hit = Get-ToolLevel $v
                if ($hit) { & $add $hit[0] 'Typed commands' ('{0}: "{1}" was typed (matches ''{2}'').' -f $src.Name, $v, $hit[1]) }
                elseif ($v -match $bypassRx) { & $add 'WARNING' 'Typed commands' ('{0}: "{1}" was typed - that place / tool is used to delete traces by hand (Prefetch, Temp, Recent, event logs, services).' -f $src.Name, $v) }
            }
        }
        & $add 'INFO' 'Typed commands' "Checked $n entries typed into the Run box and the Explorer address bar."
    }

    # ---- 17. Explorer folder history (shellbags): Windows remembers every folder that was opened in Explorer,
    #          also after the folder was deleted - a cheat folder opened once stays here
    # shell item names (used by the folder history and the file dialog history)
        $known = @{ '374DE290-123F-4565-9164-39C4925E467B' = 'Downloads'; '088E3905-0323-4B02-9826-5D99428E115F' = 'Downloads'; '20D04FE0-3AEA-1069-A2D8-08002B30309D' = 'This PC'
                    'B4BFCC3A-DB2C-424C-B029-7FE99A87C641' = 'Desktop'; 'F42EE2D3-909F-4907-8871-4C22FC0BF756' = 'Documents'; 'D3162B92-9365-467A-956B-92703ACA08AF' = 'Documents'
                    '59031A47-3F72-44A7-89C5-5595FE6B30EE' = $env:USERPROFILE; '24AD3AD4-A569-4530-98E1-AB02F9417AA8' = 'Pictures'; 'F86FA3AB-70D2-4FC7-9C99-FCBF05467F3A' = 'Videos' }
        $itemName = { param([byte[]]$b)
            if ($b.Length -lt 4) { return $null }
            $t = $b[2]
            if ($t -eq 0x1F -and $b.Length -ge 20) { $g = (New-Object Guid (, [byte[]]$b[4..19])).ToString().ToUpperInvariant(); if ($known.ContainsKey($g)) { return $known[$g] } else { return "{$g}" } }
            if (($t -band 0x70) -eq 0x20) { return ([Text.Encoding]::ASCII.GetString($b, 3, [Math]::Min(3, $b.Length - 3))).TrimEnd([char]0) }   # drive "C:\"
            if ($b.Length -lt 16) { return $null }   # folders (0x3x) and user-folder items (0x74) carry the long name in a beef0004 block
            for ($i = 14; $i -lt $b.Length - 4; $i++) {
                if ($b[$i] -eq 4 -and $b[$i + 1] -eq 0 -and $b[$i + 2] -eq 0xEF -and $b[$i + 3] -eq 0xBE -and $i -ge 4) {
                    $blk = $i - 4; $ver = [BitConverter]::ToUInt16($b, $blk + 2)
                    $st = $blk + $(if ($ver -ge 9) { 46 } elseif ($ver -ge 8) { 42 } elseif ($ver -ge 7) { 38 } else { 18 })
                    $e = $st; while ($e + 1 -lt $b.Length -and ($b[$e] -ne 0 -or $b[$e + 1] -ne 0)) { $e += 2 }
                    if ($e -gt $st) { return [Text.Encoding]::Unicode.GetString($b, $st, $e - $st) }
                }
            }
            if (($t -band 0x70) -ne 0x30) { return $null }
            return [Text.Encoding]::Default.GetString($b, 14, $e - 14) }
        $fixName = { param([string]$path) if ($path -eq 'Downloads') { Join-Path $env:USERPROFILE 'Downloads' } elseif ($path -eq 'Desktop') { [Environment]::GetFolderPath('Desktop') } elseif ($path -eq 'Documents') { [Environment]::GetFolderPath('MyDocuments') } else { $path } }
        $pidlPath = { param([byte[]]$b, [int]$off)   # a PIDL = list of shell items [size][data] ending with size 0
            $path = ''
            while ($off + 2 -le $b.Length) {
                $sz = [BitConverter]::ToUInt16($b, $off); if ($sz -lt 3 -or $off + $sz -gt $b.Length) { break }
                $nm = try { & $itemName ([byte[]]$b[$off..($off + $sz - 1)]) } catch { $null }
                if ($nm) { $path = if (-not $path -or $path -eq 'This PC') { & $fixName $nm } elseif ($path.EndsWith('\')) { $path + $nm } else { $path + '\' + $nm } }
                $off += $sz
            }
            $path }
    & $try 'Folder history' {
        $root = 'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\BagMRU'
        $all = New-Object System.Collections.Generic.List[string]
        $walk = { param($key, [string]$prefix, [int]$depth)
            if ($depth -gt 12) { return }
            $rk = Get-Item -LiteralPath $key -ErrorAction SilentlyContinue
            if (-not $rk) { return }
            foreach ($v in $rk.GetValueNames()) {
                if ($v -notmatch '^\d+$') { continue }
                $b = $rk.GetValue($v); if ($b -isnot [byte[]]) { continue }
                $nm = try { & $itemName $b } catch { $null }; if (-not $nm) { & $walk "$key\$v" $prefix ($depth + 1); continue }   # unknown item type: keep walking below it
                $path = if (-not $prefix -or $prefix -eq 'This PC') { $nm } elseif ($prefix.EndsWith('\')) { $prefix + $nm } else { $prefix + '\' + $nm }
                if ($path -eq 'Downloads') { $path = Join-Path $env:USERPROFILE 'Downloads' } elseif ($path -eq 'Desktop') { $path = [Environment]::GetFolderPath('Desktop') } elseif ($path -eq 'Documents') { $path = [Environment]::GetFolderPath('MyDocuments') }
                $all.Add($path)
                & $walk "$key\$v" $path ($depth + 1)
            } }
        & $walk $root '' 0
        $n = 0
        foreach ($p in ($all | Select-Object -Unique)) {
            $leaf = Split-Path $p -Leaf
            $hit = Get-ToolLevel $leaf
            if (-not $hit -or $n -ge 20) { continue }
            $n++
            $state = if ($p -match '^[A-Za-z]:\\' -and -not (Test-Path -LiteralPath $p)) { ' - it is GONE now' } elseif ($p -match '^[A-Za-z]:\\') { ' - still there' } else { '' }
            & $add $(if ($hit[1] -in 'cheat', 'hack', 'bypass') { 'WARNING' } else { $hit[0] }) 'Folder history' ('Explorer remembers that "{0}" was opened (matches ''{1}''){2}.' -f $p, $hit[1], $state)
        }
        $installed = try { (Get-CimInstance Win32_OperatingSystem).InstallDate } catch { $null }
        if ($all.Count -lt 5 -and $installed -and $installed -lt $now.AddDays(-7)) {
            & $add 'WARNING' 'Folder history' ('Explorer''s folder history has only {0} entries although Windows is from {1} - it was cleared (ShellBags cleaner / registry edit).' -f $all.Count, $installed.ToString('yyyy-MM-dd'))
        }
        & $add 'INFO' 'Folder history' ('Read {0} folders that were opened in Explorer (also deleted ones).' -f $all.Count)
    }

    # ---- 17b. File dialog history: Windows remembers every file chosen in an Open / Save window (per extension) and which
    #           program showed the window - a DLL injector asks for the DLL, a Java injector for the jar
    & $try 'File dialogs' {
        $entries = if ($Script:DialogEntries) { $Script:DialogEntries } else {
            $cd = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32'
            $order = { param($k) $l = $k.GetValue('MRUListEx'); if ($l -is [byte[]]) { for ($i = 0; $i + 3 -lt $l.Length; $i += 4) { $v = [BitConverter]::ToInt32($l, $i); if ($v -ge 0) { [string]$v } } } }
            foreach ($ek in @(Get-ChildItem -LiteralPath "$cd\OpenSavePidlMRU" -ErrorAction SilentlyContinue)) {
                $k = Get-Item -LiteralPath $ek.PSPath; $rank = 0
                foreach ($v in @(& $order $k)) { $b = $k.GetValue($v); if ($b -isnot [byte[]]) { continue }
                    $p = try { & $pidlPath $b 0 } catch { '' }; if ($p) { [pscustomobject]@{ Kind = 'file'; Ext = $ek.PSChildName; Path = $p; Exe = ''; Rank = $rank } }; $rank++ } }
            foreach ($kn in 'LastVisitedPidlMRU', 'LastVisitedPidlMRULegacy') {
                $k = Get-Item -LiteralPath "$cd\$kn" -ErrorAction SilentlyContinue; if (-not $k) { continue }; $rank = 0
                foreach ($v in @(& $order $k)) { $b = $k.GetValue($v); if ($b -isnot [byte[]]) { continue }
                    $s = [Text.Encoding]::Unicode.GetString($b); $z = $s.IndexOf([char]0); if ($z -lt 1) { continue }
                    $p = try { & $pidlPath $b (($z + 1) * 2) } catch { '' }
                    [pscustomobject]@{ Kind = 'program'; Ext = ''; Path = $p; Exe = $s.Substring(0, $z); Rank = $rank }; $rank++ } }
        }
        $files = @($entries | Where-Object Kind -eq 'file' | Sort-Object { $_.Ext -eq '*' }, Rank); $progs = @($entries | Where-Object Kind -eq 'program')
        $done = @{}
        foreach ($e in $files) {
            if ($done[$e.Path]) { continue }; $done[$e.Path] = 1
            $isFile = $e.Path -match '^[A-Za-z]:\\'
            $gone = $isFile -and -not (Test-Path -LiteralPath $e.Path)
            $state = if ($gone) { ' - the file is GONE now' } elseif ($isFile) { ' - still there' } else { '' }
            $recent = if ($e.Rank -eq 0) { ' (the last file chosen for this type)' } else { '' }
            $leaf = Split-Path $e.Path -Leaf
            $hit = Get-ToolLevel $leaf; $ch = Find-Hits $leaf $Script:Clients
            if ($ch.Count) { & $add 'FLAGGED' 'File dialogs' ('"{0}" was chosen in an Open / Save window{1} - matches cheat client ''{2}''{3}.' -f $e.Path, $recent, ($ch -join ', '), $state); continue }
            if ($hit) { & $add $hit[0] 'File dialogs' ('"{0}" was chosen in an Open / Save window{1} - matches ''{2}''{3}.' -f $e.Path, $recent, $hit[1], $state); continue }
            if ($e.Path -match '(?i)\.dll$') {
                & $add $(if ($gone) { 'FLAGGED' } else { 'WARNING' }) 'File dialogs' ('A DLL was chosen in an Open window{0}: "{1}"{2}. DLL injectors ask for the DLL to inject this way - ask what it was for.' -f $recent, $e.Path, $state)
            } elseif ($e.Path -match '(?i)\.jar$' -and $gone -and $e.Path -match '(?i)\\(downloads|desktop|temp|appdata)\\') {
                & $add 'WARNING' 'File dialogs' ('A jar was chosen in an Open window{0} and is GONE now: "{1}". Java injectors / launchers ask for the cheat jar this way.' -f $recent, $e.Path)
            }
        }
        foreach ($e in $progs) {
            $where = if ($e.Path) { " in folder `"$($e.Path)`"" } else { '' }
            $hit = Get-ToolLevel $e.Exe
            if ($hit) { & $add $hit[0] 'File dialogs' ('{0} showed an Open / Save window{1} (matches ''{2}'').' -f $e.Exe, $where, $hit[1]); continue }
            if ($e.Exe -match '(?i)^javaw?\.exe$') { & $add 'WARNING' 'File dialogs' ('A Java program ({0}) showed an Open / Save window{1}. Minecraft and the launchers do not - Java injectors with a "choose jar / dll" window do. Ask what it was.' -f $e.Exe, $where) }
            elseif ($e.Path -match '(?i)\\(versions|mods|\.lunarclient|\.minecraft)(\\|$)' -and $e.Exe -notmatch '(?i)^(explorer|notepad|code|notepad\+\+|7zfm|winrar|lunar client|minecraft|prismlauncher|modrinth app|curseforge|feather|badlion client|chrome|msedge|firefox|brave|opera|discord)\.exe$') {
                & $add 'WARNING' 'File dialogs' ('{0} opened a file dialog in the Minecraft folder "{1}" - what did it load or save there?' -f $e.Exe, $e.Path)
            }
        }
        $jars = @($files | Where-Object { $_.Path -match '(?i)\.jar$' } | ForEach-Object Path | Select-Object -Unique)
        & $add 'INFO' 'File dialogs' ('Read {0} files chosen in Open / Save windows and {1} programs that showed one: {2}{3}' -f $files.Count, $progs.Count, (($progs | ForEach-Object Exe | Select-Object -Unique) -join ', '), $(if ($jars.Count) { '. Jars chosen: ' + (($jars | Select-Object -First 8) -join '; ') } else { '' }))
    }

    # ---- 18. event logs switched off or made tiny (so they overwrite themselves within minutes)
    & $try 'Event log settings' {
        $want = [ordered]@{ 'System' = 5MB; 'Application' = 5MB; 'Security' = 5MB; 'Windows PowerShell' = 4MB; 'Microsoft-Windows-PowerShell/Operational' = 4MB
                            'Microsoft-Windows-Windows Defender/Operational' = 4MB; 'Microsoft-Windows-Kernel-PnP/Configuration' = 512KB }
        $n = 0
        foreach ($name in $want.Keys) {
            $l = try { Get-WinEvent -ListLog $name -ErrorAction Stop } catch { $null }
            if (-not $l) { continue }
            $n++
            if (-not $l.IsEnabled) { & $add 'FLAGGED' 'Event log settings' ('The event log "{0}" is SWITCHED OFF (it is on by default) - nothing is recorded there any more.' -f $name) }
            elseif ($l.MaximumSizeInBytes -lt $want[$name]) { & $add 'WARNING' 'Event log settings' ('The event log "{0}" was made tiny ({1:n0} KB): it overwrites itself quickly and old entries are lost.' -f $name, ($l.MaximumSizeInBytes / 1KB)) }
            if ($l.LogMode -eq 'Retain' -and $l.IsEnabled) { & $add 'WARNING' 'Event log settings' ('The event log "{0}" is set to stop recording when full ("Retain").' -f $name) }
        }
        & $add 'INFO' 'Event log settings' "Checked the settings of $n event logs."
    }

    # ---- 19. Sandboxie: a cheat started inside a sandbox leaves no files or traces outside it; deleting the sandbox wipes everything
    & $try 'Sandbox' {
        $svc = Get-Service -Name 'SbieSvc' -ErrorAction SilentlyContinue
        $roots = if ($Script:SandboxRoots) { $Script:SandboxRoots } else { @('C:\Sandbox') + @(foreach ($d in (Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue)) { Join-Path $d.Root 'Sandbox' }) | Select-Object -Unique }   # (SandboxRoots: for tests)
        $boxes = @($roots | Where-Object { Test-Path -LiteralPath $_ })
        if ($svc) { & $add 'WARNING' 'Sandbox' ('Sandboxie is installed (service {0}, {1}). Programs started in a sandbox leave no traces outside it - ask what it is used for.' -f $svc.Name, $svc.Status) }
        foreach ($bx in $boxes) {
            $files = @(Get-ChildItem -LiteralPath $bx -Recurse -Depth 8 -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.jar', '.exe', '.dll' } | Select-Object -First 400)
            & $add 'WARNING' 'Sandbox' ('Sandbox folder {0} exists ({1} programs / jars inside).' -f $bx, $files.Count)
            $m = 0
            foreach ($f in $files) {
                $hit = Get-ToolLevel $f.Name
                if (($hit -or $f.Extension -eq '.jar') -and $m -lt 10) {
                    $m++; & $add $(if ($hit) { $hit[0] } else { 'WARNING' }) 'Sandbox' ('Inside the sandbox: {0} (changed {1}){2}' -f $f.FullName, $f.LastWriteTime.ToString($fmt), $(if ($hit) { " - matches '$($hit[1])'" } else { '' }))
                }
            }
        }
        if (-not $svc -and -not $boxes.Count) { & $add 'INFO' 'Sandbox' 'No Sandboxie installation or sandbox folder.' }
    }

    # ---- 20. Java crash logs (hs_err_pid*.log) and Windows error reports of javaw: both list the start options and
    #          EVERY DLL that was loaded in the game when it crashed - an injected cheat DLL stays in there after it is deleted
    & $try 'Crash logs' {
        $okDll = '(?i)\\windows\\|\\program files( \(x86\))?\\(java|eclipse adoptium|microsoft|common files|nvidia|amd|intel)|\\jre\\|\\jdk|\\runtime\\|\\natives\\|lwjgl|\\\.lunarclient\\|\\\.minecraft\\|\\(prismlauncher|modrinthapp|curseforge|feather|badlion)\\|\\temp\\(lwjgl|jna|jni|natives|nativeloader)|\\discord|\\obs-studio|\\steam\\|nvidia|\\rtss|rivatuner|overwolf|medal'
        $n = 0
        $checkDll = { param([string]$dll, [string]$from, [datetime]$when)
            $hit = Get-ToolLevel ([IO.Path]::GetFileName($dll))
            if ($hit) { & $add $hit[0] 'Crash logs' ('{0} ({1}) shows {2} was loaded into Java (matches ''{3}''){4}.' -f $from, $when.ToString($fmt), $dll, $hit[1], $(if (Test-Path -LiteralPath $dll) { '' } else { ' - file is GONE now' })) }
            elseif ($dll -match '(?i)\.dll$' -and $dll -notmatch $okDll) {
                $lvl = if ($dll -match '(?i)\\(downloads|desktop|temp|appdata\\local\\temp)\\' -or -not (Test-Path -LiteralPath $dll)) { 'WARNING' } else { 'INFO' }
                if ($lvl -ne 'INFO') { & $add $lvl 'Crash logs' ('{0} ({1}) shows an unusual DLL in Java: {2}{3}' -f $from, $when.ToString($fmt), $dll, $(if (Test-Path -LiteralPath $dll) { '' } else { ' - file is GONE now' })) }
            } }
        # JVM crash logs land in the game folder (its working directory)
        $dirs = @("$env:APPDATA\.minecraft", "$env:APPDATA\Polyfrost\OneClient\.minecraft", $env:USERPROFILE) + @(Get-ChildItem -LiteralPath "$env:USERPROFILE\.lunarclient\profiles", "$env:APPDATA\PrismLauncher\instances", "$env:APPDATA\ModrinthApp\profiles" -Directory -ErrorAction SilentlyContinue | ForEach-Object FullName)
        foreach ($d in ($dirs | Select-Object -Unique)) {
            foreach ($f in @(Get-ChildItem -LiteralPath $d -Recurse -Depth 1 -File -Filter 'hs_err_pid*.log' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -gt $now.AddDays(-30) })) {
                $n++
                $text = try { [IO.File]::ReadAllText($f.FullName) } catch { '' }
                $args0 = [regex]::Match($text, '(?m)^jvm_args:\s*(.*)$').Groups[1].Value
                if ($args0 -match '(?i)-javaagent\S*|-agentpath\S*|-agentlib:\S*|-Xbootclasspath\S*') { & $add 'FLAGGED' 'Crash logs' ('{0} ({1}): the game ran with {2}' -f $f.FullName, $f.LastWriteTime.ToString($fmt), $Matches[0]) }
                foreach ($m in [regex]::Matches($text, '(?m)^0x[0-9a-f]+ - 0x[0-9a-f]+ \s*(\S.*\.dll)\s*$')) { & $checkDll $m.Groups[1].Value.Trim() $f.FullName $f.LastWriteTime }
            }
        }
        # Windows error reports (crash / hang of javaw): LoadedModule[n]=<path>
        foreach ($wd in "$env:ProgramData\Microsoft\Windows\WER\ReportArchive", "$env:ProgramData\Microsoft\Windows\WER\ReportQueue", "$env:LOCALAPPDATA\Microsoft\Windows\WER\ReportArchive", "$env:LOCALAPPDATA\Microsoft\Windows\WER\ReportQueue") {
            foreach ($rd in @(Get-ChildItem -LiteralPath $wd -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)^App(Crash|Hang)_javaw?\.exe' -and $_.LastWriteTime -gt $now.AddDays(-30) })) {
                $wer = Join-Path $rd.FullName 'Report.wer'
                if (-not (Test-Path -LiteralPath $wer)) { continue }
                $n++
                $text = try { [IO.File]::ReadAllText($wer) } catch { '' }
                foreach ($m in [regex]::Matches($text, '(?m)^LoadedModule\[\d+\]=(.+?)\s*$')) { & $checkDll $m.Groups[1].Value $wer $rd.LastWriteTime }
            }
        }
        & $add 'INFO' 'Crash logs' ('Read {0} Java crash log(s) / Windows error report(s) of Java from the last 30 days.' -f $n)
    }

    # ---- 21. USB drives: cheats are kept on a stick and pulled out before the screenshare. Windows logs every disk that is
    #          connected (Partition/Diagnostic 1006) with model, serial and size.
    & $try 'USB drives' {
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Partition/Diagnostic'; Id = 1006; StartTime = $now.AddDays(-14) } -ErrorAction SilentlyContinue)
        $usb = @{}
        foreach ($e in $ev) {
            $d = @{}; foreach ($x in ([xml]$e.ToXml()).Event.EventData.Data) { $d[$x.Name] = $x.'#text' }
            if ($d.BusType -ne '7') { continue }   # 7 = USB
            $key = '{0}|{1}' -f $d.Model, $d.SerialNumber
            if (-not $usb.ContainsKey($key) -or $usb[$key].Last -lt $e.TimeCreated) {
                $cap = [double]('0' + $d.Capacity)
                $usb[$key] = @{ Model = ('{0} {1}' -f $d.Manufacturer, $d.Model).Replace('NULL', '').Trim(); Serial = $d.SerialNumber; Size = $(if ($cap -gt 0) { '{0:n1} GB' -f ($cap / 1GB) } else { $null }); Last = $e.TimeCreated }
            }
        }
        $now2 = @(Get-CimInstance Win32_DiskDrive -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceType -eq 'USB' -or $_.PNPDeviceID -match '^USBSTOR' })
        foreach ($u in ($usb.Values | Sort-Object { $_.Last } -Descending)) {
            $here = @($now2 | Where-Object { $_.Model -and $u.Model -and ($_.Model -like "*$($u.Model.Split(' ')[-1])*") }).Count -gt 0
            $txt = 'USB drive "{0}"{1} was connected, last seen {2} ({3})' -f $u.Model, $(if ($u.Size) { " ($($u.Size))" } else { '' }), $u.Last.ToString($fmt), (& $ago $u.Last)
            if ($here) { & $add 'INFO' 'USB drives' ($txt + ' - it is connected now; jars on it are checked in "Loose jars".') }
            elseif ($u.Last -gt $now.AddHours(-24)) { & $add 'WARNING' 'USB drives' ($txt + ' and is NOT connected now. Cheats are often kept on a stick and pulled out before the check - ask for it.') }
            else { & $add 'INFO' 'USB drives' ($txt + '.') }
        }
        if (-not $usb.Count) { & $add 'INFO' 'USB drives' ('No USB drive was connected in the last 14 days ({0} disk events checked).' -f $ev.Count) }
    }

    # ---- 22. Windows recording switched off by setting: instead of deleting traces, a bypass stops Windows from writing them
    & $try 'Tracking settings' {
        $adv = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced'
        $pol = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer'
        $polM = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
        $ac = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppCompat'
        $rules = @(
            @($adv, 'Start_TrackProgs', 0, 'FLAGGED', '"Track program launches" is OFF: Windows no longer records which programs were started (UserAssist).'),
            @($adv, 'Start_TrackDocs', 0, 'WARNING', '"Show recently opened items" is OFF: recent files and jump lists are not recorded.'),
            @($pol, 'NoRecentDocsHistory', 1, 'FLAGGED', 'Policy "Do not keep history of recently opened documents" is ON.'),
            @($pol, 'ClearRecentDocsOnExit', 1, 'FLAGGED', 'Policy "Clear history of recently opened documents on exit" is ON.'),
            @($pol, 'NoInstrumentation', 1, 'FLAGGED', 'Policy "Turn off user tracking" is ON: UserAssist / program history stops.'),
            @($polM, 'NoRecentDocsHistory', 1, 'FLAGGED', 'Machine policy "Do not keep history of recently opened documents" is ON.'),
            @($polM, 'ClearRecentDocsOnExit', 1, 'FLAGGED', 'Machine policy "Clear history of recently opened documents on exit" is ON.'),
            @($ac, 'DisablePCA', 1, 'FLAGGED', 'Policy "Turn off Program Compatibility Assistant" is ON: the PCA launch list and PCA traces stop.'),
            @($ac, 'DisableEngine', 1, 'WARNING', 'Policy "Turn off Application Compatibility Engine" is ON: Shimcache stops getting new programs.'),
            @($ac, 'AITEnable', 0, 'WARNING', 'Policy "Turn off Application Telemetry" is ON: Amcache stops getting new programs.')
        )
        $n = 0
        foreach ($r in $rules) {
            $v = (Get-ItemProperty -LiteralPath $r[0] -Name $r[1] -ErrorAction SilentlyContinue).($r[1])
            if ($null -ne $v -and [int]$v -eq $r[2]) { $n++; & $add $r[3] 'Tracking settings' ('{0} ({1}\{2} = {3}) Bypass guides switch this off so the screenshare finds nothing.' -f $r[4], ($r[0] -replace '^HK(CU|LM):', 'HK$1'), $r[1], $v) }
        }
        # PowerShell told not to keep a command history (or to delete it) in a profile script
        foreach ($p in @("$([Environment]::GetFolderPath('MyDocuments'))\WindowsPowerShell", "$([Environment]::GetFolderPath('MyDocuments'))\PowerShell", "$env:SystemRoot\System32\WindowsPowerShell\v1.0")) {
            foreach ($pf in @(Get-ChildItem -LiteralPath $p -File -Filter '*profile.ps1' -ErrorAction SilentlyContinue)) {
                $t = try { [IO.File]::ReadAllText($pf.FullName) } catch { '' }
                if ($t -match '(?i)HistorySaveStyle\s+SaveNothing|(Remove-Item|del|rm)\b[^\r\n]*HistorySavePath|Clear-History|ConsoleHost_history') { $n++; & $add 'WARNING' 'Tracking settings' ('PowerShell profile {0} (changed {1}) stops / deletes the PowerShell command history.' -f $pf.FullName, $pf.LastWriteTime.ToString($fmt)) }
            }
        }
        if (-not $n) { & $add 'INFO' 'Tracking settings' 'Program / file history recording is switched on (no bypass settings found).' }
    }

    # local file paths inside binary data (browser databases, jump lists); stops where the next path starts
    $pathRx = New-Object regex '[A-Z]:\\(?:(?![A-Z]:\\)[^\x00-\x1f"<>|*?�]){1,240}?\.(jar|exe|dll|ahk|zip|rar|7z|bat)(?=$|[^A-Za-z0-9]|[A-Z]:\\)', 'IgnoreCase'
    $okHost = '(?i)(^|\.)(modrinth\.com|curseforge\.com|forgecdn\.net|github\.com|githubusercontent\.com|optifine\.net|fabricmc\.net|minecraft\.net|mojang\.com|lunarclientcdn\.com|lunarclient\.com|feathermc\.com|labymod\.net|quiltmc\.org|neoforged\.net|minecraftforge\.net|planetminecraft\.com)$'
    $judgeFile = { param([string]$area, [string]$path, [string]$what, [string]$hostName, [datetime]$when)
        $leaf = Split-Path $path -Leaf
        $gone = -not (Test-Path -LiteralPath $path)
        $state = if ($gone) { 'the file is GONE now' } else { 'still there' }
        $from = if ($hostName) { " from $hostName" } else { '' }
        $ch = Find-Hits $leaf $Script:Clients; $th = Get-ToolLevel $leaf; $dl = if ($hostName) { Get-DomainLevel $hostName } else { $null }
        if ($ch.Count -or ($dl -and $dl[0] -eq 'FLAGGED')) {
            & $add 'FLAGGED' $area ('{0} {1}{2} - {3}; {4}: {5}' -f $what, $leaf, $from, $(if ($ch.Count) { "matches cheat client '" + ($ch -join ', ') + "'" } else { $dl[1] }), $state, $path); return $true }
        if ($th) { & $add $th[0] $area ('{0} {1}{2} - matches ''{3}''; {4}: {5}' -f $what, $leaf, $from, $th[1], $state, $path); return $true }
        if ($dl) { & $add $dl[0] $area ('{0} {1}{2} - {3}; {4}: {5}' -f $what, $leaf, $from, $dl[1], $state, $path); return $true }
        return $false }

    # ---- 23. Browser download history: every download with its folder and the page it came from - also deleted files and
    #          downloads from cheat sites. Only cheat / tool / jar downloads are shown, nothing else from the history.
    & $try 'Browser downloads' {
        $dbs = if ($Script:BrowserDbs) { $Script:BrowserDbs } else {
            $cr = @("$env:LOCALAPPDATA\Google\Chrome\User Data", "$env:LOCALAPPDATA\Microsoft\Edge\User Data", "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data", "$env:LOCALAPPDATA\Vivaldi\User Data",
                    "$env:LOCALAPPDATA\Chromium\User Data", "$env:LOCALAPPDATA\Yandex\YandexBrowser\User Data", "$env:APPDATA\Opera Software\Opera Stable", "$env:APPDATA\Opera Software\Opera GX Stable")
            @(foreach ($r in $cr) { if (Test-Path -LiteralPath $r) { Get-ChildItem -LiteralPath $r -Recurse -Depth 1 -File -Filter 'History' -Force -ErrorAction SilentlyContinue | ForEach-Object FullName } }) +
            @(Get-ChildItem -LiteralPath "$env:APPDATA\Mozilla\Firefox\Profiles" -Directory -ErrorAction SilentlyContinue | ForEach-Object { Join-Path $_.FullName 'places.sqlite' } | Where-Object { Test-Path -LiteralPath $_ })
        }
        $utf = [Text.Encoding]::UTF8
        $readAll = { param([string]$p) if (-not (Test-Path -LiteralPath $p)) { return '' }; try { $fs = New-Object IO.FileStream($p, 'Open', 'Read', 'ReadWrite, Delete'); $buf = New-Object byte[] ([Math]::Min($fs.Length, 200MB)); [void]$fs.Read($buf, 0, $buf.Length); $fs.Close(); $utf.GetString($buf) } catch { '' } }
        $found = [ordered]@{}; $read = 0
        foreach ($db in $dbs) {
            $t = (& $readAll $db) + "`n" + (& $readAll "$db-wal") + "`n" + (& $readAll "$db-journal"); if ($t.Length -lt 10) { continue }; $read++
            if ($db -match '(?i)places\.sqlite$') {
                foreach ($m in [regex]::Matches($t, '(?i)file:///([A-Z]:/[^\x00-\x20"�]{1,400}?\.(jar|exe|dll|ahk|zip|rar|7z))(?![A-Za-z0-9])')) {
                    $p = [Uri]::UnescapeDataString($m.Groups[1].Value).Replace('/', '\'); if (-not $found.Contains($p.ToLowerInvariant())) { $found[$p.ToLowerInvariant()] = @($p, '') } }
            } else {
                foreach ($m in $pathRx.Matches($t)) {
                    $k = $m.Value.ToLowerInvariant(); if ($found.Contains($k) -and $found[$k][1]) { continue }
                    $w = $t.Substring($m.Index + $m.Length, [Math]::Min(700, $t.Length - $m.Index - $m.Length))
                    $w = [regex]::Replace($w, '^(?:[A-Z]:\\[^\x00-\x1f]*?\.\w{2,4})+', '', 'IgnoreCase')   # current_path + target_path
                    $u = [regex]::Match($w, '^[\s\S]{0,400}?https?://([^/\x00-\x20":?#]+)')
                    $found[$k] = @($m.Value, $(if ($u.Success) { $u.Groups[1].Value } else { '' }))
                }
            }
        }
        $jars = New-Object System.Collections.Generic.List[string]
        foreach ($v in $found.Values) {
            $p = $v[0]; $h = $v[1]
            if (& $judgeFile 'Browser downloads' $p 'Downloaded' $h $now) { continue }
            if ($p -match '(?i)\.jar$') {
                $jars.Add((Split-Path $p -Leaf) + $(if ($h) { " ($h)" } else { '' }))
                if ($h -and $h -notmatch $okHost) {
                    $why = if ($h -match '(?i)discord') { 'sent over Discord - private cheats are often shared this way' } else { 'not a mod site' }
                    & $add 'WARNING' 'Browser downloads' ('Downloaded the jar {0} from {1} ({2}); {3}: {4}' -f (Split-Path $p -Leaf), $h, $why, $(if (Test-Path -LiteralPath $p) { 'still there' } else { 'the file is GONE now' }), $p)
                }
            }
        }
        & $add 'INFO' 'Browser downloads' ('Read the download history of {0} browser profile(s): {1} program / archive / jar download(s){2}' -f $read, $found.Count, $(if ($jars.Count) { '. Jars: ' + (($jars | Select-Object -First 10) -join '; ') } else { '' }))
    }

    # ---- 24. Jump lists: the files every program opened lately (right-click on a taskbar icon), kept after the file is deleted
    & $try 'Jump lists' {
        $dirs = if ($Script:JumpListDirs) { $Script:JumpListDirs } else { @("$env:APPDATA\Microsoft\Windows\Recent\AutomaticDestinations", "$env:APPDATA\Microsoft\Windows\Recent\CustomDestinations") }
        $u16 = [Text.Encoding]::Unicode
        $files = @(foreach ($d in $dirs) { Get-ChildItem -LiteralPath $d -File -Force -ErrorAction SilentlyContinue })
        $seen = @{}
        foreach ($f in $files) {
            $b = try { [IO.File]::ReadAllBytes($f.FullName) } catch { continue }
            foreach ($sh in 0, 1) {
                if ($b.Length -le $sh) { continue }
                foreach ($m in $pathRx.Matches($u16.GetString($b, $sh, $b.Length - $sh))) { $k = $m.Value.ToLowerInvariant(); if (-not $seen[$k] -or $seen[$k][1] -lt $f.LastWriteTime) { $seen[$k] = @($m.Value, $f.LastWriteTime) } }
            }
        }
        foreach ($v in $seen.Values) {
            $p = $v[0]
            if ($p -match '(?i)\\(Program Files|Windows|WindowsApps)\\') { continue }
            if (& $judgeFile 'Jump lists' $p 'Opened' '' $v[1]) { continue }
            if ($p -match '(?i)\.(jar|dll|ahk)$' -and $p -match '(?i)\\(downloads|desktop|temp|appdata)\\' -and $v[1] -gt $now.AddDays(-7) -and -not (Test-Path -LiteralPath $p)) {
                & $add 'WARNING' 'Jump lists' ('{0} was opened (jump list changed {1}) and is GONE now.' -f $p, $v[1].ToString($fmt))
            }
        }
        & $add 'INFO' 'Jump lists' ('Read {0} jump list(s): {1} program / jar / archive path(s).' -f $files.Count, $seen.Count)
    }

    # ---- 25. Hidden data streams: NTFS can hide a whole second file "behind" a normal one (notes.txt:cheat.jar);
    #          Explorer shows only notes.txt, but Java and injectors can load the hidden part directly
    & $try 'Hidden streams' {
        $roots = if ($Script:StreamRoots) { $Script:StreamRoots } else {
            @(@{ P = (Join-Path $env:USERPROFILE 'Downloads'); D = 2 }, @{ P = [Environment]::GetFolderPath('Desktop'); D = 2 }, @{ P = [Environment]::GetFolderPath('MyDocuments'); D = 1 },
              @{ P = $env:USERPROFILE; D = 0 }, @{ P = $env:APPDATA; D = 0 }, @{ P = $env:LOCALAPPDATA; D = 0 }, @{ P = $env:TEMP; D = 0 }, @{ P = (Join-Path $env:APPDATA '.minecraft'); D = 2 }) }
        $ok = '^(:\$DATA|Zone\.Identifier|SmartScreen|ms-properties|com\.dropbox\..*|OECustomProperty|encryptable|AFP_AfpInfo|Afp_Resource|\{[0-9A-Fa-f-]{36}\}|Win32App_\d+|WofCompressedData|favicon|KAVICHS|Kaspersky.*)$'
        $n = 0; $nf = 0
        foreach ($r in $roots) {
            if (-not $r.P -or -not (Test-Path -LiteralPath $r.P)) { continue }
            foreach ($f in @(Get-ChildItem -LiteralPath $r.P -File -Recurse -Depth $r.D -Force -ErrorAction SilentlyContinue | Select-Object -First 3000)) {
                $nf++
                foreach ($st in @(Get-Item -LiteralPath $f.FullName -Stream * -ErrorAction SilentlyContinue)) {
                    if ($st.Stream -match $ok) { continue }
                    $head = try { [byte[]](Get-Content -LiteralPath $f.FullName -Stream $st.Stream -Encoding Byte -TotalCount 4 -ErrorAction Stop) } catch { $null }
                    $kind = if ($head -and $head.Count -ge 2 -and $head[0] -eq 0x50 -and $head[1] -eq 0x4B) { 'a jar / zip' } elseif ($head -and $head.Count -ge 2 -and $head[0] -eq 0x4D -and $head[1] -eq 0x5A) { 'a program / DLL' } else { $null }
                    if ($kind) { $n++; & $add 'FLAGGED' 'Hidden streams' ('{0} is hidden inside "{1}" as data stream "{2}" ({3} KB) - invisible in Explorer, a way to keep a cheat on the PC.' -f $kind, $f.FullName, $st.Stream, [int]($st.Length / 1KB)) }
                    elseif ($st.Length -gt 64KB) { $n++; & $add 'WARNING' 'Hidden streams' ('"{0}" has a large hidden data stream "{1}" ({2} KB).' -f $f.FullName, $st.Stream, [int]($st.Length / 1KB)) }
                }
            }
        }
        & $add 'INFO' 'Hidden streams' ('Checked {0} files in the user folders for hidden data streams.' -f $nf)
    }

    if (-not ($out | Where-Object { $_.Level -in 'FLAGGED', 'WARNING' })) { & $add 'CLEAN' 'Bypass' 'No signs that traces were switched off, cleared or hidden.' }
    return , $out
}

# =====================================================================
#  Deep checks: attached programs, hooks and hidden code in the game, Amcache, accounts, activity, evidence
# =====================================================================
if (-not ('CsDeep' -as [type])) {
    Add-Type @'
using System;
using System.IO;
using System.Text;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
public class HolderInfo { public int Pid; public uint Access; }
public class RegionInfo { public long Address; public long Size; public bool Pe; }
public class HookInfo { public string Module; public string Function; public string Target; }
public class AmEntry { public string Path; public string Name; public string Sha1; public string Publisher; public DateTime Time; }
public static class CsDeep {
    [StructLayout(LayoutKind.Sequential)] struct MBI { public IntPtr Base; public IntPtr AllocBase; public int AllocProtect; public int p1; public long Size; public int State; public int Protect; public int Type; public int p2; }
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll")] static extern int VirtualQueryEx(IntPtr h, IntPtr a, out MBI m, int size);
    [DllImport("kernel32.dll")] static extern bool ReadProcessMemory(IntPtr h, IntPtr a, byte[] b, IntPtr size, out IntPtr read);
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll")] static extern int GetProcessId(IntPtr h);
    [DllImport("kernel32.dll")] static extern bool DuplicateHandle(IntPtr sp, IntPtr h, IntPtr tp, out IntPtr o, uint access, bool inherit, uint opt);
    [DllImport("ntdll.dll")] static extern uint NtQuerySystemInformation(int cls, IntPtr buf, int len, out int need);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr p, uint access, out IntPtr t);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool GetTokenInformation(IntPtr t, int cls, out int v, int len, out int need);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern SafeFileHandle CreateFile(string n, uint access, uint share, IntPtr sa, uint disp, uint flags, IntPtr t);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool DeviceIoControl(SafeFileHandle h, uint code, ref long inb, int inl, byte[] outb, int outl, out int ret, IntPtr ov);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetFileSizeEx(SafeFileHandle h, out long size);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool GetDiskFreeSpace(string root, out uint spc, out uint bps, out uint free, out uint total);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int RegLoadAppKey(string file, out IntPtr key, int sam, int opt, int res);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int RegQueryInfoKey(SafeRegistryHandle k, IntPtr c, IntPtr cc, IntPtr r, IntPtr sk, IntPtr ms, IntPtr mc, IntPtr v, IntPtr mv, IntPtr ml, IntPtr sd, out long time);

    // programs that hold a handle to the game with the right to write its memory or start a thread in it
    public static List<HolderInfo> Holders(int pid) {
        var res = new Dictionary<int, HolderInfo>();
        int me = System.Diagnostics.Process.GetCurrentProcess().Id;
        IntPtr self = OpenProcess(0x1000, false, me);
        int len = 1 << 22, need; IntPtr buf = IntPtr.Zero;
        try {
            uint st;
            while (true) {
                buf = Marshal.AllocHGlobal(len);
                st = NtQuerySystemInformation(64, buf, len, out need);
                if (st != 0xC0000004) break;
                Marshal.FreeHGlobal(buf); buf = IntPtr.Zero; len = Math.Max(len * 2, need + (1 << 20));
                if (len > (1 << 29)) throw new Exception("handle list too big");
            }
            if (st != 0) throw new Exception("handle list: 0x" + st.ToString("X"));
            long n = Marshal.ReadInt64(buf); short type = -1;
            for (long i = 0; i < n; i++) {
                IntPtr e = new IntPtr(buf.ToInt64() + 16 + i * 40);
                if (Marshal.ReadInt64(e, 8) == me && Marshal.ReadInt64(e, 16) == self.ToInt64()) { type = Marshal.ReadInt16(e, 30); break; }
            }
            if (type < 0) throw new Exception("process handle type not found");
            var open = new Dictionary<int, IntPtr>();
            for (long i = 0; i < n; i++) {
                IntPtr e = new IntPtr(buf.ToInt64() + 16 + i * 40);
                if (Marshal.ReadInt16(e, 30) != type) continue;
                uint acc = (uint)Marshal.ReadInt32(e, 24); int owner = (int)Marshal.ReadInt64(e, 8);
                if ((acc & 0x22) == 0 || owner == pid || owner == me) continue;
                IntPtr ph;
                if (!open.TryGetValue(owner, out ph)) { ph = OpenProcess(0x40, false, owner); open[owner] = ph; }
                if (ph == IntPtr.Zero) continue;
                IntPtr d;
                if (!DuplicateHandle(ph, new IntPtr(Marshal.ReadInt64(e, 16)), GetCurrentProcess(), out d, 0x1000, false, 0)) continue;
                if (GetProcessId(d) == pid) { HolderInfo hi; if (!res.TryGetValue(owner, out hi)) { hi = new HolderInfo { Pid = owner }; res[owner] = hi; } hi.Access |= acc; }
                CloseHandle(d);
            }
            foreach (var h in open.Values) if (h != IntPtr.Zero) CloseHandle(h);
        } finally { if (buf != IntPtr.Zero) Marshal.FreeHGlobal(buf); CloseHandle(self); }
        return new List<HolderInfo>(res.Values);
    }

    static byte[] Read(IntPtr h, long a, int n) { var b = new byte[n]; IntPtr r; return ReadProcessMemory(h, new IntPtr(a), b, new IntPtr(n), out r) && r.ToInt64() == n ? b : null; }

    // executable memory that belongs to no file. Java's own compiled code looks like this too, a program header (MZ/PE) does not.
    public static List<RegionInfo> ExecRegions(int pid) {
        var l = new List<RegionInfo>();
        IntPtr h = OpenProcess(0x410, false, pid);
        if (h == IntPtr.Zero) throw new Win32Exception();
        try {
            long a = 0; MBI m;
            while (VirtualQueryEx(h, new IntPtr(a), out m, Marshal.SizeOf(typeof(MBI))) != 0) {
                if (m.State == 0x1000 && m.Type == 0x20000 && (m.Protect & 0xF0) != 0 && (m.Protect & 0x100) == 0) {
                    bool pe = false; long start = m.Base.ToInt64(), ab = m.AllocBase.ToInt64();
                    foreach (long s in (ab == start ? new[] { start } : new[] { start, ab })) {
                        var b = Read(h, s, 0x400);
                        if (b != null && b[0] == 'M' && b[1] == 'Z') { int o = BitConverter.ToInt32(b, 0x3C); if (o > 0 && o < 0x3F8 && b[o] == 'P' && b[o + 1] == 'E') pe = true; }
                    }
                    l.Add(new RegionInfo { Address = start, Size = m.Size, Pe = pe });
                }
                long next = m.Base.ToInt64() + m.Size; if (next <= a) break; a = next;
            }
        } finally { CloseHandle(h); }
        return l;
    }

    static string Owner(long t, string[] files, long[] bases, int[] sizes) { for (int i = 0; i < bases.Length; i++) if (t >= bases[i] && t < bases[i] + sizes[i]) return files[i]; return null; }
    static long Jump(IntPtr h, long at) {
        var b = Read(h, at, 14); if (b == null) return 0;
        if (b[0] == 0xE9) return at + 5 + BitConverter.ToInt32(b, 1);
        if (b[0] == 0xFF && b[1] == 0x25) { var p = Read(h, at + 6 + BitConverter.ToInt32(b, 2), 8); return p == null ? 0 : BitConverter.ToInt64(p, 0); }
        if ((b[0] == 0x48 || b[0] == 0x49) && b[1] >= 0xB8 && b[1] <= 0xBF && ((b[10] == 0xFF && b[11] >= 0xE0) || (b[10] == 0x41 && b[11] == 0xFF))) return BitConverter.ToInt64(b, 2);
        return 0;
    }
    // exported functions whose first bytes differ from the file on disk and now jump into another module
    public static List<HookInfo> Hooks(int pid, string[] files, long[] bases, int[] sizes, int[] check) {
        var l = new List<HookInfo>();
        IntPtr h = OpenProcess(0x410, false, pid);
        if (h == IntPtr.Zero) throw new Win32Exception();
        try {
            foreach (int mi in check) {
                byte[] f; try { f = File.ReadAllBytes(files[mi]); } catch { continue; }
                try {
                    int pe = BitConverter.ToInt32(f, 0x3C); if (BitConverter.ToUInt16(f, pe + 24) != 0x20B) continue;
                    int ns = BitConverter.ToUInt16(f, pe + 6), sec = pe + 24 + BitConverter.ToUInt16(f, pe + 20);
                    uint er = BitConverter.ToUInt32(f, pe + 24 + 112), es = BitConverter.ToUInt32(f, pe + 24 + 116);
                    if (er == 0) continue;
                    bool ex; int eo = Off(f, sec, ns, er, out ex), cnt = BitConverter.ToInt32(f, eo + 24);
                    int fo = Off(f, sec, ns, BitConverter.ToUInt32(f, eo + 28), out ex), no = Off(f, sec, ns, BitConverter.ToUInt32(f, eo + 32), out ex), oo = Off(f, sec, ns, BitConverter.ToUInt32(f, eo + 36), out ex);
                    for (int i = 0; i < cnt; i++) {
                        uint rva = BitConverter.ToUInt32(f, fo + 4 * BitConverter.ToUInt16(f, oo + 2 * i));
                        if (rva >= er && rva < er + es) continue;
                        int d = Off(f, sec, ns, rva, out ex); if (!ex || d < 0 || d + 5 > f.Length) continue;
                        long at = bases[mi] + rva; var b = Read(h, at, 5); if (b == null) continue;
                        bool same = true; for (int k = 0; k < 5; k++) if (b[k] != f[d + k]) same = false;
                        if (same) continue;
                        long t = Jump(h, at); if (t == 0) continue;
                        string own = Owner(t, files, bases, sizes);
                        for (int hop = 0; hop < 3 && own == null; hop++) { long t2 = Jump(h, t); if (t2 == 0) break; t = t2; own = Owner(t, files, bases, sizes); }
                        if (own != null && own == files[mi]) continue;
                        int s = Off(f, sec, ns, BitConverter.ToUInt32(f, no + 4 * i), out ex), z = s; while (f[z] != 0) z++;
                        l.Add(new HookInfo { Module = files[mi], Function = Encoding.ASCII.GetString(f, s, z - s), Target = own });
                    }
                } catch (IndexOutOfRangeException) { } catch (ArgumentException) { }
            }
        } finally { CloseHandle(h); }
        return l;
    }
    static int Off(byte[] f, int sec, int ns, uint rva, out bool exec) {
        exec = false;
        for (int i = 0; i < ns; i++) {
            int s = sec + i * 40; uint va = BitConverter.ToUInt32(f, s + 12), rs = BitConverter.ToUInt32(f, s + 16);
            if (rva >= va && rva < va + rs) { exec = (BitConverter.ToUInt32(f, s + 36) & 0x20000000) != 0; return (int)(rva - va + BitConverter.ToUInt32(f, s + 20)); }
        }
        return -1;
    }
    public static bool HasJni(string path) {
        try { if (new FileInfo(path).Length > 60000000) return false; string s = Encoding.GetEncoding(28591).GetString(File.ReadAllBytes(path)); return s.Contains("JNI_OnLoad") || s.Contains("\0Java_") || s.Contains("Agent_OnAttach"); } catch { return false; }
    }
    public static bool IsElevated(int pid) {
        IntPtr p = OpenProcess(0x1000, false, pid), t; if (p == IntPtr.Zero) return false;
        try { if (!OpenProcessToken(p, 8, out t)) return false; int v, n; bool ok = GetTokenInformation(t, 20, out v, 4, out n) && v != 0; CloseHandle(t); return ok; } finally { CloseHandle(p); }
    }

    // where the parts of a file lie on the disk: works for locked files too
    public static List<long[]> Extents(string path, out long size) {
        var runs = new List<long[]>();
        using (var f = CreateFile(path, 0x80, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero)) {
            if (f.IsInvalid) throw new Win32Exception();
            if (!GetFileSizeEx(f, out size)) throw new Win32Exception();
            long vcn = 0; var o = new byte[65536];
            while (size > 0) {
                int r; bool ok = DeviceIoControl(f, 0x00090073, ref vcn, 8, o, o.Length, out r, IntPtr.Zero); int err = Marshal.GetLastWin32Error();
                if (!ok && err != 234) throw new Win32Exception(err);
                int c = BitConverter.ToInt32(o, 0); long v = BitConverter.ToInt64(o, 8);
                for (int i = 0; i < c; i++) { long nv = BitConverter.ToInt64(o, 16 + i * 16); runs.Add(new[] { BitConverter.ToInt64(o, 24 + i * 16), nv - v }); v = nv; }
                vcn = v; if (ok) break;
            }
        }
        return runs;
    }
    // reads a file Windows keeps locked straight from the disk (admin), without a shadow copy
    public static void RawCopy(string path, string target) {
        long size; var runs = Extents(path, out size);
        uint spc, bps, x, y; string drive = path.Substring(0, 2);
        if (!GetDiskFreeSpace(drive + "\\", out spc, out bps, out x, out y)) throw new Win32Exception();
        long cl = (long)spc * bps;
        using (var vh = CreateFile("\\\\.\\" + drive, 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero)) {
            if (vh.IsInvalid) throw new Win32Exception();
            using (var vs = new FileStream(vh, FileAccess.Read, 1 << 16)) using (var w = File.Create(target)) {
                var b = new byte[cl]; long left = size;
                foreach (var run in runs) {
                    if (run[0] >= 0) vs.Seek(run[0] * cl, SeekOrigin.Begin);
                    for (long i = 0; i < run[1] && left > 0; i++) {
                        if (run[0] >= 0) { int got = 0; while (got < b.Length) { int g = vs.Read(b, got, b.Length - got); if (g <= 0) throw new EndOfStreamException(); got += g; } } else Array.Clear(b, 0, b.Length);
                        int take = (int)Math.Min(cl, left); w.Write(b, 0, take); left -= take;
                    }
                }
            }
        }
    }
    public static List<AmEntry> ReadAmcache(string hive) {
        var l = new List<AmEntry>(); IntPtr k; int e = RegLoadAppKey(hive, out k, 0x20019, 0, 0);
        if (e != 0) throw new Win32Exception(e);
        using (var root = RegistryKey.FromHandle(new SafeRegistryHandle(k, true))) {
            var inv = root.OpenSubKey("Root\\InventoryApplicationFile"); if (inv == null) throw new Exception("no program list in Amcache");
            using (inv) foreach (string n in inv.GetSubKeyNames()) using (var s = inv.OpenSubKey(n)) {
                if (s == null) continue; long t = 0; IntPtr z = IntPtr.Zero; RegQueryInfoKey(s.Handle, z, z, z, z, z, z, z, z, z, z, out t);
                string id = Convert.ToString(s.GetValue("FileId")), p = Convert.ToString(s.GetValue("LowerCaseLongPath"));
                if (p.Length == 0) continue;
                l.Add(new AmEntry { Path = p, Name = Convert.ToString(s.GetValue("Name")), Sha1 = id.Length == 44 ? id.Substring(4) : id, Publisher = Convert.ToString(s.GetValue("Publisher")), Time = DateTime.FromFileTime(t) });
            }
        }
        return l;
    }
}
'@
}

function Test-IsAdmin { ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
# a finding with everything the results view shows: title, kind of trace, tag
function New-Finding($Level, $Area, $Title, $Kind, $Tag, $Text) { [pscustomobject]@{ Level = $Level; Area = $Area; Title = $Title; Kind = $Kind; Tag = $Tag; Text = $Text } }
$Script:SigCache = @{}
function Get-SignState([string]$Path) {
    if (-not $Script:SigCache.ContainsKey($Path)) { $Script:SigCache[$Path] = try { [string](Get-AuthenticodeSignature -LiteralPath $Path).Status } catch { 'Unknown' } }
    $Script:SigCache[$Path]
}
$Script:OverlayRx = '(?i)\\(windhawk|nvidia[^\\]*|amd|ati technologies|intel|discord|obs-studio|obs|steam|overwolf|medal[^\\]*|rtss|rivatuner[^\\]*|msi afterburner|razer|logi[^\\]*|lghub|wallpaper engine|translucenttb)\\|\\DriverStore\\'
$Script:NativeRx = '(?i)^(lib)?(lwjgl|glfw|openal|jemalloc|jnidispatch|jna|jinput|tinyfd|sapiwrapper|nfd|stb|discord|netty|zstd|opus|rnnoise|speex|lame|sqlite|text2speech|freetype|shaderc|spvc|vma)'

# ---- programs and code inside the running game
function Test-GameMemory([int]$ProcId) {
    $game = Get-CimInstance Win32_Process -Filter "ProcessId=$ProcId"
    if (-not $game) { return New-Finding 'ERROR' 'Game memory' 'Game is closed' 'Memory trace' '' "Process $ProcId is gone." }
    $who = "PID $ProcId"
    try {
        $n = 0
        foreach ($h in [CsDeep]::Holders($ProcId)) {
            $o = Get-CimInstance Win32_Process -Filter "ProcessId=$($h.Pid)"
            if (-not $o -or -not $o.ExecutablePath) { continue }
            $n++; $path = $o.ExecutablePath; $sig = Get-SignState $path
            $rights = @($(if ($h.Access -band 0x20) { 'write its memory' }), $(if ($h.Access -band 2) { 'start code in it' }) | Where-Object { $_ }) -join ' and '
            $hit = Get-ToolLevel ([IO.Path]::GetFileName($path))
            # script hosts are signed, but the script they run is not
            $script = $o.Name -match '(?i)^(python\w*|powershell|pwsh|autohotkey\w*|node|wscript|cscript|lua\w*)\.exe$'
            $trusted = -not $script -and ($h.Pid -eq $game.ParentProcessId -or $path -match $Script:OverlayRx -or $sig -eq 'Valid')
            $lvl = if ($hit) { 'FLAGGED' } elseif ($trusted) { 'INFO' } else { 'WARNING' }
            New-Finding $lvl 'Attached programs' 'Program attached to Minecraft while it runs' 'Attached program' 'In game' ('{0} (PID {1}) has {2} open and can {3}. Signature: {4}.  {5}' -f $o.Name, $h.Pid, $who, $rights, $sig, $path)
        }
        New-Finding 'INFO' 'Attached programs' 'Attached programs checked' 'Attached program' '' "$n program(s) can change the memory of $who. Launchers, overlays and antivirus are normal; programs of other users or Windows need admin to be seen."
    } catch { New-Finding 'INFO' 'Attached programs' 'Attached programs not readable' 'Attached program' '' ('Could not check: ' + $_.Exception.Message) }

    try {
        $mods = @((Get-Process -Id $ProcId).Modules | Where-Object { $_.FileName })
        $javaDir = if ($game.ExecutablePath) { Split-Path (Split-Path $game.ExecutablePath) } else { '' }
        foreach ($m in $mods) {
            $f = $m.FileName
            if ($f.StartsWith($env:WINDIR, 'OrdinalIgnoreCase') -or ($javaDir -and $f.StartsWith($javaDir, 'OrdinalIgnoreCase')) -or $f -match $Script:OverlayRx) { continue }
            if ((Get-SignState $f) -eq 'Valid' -or -not [CsDeep]::HasJni($f)) { continue }
            $own = (Get-GameOrigin $game).Dlls[$f]
            if ($own) { New-Finding $(if ($own.Trusted) { 'INFO' } else { 'WARNING' }) 'JNI libraries' $(if ($own.Trusted) { 'Library from an official mod' } else { 'Unsigned JNI library from an unknown mod' }) 'Memory trace' 'In game' ('{0} in {1}: unpacked by {2}.' -f $f, $who, $own.Text); continue }
            $known = [IO.Path]::GetFileName($f) -match $Script:NativeRx
            New-Finding $(if ($known) { 'INFO' } else { 'WARNING' }) 'JNI libraries' $(if ($known) { 'Known game library without signature' } else { 'Unsigned JNI library loaded' }) 'Memory trace' 'In game' ('{0} in {1}: native code that talks to Java and is not signed.{2}' -f $f, $who, $(if ($known) { ' The name belongs to a normal Minecraft library.' } else { ' Mods can ship these; ask which mod it belongs to.' }))
        }
        $want = '(?i)^(ntdll|kernel32|kernelbase|user32|win32u|gdi32|opengl32|ws2_32|jvm|java|glfw.*|lwjgl.*)\.dll$'
        $idx = [int[]]@(for ($i = 0; $i -lt $mods.Count; $i++) { if ([IO.Path]::GetFileName($mods[$i].FileName) -match $want) { $i } })
        $hooks = [CsDeep]::Hooks($ProcId, [string[]]@($mods | ForEach-Object { $_.FileName }), [long[]]@($mods | ForEach-Object { $_.BaseAddress.ToInt64() }), [int[]]@($mods | ForEach-Object { $_.ModuleMemorySize }), $idx)
        foreach ($g in @($hooks | Group-Object Module, Target)) {
            $x = $g.Group[0]; $t = $x.Target; $mn = [IO.Path]::GetFileName($x.Module)
            $ok = $t -and ($t -match $Script:OverlayRx -or (Get-SignState $t) -eq 'Valid')
            New-Finding $(if ($ok) { 'INFO' } else { 'WARNING' }) 'Hooks' $(if ($t) { 'Code of a game module jumps to another module' } else { 'Code of a game module jumps to memory without a file' }) 'Memory trace' 'In game' ('{0} in {1}: {2} changed function(s) ({3}) jump to {4}.{5}' -f $mn, $who, $g.Count, ((@($g.Group | ForEach-Object { $_.Function }) | Select-Object -First 6) -join ', '), $(if ($t) { $t } else { 'memory that belongs to no file' }), $(if ($ok) { ' Signed programs, overlays and antivirus do this.' } else { ' Cheats hook functions this way, some recorders too.' }))
        }
        New-Finding 'INFO' 'Hooks' 'Game functions compared with their files' 'Memory trace' '' ('Compared the functions of {0} modules in {1} with the files on disk, {2} redirected.' -f $idx.Count, $who, $hooks.Count)
    } catch { New-Finding 'INFO' 'Hooks' 'Game modules not readable' 'Memory trace' '' ('Could not check: ' + $_.Exception.Message) }

    try {
        $r = [CsDeep]::ExecRegions($ProcId)
        foreach ($x in @($r | Where-Object Pe | Select-Object -First 20)) { New-Finding 'WARNING' 'Game memory' 'Program loaded in memory without a file' 'Memory trace' 'In game' ('0x{0:X} ({1:n0} KB) in {2} holds a whole program or DLL that belongs to no file on disk. Manual-map injectors leave this.' -f $x.Address, ($x.Size / 1KB), $who) }
        $sum = [long]0; foreach ($x in $r) { $sum += $x.Size }
        New-Finding 'INFO' 'Game memory' 'Executable memory without a file' 'Memory trace' 'In game' ('{0} areas ({1:n1} MB) in {2}. Java puts its own compiled code there, so this alone is normal.' -f $r.Count, ($sum / 1MB), $who)
    } catch { New-Finding 'INFO' 'Game memory' 'Game memory not readable' 'Memory trace' '' ('Could not check: ' + $_.Exception.Message) }
}

# ---- Windows artifacts: Amcache, elevated files, script tasks, download-and-run commands
function Read-AmcacheList {
    $tmp = Join-Path $env:TEMP ('aeris-' + [guid]::NewGuid().ToString('N')); $src = "$env:WINDIR\AppCompat\Programs\Amcache.hve"
    try {
        [CsDeep]::RawCopy($src, "$tmp.hve")
        foreach ($l in '.LOG1', '.LOG2') { if (Test-Path -LiteralPath "$src$l") { try { [CsDeep]::RawCopy("$src$l", "$tmp.hve$l") } catch { } } }
        return , [CsDeep]::ReadAmcache("$tmp.hve")
    } finally { Get-ChildItem -Path "$tmp*" -Force -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue }
}
function ConvertTo-AmcacheFindings($Entries) {
    foreach ($e in $Entries) {
        $hit = Get-ToolLevel ([IO.Path]::GetFileName($e.Path)); if (-not $hit) { continue }
        $here = Test-Path -LiteralPath $e.Path
        New-Finding $(if ($e.Path -match '(?i)^[a-z]:\\(program files|windows)') { 'INFO' } else { $hit[0] }) 'Amcache' ('"{0}" in Amcache' -f $hit[1]) $(if ($here) { 'File found' } else { 'Seen earlier' }) $(if ($here) { 'On disk' } else { 'Deleted' }) ('{0}, recorded {1}, SHA-1 {2}, publisher: {3}.{4}' -f $e.Path, $e.Time.ToString('yyyy-MM-dd HH:mm'), $e.Sha1, $(if ($e.Publisher) { $e.Publisher } else { 'none' }), $(if ($here) { ' The file is still there.' } else { ' The file is GONE now; the SHA-1 can still be looked up.' }))
    }
}
function Find-DownloadCommands([string[]]$Lines) {
    # MCSCANNER-RULES
    $get = '(?i)\b(irm|iwr|curl|wget|invoke-restmethod|invoke-webrequest|start-bitstransfer)\b|net\.webclient'
    foreach ($l in $Lines) {
        if (-not $l -or $l -match '(?i)devin23r/aeris') { continue }
        # the official Spicetify installer, alone on the line
        if ($l -match '(?i)^\s*(iwr|irm)(\s+-useb)?\s+["'']?https://raw\.githubusercontent\.com/spicetify/cli/(main|master)/install\.ps1["'']?\s*\|\s*iex\s*$') { continue }
        $why = if ($l -match $get -and $l -match '(?i)\|\s*(iex|invoke-expression)\b|\b(iex|invoke-expression)\b\s*[("$&]') { 'downloads code and runs it directly, nothing stays on disk' }
            elseif ($l -match '(?i)powershell.*\s-e(nc|ncodedcommand)?\s+[a-z0-9+/=]{40,}') { 'runs a hidden (encoded) command' }
            elseif ($l -match '(?i)reflection\.assembly\]::load\b') { 'loads a program from memory' }
        if ($why) { New-Finding 'WARNING' 'PowerShell' 'Suspicious PowerShell command' 'Windows artifacts' 'Needs review' ('"{0}" - {1}. Installers use this too: look at the address.' -f $l.Trim().Substring(0, [Math]::Min(220, $l.Trim().Length)), $why) }
    }
}
function Test-Artifacts {
    if (Test-IsAdmin) {
        try { $am = Read-AmcacheList; ConvertTo-AmcacheFindings $am; New-Finding 'INFO' 'Amcache' 'Amcache checked' 'Windows artifacts' '' "Read $($am.Count) files Windows recorded in Amcache, also deleted ones." }
        catch { New-Finding 'INFO' 'Amcache' 'Amcache not readable' 'Windows artifacts' '' ('Could not read Amcache: ' + $_.Exception.Message) }
    } else { New-Finding 'INFO' 'Amcache' 'Amcache needs admin' 'Windows artifacts' '' 'Amcache (files Windows recorded with their SHA-1, also deleted ones) needs administrator rights.' }

    try {
        $files = @{}
        foreach ($k in 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers', 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers') {
            $i = Get-Item $k -ErrorAction SilentlyContinue
            if ($i) { foreach ($v in $i.GetValueNames()) { if ([string]$i.GetValue($v) -match 'RUNASADMIN') { $files[$v] = 'is set to always run as administrator' } } }
        }
        foreach ($p in @(Get-CimInstance Win32_Process | Where-Object ExecutablePath)) { if ([CsDeep]::IsElevated($p.ProcessId)) { $files[$p.ExecutablePath] = "runs as administrator now (PID $($p.ProcessId))" } }
        foreach ($f in $files.Keys) {
            if (-not (Test-Path -LiteralPath $f)) { New-Finding 'WARNING' 'Elevated files' 'Deleted file was set to run as administrator' 'Windows artifacts' 'Deleted' "$f $($files[$f]), but the file is GONE."; continue }
            $s = Get-SignState $f
            if ($s -ne 'Valid') { New-Finding 'WARNING' 'Elevated files' 'Unsigned file run as administrator' 'Windows artifacts' 'Needs review' "$f $($files[$f]). Signature: $s." }
        }
        New-Finding 'INFO' 'Elevated files' 'Administrator programs checked' 'Windows artifacts' '' "Checked $($files.Count) program(s) that run as administrator."
    } catch { New-Finding 'INFO' 'Elevated files' 'Administrator programs not readable' 'Windows artifacts' '' $_.Exception.Message }

    try {
        $n = 0
        foreach ($t in @(Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' })) {
            $n++
            foreach ($a in @($t.Actions)) {
                $c = ([string]$a.Execute + ' ' + [string]$a.Arguments).Trim()
                if ($c -match '(?i)\.(ps1|bat|cmd|vbs|js|ahk|py|hta)\b|\b(powershell|pwsh|wscript|cscript|mshta)(\.exe)?\b') { New-Finding 'WARNING' 'Scheduled tasks' 'Scheduled task runs a script' 'Windows artifacts' 'Needs review' ('{0}{1} ({2}) runs: {3}' -f $t.TaskPath, $t.TaskName, $t.State, $c) }
            }
        }
        New-Finding 'INFO' 'Scheduled tasks' 'Scheduled tasks checked' 'Windows artifacts' '' "Checked $n scheduled task(s) that are not from Microsoft."
    } catch { New-Finding 'INFO' 'Scheduled tasks' 'Scheduled tasks not readable' 'Windows artifacts' '' $_.Exception.Message }

    $hist = Join-Path $env:APPDATA 'Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'
    if (Test-Path -LiteralPath $hist) { try { Find-DownloadCommands ([string[]]@([IO.File]::ReadAllLines($hist) | Select-Object -Unique)) } catch { New-Finding 'INFO' 'PowerShell' 'PowerShell history not readable' 'Windows artifacts' '' $_.Exception.Message } }
}

function Test-DeepAll {
    foreach ($j in @(Get-JavaProcesses)) { Test-GameMemory $j.Id }
    Test-Artifacts
}

# ---- accounts: only names and ids are taken from the launcher files, never login tokens
function Find-Profiles($Node, [int]$Depth = 0) {
    if ($null -eq $Node -or $Depth -gt 8) { return }
    if ($Node -is [array]) { foreach ($x in $Node) { Find-Profiles $x ($Depth + 1) }; return }
    if ($Node -isnot [Management.Automation.PSCustomObject]) { return }
    $id = @($Node.uuid, $Node.id) | Where-Object { $_ -is [string] -and ($_ -replace '-') -match '^[0-9a-fA-F]{32}$' } | Select-Object -First 1
    $nm = @($Node.name, $Node.username, $Node.displayName) | Where-Object { $_ -is [string] -and $_ -match '^\w{2,16}$' } | Select-Object -First 1
    if ($id -and $nm) { [pscustomobject]@{ Name = $nm; Id = ($id -replace '-').ToLowerInvariant() } }
    foreach ($q in $Node.PSObject.Properties) { if ($q.Value -is [array] -or $q.Value -is [Management.Automation.PSCustomObject]) { Find-Profiles $q.Value ($Depth + 1) } }
}
function Get-Accounts {
    $acc = @{}
    $put = { param($name, $id, $src, $when)
        $k = $name.ToLowerInvariant()
        if (-not $acc[$k]) { $acc[$k] = [pscustomobject]@{ Name = $name; Id = ''; Sources = @(); Last = '' } }
        if ($id) { $acc[$k].Id = $id }; if ($acc[$k].Sources -notcontains $src) { $acc[$k].Sources += $src }
        $w = $when.ToString('yyyy-MM-dd HH:mm'); if ($w -gt $acc[$k].Last) { $acc[$k].Last = $w } }
    $files = @(
        @('Minecraft Launcher', "$env:APPDATA\.minecraft\launcher_accounts.json"), @('Minecraft Launcher', "$env:APPDATA\.minecraft\launcher_accounts_microsoft_store.json"),
        @('Lunar', "$env:USERPROFILE\.lunarclient\settings\game\accounts.json"), @('Feather', "$env:APPDATA\.feather\accounts.json"),
        @('Prism', "$env:APPDATA\PrismLauncher\accounts.json"), @('MultiMC', "$env:APPDATA\MultiMC\accounts.json"), @('TLauncher', "$env:APPDATA\.minecraft\TlauncherProfiles.json"), @('OneClient', "$env:APPDATA\Polyfrost\OneClient\auth.json"))
    foreach ($f in $files) {
        if (-not (Test-Path -LiteralPath $f[1])) { continue }
        try { foreach ($a in @(Find-Profiles (Get-Content -LiteralPath $f[1] -Raw -Encoding UTF8 | ConvertFrom-Json))) { & $put $a.Name $a.Id $f[0] (Get-Item -LiteralPath $f[1]).LastWriteTime } } catch { }
    }
    # names the game logged in with, also accounts that were removed from the launcher
    $logs = @(foreach ($d in "$env:APPDATA\.minecraft\logs", "$env:USERPROFILE\.lunarclient\logs", "$env:USERPROFILE\.lunarclient\profiles", "$env:APPDATA\.feather\logs", "$env:APPDATA\PrismLauncher\instances", "$env:APPDATA\ModrinthApp\profiles", "$env:APPDATA\Polyfrost\OneClient\.minecraft\logs", "$env:APPDATA\Polyfrost\OneClient\clusters") {
        if (Test-Path -LiteralPath $d) { Get-ChildItem -LiteralPath $d -Recurse -Depth 5 -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)\.log(\.gz)?$' -and $_.Length -lt 30MB } } }) | Sort-Object LastWriteTime -Descending | Select-Object -First 300
    foreach ($l in $logs) {
        $fs = $null; $rd = $null
        try {
            $fs = New-Object IO.FileStream($l.FullName, 'Open', 'Read', 'ReadWrite, Delete')
            $st = if ($l.Extension -eq '.gz') { New-Object IO.Compression.GZipStream($fs, [IO.Compression.CompressionMode]::Decompress) } else { $fs }
            $rd = New-Object IO.StreamReader($st)
            for ($i = 0; $i -lt 400 -and $null -ne ($line = $rd.ReadLine()); $i++) { if ($line -match 'Setting user: (\w{2,16})\s*$') { & $put $Matches[1] '' 'Game log' $l.LastWriteTime; break } }
        } catch { } finally { if ($rd) { $rd.Dispose() }; if ($fs) { $fs.Dispose() } }
    }
    return @($acc.Values | Sort-Object Last -Descending)
}

# ---- activity: every program start Windows remembers, newest first
function Get-Activity {
    $rows = New-Object System.Collections.Generic.List[object]; $admin = Test-IsAdmin
    $put = { param($when, $src, $path) if ($when -and $when.Year -gt 2000) { $rows.Add([pscustomobject]@{ Time = $when.ToString('yyyy-MM-dd HH:mm:ss'); Source = $src; Name = ($path -split '\\')[-1]; Path = $path }) } }
    foreach ($p in @(Get-CimInstance Win32_Process | Where-Object ExecutablePath)) { & $put $p.CreationDate 'Running now' $p.ExecutablePath }
    foreach ($k in @(Get-ChildItem 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist' -ErrorAction SilentlyContinue)) {
        $c = Get-Item (Join-Path $k.PSPath 'Count') -ErrorAction SilentlyContinue; if (-not $c) { continue }
        foreach ($v in $c.GetValueNames()) { $d = $c.GetValue($v); if ($d -is [byte[]] -and $d.Length -ge 68) { $ft = [BitConverter]::ToInt64($d, 60); $n = ConvertFrom-Rot13 $v; if ($ft -gt 0 -and $n -notmatch '^UEME_') { try { & $put ([DateTime]::FromFileTime($ft)) 'UserAssist' $n } catch { } } } }
    }
    $pca = "$env:SystemRoot\appcompat\pca\PcaAppLaunchDic.txt"
    if (Test-Path -LiteralPath $pca) { try { foreach ($l in [IO.File]::ReadAllLines($pca)) { if ($l -match '^(.+?)\|(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)') { & $put ([datetime]::SpecifyKind([datetime]::ParseExact($Matches[2], 'yyyy-MM-dd HH:mm:ss', $null), 'Utc').ToLocalTime()) 'PCA' $Matches[1] } } } catch { } }
    if ($admin) {
        foreach ($u in @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings' -ErrorAction SilentlyContinue)) { foreach ($v in $u.GetValueNames()) { $d = $u.GetValue($v); if ($v -match '^\\Device\\' -and $d -is [byte[]] -and $d.Length -ge 8) { try { & $put ([DateTime]::FromFileTime([BitConverter]::ToInt64($d, 0))) 'BAM' $v } catch { } } } }
        foreach ($f in @(Get-ChildItem "$env:WINDIR\Prefetch" -Filter *.pf -ErrorAction SilentlyContinue)) {
            try { $runs = $null; $cnt = 0; [void][CsForensic]::ReadPrefetch($f.FullName, [ref]$runs, [ref]$cnt); foreach ($r in $runs) { & $put $r 'Prefetch' ($f.Name -replace '-[0-9A-F]{8}\.pf$', '') } } catch { }
        }
    }
    return @{ admin = $admin; total = $rows.Count; rows = @($rows | Sort-Object Time -Descending | Select-Object -First 10000) }
}

# ---- evidence: fingerprint of each flagged file, so it can be checked later
function Get-Evidence([string[]]$Paths) {
    foreach ($p in @($Paths | Where-Object { $_ } | Select-Object -Unique -First 40)) {
        $i = Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
        if (-not $i -or $i.PSIsContainer) { [pscustomobject]@{ Path = $p; Exists = [bool]$i; Sha256 = ''; Size = 0; Created = ''; Changed = ''; Signature = ''; From = '' }; continue }
        $z = @(Get-Content -LiteralPath $p -Stream Zone.Identifier -ErrorAction SilentlyContinue | Where-Object { $_ -match '^(HostUrl|ReferrerUrl)=https?:' } | Select-Object -First 1)
        [pscustomobject]@{ Path = $p; Exists = $true; Size = $i.Length; Created = $i.CreationTime.ToString('yyyy-MM-dd HH:mm:ss'); Changed = $i.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'); Signature = Get-SignState $p
            Sha256 = $(if ($i.Length -lt 300MB) { try { (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant() } catch { 'not readable' } } else { 'file too big' }); From = $(if ($z) { ([string]$z[0]) -replace '^\w+=' -replace '[?#].*$' } else { '' }) }
    }
}
function Get-PCInfo {
    $o = Get-CimInstance Win32_OperatingSystem; $c = Get-CimInstance Win32_ComputerSystem
    $g = @(Get-JavaProcesses | ForEach-Object { (Get-CimInstance Win32_Process -Filter "ProcessId=$($_.Id)").CreationDate } | Where-Object { $_ } | Sort-Object)
    $f = 'yyyy-MM-dd HH:mm'
    [pscustomobject]@{ Windows = "$($o.Caption) (build $($o.BuildNumber))"; Installed = $o.InstallDate.ToString($f); Boot = $o.LastBootUpTime.ToString($f); GameStart = $(if ($g) { $g[0].ToString($f) } else { '' })
        Scanned = (Get-Date).ToString($f); User = $env:USERNAME; PC = $env:COMPUTERNAME; Model = "$($c.Manufacturer) $($c.Model)"; Memory = '{0:n0} GB' -f ($c.TotalPhysicalMemory / 1GB)
        VirtualMachine = [bool]("$($c.Manufacturer) $($c.Model)" -match '(?i)virtualbox|vmware|kvm|qemu|virtual machine|xen'); Admin = Test-IsAdmin; TimeZone = [TimeZoneInfo]::Local.DisplayName }
}

# =====================================================================
#  Console mode (for testing / quick checks)
# =====================================================================
if ($CliScan) {
    foreach ($r in (Get-ModResults $CliScan)) {
        '{0,-10} {1}' -f $r.Verdict, $r.Name
        foreach ($why in $r.Reasons) { '           - ' + $why }
    }
    return
}
if ($CliProcess -or ($CliPid -and -not $CliDeep)) {
    $targets = if ($CliPid) { @([pscustomobject]@{ Id = $CliPid; Name = (Get-Process -Id $CliPid).ProcessName }) } else { Get-JavaProcesses }
    if (-not $targets) { 'No java/javaw process running.' }
    foreach ($p in $targets) {
        "== $($p.Name) (PID $($p.Id))"
        foreach ($f in (Test-JavaProcess $p.Id $Deep.IsPresent)) { '{0,-8} {1}' -f $f.Level, $f.Text }
    }
    return
}
if ($CliSystem) {
    foreach ($f in (Test-System)) { '{0,-8} {1,-13} {2}' -f $f.Level, $f.Area, $f.Text }
    return
}
if ($CliAll) {
    $isAdm = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    "Aeris SS Tool - full console run, {0}, admin: {1}" -f (Get-Date).ToString('yyyy-MM-dd HH:mm'), $isAdm
    foreach ($part in @(@('SYSTEM', { Test-System }), @('HOW CODE GETS IN', { Test-Injection }), @('BYPASS CHECKS', { Test-Bypass }), @('SERVICES', { Test-Services }))) {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        "`n===== $($part[0])"
        try { foreach ($f in (& $part[1])) { '{0,-8} {1,-16} {2}' -f $f.Level, $f.Area, $f.Text } } catch { "ERROR    $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))" }
        "----- {0:n1} s" -f $sw.Elapsed.TotalSeconds
    }
    foreach ($p in (Get-JavaProcesses)) {
        "`n===== PROCESS $($p.Name) (PID $($p.Id))"
        foreach ($f in (Test-JavaProcess $p.Id $false)) { '{0,-8} {1}' -f $f.Level, $f.Text }
    }
    return
}
if ($CliInject) {
    foreach ($f in (Test-Injection)) { '{0,-8} {1,-14} {2}' -f $f.Level, $f.Area, $f.Text }
    return
}
if ($CliDeep) {
    foreach ($f in $(if ($CliPid) { Test-GameMemory $CliPid } else { Test-DeepAll })) { '{0,-8} {1,-18} {2}: {3}' -f $f.Level, $f.Area, $f.Title, $f.Text }
    return
}
if ($CliFullPC) {
    foreach ($f in (Test-FullPC)) { '{0,-8} {1,-14} {2}' -f $f.Level, $f.Area, $f.Text }
    return
}
if ($CliServices) {
    foreach ($f in (Test-Services)) { '{0,-8} {1,-16} {2}' -f $f.Level, $f.Area, $f.Text }
    return
}
if ($CliBypass) {
    foreach ($f in (Test-Bypass)) { '{0,-8} {1,-16} {2}' -f $f.Level, $f.Area, $f.Text }
    return
}

# =====================================================================
#  GUI: a tiny local web server, opened as an app window
# =====================================================================
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$token = [guid]::NewGuid().ToString('N')
$Html = @'
__HTML__
'@
$htmlFile = Join-Path $PSScriptRoot 'CheatScanner.html'
if (Test-Path -LiteralPath $htmlFile) { $Html = [IO.File]::ReadAllText($htmlFile) }

function ConvertTo-JsonBytes($obj) {
    # an empty list arrives here as $null; send an empty JSON list instead of failing
    $json = if ($null -eq $obj) { '[]' } else { ConvertTo-Json -InputObject $obj -Depth 8 -Compress }
    [Text.Encoding]::UTF8.GetBytes($json)
}

function Select-Folder([string]$Start) {
    Add-Type -AssemblyName System.Windows.Forms
    $owner = New-Object Windows.Forms.Form -Property @{ TopMost = $true; ShowInTaskbar = $false; Opacity = 0 }
    $owner.Show(); $owner.Activate()
    $d = New-Object Windows.Forms.FolderBrowserDialog
    $d.Description = 'Choose a mods or versions folder'
    if ($Start -and (Test-Path -LiteralPath $Start)) { $d.SelectedPath = $Start }
    $res = $d.ShowDialog($owner)
    $owner.Close()
    if ($res -eq 'OK') { return $d.SelectedPath }
    return $null
}

function Invoke-Api([string]$Method, [string]$Path, [string]$Body) {
    $q = if ($Body) { $Body | ConvertFrom-Json } else { $null }
    switch ($Path) {
        '/api/info' { return @{ admin = $isAdmin; user = $env:USERNAME; defaultMods = (Join-Path $env:APPDATA '.minecraft\mods') } }
        '/api/ping' { return @{ ok = $true } }
        '/api/folders' { return @(Find-ModFolders) }
        '/api/browse' { return @{ path = (Select-Folder $q.start) } }
        '/api/mods' {
            $paths = @($q.paths | Where-Object { $_ -and (Test-Path -LiteralPath $_) })
            if (-not $paths) { return @{ error = 'Folder not found.' } }
            $res = foreach ($p in $paths) { Get-ModResults $p }
            return @{ results = @($res) }
        }
        '/api/procs' { return @(Get-JavaProcesses) }
        '/api/proc' { return @(Test-JavaProcess ([int]$q.pid) ([bool]$q.deep)) }
        '/api/system' { return @(Test-System) }
        '/api/services' { return @(Test-Services) }
        '/api/services/on' { if ($Method -ne 'POST') { return @{ error = 'unknown' } }; return Start-TraceService ([string[]]@($q.names)) }
        '/api/deep' { return @(Test-DeepAll) }
        '/api/accounts' { return @(Get-Accounts) }
        '/api/activity' { return Get-Activity }
        '/api/evidence' { return @(Get-Evidence ([string[]]@($q.paths))) }
        '/api/pcinfo' { return Get-PCInfo }
        '/api/fullpc' { return @(Test-FullPC) }
        '/api/bypass' { return @(Test-Bypass) }
        '/api/inject' { return @(Test-Injection) }
        '/api/elevate' {
            Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`""
            $Script:quit = $true
            return @{ ok = $true }
        }
        '/api/quit' { $Script:quit = $true; return @{ ok = $true } }
    }
    return @{ error = 'unknown' }
}

function Send-Response($stream, [int]$code, [string]$type, [byte[]]$bytes) {
    $status = @{ 200 = 'OK'; 403 = 'Forbidden'; 404 = 'Not Found'; 500 = 'Internal Server Error' }[$code]
    $head = "HTTP/1.1 $code $status`r`nContent-Type: $type`r`nContent-Length: $($bytes.Length)`r`nCache-Control: no-store`r`nConnection: close`r`n`r`n"
    $hb = [Text.Encoding]::ASCII.GetBytes($head)
    $stream.Write($hb, 0, $hb.Length)
    if ($bytes.Length) { $stream.Write($bytes, 0, $bytes.Length) }
}

function Receive-Request($client) {
    $ns = $client.GetStream(); $ns.ReadTimeout = 10000
    $buf = New-Object byte[] 65536; $ms = New-Object IO.MemoryStream; $end = -1
    while ($end -lt 0) {
        $n = $ns.Read($buf, 0, $buf.Length)
        if ($n -le 0) { return $null }
        $ms.Write($buf, 0, $n)
        $end = $Latin1.GetString($ms.ToArray()).IndexOf("`r`n`r`n")
        if ($ms.Length -gt 1MB) { return $null }
    }
    $all = $ms.ToArray()
    $head = $Latin1.GetString($all, 0, $end)
    $lines = $head -split "`r`n"
    $parts = $lines[0] -split ' '
    $headers = @{}
    foreach ($l in $lines[1..($lines.Count - 1)]) { $i = $l.IndexOf(':'); if ($i -gt 0) { $headers[$l.Substring(0, $i).Trim().ToLower()] = $l.Substring($i + 1).Trim() } }
    $len = [int]($headers['content-length'] | ForEach-Object { $_ })
    $body = New-Object IO.MemoryStream
    $body.Write($all, $end + 4, $all.Length - $end - 4)
    while ($body.Length -lt $len) { $n = $ns.Read($buf, 0, $buf.Length); if ($n -le 0) { break }; $body.Write($buf, 0, $n) }
    return @{ Stream = $ns; Method = $parts[0]; Path = ($parts[1] -split '\?')[0]; Headers = $headers; Body = [Text.Encoding]::UTF8.GetString($body.ToArray()) }
}

$listener = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, $Port)
$listener.Start()
$Port = $listener.LocalEndpoint.Port
$url = "http://127.0.0.1:$Port/?t=$token"
Write-Host "Aeris is running: $url"
Write-Host 'Closing the window stops the tool.'
if (-not $NoOpen) {
    try { Start-Process msedge.exe "--app=$url --window-size=1280,880" } catch { Start-Process $url }
    # hide this console window, the app window is the GUI
    if (-not ('CsWin' -as [type])) { Add-Type 'using System; using System.Runtime.InteropServices; public static class CsWin { [DllImport("kernel32.dll")] public static extern IntPtr GetConsoleWindow(); [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c); }' }
    $con = [CsWin]::GetConsoleWindow(); if ($con -ne [IntPtr]::Zero) { [void][CsWin]::ShowWindow($con, 0) }
}

$Script:quit = $false
$lastSeen = Get-Date; $everSeen = $false
try {
    while (-not $Script:quit) {
        if (-not $listener.Pending()) {
            $idle = ((Get-Date) - $lastSeen).TotalSeconds
            if (($everSeen -and $idle -gt 20) -or (-not $everSeen -and $idle -gt 180)) { break }   # window closed
            Start-Sleep -Milliseconds 40
            continue
        }
        $client = $listener.AcceptTcpClient()
        try {
            $req = Receive-Request $client
            if (-not $req) { continue }
            if ($req.Path -eq '/') {
                Send-Response $req.Stream 200 'text/html; charset=utf-8' ([Text.Encoding]::UTF8.GetBytes($Html.Replace('__TOKEN__', $token)))
            } elseif ($req.Path.StartsWith('/api/')) {
                if ($req.Headers['x-token'] -ne $token) { Send-Response $req.Stream 403 'application/json' ([Text.Encoding]::UTF8.GetBytes('{"error":"forbidden"}')); continue }
                $everSeen = $true
                try { $data = Invoke-Api $req.Method $req.Path $req.Body }
                catch { $data = @{ error = $_.Exception.Message } }
                Send-Response $req.Stream 200 'application/json; charset=utf-8' (ConvertTo-JsonBytes $data)
            } else {
                Send-Response $req.Stream 404 'text/plain' ([byte[]]@())
            }
        } catch {
        } finally {
            $client.Close()
            $lastSeen = Get-Date
        }
    }
} finally {
    $listener.Stop()
}
