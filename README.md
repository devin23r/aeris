# Aeris

Minecraft cheat scanner for screenshare staff.

Screenshare tool for Minecraft FFA / PvP staff. It only reads and never deletes anything. The only thing it can change is a Windows service that is off, and only when you click "Turn on" in the Services section.
A flag is a hint for a human to review, not proof.

## Start

**One command (for the person being checked):** open PowerShell **as administrator** and paste:

```powershell
irm https://raw.githubusercontent.com/devin23r/aeris/main/run.ps1 | iex
```

It downloads the newest `CheatScanner.ps1` and `CheatScanner.html` into `%TEMP%\AerisSSTool` and starts the scanner. Nothing is installed. Windows Defender sometimes blocks `irm … | iex` commands in general (it did the same with other screenshare tools); then download the two files from this repository and start them by hand.

**By hand:** keep `CheatScanner.ps1` and `CheatScanner.html` in the same folder, then run:

```powershell
powershell -ExecutionPolicy Bypass -File .\CheatScanner.ps1
```

The scanner opens as its own window. Closing the window stops the tool.
Run PowerShell **as administrator** for full results (DLLs of the game, game memory, recently started programs), or press “Restart as admin” in the tool.

## What it checks

**1 · Mods & versions**
- Finds Minecraft folders automatically: `.minecraft` (mods and versions), Lunar, Feather, CurseForge, Modrinth, Prism, TLauncher, Technic, LabyMod, Badlion.
- Opens every jar and searches it for known hacked clients (Wurst, LiquidBounce, Meteor, Vape, Raven, Drip, Entropy …), the folder layout of cheat clients (`module/combat/…`), cheat module names (KillAura, AimAssist, TriggerBot, AutoClicker, W-Tap …), java agents / attach code, obfuscators (Allatori, Branchlock, Skidfuscator …), heavy obfuscation and random file names.
- Minecraft game jars: Mojang's own code is skipped, but any code **added** to the game jar is flagged (OptiFine, Forge, Fabric and Mixin are allowed).
- **Mojang check:** every game jar in `versions` is compared with Mojang's own SHA-1 for that version (from Mojang's version manifest). An exact match is marked `✓ Mojang`; a jar where even one Mojang class was patched is FLAGGED, because that kind of change cannot be seen by looking at class names. A version with a non-Mojang name that is no known mod loader is SUSPICIOUS (custom / renamed client).
- Common words like “reach”, “velocity” or “timer” only count next to strong evidence, so normal mods (Sodium, Iris, Voice Chat, Fabric API) stay clean.
- **Jar-in-jar:** jars packed inside a mod (`META-INF/jars/…`) are opened and scanned too, so a cheat hidden inside a harmless-looking mod is found, and so is a java agent hidden in one.
- **More clients:** 1.12–1.21 utility clients by their package paths (Wurst, LiquidBounce / FDP, Future, RusherHack, Phobos, Lambda, KAMI, TrollHack, ThunderHack, BleachHack, Coffee, Mio, Aoba, Shoreline, Argon, Nursultan, Expensive, Wexside, Akrien …) and 1.8.9 clients (Exhibition, Astolfo, Tenacity, Vestige, Opal, Raven B+/BS/XD, Drip Lite, Gothaj …).
- Signatures are found with one Aho-Corasick pass per file, so hundreds of names cost almost nothing: about 80 mods take a few seconds.
- **Current 1.20 / 1.21 ghost clients:** Prestige (also its cracked “Fate Injector” build), Grim Client, Voil, Apexx, Ghost Client, Scrim, by name, domain and mod id (e.g. `pisstige`), and their modules (AutoCrystal, AutoAnchor, AutoMace, BreachSwap, HitSelect, AntiMiss, Silent Aim, Panic Hide / Self Destruct) plus anticheat bypass modes (GrimDisabler, Polar / Vulcan / Intave bypass …). A jar with only these module class files and no client name is still flagged.
- **Hiding tricks:** Zelix KlassMaster marker (`ZKM21.0.0`, used by Prestige), class names written with Greek / Cyrillic look-alike letters, class files with empty / invisible names, and an obfuscated jar that claims to be a famous open-source mod (e.g. a fake `lithium`). That last check also works offline.
- **Fake Fabric API modules (Grim Client):** Grim Client hides as the Fabric API module `fabric-renderer-indigo`. Fabric API's modules only ever contain FabricMC's own code (`net/fabricmc/…`), so a jar that is named or registered as a Fabric API module but has classes in other packages is FLAGGED. Also flagged: a jar whose file name says `fabric-renderer-indigo` (or any other module) while the mod inside is something else, a module with the same version as the one inside the official Fabric API but different bytes, and a module jar lying loose in the mods folder (SUSPICIOUS). Works offline.
- **Attack-code hooks (finds unknown and renamed clients):** a cheat needs mixins on the game's attack code. Those targets have fixed Fabric names (`method_1536` doAttack, `method_1583` doItemUse, `method_2918` attackEntity, `method_7261` hit cooldown, `method_5871` hitbox size, `method_3190` reach; plus the Mojang names) that no obfuscator can rename. A mixin **invoker** that calls doAttack / doItemUse itself (how autoclickers and triggerbots click without the mouse) is SUSPICIOUS on its own; a jar that claims to be a performance / visual mod (sodium, dynamic_fps …) and hooks attack code is flagged. Official Modrinth files (Fabric API hooks these for its events) stay clean.
- **Anti-knockback hooks:** mixins on the packets that apply the server's knockback (`method_11132` onEntityVelocityUpdate, `method_11124` onExplosion, and the Mojang names) make a jar SUSPICIOUS – that is what Velocity / Anti-KB cheats change. A hook on every outgoing packet (Blink / FakeLag) is listed next to it.
- **Inside official mods:** every jar packed inside a Modrinth-verified mod (the ~45 modules inside `fabric-api.jar`) is remembered by its SHA-1. Lunar unpacks these into `mods\fabric-…\dependencies\`; each copy there that is byte-for-byte the official one is marked `✓ inside official mod`. A jar in Lunar's dependencies folder without Lunar's `-<hash>.jar` name was put there by hand and is SUSPICIOUS.
- **Mod history:** a Fabric log where a Fabric API module (e.g. `fabric-renderer-indigo`) was loaded as its own mod instead of from inside Fabric API is a WARNING.
- **Modrinth check:** the SHA-1 of every mod is looked up on Modrinth (only the hash is sent, no file, no name). An exact official file is marked `✓ Modrinth` and only stays flagged with hard cheat evidence. A jar that claims to be a well-known mod (mod id like `sodium`, `dynamic_fps`) but is **not** the official file, or whose file name says one mod while the mod inside is another, is flagged as a disguise. Without internet this check is skipped.

**2 · Minecraft process (javaw)**
- Start command: `-javaagent`, `-agentpath`, changed boot classpath, started version.
- DLLs inside the game: names of cheats/injectors, DLLs from Temp/Downloads/Desktop, unsigned DLLs. Minecraft's own natives and overlays (Discord, NVIDIA, OBS, Windhawk …) are ignored.
- Optional deep memory scan for client strings (up to 1.5 GB / 60 s).

**Fewer false alarms**
- OneClient (Polyfrost) is a known launcher when its path and signature fit; its mods, logs and accounts are checked like those of the other launchers.
- DLLs in the game are compared by content with the jars they come from: libraries of official mods are normal, everything else stays flagged.

**Deep check** (section 8, part of "Scan everything")
- Running game: programs that can write into it, unsigned JNI libraries, game functions that jump into another program or into memory without a file, and DLLs hidden in memory.
- Windows: cheat names in Amcache (admin; read from a temporary copy that is deleted again), unsigned files run as administrator, scheduled tasks that run scripts, PowerShell commands that download and run code.

**Results** (section 9)
- Every finding in one list with categories, status filters (Confirmed, Suspicious, Needs review, Before this session, Informational), search, grouping and "Copy all".
- Tabs for accounts (names and ids only, never login data), mods, system traces, activity (program starts with time), evidence (SHA-256 of flagged files) and PC info.

**Full PC check** (own button, about a minute)
- Searches every drive, also USB sticks: every file and folder named like a cheat, injector, autoclicker or trace cleaner.
- Every jar on the PC is opened and checked like a mod (with the Modrinth check), also jars hidden far from Minecraft. Windows system folders, programming library caches and Lunar's own files are skipped.

**3 · System check**
- Running autoclickers, injectors, macro tools, Cheat Engine, Process Hacker.
- Suspicious files in Downloads, Desktop, Documents, Temp and AppData, and in the recycle bin.
- Programs that were started recently (Windows Prefetch, needs admin).
- **Cheat settings left behind:** cheat clients keep their settings in the game folder (`config\cyemer`, `meteor-client`, `wurst`, `LiquidBounce` …). These stay when the jar is deleted, and their “last changed” time shows when the cheat was last used. Found by folder name, and every settings file in `config` is read: one that names 3+ cheat modules (TriggerBot, AutoCrystal, AimAssist …) is FLAGGED even in a renamed folder. Checked in `.minecraft`, Feather, TLauncher and the game folder of every mods folder found.
- **Click scripts:** an autoclicker does not need a cheat program. AutoHotkey scripts (Downloads, Desktop, Documents, Startup, Temp and every running AutoHotkey) that click in a loop are a WARNING, and FLAGGED when they click while the mouse button is held, use random delays or target Minecraft. Logitech G HUB / Gaming Software Lua scripts that repeat the left click are FLAGGED; jitter scripts and G HUB macros that repeat / toggle a left click are a WARNING.
- **Web sites (DNS cache):** Windows keeps recently opened web addresses for minutes to hours, also after the browser history was wiped. Cheat client sites (Vape, Rise / Intent, Meteor, LiquidBounce, Wurst, Doomsday …, and `<client>client.*` for every known client) are FLAGGED; cheat forums and alt-account shops are a WARNING. `ipconfig /flushdns` in the command history is a WARNING.
- Anti-cheats like EasyAntiCheat or BattlEye are not flagged.

Section 2 also shows how code got into a **running** game: a Java agent attached at runtime (`instrument.dll` loaded without `-javaagent`), an open debugger (jdwp), agent or classpath jars that were deleted after the start (self-destruct), and every agent jar is opened and scanned.

**4 · How code gets in**
- Java options in Windows variables (`JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS`): added to every Java program.
- Extra JVM arguments (`-javaagent`, `-agentpath`, `-Xbootclasspath`) in launcher and instance settings, Weave loader for Lunar.
- Mods loaded from outside the mods folder: `-Dfabric.addMods=…` (Fabric), `-Dfml.coreMods.load=…` (Forge 1.8.9 coremods), in the running game, launcher settings and Java variables; the jars / folders they point to are scanned. Lunar writes the folder it loads mods from into its launcher log at every start, so a Lunar mods folder moved somewhere else in the last 14 days is FLAGGED.
- Version files: custom main class, unknown tweaker, agents, libraries from unusual servers.
- Java installations: jars in Java's auto-load folder (`lib/ext`), fake Windows DLLs next to `javaw.exe` (DLL hijack), changed core files.
- AppInit_DLLs and Image File Execution Options for javaw.
- Cracked paid cheats: trusted root certificates that can fake websites (`mitmproxy`, Fiddler, Burp … – the cracked Prestige injector installs one), and hosts-file entries that redirect a cheat's licence server (`api.prestigeclient.vip`), licence / auth hosts or Minecraft / launcher servers.
- Jars that pretend to be a mod but are a java agent loader, with encrypted class blobs (how Doomsday-style clients work) are flagged in section 1.

**5 · Bypass checks**
- Service status list (like other SS tools): SysMain, PcaSvc, DPS, EventLog, Schedule, DusmSvc, Appinfo, CDPSvc and the BAM driver, each with state, start type and the time it started. Flags services that are disabled, stopped, or restarted after boot; Explorer restarts.
- "Turn on" switches a service that is off back to its normal Windows setting and starts it (one click per service or all at once; without admin Windows asks first). The finding that it was off stays in the results and the report.
- Cleared event logs, start-type changes of those services, a recreated NTFS file journal, an emptied or switched-off Prefetch.
- Bypass commands in the PowerShell history and PowerShell script log (stopping services, clearing logs, deleting the journal / Prefetch / BAM …).
- Program traces (UserAssist, MuiCache, and BAM as admin): known tools, and programs that ran and are deleted now.
- Recently opened files that are gone now, jars opened by hand.
- Disguised jars (zip with a fake ending), hidden files, hidden data streams, where every mod was downloaded from (Discord, unknown sites, cheat sites), mods swapped right before the check.
- Jars outside the Minecraft folders (Downloads, Desktop, Temp, AppData, USB sticks) are scanned like mods.
- Minecraft logs mentioning cheat clients or `Picked up JAVA_TOOL_OPTIONS`, a fresh restart, an emptied recycle bin.
- **Mod history:** Lunar logs every enabled mod at each start, every mod switched on / off and every file removed from the mods folder; Fabric logs `Loading N mods:` in every game log. Mods that were loaded in the last 14 days but are in no mods folder now, and mod files that were removed (not just updated to a newer version), are shown with the time.
- Windows Defender: detections, real-time protection switched off, exclusions added (Java / Minecraft / Downloads / whole drives are FLAGGED). Known screenshare tools that Defender flags by mistake are shown as INFO.
- Shimcache: programs Windows has seen, also ones that are gone now.
- As admin: the NTFS file journal is read directly (jars and cheat files **deleted or renamed** in the last 7 days, deleted Prefetch files), and every Prefetch file is opened (programs that ran and were deleted, and **every jar / DLL that Java loaded**, even if it is gone now).
- Section 2 also shows who started the game: cheat loaders start Minecraft themselves instead of the launcher.
- Section 3 also checks autostart entries and scheduled tasks.
- A disabled SysMain alone is only a WARNING: many “PC tweak” guides switch it off.
- **Faked file times (timestomp):** every file inside a jar carries the time the jar was built. A jar whose own file times are older than that (by more than 2 days) was made to look old – nobody can download a file before it exists. File times in the future are flagged too.
- **Clock changed by hand:** Windows logs every clock change with the program that did it. Changes by anything other than the Windows time service in the last 30 days are shown (10+ minutes: FLAGGED) – setting the clock back makes new cheat files look old.
- **Windows 11 launch list** (`C:\Windows\appcompat\pca\PcaAppLaunchDic.txt`, no admin needed): every program started from Explorer with its time. Cheat / tool names and programs that were started and are gone now are shown; a missing, emptied or cut-off list is a WARNING (known bypass).
- **Explorer folder history (ShellBags):** Windows remembers every folder opened in Explorer, also after it was deleted. Folders with cheat / tool names are shown with their full path and whether they are gone now; a folder history that is (almost) empty on an older Windows was cleared.
- **Browser downloads:** the download history of Chrome, Edge, Brave, Opera / GX, Vivaldi, Yandex and Firefox (also while the browser is open). A download with a cheat / tool name or from a cheat site (vape.gg, doomsdayclient.com, `<client>.github.io` …) is FLAGGED – also when the file was deleted later. Jars from Discord or other non-mod sites are a WARNING. Only cheat / tool / jar downloads are shown, nothing else from the history.
- **Jump lists:** the files every program opened lately (right-click menu on a taskbar icon), kept after the file is deleted. Cheat / tool names are FLAGGED; a jar / DLL / AHK from a user folder opened in the last 7 days that is gone now is a WARNING.
- **Hidden data streams:** NTFS can hide a whole second file behind a normal one (`notes.txt:cheat.jar`), invisible in Explorer. Files in Downloads, Desktop, Documents, AppData, Temp and `.minecraft` are checked: a hidden jar / zip or program / DLL is FLAGGED, other large hidden streams are a WARNING.
- **File dialog history:** Windows remembers every file chosen in an Open / Save window and which program showed it. A file with a cheat / tool name is FLAGGED (with “GONE now”). A DLL chosen in a dialog is a WARNING (FLAGGED if it is gone) – DLL injectors ask for the DLL this way. A jar from Downloads / Desktop / Temp that is gone now, a Java program (`javaw.exe`) with an Open window, and an unknown program that opened a dialog in the Minecraft folder are a WARNING.
- **Typed commands:** the Run box (Win+R) and the Explorer address bar history – `prefetch`, `%temp%`, `shell:recent`, `eventvwr`, `services.msc`, `regedit`, `sc stop …` are how traces are deleted by hand.
- **Event log settings:** System, Application, Security, PowerShell, Defender and USB (Kernel-PnP) logs that were switched off (FLAGGED), made tiny so they overwrite themselves, or set to stop when full.
- **Sandboxie:** an installed Sandboxie or a `Sandbox` folder (programs started inside leave no traces outside), with the jars / programs inside it. Trace cleaners (BleachBit, PrivaZer, CCleaner, string / ShellBag / USN cleaners, LastActivityView …) count as tools everywhere the tool list is used.
- **Crash evidence:** Minecraft crash reports (`crash-reports\crash-*.txt`) and Lunar's game logs are searched like the other logs – a stack trace names the classes that were running, also of a cheat that is deleted now. Their `Fabric Mods:` list counts for the mod history. Java crash logs (`hs_err_pid*.log`) and Windows error reports of javaw list the start options (`-javaagent`, `-agentpath` … FLAGGED) and every DLL that was loaded into the game; DLLs with tool names, from Downloads / Desktop / Temp, or deleted since, are shown.
- **USB drives:** Windows logs every disk that is connected (model, serial, size). A USB drive used in the last 24 hours that is not connected now is a WARNING – cheats are kept on a stick and pulled out before the check.
- **Linked folders:** a `mods` / `versions` folder (or a folder above it) that is a junction / symlink to another place, and jar files that are links or hard links – the real files live somewhere else and can be swapped in a second.
- **Java programs:** every Java program leaves a trace in `%TEMP%\hsperfdata_<user>` with its main class, class path and start options – also one that was killed or crashed. A Java program started with `-javaagent` / `-agentpath`, or whose name / class path matches a cheat or injector, is FLAGGED; any other non-Minecraft Java program is a WARNING ("ask what it is"). `.attach_pid` files (a program attached to a running Java process = runtime agent injection) are FLAGGED. Account tokens in the arguments are hidden.
- **Drivers:** loaded drivers and every driver / service installed in the last 30 days (System event 7045). Known abused drivers (kdmapper's `iqvw64e`, Cheat Engine `dbk64`, Capcom, BlackBone, gdrv, RTCore64, mhyprot …) and kernel drivers from a user folder or whose file is gone are FLAGGED; other unusual places are a WARNING. Windows, Program Files and anti-cheat drivers (EAC, BattlEye …) stay clean.
- **Tracking settings:** program / document history switched off (Start_TrackProgs, Start_TrackDocs, Explorer policies), Program Compatibility Assistant / AppCompat engine disabled, and a PowerShell profile that wipes the command history.

**6 · Timeline**
- Every finding with a time, sorted oldest first and grouped by day: cheat downloaded / opened / enabled (log lines use their own time), mod file changed, protection switched off, services disabled, files deleted. Optionally with info entries.

“Save report” downloads an HTML summary of everything that was found, including the timeline.

## Console mode

```powershell
.\CheatScanner.ps1 -CliScan "C:\path\to\mods"
.\CheatScanner.ps1 -CliProcess            # all running java/javaw
.\CheatScanner.ps1 -CliPid 1234 -Deep     # one process, with memory scan
.\CheatScanner.ps1 -CliSystem
.\CheatScanner.ps1 -CliInject             # how code gets in
.\CheatScanner.ps1 -CliBypass             # bypass checks
.\CheatScanner.ps1 -CliAll                # everything except the mod scan, as plain text
```
