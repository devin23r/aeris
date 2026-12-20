<#
  Aeris SS Tool (Minecraft Cheat Scanner) - one-line start from GitHub.

    irm https://raw.githubusercontent.com/devin23r/aeris/main/run.ps1 | iex

  Downloads CheatScanner.ps1 and CheatScanner.html into %TEMP%\AerisSSTool
  and starts the scanner from there. Nothing is installed; the scanner only reads, unless you
  click "Turn on" for a Windows service that is off.
  Run it in PowerShell as administrator for full results.
#>
& {
    $ErrorActionPreference = 'Stop'
    $base = 'https://raw.githubusercontent.com/devin23r/aeris/main'
    $dir = Join-Path $env:TEMP 'AerisSSTool'
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
    $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

    Write-Host ''
    Write-Host '  Aeris' -ForegroundColor Cyan
    Write-Host ('  Running as administrator: {0}' -f $(if ($admin) { 'yes' } else { 'no (start PowerShell as admin for full results)' })) -ForegroundColor $(if ($admin) { 'Green' } else { 'Yellow' })
    Write-Host '  Downloading the newest version ...'
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    try {
        foreach ($f in 'CheatScanner.ps1', 'CheatScanner.html') {
            # the time stamp skips GitHub's 5-minute cache, so you always get the newest version
            Invoke-WebRequest -Uri ("{0}/{1}?t={2}" -f $base, $f, [DateTime]::UtcNow.Ticks) -OutFile (Join-Path $dir $f) -UseBasicParsing
        }
    } catch {
        Write-Host ('  Download failed: {0}' -f $_.Exception.Message) -ForegroundColor Red
        Write-Host '  Check the internet connection, or download the files from GitHub by hand.' -ForegroundColor Red
        return
    }
    Write-Host '  Starting. Close the scanner window (or press Quit) to stop it.'
    Write-Host ''
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $dir 'CheatScanner.ps1')
}
