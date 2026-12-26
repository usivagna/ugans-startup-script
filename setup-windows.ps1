# Windows 11 Developer PC Setup Script
# Automates system configuration and developer software installation.

[CmdletBinding()]
Param(
    [switch]$CreateRestorePoint,
    [switch]$WhatIf,
    [switch]$SkipWindowsSettings,
    [switch]$SkipSoftware,
    [switch]$Upgrade
)

$ErrorActionPreference = "Continue"
$scriptExitCode = 0
$timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
$outputFolder = Join-Path $PSScriptRoot "output"
$packageManifest = Join-Path $PSScriptRoot "packages.json"

New-Item -Path $outputFolder -ItemType Directory -Force -ErrorAction SilentlyContinue | Out-Null
$logFile = Join-Path $outputFolder "setup-log-$timestamp.txt"
$jsonResultsFile = Join-Path $outputFolder "setup-results-$timestamp.json"
Start-Transcript -Path $logFile -Append | Out-Null

function Add-Result {
    param(
        [string]$Category,
        [string]$Name,
        [string]$Status,
        [bool]$Success,
        [string]$Detail = ""
    )
    $script:installResults += [PSCustomObject]@{
        Category = $Category
        Name = $Name
        Status = $Status
        Success = $Success
        Detail = $Detail
    }
}

function Set-RegistryValue {
    param(
        [string]$Path,
        [string]$Name,
        [object]$Value,
        [string]$Type = "DWord",
        [string]$Description
    )

    if ($WhatIf) {
        Write-Host "  [WHATIF] $Description" -ForegroundColor Cyan
        return $true
    }

    try {
        if (-not (Test-Path $Path)) {
            New-Item -Path $Path -Force -ErrorAction Stop | Out-Null
        }
        Set-ItemProperty -Path $Path -Name $Name -Value $Value -Type $Type -Force -ErrorAction Stop
        Write-Host "  [OK] $Description" -ForegroundColor Green
        return $true
    }
    catch {
        $regPath = $Path -replace '^(HKCU|HKLM):\\', '$1\'
        $valueType = switch ($Type) {
            "DWord" { "REG_DWORD" }
            "String" { "REG_SZ" }
            "Binary" { "REG_BINARY" }
            "ExpandString" { "REG_EXPAND_SZ" }
            default { "REG_DWORD" }
        }
        & reg.exe add $regPath /v $Name /t $valueType /d $Value /f 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) {
            Write-Host "  [OK] $Description (via reg.exe)" -ForegroundColor Green
            return $true
        }
        Write-Host "  [FAILED] $Description" -ForegroundColor Red
        Add-Result -Category "Windows settings" -Name $Description -Status "Failed" -Success $false -Detail $_.Exception.Message
        return $false
    }
}

function Test-WingetInstalled {
    param(
        [string]$Id,
        [string]$Source = "winget"
    )

    $check = winget.exe list --exact --id $Id --source $Source 2>&1 | Out-String
    return ($LASTEXITCODE -eq 0 -and $check -match [regex]::Escape($Id))
}

function Invoke-WingetInstall {
    param(
        [string]$Id,
        [string]$Scope,
        [bool]$ElevationProhibited = $false,
        [string]$Source = "winget"
    )

    $arguments = @(
        "install",
        "--exact",
        "--id", $Id,
        "--source", $Source,
        "--silent",
        "--accept-package-agreements",
        "--accept-source-agreements"
    )
    if ($Source -eq "winget" -and $Scope -eq "user") {
        $arguments += @("--scope", "user")
    }
    elseif ($Source -eq "winget" -and $Scope -eq "machine") {
        $arguments += @("--scope", "machine")
    }

    if (-not $ElevationProhibited) {
        $process = Start-Process -FilePath "winget.exe" -ArgumentList $arguments -Wait -PassThru -NoNewWindow
        return $process.ExitCode
    }

    $taskName = "WingetInstall_$($Id -replace '[^A-Za-z0-9]', '_')"
    $wingetPath = (Get-Command winget.exe).Source
    $argumentString = $arguments -join " "
    $action = New-ScheduledTaskAction -Execute $wingetPath -Argument $argumentString
    $principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::FromMinutes(10))

    try {
        Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Settings $settings -Force | Out-Null
        Start-ScheduledTask -TaskName $taskName

        $deadline = (Get-Date).AddMinutes(10)
        do {
            Start-Sleep -Seconds 3
            $task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        } while ($task -and $task.State -eq "Running" -and (Get-Date) -lt $deadline)

        $taskInfo = Get-ScheduledTaskInfo -TaskName $taskName -ErrorAction SilentlyContinue
        return [int]$taskInfo.LastTaskResult
    }
    finally {
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
    }
}

$installResults = @()

Write-Host "============================================" -ForegroundColor Cyan
Write-Host "Windows 11 Developer PC Setup Script" -ForegroundColor Cyan
Write-Host "Started: $(Get-Date)" -ForegroundColor Cyan
if ($WhatIf) {
    Write-Host "Mode: preview (no changes)" -ForegroundColor Cyan
}
Write-Host "============================================" -ForegroundColor Cyan

# Prerequisites
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "[FAILED] Administrator privileges are required." -ForegroundColor Red
    Stop-Transcript | Out-Null
    exit 1
}

$buildNumber = [System.Environment]::OSVersion.Version.Build
if ($buildNumber -lt 22000) {
    Write-Host "[FAILED] Windows 11 build 22000 or newer is required. Current build: $buildNumber" -ForegroundColor Red
    Stop-Transcript | Out-Null
    exit 1
}

$drive = Get-PSDrive -Name $env:SystemDrive.TrimEnd(':') -ErrorAction SilentlyContinue
if ($drive -and ($drive.Free -lt 5GB)) {
    Write-Host "[FAILED] Less than 5 GB free space is available on $env:SystemDrive." -ForegroundColor Red
    Stop-Transcript | Out-Null
    exit 1
}

Write-Host "[OK] Administrator privileges, Windows 11 build $buildNumber, and available disk space verified." -ForegroundColor Green

# Restore point
$backupFile = $null
if ($CreateRestorePoint) {
    if ($WhatIf) {
        Write-Host "[WHATIF] Create a system restore point" -ForegroundColor Cyan
    }
    else {
        try {
            Enable-ComputerRestore -Drive "$env:SystemDrive\" -ErrorAction Stop
            Checkpoint-Computer -Description "Pre-Setup Backup - $timestamp" -RestorePointType "MODIFY_SETTINGS" -ErrorAction Stop
            Write-Host "[OK] System restore point created" -ForegroundColor Green
            Add-Result -Category "Recovery" -Name "System restore point" -Status "Created" -Success $true
        }
        catch {
            Write-Host "[WARNING] Restore point could not be created: $($_.Exception.Message)" -ForegroundColor Yellow
            Add-Result -Category "Recovery" -Name "System restore point" -Status "Failed" -Success $false -Detail $_.Exception.Message
        }
    }
}

# Registry exports
$hkcuBackup = Join-Path $outputFolder "registry-backup-hkcu-$timestamp.reg"
$hklmBackup = Join-Path $outputFolder "registry-backup-hklm-$timestamp.reg"
if (-not $WhatIf) {
    & reg.exe export "HKCU\Software\Microsoft\Windows\CurrentVersion" $hkcuBackup /y 2>&1 | Out-Null
    & reg.exe export "HKLM\SOFTWARE\Policies\Microsoft\Windows" $hklmBackup /y 2>&1 | Out-Null
    if (Test-Path $hkcuBackup) {
        Write-Host "[OK] Registry backup: $hkcuBackup" -ForegroundColor Green
    }
    if (Test-Path $hklmBackup) {
        Write-Host "[OK] Registry policy backup: $hklmBackup" -ForegroundColor Green
    }
}

# Windows settings
$configurationResults = @()
if (-not $SkipWindowsSettings) {
    Write-Host "`nConfiguring Windows 11 settings..." -ForegroundColor Yellow
    $advancedPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced"
    $configurationResults += Set-RegistryValue -Path $advancedPath -Name "TaskbarDa" -Value 0 -Description "Disable Widgets icon"
    $configurationResults += Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Dsh" -Name "AllowNewsAndInterests" -Value 0 -Description "Disable Widgets by policy"
    $configurationResults += Set-RegistryValue -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Feeds" -Name "IsFeedsAvailable" -Value 0 -Description "Disable feeds"
    $configurationResults += Set-RegistryValue -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Feeds" -Name "ShellFeedsTaskbarViewMode" -Value 2 -Description "Disable widgets feed"
    $configurationResults += Set-RegistryValue -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Search" -Name "SearchboxTaskbarMode" -Value 0 -Description "Hide search box"
    $configurationResults += Set-RegistryValue -Path $advancedPath -Name "ShowTaskViewButton" -Value 0 -Description "Hide Task View"
    $configurationResults += Set-RegistryValue -Path "HKCU:\Software\Policies\Microsoft\Windows\Explorer" -Name "HideClock" -Value 1 -Description "Hide taskbar clock"
    $configurationResults += Set-RegistryValue -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings" -Name "ShowClock" -Value 1 -Description "Keep time in Notification Center"
    $configurationResults += Set-RegistryValue -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager" -Name "SubscribedContent-338387Enabled" -Value 0 -Description "Disable widgets on lock screen"
    $configurationResults += Set-RegistryValue -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager" -Name "RotatingLockScreenEnabled" -Value 1 -Description "Enable Windows Spotlight lock screen"
    $configurationResults += Set-RegistryValue -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager" -Name "RotatingLockScreenOverlayEnabled" -Value 1 -Description "Enable Spotlight lock-screen overlay"
    $configurationResults += Set-RegistryValue -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Wallpapers" -Name "BackgroundType" -Value 2 -Description "Enable Spotlight desktop background"
    $configurationResults += Set-RegistryValue -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\CloudExperienceHost\Intent\SpotlightOnDesktop" -Name "Value" -Value 1 -Description "Enable desktop Spotlight intent"
    $configurationResults += Set-RegistryValue -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize" -Name "DesktopSlideShow" -Value 0 -Description "Disable desktop slideshow"
    $configurationResults += Set-RegistryValue -Path "HKCU:\Console\%%Startup" -Name "DelegationConsole" -Value "{2EACA947-7F5F-4CFA-BA87-8F7FBEEFBE69}" -Type String -Description "Set Windows Terminal as default console"
    $configurationResults += Set-RegistryValue -Path "HKCU:\Console\%%Startup" -Name "DelegationTerminal" -Value "{E12CFF52-A866-4C77-9A90-F570A7AA2C6B}" -Type String -Description "Set Windows Terminal as default terminal"
    $configurationResults += Set-RegistryValue -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize" -Name "AppsUseLightTheme" -Value 0 -Description "Enable dark apps theme"
    $configurationResults += Set-RegistryValue -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize" -Name "SystemUsesLightTheme" -Value 0 -Description "Enable dark system theme"

    if (-not $WhatIf) {
        try {
            $taskbandPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Taskband"
            if (Test-Path $taskbandPath) {
                Remove-ItemProperty -Path $taskbandPath -Name "Favorites" -ErrorAction SilentlyContinue
            }
            $pinnedPath = Join-Path $env:APPDATA "Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar"
            if (Test-Path $pinnedPath) {
                Get-ChildItem -Path $pinnedPath -File -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
            }
            Write-Host "[OK] Cleared taskbar pins" -ForegroundColor Green
            Stop-Process -Name explorer -Force -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 3
            Start-Process -FilePath "$env:WINDIR\explorer.exe" -ErrorAction Stop
            Write-Host "[OK] Restarted Windows Explorer" -ForegroundColor Green
        }
        catch {
            Write-Host "[FAILED] Taskbar pins or Explorer restart failed: $($_.Exception.Message)" -ForegroundColor Red
            Add-Result -Category "Windows settings" -Name "Taskbar pins" -Status "Failed" -Success $false -Detail $_.Exception.Message
            $configurationResults += $false
        }
    }

    if (-not $WhatIf -and -not ($configurationResults -notcontains $false)) {
        Add-Result -Category "Windows settings" -Name "Windows 11 configuration" -Status "Completed" -Success $true
    }
    elseif (-not $WhatIf) {
        Add-Result -Category "Windows settings" -Name "Windows 11 configuration" -Status "Partially completed" -Success $false
    }
}

# Software
if (-not $SkipSoftware) {
    Write-Host "`nInstalling software..." -ForegroundColor Yellow
    if (-not (Get-Command winget.exe -ErrorAction SilentlyContinue)) {
        Write-Host "[FAILED] Winget is unavailable." -ForegroundColor Red
        Add-Result -Category "Software" -Name "Winget" -Status "Unavailable" -Success $false
        $scriptExitCode = 1
    }
    elseif (-not (Test-Path $packageManifest)) {
        Write-Host "[FAILED] Package manifest not found: $packageManifest" -ForegroundColor Red
        $scriptExitCode = 1
    }
    else {
        if (-not $WhatIf) {
            $uninstall = Start-Process -FilePath "winget.exe" -ArgumentList @(
                "uninstall", "--exact", "--id", "MicrosoftWindows.Client.WebExperience",
                "--silent", "--accept-source-agreements"
            ) -Wait -PassThru -NoNewWindow
            if ($uninstall.ExitCode -eq 0) {
                Write-Host "[OK] Windows Web Experience Pack removed" -ForegroundColor Green
            }
            else {
                Write-Host "[INFO] Windows Web Experience Pack is already absent or could not be identified" -ForegroundColor Yellow
            }
        }

        try {
            $software = Get-Content -Path $packageManifest -Raw | ConvertFrom-Json -ErrorAction Stop
        }
        catch {
            Write-Host "[FAILED] Package manifest is invalid JSON: $($_.Exception.Message)" -ForegroundColor Red
            $software = @()
            $scriptExitCode = 1
        }

        foreach ($app in $software) {
            Write-Host "Checking $($app.Name)..." -ForegroundColor Gray
            $source = if ($app.Source) { $app.Source } else { "winget" }

            if ($WhatIf) {
                Write-Host "  [WHATIF] Install $($app.Id) ($($app.Scope), source: $source)" -ForegroundColor Cyan
                Add-Result -Category "Software" -Name $app.Name -Status "Preview" -Success $true -Detail $app.Id
                continue
            }

            if ((-not $Upgrade) -and (Test-WingetInstalled -Id $app.Id -Source $source)) {
                Write-Host "  [OK] $($app.Name) is already installed" -ForegroundColor Green
                Add-Result -Category "Software" -Name $app.Name -Status "Already installed" -Success $true -Detail $app.Id
                continue
            }

            try {
                $exitCode = Invoke-WingetInstall -Id $app.Id -Scope $app.Scope -ElevationProhibited ([bool]$app.ElevationProhibited) -Source $source
                if ($exitCode -eq 0 -or (Test-WingetInstalled -Id $app.Id -Source $source)) {
                    Write-Host "  [OK] $($app.Name) installed or upgraded" -ForegroundColor Green
                    Add-Result -Category "Software" -Name $app.Name -Status "Installed" -Success $true -Detail $app.Id
                }
                else {
                    Write-Host "  [FAILED] $($app.Name) failed (exit code $exitCode)" -ForegroundColor Red
                    Add-Result -Category "Software" -Name $app.Name -Status "Failed" -Success $false -Detail "Exit code $exitCode"
                    $scriptExitCode = 1
                }
            }
            catch {
                Write-Host "  [FAILED] $($app.Name): $($_.Exception.Message)" -ForegroundColor Red
                Add-Result -Category "Software" -Name $app.Name -Status "Error" -Success $false -Detail $_.Exception.Message
                $scriptExitCode = 1
            }
        }

        # Apply the Surface Laptop Black theme after its Microsoft Store package is installed.
        if (-not $WhatIf) {
            $themeDirectories = @(
                (Join-Path $env:LOCALAPPDATA "Microsoft\Windows\Themes")
            )
            $themeFile = $null
            foreach ($themeDirectory in $themeDirectories) {
                if (Test-Path $themeDirectory) {
                    $themeFile = Get-ChildItem -Path $themeDirectory -Filter "*.theme" -File -ErrorAction SilentlyContinue |
                        Where-Object { $_.BaseName -match "Surface Laptop Black" } |
                        Sort-Object LastWriteTime -Descending |
                        Select-Object -First 1
                    if ($themeFile) {
                        break
                    }
                }
            }

            if ($themeFile) {
                try {
                    Start-Process -FilePath "$env:WINDIR\System32\rundll32.exe" `
                        -ArgumentList "desk.cpl,InstallTheme `"$($themeFile.FullName)`"" `
                        -Wait -NoNewWindow -ErrorAction Stop
                    Start-Sleep -Seconds 2
                    Write-Host "  [OK] Applied Surface Laptop Black, Dark Mode theme" -ForegroundColor Green
                    Add-Result -Category "Theme" -Name "Surface Laptop Black, Dark Mode" -Status "Applied" -Success $true -Detail $themeFile.FullName
                }
                catch {
                    Write-Host "  [FAILED] Could not apply Surface Laptop Black theme: $($_.Exception.Message)" -ForegroundColor Red
                    Add-Result -Category "Theme" -Name "Surface Laptop Black, Dark Mode" -Status "Failed" -Success $false -Detail $_.Exception.Message
                    $scriptExitCode = 1
                }
            }
            else {
                Write-Host "  [WARNING] Theme package was installed, but its .theme file was not found" -ForegroundColor Yellow
                Add-Result -Category "Theme" -Name "Surface Laptop Black, Dark Mode" -Status "Installed but not applied" -Success $false -Detail "No matching .theme file found"
            }
        }

        # Refresh PATH and install the Azure DevOps extension.
        $machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine")
        $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
        $env:Path = @($machinePath, $userPath, $env:Path) -join ";"
        $azCommand = Get-Command az -ErrorAction SilentlyContinue
        if ($azCommand -and -not $WhatIf) {
            $extensionName = (& $azCommand.Source extension list --query "[?name=='azure-devops'].name" -o tsv 2>&1 | Out-String).Trim()
            if ($LASTEXITCODE -ne 0) {
                Add-Result -Category "CLI extension" -Name "Azure DevOps" -Status "Query failed" -Success $false
                $scriptExitCode = 1
            }
            elseif ($extensionName -eq "azure-devops") {
                Add-Result -Category "CLI extension" -Name "Azure DevOps" -Status "Already installed" -Success $true
            }
            else {
                & $azCommand.Source extension add --name azure-devops --yes 2>&1 | Out-String | Out-Host
                if ($LASTEXITCODE -eq 0) {
                    Add-Result -Category "CLI extension" -Name "Azure DevOps" -Status "Installed" -Success $true
                }
                else {
                    Add-Result -Category "CLI extension" -Name "Azure DevOps" -Status "Failed" -Success $false
                    $scriptExitCode = 1
                }
            }
        }
        elseif (-not $WhatIf) {
            Add-Result -Category "CLI extension" -Name "Azure DevOps" -Status "Skipped - Azure CLI unavailable" -Success $false
        }
    }
}

# Structured and human-readable summary
$installResults | ConvertTo-Json -Depth 5 | Set-Content -Path $jsonResultsFile -Encoding UTF8
Write-Host "`n============================================" -ForegroundColor Cyan
Write-Host "Setup Summary" -ForegroundColor Cyan
foreach ($result in $installResults) {
    $color = if ($result.Success) { "Green" } else { "Red" }
    $label = if ($result.Success) { "[OK]" } else { "[FAILED]" }
    Write-Host "  $label $($result.Category): $($result.Name) - $($result.Status)" -ForegroundColor $color
}
Write-Host "Log: $logFile" -ForegroundColor Cyan
Write-Host "Structured results: $jsonResultsFile" -ForegroundColor Cyan
Write-Host "============================================" -ForegroundColor Cyan

Stop-Transcript | Out-Null

if (-not $WhatIf) {
    $restart = Read-Host "Would you like to restart now? (Y/N)"
    if ($restart -match '^[Yy]') {
        Write-Host "Restarting in 10 seconds..." -ForegroundColor Yellow
        Start-Sleep -Seconds 10
        Restart-Computer -Force
    }
}

exit $scriptExitCode
