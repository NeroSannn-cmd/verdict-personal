<#
Creates the lab VM: Generation 2, no network adapter, no guest file copy.
Run on the host from an administrator PowerShell. Refuses to touch an existing VM.
#>
#Requires -RunAsAdministrator
#Requires -Modules Hyper-V
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$IsoPath,
    [string]$VmName = 'verdict-lab',
    [string]$VmRoot = (Join-Path $env:USERPROFILE 'verdict-lab\vm'),
    [int]$MemoryGB = 8,
    [int]$Cpu = 4,
    [int]$DiskGB = 64
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$iso = (Resolve-Path -LiteralPath $IsoPath).Path
if ([IO.Path]::GetExtension($iso) -ne '.iso') { throw "Not an ISO file: $iso" }
if (Get-VM | Where-Object Name -eq $VmName) { throw "A VM named '$VmName' already exists. Nothing was changed." }
$disk = Join-Path $VmRoot "$VmName.vhdx"
if (Test-Path -LiteralPath $disk) { throw "Disk already exists: $disk. Nothing was changed." }
$drive = Get-PSDrive -Name ([IO.Path]::GetPathRoot($VmRoot).Substring(0, 1))
if ($drive.Free -lt 80GB) { throw 'Less than 80 GB free. Nothing was changed.' }
New-Item -ItemType Directory -Path $VmRoot -Force | Out-Null

New-VM -Name $VmName -Generation 2 -MemoryStartupBytes ($MemoryGB * 1GB) `
    -NewVHDPath $disk -NewVHDSizeBytes ($DiskGB * 1GB) -Path $VmRoot | Out-Null

# New-VM adds a disconnected adapter by default. Take it away before the first start.
Get-VMNetworkAdapter -VMName $VmName | Remove-VMNetworkAdapter

Set-VM -Name $VmName -ProcessorCount $Cpu -StaticMemory `
    -AutomaticCheckpointsEnabled $false -CheckpointType Standard `
    -AutomaticStartAction Nothing -AutomaticStopAction ShutDown

# Windows 11 needs a TPM and Secure Boot.
Set-VMFirmware -VMName $VmName -EnableSecureBoot On -SecureBootTemplate MicrosoftWindows
Set-VMKeyProtector -VMName $VmName -NewLocalKeyProtector
Enable-VMTPM -VMName $VmName

# Matched by id, because the service names are translated on non-English Windows.
Get-VMIntegrationService -VMName $VmName |
    Where-Object Id -like '*6C09BB55-D683-4DA0-8931-C9BF705F6480' |
    Disable-VMIntegrationService

$dvd = Add-VMDvdDrive -VMName $VmName -Path $iso -Passthru
Set-VMFirmware -VMName $VmName -FirstBootDevice $dvd

if (@(Get-VMNetworkAdapter -VMName $VmName).Count -ne 0) { throw 'The VM still has a network adapter. Do not start it.' }
Write-Host "Created '$VmName' with no network adapter. It has not been started."
