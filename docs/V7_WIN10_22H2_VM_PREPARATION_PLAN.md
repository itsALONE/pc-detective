# PC DETECTIVE X V7.0.0-rc1 — Windows 10 `22H2` Official ISO & Disposable VM Readiness Plan

> **HONEST STATUS: `BLOCKED` (Pending Official Windows 10 `22H2` x64 ISO & Disposable Hyper-V VM).**  
> **NEVER** download unverified third-party/unofficial Windows ISOs. Only official Microsoft Windows 10 `22H2` x64 media verified directly from Microsoft may be used.

---

## 1. Exact Official Windows 10 `22H2` ISO Requirements

| Requirement | Exact Required Specification |
|---|---|
| **OS Version & Build** | **Windows 10 `22H2` (`OS Build 19045`)**, **x64 (64-bit)** Client (`Home` or `Pro`) |
| **Language** | English (`en-us`) x64 (or official Microsoft Arabic/English multi-edition x64) |
| **Source Policy** | Official Microsoft Download Page (`https://www.microsoft.com/software-download/windows10`) or official Visual Studio / MVS / VLSC ISO only. **Zero third-party mirrors or pre-modified images.** |
| **Local Target Path** | `C:\PCDX\ISO\Win10_22H2_English_x64v1.iso` (store alongside the verified Win11 ISO in `C:\PCDX\ISO\`) |
| **Pre-Provisioning Media Checks** | Before creating any VM, verify: (1) SHA-256 matches Microsoft's published checksum for the exact release filename, (2) ISO contains bootable El Torito / UDF headers, and (3) `dism /Get-WimInfo /WimFile:<mounted>:\sources\install.wim` (or `install.esd`) reports `Version : 10.0.19045.*` and `Architecture : x64`. |
| **No VC++ Redistributable Pre-Installed** | Keep the baseline Windows 10 VM strictly clean (do **not** pre-install Microsoft Visual C++ Redistributable) so `+crt-static` (`zero VCRUNTIME140.dll`) is genuinely verified! |

---

## 2. Disposable Windows 10 Hyper-V VM Specification (`PCDX-WIN10-TEST`)

Once the verified official Windows 10 `22H2` x64 ISO is placed in `C:\PCDX\ISO\`, create a dedicated disposable VM in an **Elevated Administrator PowerShell** session (never on the physical host's OS):

- **VM Name:** `PCDX-WIN10-TEST`
- **Location:** `C:\PCDX\VMs\PCDX-WIN10-TEST\`
- **Generation:** Generation 2 (UEFI)
- **vCPU / Static RAM / Disk:** `4–8` vCPUs, `8 GB` static RAM (`DynamicMemoryEnabled = $false`), `80–120 GB` dynamically expanding VHDX (`C:\` has `984.7 GB` free)
- **Boot Security:** UEFI Secure Boot **ON** (`MicrosoftWindows`), Virtual TPM 2.0 **ON**
- **Checkpoints:** `Production` checkpoints, `AutomaticCheckpointsEnabled = $false`, stored in `C:\PCDX\VMs\PCDX-WIN10-TEST\Snapshots`
- **Network & Isolation:** `Default Switch` for setup only (never share host drives, personal folders, or host Microsoft Account credentials; keep `Guest Service Interface` disabled by default)
- **Clean Immutable Baseline Checkpoint:** Immediately after offline Windows 10 `22H2` OOBE finishes (with a local offline Administrator account `pcdx_admin` and Windows Defender / Firewall untouched), shut down cleanly and take:
  ```powershell
  Checkpoint-VM -Name PCDX-WIN10-TEST -SnapshotName '01_CLEAN_WIN10'
  ```
  Record the exact checkpoint `Id` via `(Get-VMSnapshot -VMName PCDX-WIN10-TEST -Name '01_CLEAN_WIN10').Id`.

---

## 3. Exact Windows 10 28-Scenario Execution & Final Summary Join Commands

Once `PCDX-WIN10-TEST` and `01_CLEAN_WIN10` are ready (and gaming gate is CLEAR), run the **exact same 28-scenario orchestrator** against `Win10`:

```powershell
Start-Process powershell.exe -Verb RunAs -ArgumentList `
  '-NoLogo','-NoProfile','-NoExit','-ExecutionPolicy','Bypass', `
  '-File','C:\PCDX\pc-detective-x\scripts\v7_run_hyperv_vm_acceptance.ps1', `
  '-Mode','ExecuteVmAcceptance', `
  '-Guest','Win10', `
  '-VmName','PCDX-WIN10-TEST', `
  '-ProtectedCleanCheckpointName','01_CLEAN_WIN10', `
  '-ProtectedCleanCheckpointId','<RECORDED_01_CLEAN_WIN10_ID>', `
  '-BranchFromProtectedCleanCheckpoint'
```

After **BOTH** Windows 10 (`all_28_passed == true`) and Windows 11 (`all_28_passed == true`) produce matching Schema 2 `report.json` + `acceptance_28_scenario_matrix.json` at the exact Host QA revision, run the read-only consolidated summary aggregator on the host:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\v7_release_qa.ps1 `
  -Mode Summary `
  -HostReport "C:\PCDX\pc-detective-x\target\release-qa\<HOST_RUN_ID>\report.json" `
  -Win10Report "C:\PCDX\VMs\V7_RC1_ACCEPTANCE_REPORTS\<Win10_Run>\report.json" `
  -Win11Report "C:\PCDX\VMs\V7_RC1_ACCEPTANCE_REPORTS\<Win11_Run>\report.json"
```
