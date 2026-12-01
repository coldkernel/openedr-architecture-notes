# How an EDR watches the system: notes from reading OpenEDR

Notes I wrote while reading the source of Comodo OpenEDR, an open-source endpoint detection and response agent, to understand how it collects data, decides what looks malicious, and responds.

I come from the offensive side, mostly web and API testing. I read this to see the defensive mirror of the techniques I practice: when I run an attack, what does an EDR actually record, and which step gives me away.

Everything below refers to the `edrav2` tree at commit `30b36f2` (23 May 2026). File paths are relative to `edrav2/iprj/`, and line numbers come from that commit, so they will drift. The section "Checking these notes" at the end says how I read the files.

## The two halves: kernel and user mode

Windows separates privileged code (kernel mode, ring 0) from normal programs (user mode). OpenEDR has a component in each, and the split is deliberate.

```
   kernel mode                          user mode
 +-------------------+   events       +---------------------+      +-----------+
 |  edrdrv.sys       | ------------>  |  edrsvc.exe         | ---> |  console  |
 |  (the sensors)    |  via a comms   |  (correlation,      |      |  or SIEM  |
 |  kernel callbacks |  channel       |   detection logic)  |      +-----------+
 +-------------------+                +---------------------+
```

The driver sits in the kernel because that is where it can see process, registry, handle and file activity that user-mode malware tries to hide. The heavy analysis lives in user mode because a fault in kernel code is a bug check (the blue screen), so the kernel side stays small and careful and ships raw events upward.

## Kernel sensors: what edrdrv.sys registers

`DriverEntry` in `edrdrv/src/edrdrv.cpp` (lines 178-187) brings the monitors up in a fixed order: config, device dispatcher, process monitor, file filter, registry filter, object (handle) filter, IOCTL device, network monitor, DLL injector. Each one registers through a documented kernel interface rather than patching the kernel.

| Monitor | Registration | What it reports |
|---|---|---|
| Process | `PsSetCreateProcessNotifyRoutineEx` (`edrdrv/src/procmon.cpp:1421`) | `ProcessCreate` with pid, parent pid, command line, image path, user SID and elevation; `ProcessDelete` with the exit code |
| Registry | `CmRegisterCallbackEx` (`edrdrv/src/regmon.cpp:1483`) | key create, delete and rename; value set, with the data, and value delete |
| Handles | `ObRegisterCallbacks` on `PsProcessType` for handle create and duplicate (`edrdrv/src/objmon.cpp:384-401`) | `ProcessOpen` with initiator pid, target pid and the granted access mask |
| Files | a minifilter: `FltRegisterFilter` (`edrdrv/src/filemon.cpp:2127`) on `IRP_MJ_CREATE`, `CLEANUP`, `SET_INFORMATION`, `WRITE` and `READ` (`filemon.cpp:1744-1752`) | file create, delete, close, data change, and full read or full write with a content hash |
| Network | the NetFilter SDK's WFP driver, compiled in behind `FEATURE_ENABLE_NETMON` (`edrdrv/src/netmon.cpp`) | inbound and outbound connections, listens, DNS requests |

The complete list of raw events the driver can emit is the `SysmonEvent` enum in `libsysmon/inc/edrdrvapi.hpp` (lines 34-49): fourteen ids, from `ProcessCreate` (0x0000) to `ProcessOpen` (0x000D). Two things I expected are absent. There is no image-load event and no thread-create event. The driver does call `PsSetLoadImageNotifyRoutine` and `PsSetCreateThreadNotifyRoutine`, but in `edrdrv/src/dllinj.cpp` (lines 366-393), where they drive the DLL injector described in the next section. Loading a driver or creating a remote thread leaves no kernel-side event in this agent.

A first version of these notes listed image load and thread creation as sensors with their own events, and left the file minifilter out. That table came from the Windows API list, not from this driver. Corrected here.

Process creation is the backbone of the timeline, since almost every action starts a process. One field I like from the attacker's side: `ProcessCreatorPid` is only written when the process that called `CreateProcess` differs from the parent that Windows records (`procmon.cpp:1232-1233`). That inequality is what parent-PID spoofing produces, so the driver ships the exact evidence of the trick without naming it.

## From kernel to user mode: why the heavy work happens up top

The driver collects raw events and passes them to the user-mode agent over a communication channel rather than deciding guilt in the kernel. The agent enriches each event, correlates it with the ones around it, applies detection logic, and forwards the result to a console or a SIEM. The kernel side collects, the user-mode side decides.

## Behaviour versus signature

Traditional antivirus matches a file against a database of known-bad hashes and byte patterns. It is fast and precise on known samples and blind to new or fileless ones, and repacking a file defeats it.

An EDR watches what a process does. "A process opened a handle to lsass and read its memory" is suspicious whatever the file is called, so the technique stays detectable even when the binary changes. This is the same idea behind MITRE ATT&CK: describe and detect the technique rather than the file.

## Mapping an attack to the telemetry it leaves

The reason this was worth my time, written as a small table from the attacker's side to the sensor that records it.

| Attacker action | Sensor that records it | MITRE technique |
|---|---|---|
| Office document launches PowerShell | process creation (parent and child) | T1059 |
| Inject a thread into another process | handle operations, if the handle asked for write-class access | T1055 |
| Load a malicious or unsigned driver | no raw event in this agent | T1014 / T1068 |
| Add a Run key for persistence | registry | T1547.001 |
| Open a handle to `lsass.exe` and read memory | handle operations | T1003.001 |

## What I took from this

Every offensive technique I use leaves a specific trace, and the trace is usually earlier and louder than I would like. Reading an EDR from the inside made my own attacks legible to me: I can now point at the exact event a defender would alert on, which is as useful for writing detections as it is for testing them.

## Checking these notes

The `openedr` repository keeps third-party trees in Git LFS, which breaks a plain clone on a machine without `git-lfs`. I read the files through the GitHub contents API instead:

```
gh api repos/ComodoSecurity/openedr/contents/edrav2/iprj/edrdrv/src/procmon.cpp --jq .content | base64 -d | sed -n '1228,1234p'
```

Every line number above was taken that way at commit `30b36f203afbe5106c61812832bcd302d16c38fb`.

## References

- OpenEDR source: [github.com/ComodoSecurity/openedr](https://github.com/ComodoSecurity/openedr)
- Microsoft documentation for each registration: [PsSetCreateProcessNotifyRoutineEx](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetcreateprocessnotifyroutineex), [PsSetLoadImageNotifyRoutine](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetloadimagenotifyroutine), [PsSetCreateThreadNotifyRoutine](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetcreatethreadnotifyroutine), [CmRegisterCallbackEx](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-cmregistercallbackex), [ObRegisterCallbacks](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obregistercallbacks), [FltRegisterFilter](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/fltkernel/nf-fltkernel-fltregisterfilter)
- MITRE ATT&CK: [attack.mitre.org](https://attack.mitre.org/)
- The runnable detection lab these notes fed into: [github.com/coldkernel/web-rce-detection-lab](https://github.com/coldkernel/web-rce-detection-lab)

---

Scope: this is a source review and architecture notes. It documents my understanding of a public open-source project and contains no proprietary or certification exam material. Windows API names reference Microsoft's public documentation.
