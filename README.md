# How an EDR watches the system: notes from reading OpenEDR

Notes I wrote while reading the source of Comodo OpenEDR, an open-source endpoint detection and response agent, to understand how it collects data, decides what looks malicious, and responds.

I come from the offensive side, mostly web and API testing. I read this to see the defensive mirror of the techniques I practice: when I run an attack, what does an EDR actually record, and which step gives me away.

Everything below refers to the `edrav2` tree at commit `30b36f2` (23 May 2026). File paths are relative to `edrav2/iprj/`, and line numbers come from that commit, so they will drift. The section "Checking these notes" at the end says how I read the files.

## The two halves: kernel and user mode

Windows separates privileged code (kernel mode, ring 0) from normal programs (user mode). OpenEDR has a component in each, plus a third piece it injects into every process, and the split is deliberate.

```
   kernel mode                              user mode
 +----------------------+   filter port   +-----------------------+      +-----------+
 |  edrdrv.sys          | --------------> |  edrsvc.exe           | ---> |  console  |
 |  process, registry,  |  (ring buffer)  |  enrich, filter,      |      |  or SIEM  |
 |  handle, file sensors|                 |  policy, output       |      +-----------+
 +----------------------+                 +-----------------------+
           |  APC injection on image load            ^
           v                                         |  second port
 +----------------------+                            |
 |  edrpm.dll inside    | ---------------------------+
 |  each user process:  |  API hook events
 |  Detours hooks       |
 +----------------------+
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

## The second sensor: a DLL injected into every process

The driver does not only watch from the kernel. On every image load it queues a kernel APC that loads `edrpm.dll` into the new process (`edrdrv/src/dllinj.cpp:382` selects `eInjectorType::ApcInjector`; the inject flags at line 261 cover system processes, store apps and all sessions). Signature verification of the DLL before injection is optional (`enableInjectedDllVerification`, line 333). Processes that Windows marks protected (PPL, `procmon.cpp:721-727`) and processes the driver classes as system-like (lines 698-702) are skipped, since a protected process rejects an ordinary DLL.

Inside the process, `edrpm.dll` installs Microsoft Detours hooks (`edrpm/src/hookapi.cpp`, `DetourAttach`) on a list of APIs and reports each call back to the service through a second filter port. These hooks are the sensor for spyware behaviour, which the kernel callbacks cannot see:

| Hooked API, in the calling process | Raw event `edrpm.dll` sends |
|---|---|
| `NtReadVirtualMemory`, `NtWriteVirtualMemory` aimed at another process (`edrpm/src/process.cpp`) | `PROCMON_PROCESS_MEMORY_READ`, `PROCMON_PROCESS_MEMORY_WRITE`, with the target pid |
| `SetWindowsHookExA/W` with a module (`edrpm/src/keyboard.cpp:33-45`) | `PROCMON_API_SET_WINDOWS_HOOK`, with the hook type named (`WH_KEYBOARD_LL`, `WH_MOUSE_LL` and the rest) and the module path |
| `GetKeyboardState`, `GetKeyState`, `GetAsyncKeyState`, `RegisterRawInputDevices`, `RegisterHotKey` | `PROCMON_API_GET_KEYBOARD_STATE`, `PROCMON_API_GET_KEY_STATE`, `PROCMON_API_REGISTER_RAW_INPUT_DEVICES`, `PROCMON_API_REGISTER_HOT_KEY` |
| `BitBlt`, `MaskBlt`, `PlgBlt`, `StretchBlt` (`edrpm/src/screen.cpp`) | `PROCMON_COPY_WINDOW_BITMAP` |
| `waveInOpen`, audio endpoint enumeration through `CoCreateInstance` (`edrpm/src/microphone.cpp`) | `PROCMON_API_WAVE_IN_OPEN`, `PROCMON_API_ENUM_AUDIO_ENDPOINTS` |
| `GetClipboardData`, `SetClipboardViewer` | `PROCMON_API_GET_CLIPBOARD_DATA`, `PROCMON_API_SET_CLIPBOARD_VIEWER` |
| `SendInput`, `keybd_event`, `mouse_event`, `BlockInput`, `ClipCursor` | `PROCMON_API_SEND_INPUT`, `PROCMON_API_KEYBD_EVENT`, `PROCMON_API_MOUSE_EVENT`, `PROCMON_API_BLOCK_INPUT`, `PROCMON_API_CLIP_CURSOR` |
| `ImpersonateNamedPipeClient`, `NtSetInformationThread` with a token, `CreateProcessWithLogonW`, `LsaLogonUser` | `PROCMON_PIPE_IMPERSONATION`, `PROCMON_THREAD_IMPERSONATION`, `PROCMON_INTERACTIVE_LOGON` |

`libprocmon` maps these onto the agent's event ids in `libcore/inc/events.hpp`: `LLE_PROCESS_MEMORY_READ` and `WRITE`, `LLE_WINDOW_PROC_GLOBAL_HOOK`, `LLE_KEYBOARD_GLOBAL_READ` and `WRITE`, `LLE_CLIPBOARD_READ`, `LLE_MICROPHONE_ENUM` and `READ`, `LLE_WINDOW_DATA_READ`, `LLE_USER_IMPERSONATION`, `LLE_USER_LOGON`. The same file lists raw disk, volume and device write access and symbolic link creation, which the hooks on `NtCreateFile` and `NtCreateSymbolicLinkObject` feed.

From the attacker's side this layer is the weak one, and the design makes that plain: the hooks live in the attacked process's own address space. A direct syscall skips the Detours trampoline, a fresh copy of `ntdll.dll` mapped from disk has no hooks in it, and a process the driver never injected reports nothing. The kernel sensors do not have this problem, which is why it matters which of the two records a given technique.

## The lsass case, read properly

My first draft said that reading `lsass.exe` memory shows up in the handle callback. The source says something narrower.

The post-operation handler in `edrdrv/src/objmon.cpp` (lines 265-277) decides whether a successful handle open becomes a `ProcessOpen` event by testing the granted access against a mask, and `PROCESS_VM_READ` is commented out of that mask, together with `PROCESS_DUP_HANDLE` and `PROCESS_QUERY_INFORMATION`. The comment above it reads "All but querying information". So a handle to `lsass` opened with `PROCESS_QUERY_INFORMATION | PROCESS_VM_READ`, which is what a minidump needs, produces no kernel event in this build. Opens that ask for `PROCESS_VM_WRITE`, `PROCESS_CREATE_THREAD`, `PROCESS_TERMINATE` or `PROCESS_SUSPEND_RESUME` do.

The read itself is still visible, from the other sensor: `edrpm.dll` hooks `NtReadVirtualMemory` in the reading process and emits `PROCMON_PROCESS_MEMORY_READ` with the target pid (`edrpm/src/process.cpp`). That moves credential dumping from the kernel sensor to the user-mode hook, with the bypass surface described above. Whether a shipped policy then raises an alert on that event I could not check; the repository does not include the production policy files.

Two more details on the same path. Repeated opens of one target by one initiator are collapsed: after an event is sent, further opens within 60 seconds are dropped (`c_nOpenProcessRepeatTimeout`, `libsysmon/inc/edrdrvapi.hpp:486`, applied in `objmon.cpp:283-300`). And the pre-operation handler uses a wider mask that does include `VM_READ`, but only for self-defence: it strips those rights from handles aimed at the EDR's own protected processes (`objmon.cpp:183-212`), with exemptions for parent-to-child opens, trusted initiators and `csrss`.

## From kernel to user mode: the pipe and what it drops

The driver collects raw events and passes them to the user-mode service rather than deciding guilt in the kernel. The service enriches each event, correlates it with the ones around it, applies detection logic, and forwards the result to a console or a SIEM. The kernel side collects, the user-mode side decides.

The pipe itself is a filter communication port named by a GUID (`CMD_EDRDRV_FLTPORT_NAME`, `libsysmon/inc/edrdrvapi.hpp:60`). On the kernel side events wait in a ring buffer of 16,384 slots (`c_MaxMessageCount = 0x4000`, `edrdrv/src/fltport.cpp:39`) under a separate byte limit from config, and a worker thread drains it with `FltSendMessage` on a 2 second timeout (`c_nSendMsgTimeout`, `edrdrvapi.hpp:477`). Events are serialised in the project's own compact binary format (`lbvs`), with the field ids listed in `edrdrvapi.hpp:94-121`.

What happens under pressure is spelled out in `pushBack` (`fltport.cpp:152-180`): when the next slot would overwrite the head, or the byte limit is reached, the call returns `STATUS_QUEUE_LIMIT_EXEEDED` and the event is gone. The warning is logged once. If the service disconnects, the sender stops (`fltport.cpp:445-447`) and the buffer fills until it starts dropping. So a period with the service down is a gap in the record, and nothing in the driver re-reads what it missed. The reason that gap is hard to create on purpose is the next section.

## Self-defence

Unless `DisableSelfProtection` is set in the driver config (field 0 in `ConfigField`), `DriverEntry` saves the unload routine and then sets `DriverUnload` to `nullptr` (`edrdrv/src/edrdrv.cpp:190-192`). Windows will not unload a driver that has no unload routine, so stopping `edrdrv.sys` with `sc stop` fails.

Each filter also enforces rules for the agent's own files, keys and processes. The minifilter's `preCreate` completes a protected open with `STATUS_ACCESS_DENIED` before it reaches the file system (`edrdrv/src/filemon.cpp:976-996`). The registry callback returns `STATUS_ACCESS_DENIED` from `RegNtPreSetValueKey` and `RegNtPreCreateKeyEx` for protected keys (`edrdrv/src/regmon.cpp:1300-1332`). The handle callback strips access from handles aimed at protected processes, as described in the lsass section.

Processes carry four options, each settable by rule lists loaded from config: trusted, protected, injectable and send-events (`ProcessOption` in `edrdrv/src/procmon.cpp`, rules loaded at lines 1426-1429). A process with send-events off produces no `ProcessCreate` or `ProcessDelete` at all (`procmon.cpp:1344` and `1385`, via `isProcessInWhiteList`), and pids below 4 never do (`cmdedr_isProcessInWhiteList`, near line 1490). On a host running this agent those rule lists would be the first thing I read, because they define which processes are blind spots by design.

## User mode: enrichment, lanes and the policy language

`edrsvc.exe` receives the raw events and runs them through a chain wired up in `edrsvc/data/edrsvc.cfg`. The parts I read closely:

The enricher (`libedr/src/eventenricher.cpp`) attaches process, user, token and file details to each event. For a `ProcessCreate` whose command line names an interpreter (`cmd.exe`, `powershell.exe`, `powershell_ise.exe`, `python.exe`, `py.exe`) it extracts the script path from the command line, reads that file from disk and attaches it as `scriptContent`. An inline command (`powershell -enc ...` or `-c ...`) has no file, so the field stays empty and the command line is the only thing left to inspect.

Enrichment that touches disk or the network runs on slower lanes (`Fast`, `SlowLocalFS`, `SlowNetwork` in `libedr/inc/lane.hpp`), so a stalled lookup does not hold up the fast path.

Detection logic is data. A policy is JSON (`libedr/src/policy_v2.cpp`, with a realistic sample in `libedr/test/test_policy_v2.cpp`): a `version`, a `name`, a `group` of `patternsMatching` or `eventsMatching`, `constants`, `variables` built from event fields such as `@event.process.id` and `@event.file.rawHash`, and `chains` of rules. A rule holds a `condition` tree of `$operation` nodes (`and`, `equal`, `has`, `not` and others) and a `createEvent` block that emits a mid-level event such as `MLE_FILE_COPY_TO_USB` when the condition holds. Stateful matching uses named baskets with a lifetime, which is how "the same process read a file with hash X and later wrote a file with hash X on a removable volume" becomes one event.

That rule is also why the minifilter hashes file content. `_updateHashOnPostOp` (`edrdrv/src/filemon.cpp`, from line 788) feeds every read and write buffer, including MDL chains, into a running hash per open handle, for files between 1 byte and 85 MB (`edrdrvapi.hpp:483-484`), and ships it as `FileRawHash`. Copy detection without a content hash would be guesswork.

Registry value data is shipped selectively. By default only `REG_SZ`, `REG_EXPAND_SZ`, `REG_DWORD`, `REG_DWORD_BIG_ENDIAN`, `REG_MULTI_SZ` and `REG_QWORD` values are sent, and nothing of 64 KB or more (`edrdrvapi.hpp:478-481`). `RegNtPostSetValueKey` returns before sending for any other type (`edrdrv/src/regmon.cpp:1397-1403`), so a `REG_BINARY` blob written for persistence raises no `RegistryValueSet` event in the default configuration.

Network parsing in user mode (`libnetmon`) understands DNS, HTTP and FTP (`AppProtocol` in `libedr/inc/events.hpp`). A TLS session is a connection record and nothing more.

## Behaviour versus signature

Traditional antivirus matches a file against a database of known-bad hashes and byte patterns. It is fast and precise on known samples and blind to new or fileless ones, and repacking a file defeats it.

An EDR watches what a process does. "A process opened a handle to lsass and read its memory" is suspicious whatever the file is called, so the technique stays detectable even when the binary changes. This is the same idea behind MITRE ATT&CK: describe and detect the technique rather than the file.

## Mapping an attack to the telemetry it leaves

The reason this was worth my time, written as a table from the attacker's side to the sensor that records it. "Kernel" means one of the `edrdrv.sys` callbacks; "hook" means the Detours hook inside the acting process.

| Attacker action | What records it in OpenEDR | MITRE technique |
|---|---|---|
| Office document launches PowerShell with a script file | kernel `ProcessCreate` with parent and command line, plus `scriptContent` added by the enricher | T1059.001 |
| Same, with an inline encoded command | kernel `ProcessCreate` only; the command line is the evidence | T1059.001, T1027 |
| Spoof the parent PID | kernel `ProcessCreate` carries `ProcessCreatorPid` when creator and parent differ | T1134.004 |
| Write shellcode into another process | hook `PROCMON_PROCESS_MEMORY_WRITE` from `NtWriteVirtualMemory`; kernel `ProcessOpen` if the handle asked for `VM_WRITE` or `CREATE_THREAD` | T1055 |
| Load an unsigned driver | no raw event in this agent; the image-load callback only drives injection | T1014, T1068 |
| Add a Run key (`REG_SZ`) | kernel `RegistryValueSet` with the value data | T1547.001 |
| Store a payload in a `REG_BINARY` value | no event in the default configuration (value type filter) | T1112 |
| Open `lsass.exe` with `VM_READ` and dump it | no kernel event (see the lsass section); hook `PROCMON_PROCESS_MEMORY_READ`, if the dumping process was injected and the hook is intact | T1003.001 |
| Install a low-level keyboard hook | hook `PROCMON_API_SET_WINDOWS_HOOK` with `WH_KEYBOARD_LL` and the module path | T1056.001 |
| Copy a file to a USB stick | two kernel file events joined by `FileRawHash` into `MLE_FILE_COPY_TO_USB` by a pattern policy | T1052.001 |
| Stop the agent to go dark | the driver refuses to unload; the service can be stopped, after which the kernel queue fills and drops events | T1562.001 |

## What I took from this

Every offensive technique I use leaves a specific trace, and reading this driver told me which sensor holds it. The split that matters is kernel versus injected DLL. Process creation, registry writes, handle opens with write-class access and file activity are recorded from the kernel, and I cannot reach those from user mode. Memory reads, keyboard and screen APIs are recorded by code running inside my own process, which is a different problem for the defender. The detail that surprised me most is a commented-out flag, `/*PROCESS_VM_READ |*/`, that moves credential dumping from the first category to the second. I would not have found that in documentation, and I can now point at the exact event a defender would alert on, which is as useful for writing detections as for testing them.

## Checking these notes

The `openedr` repository keeps third-party trees in Git LFS, which breaks a plain clone on a machine without `git-lfs`. I read the files through the GitHub contents API instead:

```
gh api repos/ComodoSecurity/openedr/contents/edrav2/iprj/edrdrv/src/procmon.cpp --jq .content | base64 -d | sed -n '1228,1234p'
```

Every line number above was taken that way at commit `30b36f203afbe5106c61812832bcd302d16c38fb`.

## References

- OpenEDR source: [github.com/ComodoSecurity/openedr](https://github.com/ComodoSecurity/openedr)
- Microsoft documentation for each registration: [PsSetCreateProcessNotifyRoutineEx](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetcreateprocessnotifyroutineex), [PsSetLoadImageNotifyRoutine](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetloadimagenotifyroutine), [PsSetCreateThreadNotifyRoutine](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetcreatethreadnotifyroutine), [CmRegisterCallbackEx](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-cmregistercallbackex), [ObRegisterCallbacks](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obregistercallbacks), [FltRegisterFilter](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/fltkernel/nf-fltkernel-fltregisterfilter)
- Microsoft Detours, the hooking library `edrpm.dll` is built on: [github.com/microsoft/Detours](https://github.com/microsoft/Detours)
- MITRE ATT&CK: [attack.mitre.org](https://attack.mitre.org/)
- The runnable detection lab these notes fed into: [github.com/coldkernel/web-rce-detection-lab](https://github.com/coldkernel/web-rce-detection-lab)

---

Scope: this is a source review and architecture notes. It documents my understanding of a public open-source project and contains no proprietary or certification exam material. Windows API names reference Microsoft's public documentation.
