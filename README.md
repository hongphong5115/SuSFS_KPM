# SuSFS.kpm & susfsctl (RMX3370 Kernel 4.19.157)

KernelPatch `0.13.9` loadable kernel module (`SuSFS.kpm`) and userspace control CLI (`susfsctl`) built for **RMX3370** (Snapdragon 870 `sm8250`, Linux `4.19.157-perf+`, APatch / KernelPatch).

## Layout
- `src/` — KernelPatch KPM entry (`susfs_kpm_main.c`), UAPI definitions (`susfs_kpm_uapi.h`), and hooks:
  - `feat_cmdline_uname.c` — `/proc/cmdline` & `uname` sanitization
  - `feat_kallsyms_avc.c` — `kallsyms` / AVC hiding
  - `feat_kstat.c` — `kstat` / stat spoofing
  - `feat_maps.c` — `/proc/<pid>/maps` / `/smaps` filtering
  - `feat_mounts.c` — `/proc/<pid>/mountinfo` & `/mounts` filtering
  - `feat_priority_uid.c` — `getpriority(PRIO_USER)` UID hiding
- `userspace/` — `susfsctl.c` runtime control binary & `susfs_selftest.c` verification suite
- `kp_include/` — KernelPatch `0.13.9` headers & stripped kernel headers
- `scripts/` — `build_susfs_kpm.py`, `audit_kpm.py`, `dump_susfs_offsets.c`

## Build & Audit
```powershell
python scripts/build_susfs_kpm.py
python scripts/audit_kpm.py <built_SuSFS.kpm>
```
