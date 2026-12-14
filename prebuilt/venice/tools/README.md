# Xiaomi 18 (venice) recovery tools

These two binaries are taken from the working Xiaomi 18 Pro (`hongkong`) Skyward
recovery image. That Skyward build already contains the touch host processing
(THP) support used by the Xiaomi 18 / 18 Pro GT9926 panel:

- `skyward` is installed as `/system/bin/recovery`.
- `system-init` is the static first program for a system installed beside the
  installed one.

The Rust source in this branch does not yet implement `touch.thp`; the venice
workflow therefore packs these binaries with the configuration in
`devices/venice.toml`. The packer itself is built from source. Replace these
files with source-built binaries after THP support is available here.

SHA-256:

```
d77d9edf48b03b3aeddd3a179e16882f1e30bc0c30a32f321e40e0cea35d06c9  skyward
3d293ad99df324490aaa1082e440225ace2851d21d632960d91d7817a98ce702  system-init
```
