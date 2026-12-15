# RNL native bindings

These low-level packages expose [RNL C ABI v1](https://github.com/BeRo1985/rnl/tree/master/src/capi).
They share the same host, event, channel and buffer lifetimes as the C API. Check the ABI version
and keep callbacks alive until unregistered. Exceptions must stay inside the callback. Copy received
bytes before polling again. Destroy each host once on its owner thread.

* **NuGet** provides `Rosseaux.RNL.Native` and native libraries under `runtimes` for the packaged
  platforms. `Native.LastError` copies the UTF-8 diagnostic to a managed string.
* **Rust** provides `rnl_sys` with C declarations generated from the included header. Set
  `RNL_LIB_DIR` to the absolute directory containing the matching native library or import library.
  Make `libRNLC.so` available to the loader on Linux or place `RNLC.dll` beside the executable on Windows.
* **Python** provides `from rosseaux_rnl import lib, HostConfig` and bundles the Linux x86-64 library.
  Use `ctypes.sizeof` and `ctypes.byref` for structure arguments. Strings use UTF-8 bytes.

The native networking and cryptography implementations have not undergone an independent security audit.
The packages do not ship the optional Steam runtime.
