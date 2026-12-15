# The process's own executable path, across fork and exec

libsystem_kernel asks darlingserver for the calling process's own executable path once and keeps it
(`darling_executable_path` in proc_info.c; csops keeps the process's own status the same way). Build
`self-exe-path-cache.c` for the guest and run it under Darling with a writable directory for a copy of itself:

```sh
clang -isysroot <MacOSX.sdk> -target x86_64-apple-macos10.15 -o self-exe-path-cache darling/tests/self-exe-path-cache.c
darling shell /Volumes/SystemRoot<host path>/self-exe-path-cache /Volumes/SystemRoot<writable host dir>
```

It checks that `proc_pidpath(getpid())` and `csops(CS_OPS_STATUS)` stay the same over repeated calls; that a forked
child (which inherits the parent's cache under the parent's pid) gets the same path and status and the parent's path
for `getppid()`; and that a child that filled its cache and then execs a copy of the program at another path gets the
copy's path, and still the parent's for `getppid()`. It prints `ok` and exits 0.
