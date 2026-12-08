# ScyllaKilla

ScyllaKilla is a Windows x64 userland library that kills ScyllaHide, it keeps anti-debug checks working when ScyllaHide is active. ScyllaHide hides a debugger by hooking user mode apis inside the debugged process. ScyllaKilla kills those hooks by querying the kernel directly through syscalls and it also detects the hook layer itself

   ![dragon](assets/scyllakilla.png)

killa targets scyllahide v1.4, x64 right now. maybe ill add x86 after all the improvements for x64 have been added

(moving forward i will refer to ScyllaKilla as killa and ScyllaHide as hide)

## how does it work?

 1. killa uses a direct syscall layer. the stubs live in a private page outside the main image so hide's callback does not rewrite their results
 2. it checks the kernel directly for the debug port, debug object, debug flags, parent process and thread context
 3. killa scans for inline hooks, finds hide's private mapped hook image and compares the hooked api results with the raw syscall results
 4. the instrumentation callback hide installs is cleared with a direct syscall

## build

requirements: visual studio with the C++ desktop workload and cmake

```
cmake -S . -B build -G "Visual Studio 18 2026" -A x64
cmake --build build --config Release
```

change the generator name if your visual studio version is different

the harness is build/Release/scyllakilla_harness.exe

## harness

run the harness normally, then under x64dbg with hide enabled

```
scyllakilla_harness.exe
scyllakilla_harness.exe --wait 5000
```

--wait gives a debugger or an injector time to attach before the checks run

when hide is detected the harness kills the process which ends the debug session in x64dbg

## demo

hide hidden on the left - killa catching it on the right

<table>
  <tr>
    <td align="center" width="50%">
      <a href="assets/hide_hidden.png"><img src="assets/hide_hidden.png" alt="hide hidden" width="100%"></a>
      <br>
      hide hidden
    </td>
    <td align="center" width="50%">
      <a href="assets/killa_catch.png"><img src="assets/killa_catch.png" alt="killa catch" width="100%"></a>
      <br>
      killa catch
    </td>
  </tr>
</table>

## work in progress

yes yes i get it, we all know by now that titanhide stomps on userland libraries because its a kernel driver but this repo is meant to stay a userland library. keep in mind that this is a work in progress and a lot of additional changes will be made. im not insinuating that killa is the end all & be all for anti-anti debug tools. regarding titanhide & co; ill do something different. for now killa remains a fun project and will remain a userland library

planned work:

- better detection through a full ntdll diff, all export hook scan, handle and thread truth, instrumentation callback, veh and debug register checks
- anti dump: page encryption (as a separate layer)
- self protection: own code hashing, stub and handler checks, string encryption and a watchdog
- x86
