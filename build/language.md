<!--
This file originates from https://github.com/bpftrace/bpftrace
It is licensed under the Apache License, Version 2.0
See the LICENSE file of that project or https://www.apache.org/licenses/LICENSE-2.0

Last synchronized with bpftrace commit:
1f6c6423258ff2e73e4e5ea36b57bbb98896632f
-->
## Probes

bpftrace supports various probe types which allow the user to attach BPF
programs to different types of events. Each probe starts with a provider (e.g.
`kprobe`) followed by a colon (`:`) separated list of options. An optional name
may precede the provider with an equals sign (e.g. `name=`), which is reserved
for internal use and future features. The number of options and their meaning
depend on the provider and are detailed below. The valid values for options can
depend on the system or binary being traced, e.g. for uprobes it depends on the
binary. Also see [Listing Probes](../man/adoc/bpftrace.adoc#listing-probes).

It is possible to associate multiple probes with a single action as long as the
action is valid for all specified probes. Multiple probes can be specified as a
comma (`,`) separated list:

```bpftrace
kprobe:tcp_reset,kprobe:tcp_v4_rcv {
  printf("Entered: %s\n", probe);
}
```

Wildcards are supported too:

```bpftrace
kprobe:tcp_* {
  printf("Entered: %s\n", probe);
}
```

Both can be combined:

```bpftrace
kprobe:tcp_reset,kprobe:*socket* {
  printf("Entered: %s\n", probe);
}
```

By default, bpftrace requires all probes to attach successfully or else an error
is returned. However this can be changed using the `missing_probes` config
variable.

Most providers also support a short name which can be used instead of the full
name, e.g. `kprobe:f` and `k:f` are identical.

|     |     |     |
| --- | --- | --- |
| **Probe Name** | **Short Name** | **Description** |
| [`begin/end`](#beginend) | - | Built-in events |
| [`bench`](#bench) | - | Micro benchmarks |
| [`self`](#self) | - | Built-in events |
| [`test`](#test) | - | Script tests |
| [`hardware`](#hardware) | `h` | Processor-level events |
| [`interval`](#interval) | `i` | Timed output |
| [`iter`](#iterator) | `it` | Iterators tracing |
| [`fentry/fexit`][fentry] | `f`/`fr` | Kernel functions with BTF |
| [`kprobe/kretprobe`][kprobe] | `k`/`kr` | Kernel function start/return |
| [`profile`](#profile) | `p` | Timed sampling |
| [`rawtracepoint`][raw] | `rt` | Static tracepoints with raw arguments |
| [`software`](#software) | `s` | Kernel software events |
| [`tracepoint`](#tracepoint) | `t` | Kernel static tracepoints |
| [`uprobe/uretprobe`][uprobe] | `u`/`ur` | User-level function start/return |
| [`usdt`](#usdt) | `U` | User-level static tracepoints |
| [`watchpoint/asyncwatchpoint`][watch] | `w`/`aw` | Memory watchpoints |

[fentry]: #fentry-and-fexit
[kprobe]: #kprobe-and-kretprobe
[raw]: #rawtracepoint
[uprobe]: #uprobe-uretprobe
[watch]: #watchpoint-and-asyncwatchpoint

### BEGIN [..]
Built-in event before other probes are attached.

**variants**
* `BEGIN`

Special built-in event provided by the bpftrace runtime. `BEGIN` is triggered
before all other probes are attached.

### END [..]
Built-in event after all other probes are detached.

**variants**
* `END`

Special built-in event provided by the bpftrace runtime. `END` is triggered
after all other probes are detached.

#### Notes
Specifying an `END` probe doesn’t override the printing of 'non-empty' maps at
exit. To prevent printing, clear all used maps in the `END` probe.

#### Example
```bpftrace
end {
  clear(@map1);
  clear(@map2);
}
```

### test [0.25..]
Built-in probe for testing bpftrace scripts.

**variants**
* `test:name`

`test` is a special built-in probe type for creating tests. bpftrace executes
each `test` probe and checks the return value, error count and possible exit
calls to determine a pass. If multiple `test` probes exist in a script, bpftrace
executes them sequentially in the order they are specified. To run `test`
probes, you must run bpftrace in test mode: `bpftrace --test ...`; otherwise
`test` probes will be ignored.

**Example**
```bpftrace
test:okay {
  print("I'm okay! This output will be suppressed.");
}

test:failure {
  print("This is a failure! This output will be shown");
  return 1;
}
```

Since bpftrace v0.28, when a `test` probe returns a non-zero value, the source
line of the failing `return` is reported. This identifies which check failed
in a test with multiple checks.

```bpftrace
test:multiple_checks {
  if (1 + 1 != 2) {
    return 1;
  }
  if (2 * 2 != 5) {
    return 1;
  }
}
```

A failure of the second check is reported as:

```
[ RUN      ] multiple_checks
test:multiple_checks failed at line 6
[  FAILED  ] multiple_checks (1000 μs)
```

**Availability**
Since bpftrace v0.25


### bench [0.24..]
Microbenchmark probe for measuring execution time.

**variants**
* `bench:name`

`bench` is a special built-in probe type for creating micro benchmarks. bpftrace
executes each `bench` probe repeatedly to measure the average execution time of
the contained code. If multiple `bench` probes exist in a script, bpftrace
executes them sequentially in the order they are specified. To run `bench`
probes, use bench mode with `bpftrace --bench ...`; otherwise, `bench` probes
will be ignored.

**Example**
```bpftrace
bench:lhist {
  @a = lhist(rand % 10, 1, 10, 1);
}

bench:count {
  @b = count();
}

bench:my_loop {
  $a = 0;
  for ($i : 0..10) {
    $a++;
  }
}
```

```
Attached 3 probes

+-----------+-------------+
| BENCHMARK | NANOSECONDS |
+-----------+-------------+
| count     | 40          |
| lhist     | 88          |
| my_loop   | 124         |
+-----------+-------------+
```

**Availability**
Since bpftrace v0.24

### self [0.22..]
Signal event for the bpftrace process.

**variants**
* `self:signal:SIGUSR1`

These are special built-in events provided by the bpftrace runtime. The trigger
function is called by the bpftrace runtime when the bpftrace process receives
specific events, such as a `SIGUSR1` signal.

**Example**
```bpftrace
self:signal:SIGUSR1 {
  print("abc");
}
```

**Availability**
Since bpftrace v0.22

### hardware [..]
Processor hardware performance event. Short name `h`.

**variants**

* `hardware:event_name[:count]`

These are the pre-defined hardware events provided by the Linux kernel, as
commonly traced by the perf utility. They are implemented using performance
monitoring counters (PMCs): hardware resources on the processor. There are about
ten of these, and they are documented in the `perf_event_open(2)` man page.

The event names are:

* `cpu-cycles` or `cycles`
* `instructions`
* `cache-references`
* `cache-misses`
* `branch-instructions` or `branches`
* `branch-misses`
* `bus-cycles`
* `frontend-stalls`
* `backend-stalls`
* `ref-cycles`

The `count` option specifies how many events must happen before the probe fires
(sampling interval). If `count` is left unspecified a default value is used.

This will fire once for every 1,000,000 cache misses.

**Example**
```bpftrace
hardware:cache-misses:1e6 { @[pid] = count(); }
```

### interval [..]
Periodic event at a specified time interval. Short name `i`.

**variants**

* `interval[:time_unit]:count`
* `interval:hz:rate`

The interval probe fires at a fixed interval as specified by its time spec.
Interval fires on one CPU at a time, unlike `profile` probes. If a unit of time
is not specified in the second position, the number is interpreted as
nanoseconds; e.g., `interval:1s`, `interval:1000000000`, and `interval:s:1` are
all equivalent.

**Example**
```bpftrace
tracepoint:raw_syscalls:sys_enter { @syscalls = count(); }
interval:1s { print(@syscalls); clear(@syscalls); }
```
This prints the rate of syscalls per second.

### iter [..]
Kernel object iterator. Short name `it`.

**variants**
* `iter:object[:pin]`

***Warning*** this feature is experimental and may be subject to interface
changes.

These are eBPF iterator probes that allow iteration over kernel objects. An
iterator probe can’t be mixed with any other probe, not even another iterator.
Each iterator probe provides a set of fields that could be accessed with the
`ctx` pointer. Users can display the set of available fields for each iterator
via the `-lv` option as described below.

**Examples**
```bpftrace
iter:task { printf("%s:%d\n", ctx.task.comm, ctx.task.pid); }
/*
 * Sample output:
 * systemd:1
 * kthreadd:2
 * rcu_gp:3
 * rcu_par_gp:4
 * kworker/0:0H:6
 * mm_percpu_wq:8
 */
```

```bpftrace
iter:task_file {
  printf("%s:%d %d:%s\n", ctx.task.comm, ctx.task.pid, ctx.fd, path(ctx.file.f_path));
}
/*
 * Sample output:
 * systemd:1 1:/dev/null
 * systemd:1 3:/dev/kmsg
 * ...
 * su:1622 2:/dev/pts/1
 * ...
 * bpftrace:1892 2:/dev/pts/1
 * bpftrace:1892 6:anon_inode:bpf-prog
 */
```

```bpftrace
iter:task_vma {
  printf("%s %d %lx-%lx\n", comm, pid, ctx.vma.vm_start, ctx.vma.vm_end);
}
/*
 * Sample output:
 * bpftrace 119480 55b92c380000-55b92c386000
 * ...
 * bpftrace 119480 7ffd55dde000-7ffd55de2000
 */
```

It’s possible to pin an iterator by specifying the optional probe ':pin' part,
that defines the pin file. It can be specified as an absolute or relative path
to /sys/fs/bpf.

**relative pin**

```bpftrace
iter:task:list { printf("%s:%d\n", ctx.task.comm, ctx.task.pid); }
// Prints: Program pinned to /sys/fs/bpf/list
```

**absolute pin**

```bpftrace
iter:task_file:/sys/fs/bpf/files {
  printf("%s:%d %s\n", ctx.task.comm, ctx.task.pid, path(ctx.file.f_path));
}
// Prints: Program pinned to /sys/fs/bpf/files
```

### fentry [0.20..]
Kernel function entry probe using BTF. Short name `f`.

**variants**
* `fentry[:module]:function`
* `fentry:bpf[:prog_id]:prog_name`

`fentry` attaches when a kernel function starts. It uses BTF and eBPF
trampolines, and exposes typed function arguments through `args`.

The name `fentry` was introduced in bpftrace v0.20 as an alias for `kfunc` and
became the preferred name in v0.22. `kfunc` remains supported as an alias.

The `bpf` variants attach to running BPF programs and subprograms. A program
name matches all programs and subprograms with that name. Add a program ID to
restrict the match to that program and its subprograms. Use `probe` to identify
the matched program. Run `bpftrace -l 'fentry:bpf:*'` to list attachable
programs. Only programs with a BTF ID can be attached, and the `args` builtin is
unavailable for these variants.

**Example**
```bpftrace
fentry:vmlinux:x86_pmu_stop {
  printf("pmu %s stop\n", str(args.event.pmu.name));
}
```

**Availability**
Since bpftrace v0.20; preferred name since v0.22

### fexit [0.20..]
Kernel function exit probe using BTF. Short name `fr`.

**variants**
* `fexit[:module]:function`
* `fexit:bpf[:prog_id]:prog_name`

`fexit` attaches when a kernel function returns. It uses BTF and eBPF
trampolines. The function arguments are available through `args`, and the return
value through `retval`.

The name `fexit` was introduced in bpftrace v0.20 as an alias for `kretfunc` and
became the preferred name in v0.22. `kretfunc` remains supported as an alias.

The `bpf` variant attaches to a running BPF program or its subprograms by name.
An optional program ID restricts the match to a specific program. The `args`
builtin is unavailable for this variant.

**Example**
```bpftrace
fexit:vmlinux:fget {
  printf("fd %d name %s\n", args.fd, str(retval.f_path.dentry.d_name.name));
}
/*
 * Sample output:
 * fd 3 name ld.so.cache
 * fd 3 name libselinux.so.1
 */

```

**Availability**
Since bpftrace v0.20; preferred name since v0.22

### kfunc [..]
Deprecated alias for `fentry`.

**variants**
* `kfunc[:module]:function`

### kretfunc [..]
Deprecated alias for `fexit`.

**variants**
* `kretfunc[:module:]function`

### kprobe [..]
Kernel function entry or instruction probe. Short name `k`.

**variants**
* `kprobe[:module]:function[+offset]`

`kprobe` attaches at kernel function entry. The optional `:module` qualifier
selects a kernel module. The `+offset` suffix selects an instruction relative to
the function start.

Register arguments are available through `argN`. On `x86_64`, the first six
function arguments are passed in registers, additional arguments are passed on
the stack. Stack-passed arguments are accessed through the stack pointer. Their
locations depend on the architecture and calling convention. On `x86_64`, the
first stack-passed argument is at `sp + 8` on function entry, for example:
`$stack_arg0 = *(uint64*)(reg("sp") + 8)`.

If kernel BTF is available, its types can be used without manually defining
structs.

**Examples**
```bpftrace
kprobe:tcp_reset {
  @tcp_resets = count();
}
```

This probe reads the path passed to `vfs_open` using kernel BTF types:
```bpftrace
kprobe:vfs_open {
  printf("open path: %s\n", str(((struct path *)arg0).dentry.d_name.name));
}
```

**Source locations (since bpftrace v0.28)**

* `kprobe[:module]@file:line[:col]`

If DWARF debugging symbols are available for the kernel or its modules,
`kprobe` can attach to a source location. The path may be absolute or relative,
and the line and optional column must refer to a valid statement. The optional
module before `@` selects a kernel module, with `vmlinux` denoting the kernel
image itself.

```bpftrace
kprobe@fs/open.c:1077 {
  printf("0x%lx\n", reg("ip"));
  exit();
}
```

```bpftrace
kprobe:my_module@main.c:42 {
  printf("0x%lx\n", reg("ip"));
  exit();
}
```

Probe listing can check whether a source location is attachable. It prints
the location if it can be attached to.

```
# bpftrace -l 'kprobe@fs/open.c:1077'
kprobe@fs/open.c:1077
```

`kprobe:[MODULE:]FUNC@` lists attachable source lines of an out-of-line kernel
function. An optional trailing `*` is accepted for compatibility. This feature
is experimental and may omit some attachable lines.

```
# bpftrace -l 'kprobe:vfs_read@'
kprobe@fs/read_write.c:551
```

### kretprobe [..]
Kernel function return probe. Short name `kr`.

**variants**
* `kretprobe[:module]:function`

`kretprobe` attaches when a kernel function returns. Function arguments are
unavailable; the return value is available through `retval`.

### profile [..]
Per-CPU sampling probe at a specified interval. Short name `p`.

**variants**
* `profile[:time_unit]:count`
* `profile:hz:rate`

Profile probes fire on each CPU on the specified interval. These operate using
`perf_events` (a Linux kernel facility, also used by the `perf` command). If a
unit of time is not specified in the second position, the number is interpreted
as nanoseconds; e.g., `profile:1s`, `profile:1000000000`, and `profile:s:1` are
all equivalent.

**Example**
```bpftrace
profile:hz:99 { @[tid] = count(); }
```

### rawtracepoint [..]
Kernel static tracepoint probe with raw arguments. Short name `rt`.

**variants**
* `rawtracepoint[:module]:event`

`rawtracepoint` attaches to the raw form of a kernel tracepoint and can have
lower overhead. Raw arguments are available through `argN`; when BTF is
available, typed arguments are also available through `args`.

**Example**
```bpftrace
rawtracepoint:vmlinux:kfree_skb {
  printf("%llx %llx\n", arg0, args.skb);
}
```
In this example, `arg0` and `args.skb` refer to the same argument.

### software [..]
Kernel software performance event. Short name `s`.

**variants**
* `software:event[:count]`

These are the pre-defined software events provided by the Linux kernel, as
commonly traced via the perf utility. They are similar to tracepoints, but there
are about a dozen of these, and they are documented in the `perf_event_open(2)`
man page. If the count is not provided, a default is used.

The event names are:

* `cpu-clock` or `cpu`
* `task-clock`
* `page-faults` or `faults`
* `context-switches` or `cs`
* `cpu-migrations`
* `minor-faults`
* `major-faults`
* `alignment-faults`
* `emulation-faults`
* `dummy`
* `bpf-output`

**Example**
```bpftrace
software:faults:100 { @[comm] = count(); }
```
This roughly counts who is causing page faults, by sampling the process name for
every one in one hundred faults.

### tracepoint [..]
Kernel static tracepoint probe. Short name `t`.

**variants**

* `tracepoint:subsys:event`

`tracepoint` attaches to a statically defined kernel event. Event fields are
available through `args`. Tracepoints are defined in the kernel
source and generally provide a stable interface.

Since bpftrace v0.28, `args` is a record that can be printed, copied into
scratch variables and maps, or used as a map key. The common header fields
(`common_type`, `common_flags`, `common_preempt_count`, and `common_pid`) are
excluded. Unsupported or zero-sized fields are omitted, with a warning in
verbose mode (`-v`). Using `args` when no supported fields remain is an error.
In earlier versions, event fields are available through the `args` struct.

**Example**
```bpftrace
tracepoint:syscalls:sys_enter_openat {
  printf("%s %s\n", comm, str(args.filename));
}
```

### uprobe [..]
User-space function entry probe. Short name `u`.

**variants**
* `uprobe:binary:function`
* `uprobe:binary:function+offset`
* `uprobe:binary:offset`

`uprobe` attaches at a user-space function entry or at an offset in a binary.
Arguments are available through `argN`. If the binary has DWARF debug
information, typed arguments are also available through the `args` struct. For
C++ functions, `argN` may include hidden runtime arguments such as `this`, so
explicit arguments may start at a later index.

For libraries, you can use the library name instead of its full path. bpftrace
resolves it through `/etc/ld.so.cache`. Use a versioned SONAME to select a
specific library version.

**Example**
```bpftrace
uprobe:libc:malloc { printf("Allocated %d bytes\n", arg0); }
```

### uretprobe [..]
User-space function return probe. Short name `ur`.

**variants**
* `uretprobe:binary:function`

`uretprobe` attaches when a user-space function returns. Its return value is
available through `retval`; use `uprobe` to inspect function arguments.

Note that for `uretprobe` to work the kernel runs a special helper on user-space
function entry which overrides the return address on the stack. This can cause
issues with languages with their own runtime, such as Go.

### usdt [..]
User-space statically defined tracepoint. Short name `U`.

**variants**

* `usdt:binary_path[:probe_namespace]:probe_name`
* `usdt:library_path[:probe_namespace]:probe_name`

`probe_namespace` is optional when `probe_name` is unique within the binary.

You can target the entire host (or an entire process’s address space by using
the `-p` option) by using a single wildcard in place of `binary_path` or
`library_path`:

```bpftrace
usdt:*:loop { printf("hi\n"); }
```

Wildcard matches can include USDT probes whose corresponding arguments have
different types, which may cause errors when using `argN`.

Arguments are available via the `argN` builtins:

```bpftrace
usdt:/root/tick:loop { printf("%s: %d\n", str(arg0), arg1); }
```

bpftrace also supports USDT semaphores. If both your environment and bpftrace
support uprobe refcounts, then USDT semaphores are automatically activated for
all processes upon probe attachment (and --usdt-file-activation becomes a noop).
You can check if your system supports uprobe refcounts by running:

```
# bpftrace --info 2>&1 | grep "uprobe refcount"
bcc bpf_attach_uprobe refcount: yes
  uprobe refcount (depends on Build:bcc bpf_attach_uprobe refcount): yes
```

If your system does not support uprobe refcounts, you may activate semaphores by
passing in -p $PID or --usdt-file-activation. --usdt-file-activation looks
through /proc to find processes that have your probe’s binary mapped with
executable permissions into their address space and then tries to attach your
probe. Note that file activation occurs only once (during attach time). In other
words, if later during your tracing session a new process with your executable
is spawned, your current tracing session will not activate the new process. Also
note that --usdt-file-activation matches based on file path. This means that if
bpftrace runs from the root host, things may not work as expected if there are
processes execved from private mount namespaces or bind mounted directories. One
workaround is to run bpftrace inside the appropriate namespaces (i.e. the
container).

### watchpoint [..]
Synchronous memory access watchpoint. Short name `w`.

**variants**
* `watchpoint:absolute_address:length:mode`
* `watchpoint:function+argN:length:mode`

These are memory watchpoints provided by the kernel. Whenever a memory address
is written to (`w`), read from (`r`), or executed (`x`), the kernel can generate
an event.

### asyncwatchpoint [..0.24]
Asynchronous memory access watchpoint. Short name `aw`.

**variants**

* `asyncwatchpoint:absolute_address:length:mode`
* `asyncwatchpoint:function+argN:length:mode`

This feature is experimental and may be subject to interface changes. Memory
watchpoints are also architecture dependent.

These are memory watchpoints provided by the kernel. Whenever a memory address
is written to (`w`), read from (`r`), or executed (`x`), the kernel can generate
an event.

In the first form, an absolute address is monitored. If a pid (`-p`) or a
command (`-c`) is provided, bpftrace takes the address as a userspace address
and monitors the appropriate process. If not, bpftrace takes the address as a
kernel space address.

In the second form, the address present in `argN` when `function` is entered is
monitored. A pid or command must be provided for this form. If synchronous
(`watchpoint`), a `SIGSTOP` is sent to the tracee upon function entry. The
tracee will be ``SIGCONT``ed after the watchpoint is attached. This is to ensure
events are not missed. If you want to avoid the `SIGSTOP` + `SIGCONT` use
`asyncwatchpoint`.

**Availability**
Available through bpftrace v0.24.

Note that on most architectures you may not monitor for execution while
monitoring read or write.

```
# bpftrace -e 'watchpoint:0x10000000:8:rw { printf("hit!\n"); }' -c ./testprogs/watchpoint
```

Print the call stack every time the `jiffies` variable is updated:

```bpftrace
watchpoint:0x$(awk '$3 == "jiffies" {print $1}' /proc/kallsyms):8:w {
  @[kstack] = count();
}
```

"hit" and exit when the memory pointed to by `arg1` of `increment` is written
to:

```C
# cat wpfunc.c
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

__attribute__((noinline))
void increment(__attribute__((unused)) int _, int *i)
{
  (*i)++;
}

int main()
{
  int *i = malloc(sizeof(int));
  while (1)
  {
    increment(0, i);
    (*i)++;
    usleep(1000);
  }
}
```

```
# bpftrace -e 'watchpoint:increment+arg1:4:w { printf("hit!\n"); exit() }' -c ./wpfunc
```

Note that threads are monitored, but only for threads created after watchpoint
attachment. This is a kernel limitation. Additionally, because of how
watchpoints are implemented in bpftrace the specified function must be called at
least once in the main thread in order to observe future calls to this function
in child threads.

