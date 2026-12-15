<p align="center"><img src="codelab/img/header.png" alt="Codelab: confine a QNX service. Drop root with procmgr_ability, run it under SLM as its own type, and enforce a policy QNX records for you." width="100%"></p>

**[Open the styled, step-by-step version of this codelab](https://titaniumdigitalholdings.github.io/keelson/codelab/site/)**

<p align="center"><img src="codelab/img/hero.png" alt="From the test run on QNX OS 8.0: greeter answers as uid 70, root's kill is refused with Operation not permitted, and greeter still answers with the same process ID." width="100%"></p>

# Codelab: confine a QNX 8.0 service with procmgr_ability, SLM and a security policy you record

*Also as a printable PDF, with the full source of greeter.c and the test run's log: [CODELAB.pdf](CODELAB.pdf).*

> - **Time to complete:** about 40 minutes, most of it waiting for images to build.
> - **Level:** beginner to intermediate. You can read C; no QNX experience needed.
> - **Tested on:** QNX OS 8.0 x86_64 (kernel build 2026/10/30) in QEMU with KVM, QNX SDP 8.0 with the 8.0.6 update, on a WSL 2 Ubuntu 24.04 host.

## What you will do

Write a small QNX resource manager in C, `greeter`, which serves `/dev/greeting`. Then confine it in layers:

1. It gives up root, and locks root's abilities, as soon as it has attached its path.
2. QNX's System Launch and Monitor (SLM) starts it under its own account and its own security type.
3. QNX's policy generator records exactly what that type needs, and a second image enforces the recording.

At the end, even root on the target cannot stop the service, and `greeter` cannot do anything it did not do while the policy was recorded.

**Why it matters.** On QNX, a service that keeps root keeps every ability: spawning, mapping physical memory, attaching any path. If anything in it is ever exploited, all of that goes with it. QNX 8.0 lets you take those abilities away one by one (`procmgr_ability`), and confine a whole class of processes by type (security policies). You do not have to guess what to allow: `secpolgenerate` watches the system run and writes the policy down.

## What you will learn

- How a `read()` of a path becomes a QNX message to the resource manager that attached it.
- Why a service attaches its path as root and then gives root up, and how `procmgr_ability` denies and locks the root domain for good.
- How SLM starts a service under its own account and its own security type.
- How `secpolgenerate` records least privilege from real use, and how to read the rules it writes.
- How an enforced policy refuses even root, because it speaks about types, not user IDs.

## What you need

- QNX SDP 8.0, with the free non-commercial license, and its environment sourced: `source ~/qnx800/qnxsdp-env.sh`.
- A Linux host, or WSL 2, with QEMU and KVM, and libvirt's `default` network. That is the bridge `virbr0` on 192.168.122.0/24.
- An ssh key pair. This codelab uses `~/.ssh/id_ed25519`.

## How this codelab was tested

- [`scripts/codelab-check.sh`](../scripts/codelab-check.sh) in this repository runs every step below, in order, on QNX OS 8.0 x86_64 in QEMU with KVM, on a VM of its own (192.168.122.21).
- The host was WSL 2 Ubuntu 24.04 with the Windows-hosted SDP 8.0.
- Its output is [`results/codelab.log`](../results/codelab.log), recorded from commit 9acb3bc. Every expected output below is copied from it, and each says which "Step" section of the log it comes from.
- The only differences from the commands shown: the script passes a copy of its own VM key to `--ssh-ident`, and adds `--noprompt --force` so `mkqnximage` does not stop to ask.
- The source files are in [`docs/codelab/`](codelab/).

## The big picture

<p align="center"><img src="codelab/img/diagram-1.png" alt="On the host, qcc builds greeter.c and four image snippets describe its account, its file and its SLM component. Image 1, built with --secpol=develop: SLM starts greeter as type greeter_t, greeter attaches /dev/greeting and drops root to uid 70, and secpolgenerate records what each type uses. The recording is saved as greeter.secpol. Image 2, built with --secpol=secure and that policy: greeter still serves /dev/greeting as uid 70, and root's kill is refused with Operation not permitted." width="100%"></p>

## Set up a working directory

```console
$ mkdir -p ~/greeter/image/snippets ~/greeter/vm
$ cd ~/greeter
```

`greeter.c` goes in `~/greeter`, the image customisation in `~/greeter/image`, and the virtual machine in `~/greeter/vm`.

## Step 1: A resource manager that gives up root

Copy [`codelab/greeter.c`](codelab/greeter.c) into `~/greeter`. It is about 150 lines; three parts matter here.

**The read handler.** Every `read()` of `/dev/greeting` arrives as a QNX message. The handler answers it with the greeting, starting at the reader's offset:

```c
static int io_read(resmgr_context_t *ctp, io_read_t *msg, iofunc_ocb_t *ocb)
{
    int rc = iofunc_read_verify(ctp, msg, ocb, NULL);
    ...
    SETIOV(ctp->iov, greeting + offset, nbytes);
    ocb->offset += (off_t)nbytes;
    return _RESMGR_NPARTS(1);
}
```

**Attach first, then drop root.** Attaching a path name needs the `pathspace` ability, which root has. So `main` attaches `/dev/greeting` first and only then calls `drop_root`:

```c
int id = resmgr_attach(dpp, &resmgr_attr, "/dev/greeting", _FTYPE_ANY, 0, &connect_funcs, &io_funcs,
                       &greeting_attr);
...
if (drop_root((uid_t)uid, (gid_t)gid) == -1) { ... }
```

**Dropping root for good.** `setuid` makes the process an ordinary user. `procmgr_ability` then denies every ability of the *root domain*, the set a process gets while it runs as user 0, and locks the decision. `PROCMGR_AID_EOL` applies the operation to every ability not named before it. So even code that later got this process back to user 0 could use no root ability.

```c
static int drop_root(uid_t uid, gid_t gid)
{
    if (setgroups(0, NULL) == -1 || setgid(gid) == -1 || setuid(uid) == -1) {
        return -1;
    }
    int rc = procmgr_ability(0, PROCMGR_ADN_ROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_EOL);
    ...
}
```

Build it with the SDP's compiler for x86_64, and check what you built:

```console
$ qcc -Vgcc_ntox86_64 -Wall -Wextra -Werror -o greeter greeter.c
$ file greeter
```

```text
greeter: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /usr/lib/ldqnx-64.so.2, BuildID[md5/uuid]=c113f575b4783bed725642514633b577, with debug_info, not stripped
```

<sub>From [`results/codelab.log`](../results/codelab.log), "Step 1". The BuildID changes with every build.</sub>

> [!IMPORTANT]
> **Checkpoint 1.** An x86-64 ELF executable whose interpreter is `/usr/lib/ldqnx-64.so.2`, QNX's dynamic loader: a QNX program, built on your host.

## Step 2: An image with an account, an SLM component, and a policy recorder

`mkqnximage`, the QNX Image Builder in the SDP, adds whatever a directory passed with `--extra-dirs` holds. Create these files under `~/greeter/image`, or copy them from [`docs/codelab/image/`](codelab/image). Each snippet file is named after the part of the image it extends.

`~/greeter/image/info`:

```text file=docs/codelab/image/info
DIR_NAME="Greeter"
```

`~/greeter/image/snippets/passwd_file.greeter` and `~/greeter/image/snippets/group_file.greeter`: an account of its own, user and group 70, that cannot log in.

```text file=docs/codelab/image/snippets/passwd_file.greeter
greeter:x:70:70:Greeter service:/:/bin/false
```

```text file=docs/codelab/image/snippets/group_file.greeter
greeter::70:
```

`~/greeter/image/snippets/system_files.greeter`: the program, owned by root, in `/system/bin`. The path is relative to `~/greeter/vm`.

```text file=docs/codelab/image/snippets/system_files.greeter
[uid=0 gid=0 perms=0755] bin/greeter=../greeter
```

`~/greeter/image/snippets/slm.greeter`: SLM starts `greeter` as root (it must attach its path first), passes the account to become, waits until `/dev/greeting` exists, and restarts it if it dies. `SLMTYPE_P(greeter_t)` gives the process a security type of its own. That type, not the user ID, is what the policy speaks about.

```xml file=docs/codelab/image/snippets/slm.greeter
  <SLM:component name="greeter">
    <SLM:depend>root-fs</SLM:depend>
    <SLM:command>/system/bin/greeter</SLM:command>
    <SLM:args>-u 70 -g 70</SLM:args>
    <SLM:waitfor wait="pathname">/dev/greeting</SLM:waitfor>
    <SLM:repair>restart</SLM:repair>
    SLMTYPE_P(greeter_t)
  </SLM:component>
```

Now build an image whose security policy is in *develop* mode. In develop mode, QNX's `secpolgenerate` runs from boot. It allows everything, and writes down every ability, path attachment and channel connection each type uses.

```console
$ cd ~/greeter/vm
$ mkqnximage --type=qemu --arch=x86_64 --hostname=greeter --ip=192.168.122.21 \
    --ssh-ident=$HOME/.ssh/id_ed25519.pub --slm=yes \
    --secpol=develop --policy=none --extra-dirs=../image
```

`mkqnximage` creates the VM's ssh host keys with `ssh-keygen`. If it warns that `local/misc_files/ssh_host_rsa_key` is missing, it could not find `ssh-keygen`; the VM's ssh server will then not start. This happened with the Windows-hosted SDP in the test run. Create the keys yourself, then build again:

```console
$ mkdir -p local/misc_files
$ ssh-keygen -q -t rsa -N '' -C '' -f local/misc_files/ssh_host_rsa_key
$ ssh-keygen -q -t ed25519 -N '' -C '' -f local/misc_files/ssh_host_ed25519_key
```

Check that the boot image and the disk were built:

```console
$ ls output/ifs.bin output/disk-qemu.vmdk
```

```text
output/disk-qemu.vmdk
output/ifs.bin
```

<sub>From [`results/codelab.log`](../results/codelab.log), "Step 2".</sub>

## Step 3: Boot it, and use the service the way it will be used

```console
$ qemu-system-x86_64 -enable-kvm -cpu host,host-phys-bits-limit=39 -smp 2 -m 1G \
    -kernel output/ifs.bin -drive file=output/disk-qemu.vmdk,if=ide \
    -netdev bridge,br=virbr0,id=net0 \
    -device virtio-net-pci,netdev=net0,mac=$(sed -n "s/^OPT_MACADDR='\(.*\)'$/\1/p" local/options) \
    -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0 \
    -display none -serial mon:stdio
```

Notes on that command:

- It uses the MAC address `mkqnximage` chose, and `--ip` gave the VM a static address. Libvirt's DHCP is not needed.
- `host-phys-bits-limit=39` caps the physical address width QEMU reports to the guest. It is the CPU setting this codelab was tested with; no other setting was tried.
- `mkqnximage --run` can start QEMU for you, but this codelab's test run used the command above.

In a second terminal, once `ssh root@192.168.122.21 true` answers (wait for ssh, not for ping), check what you booted, then read the greeting:

```console
$ ssh root@192.168.122.21 uname -a
```

```text
QNX greeter 8.0.0 2026/10/30-09:10:05EDT x86pc x86_64
```

<sub>From [`results/codelab.log`](../results/codelab.log), "Step 3".</sub>

```console
$ ssh root@192.168.122.21 cat /dev/greeting
```

```text
hello from greeter, pid 217102, running as uid 70
```

<sub>From [`results/codelab.log`](../results/codelab.log), "Step 3". The process ID changes from boot to boot.</sub>

The shell's `cat` opened `/dev/greeting` and read it. Each of those calls was a QNX message to `greeter`, and `io_read` answered the reads. It runs as user 70: it gave up root after attaching its path.

> [!IMPORTANT]
> **Checkpoint 2.** `QNX greeter 8.0.0` from `uname`, and a greeting that says `running as uid 70`.

> [!WARNING]
> **Take care in develop mode.** Everything done now is written into the policy and allowed later. Do only what the system should be able to do. Do not, for example, stop `greeter` as root, or the policy will allow that too. A broad command such as `kill -1` is granted whatever abilities it asks for, so on a develop image it reaches every process. We learned that the hard way.

## Step 4: Save what was recorded

Save the recording, then print the rules for `greeter_t`:

```console
$ ssh root@192.168.122.21 cat /dev/secpolgenerate/policy > ../greeter.secpol
$ sed -n '/^allow_attach greeter_t/,/^};/p; /^allow greeter_t self:ability/,/^};/p' ../greeter.secpol
```

```text
allow_attach greeter_t {
    /dev/greeting
};
allow greeter_t self:ability {
    setuid:70
    setgid:70
    pathspace
    prot_exec
    map_fixed
    public_channel
};
```

<sub>From [`results/codelab.log`](../results/codelab.log), "Step 4". The whole file had 483 lines in our run: it covers every type that ran, the whole system.</sub>

Read the rules as the least privilege the program actually used:

- It may attach `/dev/greeting` and no other path.
- `setuid:70` and `setgid:70` are *subranges*: it may become user and group 70, but no other.
- `pathspace` and `public_channel` let it attach a path and receive messages on it.
- `prot_exec` and `map_fixed` were used while the program started, when its code and shared libraries are mapped into memory.

Nothing else is allowed: not the network, not physical memory, not spawning. A policy you ship should be reviewed rule by rule like this.

> [!IMPORTANT]
> **Checkpoint 3.** Two rules for `greeter_t`: one path, and six abilities. If you see more, `greeter_t` did more while the policy was recorded than this codelab does; review each extra rule before you enforce it.

Stop QEMU (Ctrl+A, then X, in its terminal).

## Step 5: An image that enforces the policy

Same command as step 2, with `--secpol=secure` and the recorded policy:

```console
$ mkqnximage --type=qemu --arch=x86_64 --hostname=greeter --ip=192.168.122.21 \
    --ssh-ident=$HOME/.ssh/id_ed25519.pub --slm=yes \
    --secpol=secure --policy=../greeter.secpol --extra-dirs=../image
$ ls output/ifs.bin output/disk-qemu.vmdk
```

```text
output/disk-qemu.vmdk
output/ifs.bin
```

<sub>From [`results/codelab.log`](../results/codelab.log), "Step 5".</sub>

`mkqnximage` compiles the policy into the image, and the system loads it at boot.

## Step 6: Boot it, and try to break the rules

Boot with the step 3 command, then read the greeting, try to stop `greeter` as root, and read the greeting again:

```console
$ ssh root@192.168.122.21 cat /dev/greeting
$ ssh root@192.168.122.21 'id; kill -s TERM <the pid from the greeting>'
$ ssh root@192.168.122.21 cat /dev/greeting
```

```text
$ cat /dev/greeting
hello from greeter, pid 106509, running as uid 70
$ id; kill -s TERM 106509
uid=0(root) gid=0(root) groups=0(root)
sh: kill: 106509: Operation not permitted
exit status 1
$ cat /dev/greeting
hello from greeter, pid 106509, running as uid 70
```

<sub>From [`results/codelab.log`](../results/codelab.log), "Step 6". The log marks each command with `$`, and `exit status 1` is the check script noting that the ssh command failed. The process ID changes from boot to boot.</sub>

The service still works for the uses that were recorded. But root, whose shell runs under a type that was never seen signalling `greeter_t`, may not signal it. The service is still running with the same process ID. Ordinary UNIX permissions would have let root do this; the policy speaks about types, not user IDs.

> [!IMPORTANT]
> **Checkpoint 4.** `uid=0(root)`, then `Operation not permitted`, and the same process ID answering before and after.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `mkqnximage` warns that `local/misc_files/ssh_host_rsa_key` is missing | It could not find `ssh-keygen` (this happened with the Windows-hosted SDP). Create both host keys yourself (step 2), then build again. |
| ssh never answers | The VM's host keys are missing (step 2), or the VM is still booting. Wait for ssh, not for ping. |
| DHCP never answers under WSL | WSL stops the distribution, and with it libvirt's DHCP server, a minute after the last `wsl.exe` session ends. Use a static address (`--ip`), and keep QEMU in the foreground of an open session. |
| The enforcing image allows something it should not | Everything done on the develop image was recorded and is now allowed. Rebuild the develop image (step 2), do only what the system should do, and record again. |
| On the develop image, one command reached every process | The policy generator grants abilities on demand so it can record them. A broad command such as `kill -1` then reaches every process on the system; signal one named process instead. |
| `greeter: resmgr_attach /dev/greeting` fails | Attaching a path needs the `pathspace` ability, which root has. SLM must start `greeter` as root; `greeter` drops root itself, after the attach (step 1). |
| Root can still stop `greeter` on the second image | Check that it was built with `--secpol=secure --policy=../greeter.secpol` (step 5), and that `slm.greeter` gives the process its type with `SLMTYPE_P(greeter_t)`. |

## What you built, and where to go next

- A resource manager that attaches its path, then drops root and locks the root domain with `procmgr_ability`.
- An SLM component that gives it an account and a security type of its own.
- A security policy recorded by `secpolgenerate` from real use, reviewed, and enforced with `mkqnximage --secpol=secure`.

**Going further:**

- Keep one narrow ability after dropping root by allowing it with a subrange and locking it. [`qnx/keelsond/keelsond.c`](../qnx/keelsond/keelsond.c) (`drop_root`) keeps the ability to become exactly one other account.
- See the same confinement on a real service: `keelsond` serves this repository's Rust update agent ([`crates/keelson-ffi`](../crates/keelson-ffi)) at `/dev/ota`, its recorded policy is [`qnx/image/keelson.secpol`](../qnx/image/keelson.secpol), and [`results/qnx-policy-check.log`](../results/qnx-policy-check.log) shows root refused there too.
- Read QNX's documentation on path trust, to stop root from replacing the program itself.
- Record the policy while your system runs its full test suite, so rarely used paths are included before you enforce.

*Written 2026-12-11 for the QNX Global Hackathon. Apache-2.0, like the rest of this repository.*
