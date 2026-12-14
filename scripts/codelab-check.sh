#!/bin/bash
# Run every step of docs/CODELAB.md on QNX OS 8.0 in QEMU, in order, in target/codelab (laid out
# as the codelab's ~/greeter), and log each step's command and output to results/codelab.log.
# The VM is the codelab's own (192.168.122.21, its own MAC address), never the one scripts/vm.sh
# runs. Needs what scripts/vm.sh needs. Fails unless greeter serves as uid 70 on both images and
# the enforcing image refuses root's signal.
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
work=$repo/target/codelab
ip=192.168.122.21
key=${VM_KEY:-$HOME/.ssh/qnx_vm_ed25519}
log=$repo/results/codelab.log
ssh_opts=(-i "$key" -o UserKnownHostsFile="$work/known_hosts" -o StrictHostKeyChecking=accept-new
          -o ConnectTimeout=10 -o LogLevel=ERROR)
car() { ssh "${ssh_opts[@]}" "root@$ip" "$@"; }
step() { printf '\n== %s\n' "$*"; }
shown() { printf '$ %s\n' "$*"; }

if command -v qcc >/dev/null 2>&1; then qcc=qcc; else qcc=$repo/scripts/qcc-wsl.sh; fi
run_mkqnximage() {
    if command -v mkqnximage >/dev/null 2>&1; then
        (cd "$work/vm" && command mkqnximage "$@")
    else
        local env_bat vm_win
        env_bat=$(wslpath -w "$QNX_SDP_WINDOWS/qnxsdp-env.bat")
        vm_win=$(wslpath -w "$work/vm")
        (cd "$work/vm" && cmd.exe /c "call $env_bat >nul && cd /d $vm_win && mkqnximage $*" | tr -d '\r')
    fi
}
# The image options of the codelab's step 2 and step 5, apart from --secpol and --policy. The
# codelab passes the reader's own public key; this passes a copy of the VM key, and asks
# mkqnximage not to prompt.
image_options=(--noprompt --force --type=qemu --arch=x86_64 --hostname=greeter --ip="$ip"
               --ssh-ident=ssh-ident.pub --slm=yes --extra-dirs=../image)
qemu=
boot() {
    rm -f "$work/known_hosts"
    local mac
    mac=$(sed -n "s/^OPT_MACADDR='\(.*\)'$/\1/p" "$work/vm/local/options")
    (cd "$work/vm" && exec qemu-system-x86_64 -enable-kvm -cpu host,host-phys-bits-limit=39 \
        -smp 2 -m 1G -kernel output/ifs.bin -drive file=output/disk-qemu.vmdk,if=ide \
        -netdev bridge,br=virbr0,id=net0 -device virtio-net-pci,netdev=net0,mac="$mac" \
        -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0 \
        -display none -serial file:output/console.log -monitor none > output/qemu.out 2>&1) &
    qemu=$!
    for _ in $(seq 1 90); do car true 2>/dev/null && return 0; sleep 2; done
    echo "the VM did not answer ssh" >&2
    return 1
}
shutdown_vm() {
    if [ -n "$qemu" ]; then
        kill "$qemu" 2>/dev/null || true
        wait "$qemu" 2>/dev/null || true
        qemu=
    fi
}
rm -rf "$work"
mkdir -p "$work/vm"
cp "$repo/docs/codelab/greeter.c" "$work/"
cp -r "$repo/docs/codelab/image" "$work/"
cp "$key.pub" "$work/vm/ssh-ident.pub"
{
    # The steps run in this block's own subshell, which is where boot() records the VM, so the
    # VM is stopped when this subshell ends, also when a step fails.
    trap 'status=$?; shutdown_vm; exit $status' EXIT
    echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "commit: $(git -C "$repo" rev-parse --short HEAD)$(git -C "$repo" diff --quiet HEAD -- . ':!results' || echo ' (uncommitted changes)')"
    echo "command: scripts/codelab-check.sh"

    step "Step 1: build greeter"
    shown "qcc -Vgcc_ntox86_64 -Wall -Wextra -Werror -o greeter greeter.c"
    (cd "$work" && "$qcc" -Vgcc_ntox86_64 -Wall -Wextra -Werror -o greeter greeter.c)
    file "$work/greeter" | sed "s|$work/||"

    step "Step 2: build an image that records a policy"
    # mkqnximage makes the VM's ssh host keys only where it can find ssh-keygen; the Windows-hosted
    # SDP here cannot, so they are made the way its opt_sshd_pregen script would (codelab step 2).
    shown "ssh-keygen -q -t rsa -N '' -C '' -f local/misc_files/ssh_host_rsa_key (and ed25519)"
    mkdir -p "$work/vm/local/misc_files"
    ssh-keygen -q -t rsa -N '' -C '' -f "$work/vm/local/misc_files/ssh_host_rsa_key"
    ssh-keygen -q -t ed25519 -N '' -C '' -f "$work/vm/local/misc_files/ssh_host_ed25519_key"
    shown "mkqnximage --type=qemu --arch=x86_64 --hostname=greeter --ip=$ip --ssh-ident=... --slm=yes --secpol=develop --policy=none --extra-dirs=../image"
    run_mkqnximage "${image_options[@]}" --secpol=develop --policy=none > "$work/vm/mkqnximage-develop.out"
    (cd "$work/vm" && ls output/ifs.bin output/disk-qemu.vmdk)

    step "Step 3: boot it and read /dev/greeting"
    boot
    car uname -a
    shown "cat /dev/greeting"
    car cat /dev/greeting

    step "Step 4: save the recorded policy"
    shown "cat /dev/secpolgenerate/policy > ../greeter.secpol"
    car cat /dev/secpolgenerate/policy > "$work/greeter.secpol"
    echo "$(wc -l < "$work/greeter.secpol") lines; the rules for greeter_t:"
    sed -n '/^allow_attach greeter_t/,/^};/p; /^allow greeter_t self:ability/,/^};/p' "$work/greeter.secpol"
    shutdown_vm

    step "Step 5: build the image that enforces it"
    shown "mkqnximage --type=qemu --arch=x86_64 --hostname=greeter --ip=$ip --ssh-ident=... --slm=yes --secpol=secure --policy=../greeter.secpol --extra-dirs=../image"
    run_mkqnximage "${image_options[@]}" --secpol=secure --policy=../greeter.secpol > "$work/vm/mkqnximage-secure.out"
    (cd "$work/vm" && ls output/ifs.bin output/disk-qemu.vmdk)

    step "Step 6: boot it, read /dev/greeting, and try to stop greeter as root"
    boot
    shown "cat /dev/greeting"
    greeting=$(car cat /dev/greeting)
    echo "$greeting"
    pid=$(echo "$greeting" | sed -n 's/.*pid \([0-9]*\),.*/\1/p')
    shown "id; kill -s TERM $pid"
    car "id; kill -s TERM $pid" 2>&1 || echo "exit status $?"
    shown "cat /dev/greeting"
    car cat /dev/greeting
    shutdown_vm
} 2>&1 | tee "$log"

[ "$(grep -c 'running as uid 70' "$log")" = 3 ]
grep -q "kill: .*Operation not permitted" "$log"
