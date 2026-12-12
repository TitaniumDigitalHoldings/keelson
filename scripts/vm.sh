#!/bin/bash
# Build, boot and reach the QNX OS 8.0 x86_64 virtual machine used for target tests and the demo.
#
#   scripts/vm.sh image          build the disk image with mkqnximage (QNX SDP 8.0)
#   scripts/vm.sh run            boot it in QEMU with KVM, in the foreground
#   scripts/vm.sh ssh [cmd...]   run a command on the target as root
#   scripts/vm.sh push src... dest   copy files to the target
#   scripts/vm.sh stop           stop QEMU
#
# Host: Linux or WSL 2 with QEMU, KVM and the libvirt "default" network (virbr0, 192.168.122.0/24).
# The SDP is found through QNX_HOST (after sourcing qnxsdp-env.sh) or, on WSL with a Windows-hosted
# SDP, through QNX_SDP_WINDOWS (for example /mnt/c/Users/<you>/qnx800). DECISIONS D18 explains why.
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
vm_dir=$repo/qnx/vm
vm_ip=${VM_IP:-192.168.122.20}
vm_ram=${VM_RAM:-2G}
# Security policy (DECISIONS D28): by default the image enforces qnx/image/keelson.secpol.
# VM_SECPOL=no VM_POLICY=none builds an image without one, which the target tests need;
# VM_SECPOL=develop VM_POLICY=none runs QNX's secpolgenerate to record a new policy.
vm_secpol=${VM_SECPOL:-secure}
vm_policy=${VM_POLICY:-../image/keelson.secpol}
# VM_SANITIZERS=yes adds QNX's AddressSanitizer and UndefinedBehaviorSanitizer runtimes
# (scripts/qnx-sanitizers.sh).
vm_sanitizers=${VM_SANITIZERS:-no}
key=${VM_KEY:-$HOME/.ssh/qnx_vm_ed25519}
ssh_opts=(-i "$key" -o UserKnownHostsFile="$vm_dir/known_hosts" -o StrictHostKeyChecking=accept-new
          -o ConnectTimeout=10 -o LogLevel=ERROR)

image_options=(
    --noprompt --force --build
    --type=qemu --arch=x86_64 --cpu=4 --ram="$vm_ram"
    --hostname=qnxvm --ip="$vm_ip"
    --ssh-ident=ssh-ident.pub
    --data-size=1024
    --valgrind=yes
    --sanitizers="$vm_sanitizers"
    --slm=yes
    --secpol="$vm_secpol"
    --policy="$vm_policy"
    --extra-dirs=../image
)

run_mkqnximage() {
    if command -v mkqnximage >/dev/null 2>&1; then
        (cd "$vm_dir" && command mkqnximage "$@")
    elif [ -n "${QNX_SDP_WINDOWS:-}" ]; then
        local env_bat vm_win
        env_bat=$(wslpath -w "$QNX_SDP_WINDOWS/qnxsdp-env.bat")
        vm_win=$(wslpath -w "$vm_dir")
        (cd "$vm_dir" && cmd.exe /c "call $env_bat >nul && cd /d $vm_win && mkqnximage $*" | tr -d '\r')
    else
        echo "QNX SDP not found: source qnxsdp-env.sh, or set QNX_SDP_WINDOWS on WSL" >&2
        exit 1
    fi
}

mac_address() {
    sed -n "s/^OPT_MACADDR='\(.*\)'$/\1/p" "$vm_dir/local/options"
}

case "${1:-}" in
image)
    mkdir -p "$vm_dir"
    if [ -f "$vm_dir/local/options" ] && pgrep -f "qemu-system-x86_64 .*mac=$(mac_address)" >/dev/null; then
        echo "stop the VM first (scripts/vm.sh stop): it has the disk image open" >&2
        exit 1
    fi
    [ -f "$key" ] || ssh-keygen -q -t ed25519 -N '' -C qnx-vm -f "$key"
    cp "$key.pub" "$vm_dir/ssh-ident.pub"
    run_mkqnximage "${image_options[@]}"
    ;;
run)
    ip link show virbr0 >/dev/null 2>&1 || virsh -c qemu:///system net-start default
    if [ -t 0 ]; then
        console=(-serial mon:stdio)
    else
        console=(-serial "file:$vm_dir/output/console.log" -monitor none)
    fi
    cd "$vm_dir"
    exec qemu-system-x86_64 -enable-kvm -cpu host,host-phys-bits-limit=39 -smp 4 -m "$vm_ram" \
        -kernel output/ifs.bin \
        -drive file=output/disk-qemu.vmdk,if=ide,id=drv0 \
        -netdev bridge,br=virbr0,id=net0 -device virtio-net-pci,netdev=net0,mac="$(mac_address)" \
        -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0 \
        -display none -pidfile output/qemu.pid "${console[@]}"
    ;;
ssh)
    shift
    exec ssh "${ssh_opts[@]}" "root@$vm_ip" "$@"
    ;;
push)
    shift
    [ $# -ge 2 ] || { echo "usage: vm.sh push src... dest" >&2; exit 1; }
    dest=${*: -1}
    exec scp -q "${ssh_opts[@]}" "${@:1:$#-1}" "root@$vm_ip:$dest"
    ;;
stop)
    # By this VM's own MAC address on a QEMU command line, so no other VM or process is touched.
    mac=$(mac_address)
    [ -n "$mac" ] || { echo "no image built yet" >&2; exit 1; }
    pkill -f "qemu-system-x86_64 .*mac=$mac"
    ;;
*)
    sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'
    exit 1
    ;;
esac
