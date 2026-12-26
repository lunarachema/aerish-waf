#!/usr/bin/env bash
# A clean server to test on: starts the cloud image of a distribution in a virtual machine with
# no more than the guide asks for, and installs Docker as its makers or the distribution describe.
# For x86_64 Linux with KVM, such as a runner of GitHub. Everything stays in the folder vm/.
#
#   tests/server/vm.sh debian12|debian13|ubuntu2204|ubuntu2404|ubuntu2604|rocky9 [docker|distro]
#   ssh -F vm/ssh vm                       its ports 80 and 443 are 8080 and 8443 here
#
#   MEMORY=2048 (MB)   DISK=12 (GB, of which the system takes 1 to 3)
#   LOGIN=pemilik      root: work as root, as on many rented servers
#   CPU=host           kvm64 has only what every x86_64 processor has, like some cheap servers
set -euo pipefail
os="${1:?which system?}"; packages="${2:-docker}"
case "$os" in
  debian12) url=https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-amd64.qcow2; sums=SHA512SUMS ;;
  debian13) url=https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2; sums=SHA512SUMS ;;
  ubuntu2204) url=https://cloud-images.ubuntu.com/releases/22.04/release/ubuntu-22.04-server-cloudimg-amd64.img; sums=SHA256SUMS ;;
  ubuntu2404) url=https://cloud-images.ubuntu.com/releases/24.04/release/ubuntu-24.04-server-cloudimg-amd64.img; sums=SHA256SUMS ;;
  ubuntu2604) url=https://cloud-images.ubuntu.com/releases/26.04/release/ubuntu-26.04-server-cloudimg-amd64.img; sums=SHA256SUMS ;;
  rocky9) url=https://dl.rockylinux.org/pub/rocky/9/images/x86_64/Rocky-9-GenericCloud-Base.latest.x86_64.qcow2; sums="${url##*/}.CHECKSUM" ;;
  *) echo "unknown system: $os" >&2; exit 2 ;;
esac
image="${url##*/}"

# KVM is there on the runners, but only root may use it.
[ -w /dev/kvm ] || sudo chmod 666 /dev/kvm
for i in 1 2 3; do sudo timeout 180 apt-get update -q > /dev/null && break; [ $i -lt 3 ]; done
sudo apt-get install -yq --no-install-recommends qemu-system-x86 qemu-utils cloud-image-utils > /dev/null

mkdir -p vm; cd vm
curl -fsSL --retry 5 -O "$url"
curl -fsSL --retry 5 "${url%/*}/$sums" | grep -v '^#' | grep -F "$image" > sum
if [ "$sums" = SHA512SUMS ]; then sha512sum -c sum; else sha256sum -c sum; fi
qemu-img create -q -f qcow2 -F qcow2 -b "$image" disk.qcow2 "${DISK:-12}G"
ssh-keygen -q -t ed25519 -N '' -f key
cat > user-data <<EOF
#cloud-config
disable_root: false
users:
  - name: root
    ssh_authorized_keys: ["$(cat key.pub)"]
  - name: pemilik
    shell: /bin/bash
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    ssh_authorized_keys: ["$(cat key.pub)"]
EOF
printf 'instance-id: uji\nlocal-hostname: uji\n' > meta-data
cloud-localds seed.img user-data meta-data
cat > ssh <<EOF
Host vm
  HostName 127.0.0.1
  Port 2222
  User ${LOGIN:-pemilik}
  IdentityFile $PWD/key
  IdentitiesOnly yes
  StrictHostKeyChecking no
  UserKnownHostsFile /dev/null
  LogLevel ERROR
  ConnectTimeout 5
  ServerAliveInterval 10
  ServerAliveCountMax 30
EOF
qemu-system-x86_64 -machine q35,accel=kvm -cpu "${CPU:-host}" -smp 2 -m "${MEMORY:-2048}" \
  -drive file=disk.qcow2,if=virtio,discard=unmap -drive file=seed.img,if=virtio,format=raw,readonly=on \
  -netdev user,id=net,ipv6=off,hostfwd=tcp:127.0.0.1:2222-:22,hostfwd=tcp:127.0.0.1:8080-:80,hostfwd=tcp:127.0.0.1:8443-:443 \
  -device virtio-net-pci,netdev=net -device virtio-rng-pci \
  -display none -serial file:console.log -pidfile pid -daemonize

inside() { ssh -F ssh vm "$@"; }
for _ in $(seq 60); do inside true 2>/dev/null && break; sleep 3; done
inside true || { tail -60 console.log; echo "the virtual machine does not answer" >&2; exit 1; }
inside 'sudo cloud-init status --wait' || [ $? = 2 ]  # 2: done, with warnings

case "$os $packages" in
  "rocky9 docker") inside 'bash -ex' <<'EOF'
sudo dnf -yq install firewalld  # a normal installation has it
sudo systemctl enable --now firewalld
sudo dnf -yq install dnf-plugins-core
sudo dnf config-manager --add-repo https://download.docker.com/linux/centos/docker-ce.repo
sudo dnf -yq install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo systemctl enable --now docker
EOF
    ;;
  *" docker") inside 'bash -ex' <<'EOF'
. /etc/os-release; export DEBIAN_FRONTEND=noninteractive; apt="sudo apt-get -yq -o DPkg::Lock::Timeout=300"
for i in 1 2 3; do sudo timeout 180 apt-get -yq update > /dev/null && break; [ $i -lt 3 ]; sleep 20; done; $apt install ca-certificates curl > /dev/null
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL "https://download.docker.com/linux/$ID/gpg" -o /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/$ID $VERSION_CODENAME stable" | sudo tee /etc/apt/sources.list.d/docker.list
for i in 1 2 3; do sudo timeout 180 apt-get -yq update > /dev/null && break; [ $i -lt 3 ]; sleep 20; done; $apt install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin > /dev/null
EOF
    ;;
  *" distro") inside 'bash -ex' <<'EOF'
export DEBIAN_FRONTEND=noninteractive; apt="sudo apt-get -yq -o DPkg::Lock::Timeout=300"
for i in 1 2 3; do sudo timeout 180 apt-get -yq update > /dev/null && break; [ $i -lt 3 ]; sleep 20; done; $apt install docker.io docker-compose-v2 > /dev/null
EOF
    ;;
esac
# Two things that the guide does not mention: git, and the right to use Docker.
inside 'command -v git || { echo "git is missing on this system"; sudo dnf -yq install git || sudo apt-get -yq -o DPkg::Lock::Timeout=300 install git; }; sudo usermod -aG docker "$USER"'
inside 'docker version; docker compose version; free -m; df -h /'
