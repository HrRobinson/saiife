#!/usr/bin/env bash
# Guest side of the Data Shield calculator image bake. Runs as root from
# cloud-init (runcmd) on the bake VM. The host attaches the payload disk
# (LABEL=SAIIFE) with saiife, the three calculator units, recipe.env and an
# empty out/ directory. The image has no coding agent, no ssh server, no
# network configuration and a locked root; the VM that boots it has no NIC.
set -euxo pipefail

TTY=/dev/ttyS0
MNT=/mnt/saiife

APT_PACKAGES=""
PULL_IMAGES=""
DIRECT_KERNEL=0

mount_payload() {
  mkdir -p "$MNT"
  mount LABEL=SAIIFE "$MNT"
}

# recipe.env holds three KEY=value lines checked on the host. It is parsed
# line by line and never sourced or evaluated.
read_recipe() {
  local k v
  while IFS='=' read -r k v; do
    case $k in
      APT_PACKAGES) APT_PACKAGES=$v ;;
      PULL_IMAGES) PULL_IMAGES=$v ;;
      DIRECT_KERNEL) DIRECT_KERNEL=$v ;;
      '') ;;
      *)
        echo "recipe.env: unknown key" >&2
        return 1
        ;;
    esac
  done <"$MNT/recipe.env"
  case $DIRECT_KERNEL in 0 | 1) ;; *)
    echo "recipe.env: bad DIRECT_KERNEL" >&2
    return 1
    ;;
  esac
  if [ -n "$PULL_IMAGES" ]; then
    echo "recipe.env: a shield image pulls no images" >&2
    return 1
  fi
}

install_packages() {
  export DEBIAN_FRONTEND=noninteractive
  apt-get update
  # APT_PACKAGES is a space separated list of validated package names;
  # globbing is off so nothing expands as root
  local pkgs
  set -f
  read -ra pkgs <<<"$APT_PACKAGES"
  set +f
  apt-get install -y --no-install-recommends "${pkgs[@]}"
}

# What the cloud image carries that a calculator never needs.
purge_unneeded() {
  local p
  for p in openssh-server snapd; do
    if dpkg -s "$p" >/dev/null 2>&1; then
      apt-get purge -y "$p"
    fi
  done
  apt-get autoremove -y --purge
}

make_calc_user() {
  if ! id calc >/dev/null 2>&1; then
    useradd -r -s /usr/sbin/nologin calc
  fi
}

install_binaries() {
  install -m 0755 "$MNT/saiife" /usr/local/bin/saiife
}

install_units() {
  local u
  for u in saiife-calc.service saiife-calc-vsock.service data.mount; do
    install -m 0644 "$MNT/$u" "/etc/systemd/system/$u"
  done
  systemctl daemon-reload || true
  systemctl enable data.mount saiife-calc.service saiife-calc-vsock.service
}

# No login of any kind: no ssh, no getty on the console, no network
# manager, a locked root. Journald keeps its log in memory so a job's
# stderr never lands on the overlay disk.
harden() {
  systemctl mask ssh.service getty@.service serial-getty@.service systemd-networkd.service
  systemctl mask ssh.socket systemd-networkd.socket systemd-networkd-wait-online.service \
    multipathd apport rsyslog udisks2 polkit ubuntu-fan setvtrgb \
    apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service
  passwd -l root
  mkdir -p /etc/systemd/journald.conf.d
  printf '[Journal]\nStorage=volatile\nRuntimeMaxUse=16M\n' \
    >/etc/systemd/journald.conf.d/volatile.conf
  systemctl set-default multi-user.target
}

export_outputs() {
  local k
  mkdir -p "$MNT/out"
  if [ "$DIRECT_KERNEL" = 1 ]; then
    # the shield image boots its kernel directly
    apt-get install -y --no-install-recommends linux-image-kvm
    k=$(ls -1 /boot/vmlinuz-*-kvm | sort -V | tail -n 1)
    cp "$k" "$MNT/out/vmlinuz"
  fi
  dpkg-query -W -f '${Package} ${Version}\n' >"$MNT/out/packages.txt"
}

# Every calculator boots from this image: drop what identifies the bake VM.
generalise() {
  if command -v cloud-init >/dev/null 2>&1; then
    cloud-init clean --logs --seed
  fi
  truncate -s 0 /etc/machine-id
  rm -f /var/lib/dbus/machine-id
  mkdir -p /var/lib/dbus
  ln -s /etc/machine-id /var/lib/dbus/machine-id
  rm -f /etc/ssh/ssh_host_*
}

main() {
  mount_payload
  read_recipe
  install_packages
  purge_unneeded
  make_calc_user
  install_binaries
  install_units
  harden
  export_outputs
  generalise
  mkdir -p /etc/cloud
  touch /etc/cloud/cloud-init.disabled
  apt-get clean
  sync
  umount "$MNT"
  fstrim -av || true
  echo SAIIFE-BAKE-OK >"$TTY"
}

main
