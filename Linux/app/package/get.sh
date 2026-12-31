#!/bin/sh
# hahascale for Linux.  curl -fsSL https://haha2.cc.cd/install.sh | sh
# Downloads the package for this system, checks its SHA-256 and installs it.
set -eu

version=@VERSION@
# "hahascale update --source github" gets the same files from GitHub.
case "${HAHASCALE_SOURCE:-}" in
    github) site=https://github.com/haha6ha/hahascale-open/releases/download/v$version ;;
    *) site=https://haha2.cc.cd/downloads ;;
esac
sums='@SUMS@'

say() {
    case "${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}" in zh*) printf '%s\n' "$1" ;; *) printf '%s\n' "$2" ;; esac
}
fail() { say "$1" "$2" >&2; exit 1; }
has() { command -v "$1" >/dev/null 2>&1; }
download() {
    if has curl; then curl -fL --proto '=https' --connect-timeout 15 --progress-bar "$1"
    else wget -q -O - "$1"; fi
}

main() {
    [ "$(uname -s)" = Linux ] || fail "此脚本只支持 Linux。" "This script supports Linux only."
    case "$(uname -m)" in
        x86_64|amd64) cpu=x86_64 small=i686 ;;
        aarch64|arm64) cpu=aarch64 small=armv7 ;;
        i[3-6]86) cpu=i686 small=i686 ;;
        armv7*|armv8*) cpu=armv7 small=armv7 ;;
        *) fail "不支持此处理器：$(uname -m)" "Unsupported processor: $(uname -m)" ;;
    esac
    # A 64-bit kernel can run a 32-bit system.
    [ "$(getconf LONG_BIT 2>/dev/null || echo 64)" = 64 ] || cpu=$small

    if [ "$(id -u)" = 0 ]; then root=
    elif has sudo; then root=sudo
    elif has doas; then root=doas
    else fail "请用 root 运行，或先安装 sudo。" "Run this as root, or install sudo first."; fi

    kind=tar
    if [ -e /run/ostree-booted ]; then :
    elif has dpkg && has apt-get; then
        deb=$(dpkg --print-architecture)
        case $deb in amd64|arm64|armhf|i386) kind=deb ;; esac
    elif has rpm && { has dnf || has yum || has zypper; }; then
        case $cpu in x86_64|aarch64) kind=rpm ;; esac
    fi
    case $kind in
        deb) file=hahascale_${version}_$deb.deb ;;
        rpm) file=hahascale-$version-1.$cpu.rpm ;;
        tar) file=hahascale-$version-linux-$cpu.tar.gz ;;
    esac
    sum=$(printf '%s\n' "$sums" | sed -n "s/^\([0-9a-f]\{64\}\)  $file\$/\1/p")
    [ -n "$sum" ] || fail "安装脚本不完整。" "The install script is incomplete."
    # A server needs neither the window nor its libraries.
    desktop=
    for folder in /usr/share/xsessions /usr/share/wayland-sessions; do
        [ -z "$(ls -A $folder 2>/dev/null)" ] || desktop=1
    done
    [ -z "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ] || desktop=1

    temp=$(mktemp -d)
    trap 'rm -rf "$temp"' EXIT
    trap 'exit 1' INT TERM HUP
    say "正在下载 $file" "Downloading $file"
    has curl || has wget || fail "请先安装 curl 或 wget。" "Install curl or wget first."
    for try in 1 2 3; do
        rm -f "$temp/failed"
        # The Snap version of curl cannot write to this folder, so the shell does.
        { download "$site/$file" || : >"$temp/failed"; } | cat >"$temp/$file"
        [ -e "$temp/failed" ] || break
        [ $try != 3 ] || fail "下载失败，请检查网络后重试。" "Download failed. Check your connection and try again."
        sleep 2
    done
    [ "$(sha256sum < "$temp/$file" | cut -c1-64)" = "$sum" ] || fail "文件校验失败，已停止安装。" "Checksum mismatch. Nothing was installed."

    say "正在安装，可能需要输入 sudo 密码" "Installing. This may ask for your sudo password"
    chmod 755 "$temp"  # apt reads the file as another user.
    chmod 644 "$temp/$file"
    # Up to 1.9.2 a user could install without root. That copy would hide the new one. Accounts are kept.
    # The service updates without a HOME.
    HOME=${HOME:-/root}
    old=$HOME/.local/lib/hahascale
    [ ! -f "$old/install.sh" ] || (PATH=/usr/bin:/bin:$PATH; sh "$old/install.sh" --uninstall) </dev/null >/dev/null 2>&1 || :
    startup=${XDG_CONFIG_HOME:-$HOME/.config}/autostart/hahascale.desktop
    ! grep -qs "$old/" "$startup" || rm -f "$startup"
    # The archive installs elsewhere and would hide the package too.
    running=
    if [ $kind != tar ] && [ -f /opt/hahascale/install.sh ]; then
        ! systemctl is-active --quiet hahascaled.service 2>/dev/null || running=1
        $root sh /opt/hahascale/install.sh --uninstall </dev/null >/dev/null || :
    fi
    # Package managers refuse to go back to an older version, unless asked in their own way.
    have=
    case $kind in
        deb) have=$(dpkg-query -W -f '${Status} ${Version}' hahascale 2>/dev/null | sed -n 's/^install ok installed //p') ;;
        rpm) have=$(rpm -q --qf '%{VERSION}' hahascale 2>/dev/null) || have= ;;
    esac
    older=
    if [ -n "$have" ] && [ "$have" != "$version" ] && [ "$(printf '%s\n' "$have" "$version" | sort -V | tail -n 1)" = "$have" ]; then older=1; fi
    # The script itself may be on stdin, so package managers must not read it.
    case $kind$older in
        deb1) $root dpkg -i "$temp/$file" </dev/null ;;
        rpm1) $root rpm -U --oldpackage "$temp/$file" </dev/null ;;
        deb)
            extra=--no-install-recommends
            [ -z "$desktop" ] || { extra=--install-recommends; $root apt-get update </dev/null || :; }
            $root env DEBIAN_FRONTEND=noninteractive apt-get install -y $extra "$temp/$file" </dev/null || $root dpkg -i "$temp/$file" </dev/null ;;
        rpm)
            weak=0; [ -z "$desktop" ] || weak=1
            if has dnf; then $root dnf install -y --setopt=install_weak_deps=$weak "$temp/$file" </dev/null
            elif has zypper; then
                extra=--no-recommends; [ -z "$desktop" ] || extra=--recommends
                $root zypper --non-interactive install --allow-unsigned-rpm $extra "$temp/$file" </dev/null
            else $root yum install -y "$temp/$file" ${desktop:+gtk3} </dev/null; fi ;;
        tar)
            tar -xzf "$temp/$file" -C "$temp"
            $root sh "$temp/hahascale-$version/install.sh" </dev/null ;;
    esac
    [ -z "$running" ] || $root systemctl enable --now hahascaled.service || :
    echo
    say "hahascale $version 已安装。连接私人网络：" "hahascale $version is installed. To connect:"
    echo
    echo "    ${root:+$root }hahascale up"
    echo
    [ -z "$desktop" ] || say "也可以在应用菜单打开 hahascale。" "You can also open hahascale from the application menu."
}

main
