#!/bin/sh
# Install or remove hahascale for every user.
# sudo ./install.sh [--uninstall]
set -eu
here=$(dirname "$(readlink -f "$0")")
app=/opt/hahascale bin=/usr/local/bin share=/usr/local/share
if [ "$(id -u)" != 0 ]; then
    # Up to 1.9.2 a user could install without root.
    app=$HOME/.local/lib/hahascale bin=$HOME/.local/bin share=${XDG_DATA_HOME:-$HOME/.local/share}
    [ "${1:-}" = --uninstall ] && [ -d "$app" ] || { echo "请加 sudo 运行 / Run this with sudo."; exit 1; }
fi
entry=$share/applications/hahascale.desktop
icon=$share/icons/hicolor/scalable/apps/hahascale.svg
policy=/usr/share/polkit-1/actions/cc.cd.haha2.hahascale.policy
unit=/etc/systemd/system/hahascaled.service
rc=/etc/init.d/hahascaled

if [ "${1:-}" = --uninstall ]; then
    [ -x "$app/hahascale" ] || { echo "没有找到安装 / Not installed: $app"; exit 1; }
    "$app/hahascale" --quit >/dev/null 2>&1 || :
    if [ "$(id -u)" = 0 ]; then
        if [ -d /run/systemd/system ]; then
            systemctl disable --now hahascaled.service >/dev/null 2>&1 || :
        elif [ -e "$rc" ]; then
            rc-service hahascaled stop >/dev/null 2>&1 || :
            rc-update del hahascaled >/dev/null 2>&1 || :
        else
            pkill -f "^$app/hahascale service" >/dev/null 2>&1 || :
        fi
        rm -f "$unit" "$rc" "$policy" /var/lib/hahascale/hahascale-adapter /usr/local/lib/hahascale/hahascale-adapter
        [ ! -d /run/systemd/system ] || systemctl daemon-reload
    fi
    rm -rf "$app"
    rm -f "$bin/hahascale" "$entry" "$icon"
    echo "已卸载，账号数据保留 / Removed. Account data was kept."
    exit 0
fi
[ -f "$here/hahascale-window" ] || { echo "请完整解压安装包 / Extract the complete archive."; exit 1; }
"$here/hahascale" version >/dev/null 2>&1 || { echo "此处理器不受支持 / Unsupported processor."; exit 1; }
[ "$here" != "$app" ] || { echo "已经安装 / Already installed: $app"; exit 1; }

rm -rf "$app.new"
mkdir -p "$app.new" "$bin" "$(dirname "$entry")" "$(dirname "$icon")"
cp -R "$here/." "$app.new/"
chown -R 0:0 "$app.new"
chmod -R go-w "$app.new"
rm -rf "$app"
mv "$app.new" "$app"
ln -sf "$app/hahascale" "$bin/hahascale"
cp "$here/hahascale.svg" "$icon"
# The menu may not know the bin folder, so the entry has the full path.
sed "s#^Exec=hahascale#Exec=\"$app/hahascale\"#" "$here/hahascale.desktop" > "$entry"
chmod 644 "$entry" "$icon"
if [ -d "$(dirname "$policy")" ]; then
    cp "$here/hahascale.policy" "$policy" 2>/dev/null && chmod 644 "$policy" || :
fi
if [ -d /etc/systemd/system ]; then
    cp "$here/hahascaled.service" "$unit"
    chmod 644 "$unit"
    if [ -d /run/systemd/system ]; then
        systemctl daemon-reload
        systemctl try-restart hahascaled.service || :
    fi
elif [ -x /sbin/openrc-run ]; then
    cp "$here/hahascaled.openrc" "$rc"
    chmod 755 "$rc"
    ! rc-service hahascaled status >/dev/null 2>&1 || rc-service hahascaled restart || :
fi
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$(dirname "$entry")" >/dev/null 2>&1 || :
"$app/hahascale-window" --version >/dev/null 2>&1 || echo "桌面窗口需要 GTK 3，命令不受影响 / The window needs GTK 3. The commands work without it."
echo "已安装 / Installed: sudo hahascale up"
