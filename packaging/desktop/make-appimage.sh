#!/bin/sh
# Puts the AppImage together. Runs in the container, see build-desktop.sh.
set -eu
version=$1
work=$(mktemp -d)
app=$work/AppDir
install -D -m 755 -t "$app/usr/bin" target/static/hostscan target/static/hostscan-db target/desktop/hostscan-gui
install -D -m 644 -t "$app/usr/share/hostscan" target/static/kernel.db
install -D -m 644 -t "$app/usr/share/applications" packaging/desktop/hostscan.desktop
install -D -m 644 -t "$app/usr/share/icons/hicolor/scalable/apps" packaging/desktop/hostscan.svg
for size in 16 24 32 48 64 128 256; do
    install -D -m 644 "target/desktop/hostscan-$size.png" "$app/usr/share/icons/hicolor/${size}x$size/apps/hostscan.png"
done
install -D -m 644 -t "$app/usr/share/doc/hostscan" target/notices.txt crates/hostscan-gui/assets/Geist-OFL.txt
cp packaging/desktop/hostscan.desktop packaging/desktop/hostscan.svg "$app/"
cp target/desktop/hostscan-256.png "$app/.DirIcon"
# `hostscan-x86_64.AppImage scan` runs the command-line program.
cat > "$app/AppRun" <<'RUN'
#!/bin/sh
here=$(dirname "$(readlink -f "$0")")
case "${1:-}" in
    "") exec "$here/usr/bin/hostscan-gui" ;;
    update | signals | import | export | status) exec "$here/usr/bin/hostscan-db" "$@" ;;
    *) exec "$here/usr/bin/hostscan" "$@" ;;
esac
RUN
chmod 755 "$app/AppRun"
mksquashfs "$app" "$work/files" -quiet -no-progress -root-owned -noappend -comp zstd -Xcompression-level 19 -b 1M
out=target/packages/hostscan-$version-x86_64.AppImage
# An AppImage that is running reads from its file all the time, so replace the
# file instead of writing into it.
cat /runtime "$work/files" > "$out.new"
chmod 755 "$out.new"
mv "$out.new" "$out"
rm -rf "$work"
echo "created $out"
