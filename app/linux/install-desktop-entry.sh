#!/bin/sh
# Adds Shear Privacy VPN to this user's application menu, with its icon, from where this pack
# was unpacked. Writes only under ~/.local/share; run it again after moving the folder.
# Remove with: rm ~/.local/share/applications/shear-privacy-vpn.desktop \
#                 ~/.local/share/icons/hicolor/256x256/apps/shear-privacy-vpn.png
set -eu
here=$(cd "$(dirname "$0")" && pwd)
apps="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
icons="${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor/256x256/apps"
mkdir -p "$apps" "$icons"
cp "$here/shear-privacy-vpn.png" "$icons/shear-privacy-vpn.png"
sed "s|@EXEC@|\"$here/shear_privacy_vpn\"|" "$here/shear-privacy-vpn.desktop" > "$apps/shear-privacy-vpn.desktop"
chmod 0644 "$apps/shear-privacy-vpn.desktop"
echo "Shear Privacy VPN is in the application menu."
