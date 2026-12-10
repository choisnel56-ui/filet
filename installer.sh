#!/bin/sh
# Installe Filet pour l'utilisateur courant (aucun droit administrateur requis
# pour Filet lui-même ; seule la capture demande dumpcap ou tcpdump).
set -e
DIR="$(cd "$(dirname "$0")" && pwd)"

echo "→ Environnement Python…"
python3 -m venv "$DIR/.venv"
"$DIR/.venv/bin/pip" install --quiet --upgrade pip
"$DIR/.venv/bin/pip" install --quiet -r "$DIR/requirements.txt"
chmod +x "$DIR/lancer-filet"

echo "→ Icône et entrée du menu…"
mkdir -p "$HOME/.local/share/icons/hicolor/scalable/apps" "$HOME/.local/share/applications"
cp "$DIR/icones/filet.svg" "$HOME/.local/share/icons/hicolor/scalable/apps/filet.svg"
cat > "$HOME/.local/share/applications/filet.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=Filet
GenericName=Analyseur réseau
Comment=Capturer et analyser le trafic réseau
Exec="$DIR/lancer-filet" %f
Icon=filet
Terminal=false
Categories=Network;Monitor;
MimeType=application/vnd.tcpdump.pcap;application/x-pcapng;
StartupWMClass=Filet
EOF
update-desktop-database "$HOME/.local/share/applications" 2>/dev/null || true

if command -v dumpcap >/dev/null 2>&1; then
    if id -nG | grep -qw wireshark; then
        echo "✓ Capture possible sans mot de passe (groupe wireshark)."
    else
        echo "! Pour capturer sans mot de passe :"
        echo "    sudo dpkg-reconfigure wireshark-common   (répondre Oui)"
        echo "    sudo usermod -aG wireshark \$USER        puis se reconnecter"
    fi
else
    echo "! Pour capturer, installez dumpcap :  sudo apt install wireshark-common"
    echo "  (sinon Filet utilisera tcpdump et demandera le mot de passe)"
fi
echo "✓ Filet est installé : cherchez « Filet » dans le menu des applications."
